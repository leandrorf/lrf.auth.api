#!/usr/bin/env bash
# Verificacoes do container real (job "container smoke" do CI; roda igual no Git Bash local).
# Espera o provedor de tests/smoke/docker-compose.yml no ar em $BASE, com o bootstrap de la.
set -euo pipefail

BASE="${BASE:-http://localhost:5081}"
REDIRECT="http://localhost:5199/callback"
JAR="$(mktemp)"
BROWSER="$(mktemp)"
trap 'rm -f "$JAR" "$BROWSER"' EXIT

fail() { echo "FALHOU: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

status() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
json_post() { curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' "$@"; }
json_field() { sed -nE "s/.*\"$1\": *\"([^\"]*)\".*/\1/p"; }
location() { curl -s -o /dev/null -w '%{redirect_url}' "$@"; }
query_param() { sed -nE "s/.*[?&]$1=([^&]*).*/\1/p"; }
urlencode() { printf '%s' "$1" | od -An -tx1 | tr -d ' \n' | sed 's/../%&/g'; }
token() {
  curl -s -X POST "$BASE/oauth/token" -d grant_type=client_credentials -d "client_id=$1" \
    --data-urlencode "client_secret=$2" -d "scope=$3" | json_field access_token
}

# Discovery e JWKS (IDP-2).
discovery="$(curl -fsS "$BASE/.well-known/openid-configuration")"
grep -q "\"issuer\": *\"$BASE" <<<"$discovery" || fail "issuer"
grep -q "\"token_endpoint\": *\"$BASE/oauth/token\"" <<<"$discovery" || fail "token_endpoint"
tr -d ' \n' <<<"$discovery" | grep -q '"code_challenge_methods_supported":\["S256"\]' || fail "PKCE so S256"
jwks="$(curl -fsS "$BASE/.well-known/jwks")"
grep -q '"alg": *"RS256"' <<<"$jwks" || fail "JWKS RS256"
ok "discovery e JWKS"

# Cadastro, login e sessao (IDP-3), contra o MySQL real.
email="smoke-$RANDOM@example.test"
[ "$(json_post -d "{\"email\":\"$email\",\"password\":\"Correct-horse-1\"}" "$BASE/account/register")" = 201 ] || fail "cadastro"
[ "$(json_post -c "$JAR" -d "{\"email\":\"$email\",\"password\":\"Correct-horse-1\"}" "$BASE/account/login")" = 200 ] || fail "login"
curl -fsS -b "$JAR" "$BASE/account/me" | grep -q "\"email\":\"$email\"" || fail "sessao (/account/me)"
ok "cadastro, login e sessao"

# Bloqueio: 5 senhas erradas travam a conta, mesmo para a senha certa.
for _ in 1 2 3 4 5; do
  json_post -d "{\"email\":\"$email\",\"password\":\"wrong-password\"}" "$BASE/account/login" >/dev/null
done
[ "$(json_post -d "{\"email\":\"$email\",\"password\":\"Correct-horse-1\"}" "$BASE/account/login")" = 403 ] || fail "bloqueio"
ok "bloqueio depois de 5 senhas erradas"

# Recuperacao de senha por e-mail (IDP-14), pelo SMTP real (Mailpit), na conta que acabou de ser bloqueada.
MAILPIT="${MAILPIT:-http://localhost:8026}"
RESET="$(mktemp)"
form="$(curl -s -c "$RESET" -b "$RESET" "$BASE/account/forgot-password")"
antiforgery="$(sed -nE 's/.*name="__RequestVerificationToken" value="([^"]+)".*/\1/p' <<<"$form")"
curl -s -o /dev/null -c "$RESET" -b "$RESET" -X POST "$BASE/account/forgot-password" \
  --data-urlencode "email=$email" --data-urlencode "__RequestVerificationToken=$antiforgery"
reset_path=""
for _ in $(seq 1 20); do
  id="$(curl -s "$MAILPIT/api/v1/search?query=to:$email" | sed -nE 's/.*"ID":"([^"]+)".*/\1/p' | head -1)"
  if [ -n "$id" ]; then
    reset_path="$(curl -s "$MAILPIT/api/v1/message/$id" | grep -o '/account/reset-password?token=[A-Za-z0-9_%-]*' | head -1)"
    [ -n "$reset_path" ] && break
  fi
  sleep 1
done
[ -n "$reset_path" ] || fail "e-mail de recuperacao nao chegou no Mailpit"
page="$(curl -s -c "$RESET" -b "$RESET" "$BASE$reset_path")"
antiforgery="$(sed -nE 's/.*name="__RequestVerificationToken" value="([^"]+)".*/\1/p' <<<"$page")"
token="$(sed -nE 's/.*name="token" value="([^"]+)".*/\1/p' <<<"$page")"
[ "$(status -c "$RESET" -b "$RESET" -X POST "$BASE/account/reset-password" --data-urlencode "token=$token" \
  --data-urlencode "password=Reset-horse-2" --data-urlencode "__RequestVerificationToken=$antiforgery")" = 200 ] || fail "redefinir senha"
rm -f "$RESET"
[ "$(json_post -c "$JAR" -d "{\"email\":\"$email\",\"password\":\"Reset-horse-2\"}" "$BASE/account/login")" = 200 ] || fail "login com a senha nova (e fim do bloqueio)"
ok "recuperacao de senha por e-mail (e fim do bloqueio)"

[ "$(status -X POST -b "$JAR" -c "$JAR" "$BASE/account/logout")" = 204 ] || fail "logout"
[ "$(status -b "$JAR" "$BASE/account/me")" = 401 ] || fail "sessao encerrada"
ok "logout"

# Bootstrap e API de administracao (IDP-8).
admin="$(token smoke-admin 'smoke-admin-secret-with-32-chars!!!!' auth.admin)"
[ -n "$admin" ] || fail "token de administracao"
clients="$(curl -fsS -H "Authorization: Bearer $admin" "$BASE/admin/clients")"
for id in smoke-admin smoke-service smoke-spa; do grep -q "\"clientId\":\"$id\"" <<<"$clients" || fail "bootstrap do cliente $id"; done
[ "$(status "$BASE/admin/clients")" = 401 ] || fail "API de administracao sem token"
ok "bootstrap e API de administracao"

# Client credentials (IDP-6).
[ -n "$(token smoke-service 'smoke-service-secret-with-32-chars!!' smoke.read)" ] || fail "client credentials"
ok "client credentials"

# Authorization Code + PKCE pela tela de login, refresh com rotacao e revogacao (IDP-6, IDP-7).
verifier="$(openssl rand -base64 48 | tr '+/' '-_' | tr -d '=\r\n' | cut -c1-64)"
challenge="$(printf '%s' "$verifier" | openssl dgst -binary -sha256 | openssl base64 | tr '+/' '-_' | tr -d '=\r\n')"
authorize="$BASE/oauth/authorize?response_type=code&client_id=smoke-spa&state=s1&scope=openid%20offline_access%20smoke.read"
authorize="$authorize&redirect_uri=$(urlencode "$REDIRECT")&code_challenge=$challenge&code_challenge_method=S256"

login_url="$(location -c "$BROWSER" -b "$BROWSER" "$authorize")"
grep -q '/account/login?returnUrl=' <<<"$login_url" || fail "authorize sem sessao deveria ir para o login ($login_url)"
form="$(curl -s -c "$BROWSER" -b "$BROWSER" "$login_url")"
antiforgery="$(sed -nE 's/.*name="__RequestVerificationToken" value="([^"]+)".*/\1/p' <<<"$form")"
return_url="$(sed -nE 's/.*name="returnUrl" value="([^"]+)".*/\1/p' <<<"$form" | sed 's/&amp;/\&/g')"
back="$(location -c "$BROWSER" -b "$BROWSER" -X POST "$BASE/account/login" \
  --data-urlencode "email=demo@smoke.test" --data-urlencode "password=Smoke-password-1" \
  --data-urlencode "returnUrl=$return_url" --data-urlencode "__RequestVerificationToken=$antiforgery")"
callback="$(location -c "$BROWSER" -b "$BROWSER" "$back")"
code="$(query_param code <<<"$callback")"
[ -n "$code" ] || fail "codigo de autorizacao ($callback)"

tokens="$(curl -s -X POST "$BASE/oauth/token" -d grant_type=authorization_code --data-urlencode "code=$code" \
  --data-urlencode "redirect_uri=$REDIRECT" -d client_id=smoke-spa -d "code_verifier=$verifier")"
access="$(json_field access_token <<<"$tokens")"
refresh="$(json_field refresh_token <<<"$tokens")"
[ -n "$access" ] && [ -n "$refresh" ] || fail "troca do codigo por tokens ($tokens)"
ok "authorization code + PKCE pela tela de login"

refresh_with() { curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/oauth/token" -d grant_type=refresh_token --data-urlencode "refresh_token=$1" -d client_id=smoke-spa; }
new_refresh="$(curl -s -X POST "$BASE/oauth/token" -d grant_type=refresh_token --data-urlencode "refresh_token=$refresh" -d client_id=smoke-spa | json_field refresh_token)"
[ -n "$new_refresh" ] || fail "refresh"
[ "$(refresh_with "$refresh")" = 400 ] || fail "refresh token antigo deveria ter deixado de valer"
[ "$(status -X POST "$BASE/oauth/revoke" --data-urlencode "token=$new_refresh" -d client_id=smoke-spa)" = 200 ] || fail "revogacao"
[ "$(refresh_with "$new_refresh")" = 400 ] || fail "refresh token revogado deveria ter deixado de valer"
ok "refresh com rotacao e revogacao"
