#!/usr/bin/env bash
# Verificacoes do container real (job "container smoke" do CI; roda igual no Git Bash local).
# Espera o provedor de tests/smoke/docker-compose.yml no ar em $BASE.
set -euo pipefail

BASE="${BASE:-http://localhost:5081}"
JAR="$(mktemp)"
trap 'rm -f "$JAR"' EXIT

fail() { echo "FALHOU: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

status() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
json_post() { curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' "$@"; }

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

[ "$(status -X POST -b "$JAR" -c "$JAR" "$BASE/account/logout")" = 204 ] || fail "logout"
[ "$(status -b "$JAR" "$BASE/account/me")" = 401 ] || fail "sessao encerrada"
ok "logout"
