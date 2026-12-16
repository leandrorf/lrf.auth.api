# lrf.auth.api

Provedor de identidade OAuth 2.0 / OpenID Connect para qualquer app. Cada app é cadastrado como
cliente e cada API como recurso com a sua audiência; os usuários são únicos entre os apps (login único).

As decisões de arquitetura estão na
[ADR-0015 do budgetplus.api](https://github.com/leandrorf/budgetplus.api/blob/main/docs/adr/0015-lrf-auth-api-provedor-de-identidade.md)
e o plano no épico IDP do [backlog](https://github.com/leandrorf/budgetplus.api/blob/main/docs/backlog.md) (o `expense.tracking`, de onde vieram, está arquivado).

> **Estado (IDP-8):** emite tokens (Authorization Code + PKCE, refresh com rotação, client credentials,
> userinfo, revogação e logout OIDC). Apps e APIs são cadastrados pela API de administração ou pelo
> bootstrap declarativo, sem reiniciar.

## Stack

- .NET 10, arquitetura hexagonal (`Domain`, `Application`, `Infrastructure`, `Api`).
- [OpenIddict](https://documentation.openiddict.com/) 7 (Apache-2.0) para o protocolo, com os stores de
  EF Core.
- MySQL 8.4 LTS (testado no smoke test) pelo provider da Oracle (`MySql.EntityFrameworkCore`). As migrations rodam na subida, ou
  num passo à parte com `migrate` (veja "Várias réplicas").
- OpenTelemetry (exportado quando `OTEL_EXPORTER_OTLP_ENDPOINT` está definido) e logs em JSON.

## Endpoints

| Rota | Para quê |
|---|---|
| `/.well-known/openid-configuration` | Discovery do OpenID Connect |
| `/.well-known/jwks` | Chaves públicas de assinatura |
| `/oauth/authorize` | Authorization Code + PKCE (só `S256`) |
| `/oauth/token` | Code, refresh token e client credentials |
| `/oauth/userinfo` | Dados da pessoa do access token (`sub`; `name` com `profile`; `email` com `email`) |
| `POST /oauth/revoke` | Revoga um refresh token (RFC 7009); responde 200 mesmo para token desconhecido |
| `/oauth/logout` | Logout OIDC (`end_session`): fecha a sessão e volta ao `post_logout_redirect_uri` cadastrado do app |
| `GET/POST /account/login` | Tela de login; o POST abre a sessão e volta ao `returnUrl` (com o segundo fator ligado, pede o código antes) |
| `POST /account/login/mfa` | Segundo passo do login: o código do app autenticador ou um código de recuperação |
| `GET /account/security` | Segurança da conta: ligar (QR code e códigos de recuperação) e desligar a verificação em duas etapas; cadastrar e remover passkeys |
| `POST /account/login/passkey/options`, `POST /account/login/passkey` | Login com passkey (WebAuthn), sem e-mail nem senha; chamados pelo botão "Entrar com passkey" |
| `POST /account/security/passkeys/options`, `POST /account/security/passkeys` | Cadastro de passkey pela tela de segurança (pede a senha de novo) |
| `POST /account/security/passkeys/{id}/remove` | Remove uma passkey da conta |
| `GET/POST /account/register` | Tela de cadastro; o POST cria a conta, abre a sessão e volta ao `returnUrl` |
| `POST /account/logout` | Encerra a sessão do provedor |
| `GET/POST /account/forgot-password` | "Esqueci a senha": manda por e-mail um link de redefinição, se a conta existir |
| `GET/POST /account/reset-password?token=` | Escolhe a senha nova pelo link do e-mail |
| `GET /account/me` | Dados da sessão atual (`sub`, `email`, `name`); 401 sem sessão |
| `GET/POST /account/delete` | Exclusão da própria conta (pede login de no máximo 10 minutos); `client_id` e `post_logout_redirect_uri` levam de volta ao app |
| `POST /account/delete/reauthenticate` | Encerra a sessão e manda ao login, que volta para a exclusão |
| `DELETE /admin/users/{id}/mfa` | Desliga o segundo fator de quem perdeu o celular e os códigos (escopo `auth.admin`) |
| `/health/live`, `/health/ready` | Vivacidade e prontidão (a prontidão checa o banco) |

### Tokens

- **Access token:** JWT assinado em RS256 (`typ: at+jwt`), não cifrado, válido por 1 hora. Leva:
  - `sub`: o id da conta, ou o `client_id` no client credentials;
  - `client_id`;
  - `scope`: uma string única separada por espaço;
  - `aud`: as audiências dos recursos dos escopos concedidos;
  - `auth_time`: a hora do login, em segundos Unix (RFC 9068). A renovação pelo refresh token mantém a hora do
    login; só entrar de novo a muda. Uma API pode exigir login recente antes de algo irreversível.

  Nome e e-mail não vão no access token.
- **`id_token`:** para o app (`aud` = `client_id`), com `nonce` e `auth_time`. Leva `name` com o escopo `profile` e
  `email` com o escopo `email`.
- **Refresh token:** só com `offline_access`, válido por 14 dias. A rotação é estrita: cada uso devolve um
  par novo e o refresh token usado deixa de valer na hora. Na renovação, as audiências e os dados da pessoa
  são recalculados; conta apagada ou bloqueada dá `invalid_grant`.
- **Código de autorização:** vale 2 minutos e só pode ser usado uma vez.
- **Sessão:**
  - sem sessão, o `/oauth/authorize` manda para a tela de login e volta ao mesmo pedido;
  - com sessão, devolve o código direto, sem pedir login de novo;
  - `prompt=none` sem sessão devolve `login_required` ao app;
  - `prompt=login` pede o login de novo.
- **Escopo inexistente:** dá `invalid_scope`.
- **Issuer:** o OpenIddict normaliza o issuer com barra final (`http://localhost:5080/`). Quem valida o
  `iss` deve usar o valor do discovery.

### Contas e sessão

- **Uma conta vale para todos os apps.** O `sub` é um GUID estável e o e-mail é único, sem diferença
  entre maiúsculas e minúsculas.
- **Senhas:** de 8 a 128 caracteres, guardadas com o `PasswordHasher` do ASP.NET Core Identity (PBKDF2).
  Quando a Microsoft sobe os parâmetros do hash, o próximo login refaz o hash da conta.
- **Sessão:** cookie `lrf.auth.session` (HttpOnly, SameSite=Lax), que serve a qualquer app mandado ao
  provedor. Ele vale 8 horas sem uso e se renova a cada requisição.
- **Data Protection:** as chaves que cifram a sessão e o antiforgery ficam no banco, então a sessão
  sobrevive a um restart.
- **Bloqueio:** a 5ª senha errada seguida bloqueia a conta por 15 minutos, mesmo para a senha certa.
  Tentativas durante o bloqueio não o estendem.
- **Recuperação de senha:**
  - "Esqueci a senha" manda por e-mail um link que vale 30 minutos e funciona uma vez.
  - O link é cifrado pelo Data Protection e leva uma impressão da senha atual. Trocou a senha, todos os
    links já enviados deixam de valer, e a conta sai do bloqueio por tentativas.
  - A senha nova troca o carimbo de segurança da conta: as sessões abertas caem e os refresh tokens e
    códigos de autorização emitidos antes passam a dar `invalid_grant`. Access tokens já emitidos valem
    até vencer.
  - A resposta é a mesma exista ou não a conta.
- **Verificação em duas etapas (TOTP):** opcional por conta, ligada em `/account/security`.
  - Ligar: a tela mostra o QR code (gerado no servidor) e a chave para digitar; o primeiro código do app confirma. Os
    10 códigos de recuperação aparecem uma vez só e ficam guardados só em hash. O segredo vai para o banco cifrado pelo
    Data Protection.
  - Login: senha certa com o segundo fator ligado não abre a sessão; a tela pede o código (vale 5 minutos). No JSON, a
    senha certa responde `401` com `code: auth.mfa_required` e um `mfaToken`, que vai com o código para
    `POST /account/login/mfa`.
  - Código: 6 dígitos, passo de 30 s, aceita o passo atual e um de cada lado; o mesmo código não entra duas vezes. Cada
    código de recuperação vale uma vez e o uso avisa por e-mail.
  - Bloqueio: código errado conta para o mesmo bloqueio da senha (5 seguidos, 15 minutos). Com o segundo fator ligado,
    a senha certa não zera o contador; só o código certo zera.
  - Ligar e desligar (desligar pede a senha e um código) trocam o carimbo de segurança: as outras sessões e os refresh
    tokens caem, e um e-mail avisa. Redefinir a senha não desliga o segundo fator.
  - Os tokens levam `amr` (RFC 8176): `["pwd"]`, ou `["pwd","mfa","otp"]` com o código do app (`["pwd","mfa"]` com um de
    recuperação).
- **Passkeys (WebAuthn):** opcionais por conta, cadastradas em `/account/security` (até 10).
  - Cadastrar pede a senha de novo (senha errada conta para o bloqueio). A passkey é detectável e exige a verificação no
    aparelho (digital, rosto ou PIN); a atestação é `none`. O banco guarda só a chave pública.
  - Login: "Entrar com passkey" na tela de login, sem digitar o e-mail. A passkey vale como os dois fatores: o código do
    app não é pedido, e os tokens levam `amr` `["hwk","mfa"]` (`["swk","mfa"]` para passkey sincronizada). Apps com
    MFA obrigatório aceitam. Conta bloqueada não entra; o login certo zera o contador.
  - Segurança: a origem e o RP ID são conferidos (uma página falsa em outro domínio não usa a passkey); contador de
    assinaturas que não avança é recusado (clone). O estado da cerimônia vai cifrado pelo Data Protection e vale 5 minutos.
  - Cadastrar e remover avisam por e-mail; remover troca o carimbo de segurança (as outras sessões caem).
- **Cadastro por convite:** com `Registration__AllowedEmails`, só os e-mails da lista criam conta, sem diferença entre
  maiúsculas e minúsculas. Os outros recebem `403` com `code: registration.not_invited` (na tela, a mesma mensagem), e
  a resposta não diz quem está na lista; fora dela, a resposta é a mesma exista a conta ou não. A tela de cadastro avisa
  que é só para convidados. As contas do bootstrap declarativo não passam pela lista. Sem a lista, o cadastro é aberto.
- **Excluir a conta:** em `/account/delete`, com link na tela de segurança.
  - Exige login de no máximo 10 minutos; senão, a tela pede para entrar de novo (senha ou passkey, e o segundo fator se
    estiver ligado). Sessões abertas antes da 1.6.0 não têm a hora do login e também pedem.
  - A confirmação apaga a conta de verdade: usuário, passkeys, tokens e autorizações. A sessão acaba e um e-mail confirma.
  - O provedor não sabe o que cada app guarda. O app apaga os dados dele antes e manda a pessoa para
    `/account/delete?client_id=…&post_logout_redirect_uri=…`, um endereço já cadastrado no app, para onde ela volta no
    fim. Um endereço que o app não cadastrou é ignorado (sem open redirect), e a tela de "conta excluída" fica no provedor.
  - Com `Erasure__LogPath`, cada exclusão vira uma linha no arquivo (`<id> <data UTC>`, sem e-mail). Restaurado um
    backup do banco, rode `erase <id>` para cada id do arquivo (veja "Rodar com Docker").
- **Respostas de login errado:** e-mail inexistente e senha errada dão a mesma resposta, com tempo
  parecido. Isso não vale para a mensagem de conta bloqueada: ela revela que a conta existe. O limite
  de requisições da IDP-12 reduz esse risco.
- **Cabeçalhos de segurança:** toda resposta leva `Content-Security-Policy: frame-ancestors 'none'`
  e `X-Frame-Options: DENY` (as telas não abrem dentro de outro site), `X-Content-Type-Options: nosniff`
  e `Referrer-Policy: no-referrer` (o link de redefinição não vaza no `Referer`).
- **Formatos dos POSTs:**
  - Formulário: exige o token antiforgery da tela e só volta para caminhos locais, sem open redirect.
  - JSON: responde `200`/`201`, ou um problem com `code` (`auth.invalid_credentials`,
    `auth.locked_out`, `user.email_in_use`, `registration.not_invited`, `password.too_short`…).

### Recursos e escopos

- **Recurso:** cada API protegida é um recurso, com nome e audiência únicos (ex.: `expense-tracking-api`).
  Sem audiência informada, ela é o próprio nome; também pode ser uma URI.
- **Escopo:** pertence a **um** recurso só (ex.: `expenses.read`), e o nome é único entre todos os recursos.
  Nomes usam letras minúsculas, números, `.`, `_`, `:` e `-`.
- **Escopos de identidade:** `openid`, `profile`, `email` e `offline_access` falam da pessoa, não de uma
  API. Não pertencem a recurso e não geram audiência.
- **Pedido de token:**
  - cada escopo pedido precisa existir e estar entre os permitidos ao cliente (IDP-5), senão o pedido
    falha inteiro com `invalid_scope`;
  - o `aud` traz as audiências dos recursos dos escopos concedidos (um app que pede escopos de duas APIs
    recebe as duas);
  - a claim `scope` é uma string única separada por espaço.

### Clientes (apps)

Cada app é um cliente, gravado como aplicação do OpenIddict, que aplica o cadastro no protocolo:

| Tipo | Para quê | Grants | Regras |
|---|---|---|---|
| Público | SPA, app nativo | `authorization_code` (+ `refresh_token`) | Sem segredo; PKCE `S256` obrigatório. |
| Confidencial | Servidor | `client_credentials` e/ou `authorization_code` (+ `refresh_token`) | Segredo com 32 caracteres ou mais, guardado em hash. |

- **Redirects:** só os cadastrados são aceitos. Um redirect diferente é recusado sem redirecionar.
  Os redirects precisam ser URIs absolutas em `https`, sem fragmento; `http` só vale para `localhost`,
  `127.0.0.1` e `[::1]`.
- **Escopos:** cada escopo permitido precisa existir, como escopo de identidade ou de algum recurso. Um
  pedido com escopo fora da lista do cliente é recusado.
- **CORS do `/oauth/token`:** aceita só as origens dos redirects dos clientes ativos, lidas do cadastro a
  cada requisição. Um app novo vale na hora.
- **Apps de terceiros (`ThirdParty: true`):** na primeira vez que o app pede escopos, a pessoa vê o que ele
  vai acessar e decide.
  - Ao permitir, a aprovação fica guardada como autorização permanente. Os próximos pedidos com os mesmos
    escopos vão direto, e um escopo novo pede de novo.
  - Ao recusar, o app recebe `access_denied`.
  - `prompt=consent` pede de novo, e `prompt=none` sem consentimento dá `consent_required`.
  - Apps do próprio dono (padrão) não têm essa tela.
- **Exigir o segundo fator (`RequireMfa: true`):** o app só recebe código de quem entrou com a verificação em duas
  etapas. Quem não tem o segundo fator ligado vê uma tela que manda ligar; quem tem, mas está numa sessão só de senha,
  entra de novo.
- **Marca:** quando um app manda a pessoa ao provedor, as telas de login e de cadastro mostram o nome dele.
  Os textos ficam "Entrar em" e "Criar conta em" seguidos do nome do app.
  - A logo e a cor são opcionais.
  - A logo precisa de URL `https` (`http` só para localhost).
  - A cor vai no botão, no formato `#rrggbb`. O texto do botão fica escuro ou branco, o que tiver mais
    contraste.
  - App desconhecido ou desativado não é mostrado.

## Configuração

| Chave (variável de ambiente) | Obrigatória | Descrição |
|---|---|---|
| `ConnectionStrings__AuthDb` | sim | Connection string do MySQL. |
| `Database__MigrateOnStartup` | não (`true`) | `false`: a subida não aplica migrations nem bootstrap, porque um passo à parte roda o `migrate` (veja "Várias réplicas"). |
| `Server__Issuer` | sim | URL pública do provedor, que vai no `iss` dos tokens (ex.: `https://auth.exemplo.com`). |
| `Server__RequireHttps` | não (`true`) | `false` só para rodar local sem TLS. |
| `Keys__SigningKeyPem` | fora de Development | Chave RSA privada (2048 bits ou mais) em PEM, que assina os tokens. |
| `Keys__SigningKeyId` | não | `kid` da chave. Vazio: derivado da chave pública. |
| `Keys__EncryptionKey` | fora de Development | 32 bytes em base64, que cifram códigos de autorização e refresh tokens. |
| `Session__LifetimeHours` | não (`8`) | Validade da sessão sem uso, em horas. |
| `RateLimiting__Login__PermitLimit` | não (`30`) | `POST /account/login` (e `/account/login/mfa` e `/account/login/passkey`) por IP por janela (`RateLimiting__Login__WindowSeconds`, padrão 60). |
| `RateLimiting__Register__PermitLimit` | não (`10`) | `POST /account/register` por IP por janela. |
| `RateLimiting__Token__PermitLimit` | não (`120`) | `POST /oauth/token` por IP por janela. |
| `RateLimiting__PasswordReset__PermitLimit` | não (`5`) | `POST /account/forgot-password` por IP por janela. `0` desliga qualquer um dos limites. |
| `ForwardedHeaders__KnownProxies__0`, `ForwardedHeaders__KnownNetworks__0` | atrás de proxy | IPs ou redes CIDR dos proxies reversos confiáveis. O `X-Forwarded-For` deles vira o IP do cliente, que o limite de requisições usa. Sem a lista, o cabeçalho é ignorado e o IP é o da conexão. |
| `Passkeys__RpId` | não | Domínio das passkeys (RP ID). Vazio: o host do `Server__Issuer`. Trocar invalida as passkeys cadastradas. |
| `Passkeys__Origins__0` | não | Origens aceitas nas cerimônias (ex.: `https://auth.exemplo.com`). Vazio: a origem do `Server__Issuer`. |
| `Passkeys__RpName` | não (`lrf.auth`) | Nome mostrado pelo aparelho ao criar a passkey. |
| `Smtp__Host` | não | Servidor SMTP do e-mail de recuperação de senha. Vazio: o e-mail não sai e o provedor registra um aviso. Com o servidor fora do ar, a falha vai para o log (erro) e a resposta não muda: o pedido de link responde igual exista ou não a conta, e os avisos (MFA, passkey, código de recuperação) não desfazem o que já foi gravado. |
| `Smtp__Port`, `Smtp__From`, `Smtp__User`, `Smtp__Password`, `Smtp__UseTls` | não | Porta (`25`), remetente, credenciais e STARTTLS (`false`). |
| `Erasure__LogPath` | não | Arquivo, fora do banco, com uma linha por conta excluída (`<id> <data UTC>`), para reaplicar as exclusões depois de restaurar um backup. Vazio: nada é registrado. |
| `Registration__AllowedEmails` | não | Cadastro só por convite: os e-mails que podem criar conta, separados por vírgula (ou `Registration__AllowedEmails__0`, `__1`…). Vazio: cadastro aberto. Um e-mail inválido na lista impede a subida. |

Estourado o limite, a resposta é `429` com `Retry-After`. Ele complementa o bloqueio por conta: o bloqueio
protege uma conta de força bruta, e o limite deixa caro varrer muitas contas a partir do mesmo IP. O IP é
o da conexão; atrás de um proxy reverso, o proxy precisa repassar o IP do cliente.

Fora de `Development` o container **não sobe** sem as duas chaves: uma chave gerada a cada subida
invalidaria todos os tokens emitidos antes. Em `Development` são usadas chaves temporárias.

Para gerar as chaves:

```bash
openssl genrsa 2048            # Keys__SigningKeyPem
openssl rand -base64 32        # Keys__EncryptionKey
```

### Rotação das chaves

A chave atual assina e cifra. As anteriores só validam e abrem: o JWKS publica a atual e a anterior, e
quem estava conectado continua conectado. Para trocar a chave:

1. Gere as chaves novas.
2. Mova as atuais para `Keys__PreviousSigningKeyPem` / `Keys__PreviousSigningKeyId` e
   `Keys__PreviousEncryptionKey`, e ponha as novas em `Keys__SigningKeyPem` / `Keys__SigningKeyId` e
   `Keys__EncryptionKey`.
3. Reinicie. Tokens novos saem com o `kid` novo, e os emitidos antes continuam valendo, inclusive os
   refresh tokens.
4. Depois que o refresh token mais longo emitido com as chaves antigas vencer (14 dias), remova as
   variáveis `Previous*` e reinicie.

Sem as chaves anteriores, a troca derruba todo mundo: access tokens antigos deixam de validar e refresh
tokens antigos dão `invalid_grant`. Use `kid` explícito (ex.: `2026-11`) para ficar fácil saber qual chave
assinou um token.

## Rodar com Docker

As imagens são publicadas em `ghcr.io/leandrorf/lrf.auth.api:<versão>` a cada tag `vX.Y.Z`. Não há tag
`latest`: fixe a versão.

Exemplo de `docker-compose.yml` de um app:

```yaml
services:
  auth-db:
    image: mysql:8.4
    environment:
      MYSQL_ROOT_PASSWORD: root
      MYSQL_DATABASE: lrf_auth
  auth:
    image: ghcr.io/leandrorf/lrf.auth.api:<versão>
    depends_on: [auth-db]
    environment:
      ConnectionStrings__AuthDb: "server=auth-db;port=3306;database=lrf_auth;user=root;password=root;"
      Server__Issuer: http://localhost:5080
      Server__RequireHttps: "false"
      Keys__SigningKeyPem: ${AUTH_SIGNING_KEY_PEM}
      Keys__EncryptionKey: ${AUTH_ENCRYPTION_KEY}
    ports:
      - "5080:8080"
```

### Excluir uma conta pela linha de comando

`erase <id>` roda a mesma exclusão da tela, sem e-mail e sem registrar de novo, e termina sem subir o servidor. Serve
para reaplicar as exclusões depois de restaurar um backup. Conta que não existe termina bem (código 0); um id inválido
termina com código 2.

```bash
docker compose run --rm auth erase 3f2c9a8e-0000-0000-0000-000000000000
# restaurado um backup, para cada id do Erasure__LogPath:
cut -d' ' -f1 erasures.log | xargs -n1 docker compose run --rm auth erase
```

### Várias réplicas

Com uma réplica, o provedor aplica as migrations e o bootstrap ao subir. Com várias, as réplicas tentariam migrar e
criar os mesmos clientes ao mesmo tempo. Por isso o estado do banco sai da subida, em três peças:

- **`migrate`:** aplica as migrations e o bootstrap declarativo e termina, sem subir o servidor. Roda uma vez antes
  da versão nova, como um Job do Kubernetes, com a mesma configuração das réplicas (inclusive o `Bootstrap__*`).
- **`wait-migrations`:** espera o banco ficar sem migration pendente, por até 10 minutos, e termina. Sai com `1` se
  o prazo acabar. Serve de init container das réplicas.
- **`Database__MigrateOnStartup=false`:** com esta variável, as réplicas sobem sem aplicar migrations nem bootstrap.

Uma mudança no bootstrap passa então a valer quando o `migrate` roda de novo, não quando uma réplica reinicia. O
smoke do container (`tests/smoke`) sobe assim.

```bash
docker compose run --rm auth migrate
```

### Cadastrar um app

Há dois caminhos, com as mesmas regras e as mesmas validações:

- **Bootstrap declarativo:** a configuração do container declara o que deve existir. Serve para o compose de
  cada app.
- **API de administração:** cadastra e altera com o provedor no ar. Serve para scripts e ferramentas.

Nos dois casos a mudança vale na próxima autorização, sem reiniciar.

#### 1. Bootstrap declarativo

Na subida, o provedor cria o que falta e reconcilia o que está declarado:

- **Recursos:** ganham os escopos que faltam. Escopos não declarados ficam, e a audiência não muda.
- **Clientes:** valem como declarados (redirects, grants, escopos, ativo e o segredo, quando informado).
- **Usuários:** são criados se o e-mail não existe. A senha de quem já existe não é trocada.

Um erro de configuração impede a subida (ou o `migrate`, com várias réplicas), com a lista do que está errado.
Exemplo de compose:

```yaml
environment:
  # A API e os escopos dela
  Bootstrap__Resources__minha-api__DisplayName: Minha API
  Bootstrap__Resources__minha-api__Scopes__0: pedidos.read
  Bootstrap__Resources__minha-api__Scopes__1: pedidos.write
  # A SPA (cliente público, PKCE)
  Bootstrap__Clients__minha-spa__Type: Public
  Bootstrap__Clients__minha-spa__DisplayName: Meu App
  Bootstrap__Clients__minha-spa__LogoUri: https://app.exemplo.com/logo.png   # opcional
  Bootstrap__Clients__minha-spa__Color: "#10b981"                            # opcional
  Bootstrap__Clients__minha-spa__ThirdParty: "false"                         # true: pede consentimento
  Bootstrap__Clients__minha-spa__RequireMfa: "false"                         # true: só entra com o segundo fator
  Bootstrap__Clients__minha-spa__RedirectUris__0: https://app.exemplo.com/callback
  Bootstrap__Clients__minha-spa__PostLogoutRedirectUris__0: https://app.exemplo.com/
  Bootstrap__Clients__minha-spa__GrantTypes__0: authorization_code
  Bootstrap__Clients__minha-spa__GrantTypes__1: refresh_token
  Bootstrap__Clients__minha-spa__Scopes__0: openid
  Bootstrap__Clients__minha-spa__Scopes__1: profile
  Bootstrap__Clients__minha-spa__Scopes__2: offline_access
  Bootstrap__Clients__minha-spa__Scopes__3: pedidos.read
  # Um serviço (cliente confidencial, client credentials)
  Bootstrap__Clients__meu-servico__Type: Confidential
  Bootstrap__Clients__meu-servico__GrantTypes__0: client_credentials
  Bootstrap__Clients__meu-servico__Scopes__0: pedidos.read
  Bootstrap__Clients__meu-servico__Secret: ${MEU_SERVICO_SECRET}
  # Quem administra o provedor (escopo auth.admin)
  Bootstrap__Clients__admin-cli__Type: Confidential
  Bootstrap__Clients__admin-cli__GrantTypes__0: client_credentials
  Bootstrap__Clients__admin-cli__Scopes__0: auth.admin
  Bootstrap__Clients__admin-cli__Secret: ${ADMIN_CLI_SECRET}
  # Usuário inicial (opcional)
  Bootstrap__Users__demo__Email: demo@exemplo.com
  Bootstrap__Users__demo__Password: ${DEMO_PASSWORD}
```

A API valida o token com o `aud` igual ao nome do recurso (`minha-api`, ou a `Audience` declarada) e lê
os escopos da claim `scope`.

#### 2. API de administração

Rotas protegidas por um access token com o escopo `auth.admin`, emitido para o recurso de sistema
`lrf-auth-admin`. Esse recurso sempre existe. O token vem do client credentials de um cliente com esse
escopo:

```bash
TOKEN=$(curl -s -X POST https://auth.exemplo.com/oauth/token \
  -d grant_type=client_credentials -d client_id=admin-cli -d client_secret=$ADMIN_CLI_SECRET \
  -d scope=auth.admin | jq -r .access_token)

# API e escopos
curl -X POST https://auth.exemplo.com/admin/resources -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"name":"minha-api","scopes":[{"name":"pedidos.read"},{"name":"pedidos.write"}]}'

# SPA
curl -X POST https://auth.exemplo.com/admin/clients -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"clientId":"minha-spa","type":"Public","displayName":"Meu App",
       "redirectUris":["https://app.exemplo.com/callback"],
       "postLogoutRedirectUris":["https://app.exemplo.com/"],
       "grantTypes":["authorization_code","refresh_token"],
       "scopes":["openid","profile","offline_access","pedidos.read"]}'
```

| Rota | Para quê |
|---|---|
| `GET/POST /admin/resources`, `GET/PUT /admin/resources/{nome}` | Lista, cadastra, lê e altera recursos (nome de exibição e descrição) |
| `POST /admin/resources/{nome}/scopes`, `DELETE /admin/resources/{nome}/scopes/{escopo}` | Acrescenta e remove escopos; escopo removido passa a dar `invalid_scope` |
| `GET/POST /admin/clients`, `GET/PUT /admin/clients/{id}` | Lista, cadastra, lê e altera clientes (`secret` no PUT troca o segredo) |
| `POST /admin/clients/{id}/deactivate`, `.../activate` | Desativa e reativa; desativado, o app não recebe código nem token e sai do CORS |

As respostas nunca trazem o segredo. Erros saem como problem details com `code` (ex.: `client.weak_secret`,
`client.unknown_scope`, `scope.in_use`).

## Desenvolvimento

```bash
dotnet build Lrf.Auth.slnx
dotnet test Lrf.Auth.slnx                                   # unit + integração (EF InMemory)
dotnet run --project src/Lrf.Auth.Api                       # http://localhost:5080, MySQL local
```

Teste do container real com MySQL (o mesmo do job `container smoke` do CI), no Git Bash:

```bash
export LRF_AUTH_SIGNING_KEY_PEM="$(openssl genrsa 2048 2>/dev/null)"
export LRF_AUTH_ENCRYPTION_KEY="$(openssl rand -base64 32)"
docker compose -f tests/smoke/docker-compose.yml up -d --build
bash tests/smoke/check.sh        # discovery, JWKS, cadastro, login, sessão, bloqueio e logout
# Contrato OIDC de caixa-preta (só HTTP, como um app); qualquer quebra aqui é versão major:
LRF_AUTH_CONTRACT_BASE_URL=http://localhost:5081 dotnet test tests/Lrf.Auth.ContractTests
# Repositórios contra o MySQL real do compose (porta 3317; troque com LRF_AUTH_SMOKE_DB_PORT):
LRF_AUTH_TEST_MYSQL='server=localhost;port=3317;user=root;password=smoke;SslMode=Disabled;AllowPublicKeyRetrieval=true;' \
  dotnet test tests/Lrf.Auth.IntegrationTests --filter Category=MySql
docker compose -f tests/smoke/docker-compose.yml down -v
```

Nova migration:

```bash
dotnet ef migrations add <Nome> --project src/Lrf.Auth.Infrastructure --output-dir Persistence/Migrations
```

As chaves do OpenIddict são `Guid` (`char(36)`): com chave `string`, o provider da Oracle cria
`varchar(255)` e o índice composto de `openiddict_tokens` passa do limite de 3072 bytes do InnoDB.

## Versionamento

SemVer por tag `vX.Y.Z`. Mudança incompatível no contrato OIDC (rotas, claims, formato do token,
escopos) é versão major.
