# lrf.auth.api

Provedor de identidade OAuth 2.0 / OpenID Connect para qualquer app. Cada app é cadastrado como
cliente e cada API como recurso com a sua audiência; os usuários são únicos entre os apps (login único).

As decisões de arquitetura estão na
[ADR-0015 do expense.tracking](https://github.com/leandrorf/expense.tracking/blob/main/docs/adr/0015-lrf-auth-api-provedor-de-identidade.md)
e o plano no épico IDP do [backlog](https://github.com/leandrorf/expense.tracking/blob/main/docs/backlog.md).

> **Estado (IDP-5):** contas com login, sessão e bloqueio; recursos (APIs) e escopos; e clientes (apps) com
> redirect, PKCE, escopos permitidos, segredo e CORS aplicados no protocolo. Ainda não emite tokens
> (IDP-6). Cadastro de apps e de recursos pela API chega com a IDP-8.

## Stack

- .NET 10, arquitetura hexagonal (`Domain`, `Application`, `Infrastructure`, `Api`).
- [OpenIddict](https://documentation.openiddict.com/) 7 (Apache-2.0) para o protocolo, com os stores de
  EF Core.
- MySQL 8 pelo provider da Oracle (`MySql.EntityFrameworkCore`). As migrations rodam na subida.
- OpenTelemetry (exportado quando `OTEL_EXPORTER_OTLP_ENDPOINT` está definido) e logs em JSON.

## Endpoints

| Rota | Para quê |
|---|---|
| `/.well-known/openid-configuration` | Discovery do OpenID Connect |
| `/.well-known/jwks` | Chaves públicas de assinatura |
| `/oauth/authorize` | Authorization Code + PKCE (só `S256`) |
| `/oauth/token` | Code, refresh token e client credentials |
| `GET/POST /account/login` | Tela de login; o POST abre a sessão e volta ao `returnUrl` |
| `GET/POST /account/register` | Tela de cadastro; o POST cria a conta, abre a sessão e volta ao `returnUrl` |
| `POST /account/logout` | Encerra a sessão do provedor |
| `GET /account/me` | Dados da sessão atual (`sub`, `email`, `name`); 401 sem sessão |
| `/health/live`, `/health/ready` | Vivacidade e prontidão (a prontidão checa o banco) |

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
- **Respostas de login errado:** e-mail inexistente e senha errada dão a mesma resposta, com tempo
  parecido. Isso não vale para a mensagem de conta bloqueada: ela revela que a conta existe. O limite
  de requisições da IDP-12 reduz esse risco.
- **Formatos dos POSTs:**
  - Formulário: exige o token antiforgery da tela e só volta para caminhos locais, sem open redirect.
  - JSON: responde `200`/`201`, ou um problem com `code` (`auth.invalid_credentials`,
    `auth.locked_out`, `user.email_in_use`, `password.too_short`…).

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

## Configuração

| Chave (variável de ambiente) | Obrigatória | Descrição |
|---|---|---|
| `ConnectionStrings__AuthDb` | sim | Connection string do MySQL. |
| `Server__Issuer` | sim | URL pública do provedor, que vai no `iss` dos tokens (ex.: `https://auth.exemplo.com`). |
| `Server__RequireHttps` | não (`true`) | `false` só para rodar local sem TLS. |
| `Keys__SigningKeyPem` | fora de Development | Chave RSA privada (2048 bits ou mais) em PEM, que assina os tokens. |
| `Keys__SigningKeyId` | não | `kid` da chave. Vazio: derivado da chave pública. |
| `Keys__EncryptionKey` | fora de Development | 32 bytes em base64, que cifram códigos de autorização e refresh tokens. |
| `Session__LifetimeHours` | não (`8`) | Validade da sessão sem uso, em horas. |

Fora de `Development` o container **não sobe** sem as duas chaves: uma chave gerada a cada subida
invalidaria todos os tokens emitidos antes. Em `Development` são usadas chaves temporárias.

Para gerar as chaves:

```bash
openssl genrsa 2048            # Keys__SigningKeyPem
openssl rand -base64 32        # Keys__EncryptionKey
```

## Rodar com Docker

As imagens são publicadas em `ghcr.io/leandrorf/lrf.auth.api:<versão>` a cada tag `vX.Y.Z`. Não há tag
`latest`: fixe a versão.

Exemplo de `docker-compose.yml` de um app:

```yaml
services:
  auth-db:
    image: mysql:8.0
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

### Cadastrar um app

Ainda não disponível. A IDP-8 traz a API de administração (`/admin/clients`, `/admin/resources`,
`/admin/scopes`) e o bootstrap declarativo (`Bootstrap:*`), que cadastram clientes, recursos e
escopos sem reiniciar o servidor. Esta seção passa a ter o passo a passo nessa história.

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
# Repositórios contra o MySQL real do compose (porta 3317; troque com LRF_AUTH_SMOKE_DB_PORT):
LRF_AUTH_TEST_MYSQL='server=localhost;port=3317;user=root;password=smoke;' \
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
