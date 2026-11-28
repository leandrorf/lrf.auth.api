# lrf.auth.api

Provedor de identidade OAuth 2.0 / OpenID Connect para qualquer app. Cada app é cadastrado como
cliente e cada API como recurso com a sua audiência; os usuários são únicos entre os apps (login único).

As decisões de arquitetura estão na
[ADR-0015 do expense.tracking](https://github.com/leandrorf/expense.tracking/blob/main/docs/adr/0015-lrf-auth-api-provedor-de-identidade.md)
e o plano no épico IDP do [backlog](https://github.com/leandrorf/expense.tracking/blob/main/docs/backlog.md).

> **Estado (IDP-2):** esqueleto. O servidor sobe com banco, chaves, discovery e JWKS, mas ainda não
> trata login nem emite tokens (IDP-3 a IDP-6). Cadastro de apps chega com a IDP-8.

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
| `/health/live`, `/health/ready` | Vivacidade e prontidão (a prontidão checa o banco) |

## Configuração

| Chave (variável de ambiente) | Obrigatória | Descrição |
|---|---|---|
| `ConnectionStrings__AuthDb` | sim | Connection string do MySQL. |
| `Server__Issuer` | sim | URL pública do provedor, que vai no `iss` dos tokens (ex.: `https://auth.exemplo.com`). |
| `Server__RequireHttps` | não (`true`) | `false` só para rodar local sem TLS. |
| `Keys__SigningKeyPem` | fora de Development | Chave RSA privada (2048 bits ou mais) em PEM, que assina os tokens. |
| `Keys__SigningKeyId` | não | `kid` da chave. Vazio: derivado da chave pública. |
| `Keys__EncryptionKey` | fora de Development | 32 bytes em base64, que cifram códigos de autorização e refresh tokens. |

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
curl http://localhost:5081/.well-known/openid-configuration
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
