# CLAUDE.md — lrf.auth.api

Provedor de identidade OAuth 2.0 / OpenID Connect genérico, para qualquer app (cada app é um cliente, cada API um
recurso com a sua audiência). .NET 10, arquitetura hexagonal, OpenIddict 7, MySQL pelo provider da Oracle. O
README descreve os endpoints, os tokens, a configuração e o bootstrap declarativo.

O primeiro app que o usa é o BudgetPlus: `budgetplus.api` (backend, que fixa a imagem
`ghcr.io/leandrorf/lrf.auth.api:<versão>` nos composes e declara o recurso e os clientes dele em
`infra/identity/`) e `budgetplus.web` (SPA). Os três ficam clonados lado a lado na mesma pasta. A ADR-0015 e o
épico IDP, no `budgetplus.api/docs/`, registram as decisões deste repositório.

## Ao começar uma sessão (em qualquer máquina)

O trabalho em andamento fica no GitHub e nos docs, não na conversa nem na memória local do Claude. Antes de
continuar algo: `git pull` e `gh pr list` nos três repositórios, e os itens 🟡 do backlog no `budgetplus.api`.

## Comandos

```bash
dotnet build Lrf.Auth.slnx
dotnet test Lrf.Auth.slnx                 # unit + integração (EF InMemory)
dotnet run --project src/Lrf.Auth.Api     # http://localhost:5080, MySQL local
```

O `global.json` fixa o SDK 10 (`rollForward: latestFeature`): com só o SDK 11 instalado, nada compila. O teste do
container com MySQL, o contrato OIDC e a criação de migration estão no README, em "Desenvolvimento".

## Regras do repositório

- **Tudo por PR para o `main`.** O ruleset não tem bypass, nem para o dono; os checks obrigatórios são
  `build & test`, `docker image` e `container smoke`. Sem push direto no `main`.
- **O Claude não faz merge.** Abre o PR e espera o dono. Merge é squash, com título `<tipo>: <descrição> (#N)`.
- **Antes de apagar uma branch depois de um merge**, confira que o PR está `MERGED`
  (`gh pr view N --json state -q .state`), mesmo que o dono diga que já mergeou: com check pendente o merge não
  acontece, e apagar a branch fecha o PR.
- **Commits** no padrão Conventional Commits, em português e sem acento no título, com o código do item do backlog
  quando houver (ex.: `(BETA-6.2)`).
- **SemVer por tag `vX.Y.Z`.** Mudança incompatível no contrato OIDC (rotas, claims, formato do token, escopos) é
  versão major; os `ContractTests` são esse contrato.
- **Genérico:** nada específico do BudgetPlus no código. Cliente, escopo ou recurso de um app entra pela API de
  administração ou pelo bootstrap do próprio app, não por release do provedor.
- **Segurança:** o `returnUrl` passa por `AccountPages.SafeReturnUrl`; formulários com antiforgery; limites de
  requisição em `Setup/RateLimitSetup.cs`. Mexer nisso pede teste de integração do caso de ataque.
- **Chaves do OpenIddict são `Guid` (`char(36)`):** com `string`, o índice de `openiddict_tokens` passa do limite do
  InnoDB.
