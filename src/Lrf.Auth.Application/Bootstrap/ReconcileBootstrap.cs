using Lrf.Auth.Application.Abstractions;
using Lrf.Auth.Application.Clients;
using Lrf.Auth.Application.Resources;
using Lrf.Auth.Application.Users;
using Lrf.Auth.Domain.Clients;
using Lrf.Auth.Domain.Users;

namespace Lrf.Auth.Application.Bootstrap;

/// <summary>API de administracao do proprio provedor (IDP-8): um recurso de sistema, com um escopo so.</summary>
public static class AdminApi
{
    public const string ResourceName = "lrf-auth-admin";
    public const string Scope = "auth.admin";
}

/// <summary>
/// O que a configuracao declara (secao <c>Bootstrap</c>), por nome: <c>Bootstrap:Clients:meu-app:...</c>. Segredos
/// e senhas vem de variavel de ambiente (<c>Bootstrap__Clients__meu-app__Secret</c>).
/// </summary>
public sealed class BootstrapDeclaration
{
    public const string SectionName = "Bootstrap";

    public Dictionary<string, ResourceDeclaration> Resources { get; set; } = [];

    public Dictionary<string, ClientDeclaration> Clients { get; set; } = [];

    public Dictionary<string, UserDeclaration> Users { get; set; } = [];
}

public sealed class ResourceDeclaration
{
    public string? Audience { get; set; }

    public string? DisplayName { get; set; }

    public string? Description { get; set; }

    public List<string> Scopes { get; set; } = [];
}

public sealed class ClientDeclaration
{
    public ClientType Type { get; set; } = ClientType.Public;

    public string? DisplayName { get; set; }

    public List<string> RedirectUris { get; set; } = [];

    public List<string> PostLogoutRedirectUris { get; set; } = [];

    public List<string> GrantTypes { get; set; } = [];

    public List<string> Scopes { get; set; } = [];

    public string? Secret { get; set; }

    public bool Active { get; set; } = true;

    public string? LogoUri { get; set; }

    public string? Color { get; set; }

    /// <summary>App de terceiros: pede consentimento (IDP-15).</summary>
    public bool ThirdParty { get; set; }

    /// <summary>MFA-8: so entra quem passou pelo segundo fator.</summary>
    public bool RequireMfa { get; set; }
}

public sealed class UserDeclaration
{
    public string? Email { get; set; }

    public string? Password { get; set; }

    public string? DisplayName { get; set; }
}

public sealed record BootstrapReport(int Created, int Updated, IReadOnlyList<string> Errors)
{
    public bool IsSuccess => Errors.Count == 0;
}

/// <summary>
/// Bootstrap declarativo (IDP-8), rodado a cada subida: cria o que falta e reconcilia o que esta declarado, de forma
/// idempotente, pelos mesmos casos de uso da API de administracao.
/// <list type="bullet">
/// <item>Recursos: cria; se existe, atualiza nome de exibicao e descricao e acrescenta escopos que faltam. Escopos
/// nao declarados ficam (podem ter vindo da API). A audiencia nao muda.</item>
/// <item>Clientes: cria; se existe, o declarado vale (redirects, grants, escopos, ativo e o segredo, quando
/// declarado).</item>
/// <item>Usuarios: cria se o e-mail nao existe; a senha de quem ja existe nao e trocada.</item>
/// </list>
/// O recurso de administracao (<see cref="AdminApi"/>) existe sempre.
/// </summary>
public sealed class ReconcileBootstrapHandler(
    IResourceRepository resources,
    CreateResourceHandler createResource,
    AddScopeHandler addScope,
    UpdateResourceHandler updateResource,
    IClientRegistry clients,
    RegisterClientHandler registerClient,
    UpdateClientHandler updateClient,
    SetClientActiveHandler setClientActive,
    IUserRepository users,
    RegisterUserHandler registerUser)
{
    public async Task<BootstrapReport> HandleAsync(BootstrapDeclaration declaration, CancellationToken cancellationToken)
    {
        var errors = new List<string>();
        var created = 0;
        var updated = 0;

        var declaredResources = new Dictionary<string, ResourceDeclaration>(declaration.Resources, StringComparer.Ordinal);
        if (!declaredResources.ContainsKey(AdminApi.ResourceName))
        {
            declaredResources[AdminApi.ResourceName] = new ResourceDeclaration
            {
                DisplayName = "Administracao do lrf.auth.api",
                Scopes = [AdminApi.Scope],
            };
        }

        // Recursos antes dos clientes: os escopos permitidos dos clientes precisam existir.
        foreach (var (name, resource) in declaredResources.OrderBy(r => r.Key, StringComparer.Ordinal))
        {
            var existing = await resources.GetByNameAsync(name, cancellationToken);
            if (existing is null)
            {
                var result = await createResource.HandleAsync(new CreateResourceCommand(
                    name, resource.Audience, resource.DisplayName, resource.Description,
                    resource.Scopes.Select(s => new ScopeDefinition(s)).ToList()), cancellationToken);
                Collect(result.IsSuccess, ref created, errors, $"recurso '{name}'", result.IsFailure ? result.Error.Description : null);
                continue;
            }

            if (!string.IsNullOrWhiteSpace(resource.Audience) && resource.Audience.Trim() != existing.Audience)
            {
                errors.Add($"recurso '{name}': a audiencia declarada ({resource.Audience}) difere da gravada ({existing.Audience}) e nao muda.");
                continue;
            }

            var details = await updateResource.HandleAsync(
                new UpdateResourceCommand(name, resource.DisplayName ?? existing.DisplayName, resource.Description ?? existing.Description),
                cancellationToken);
            if (details.IsFailure)
            {
                errors.Add($"recurso '{name}': {details.Error.Description}");
                continue;
            }

            var missing = resource.Scopes.Select(s => s.Trim()).Where(s => existing.Scopes.All(x => x.Name != s)).ToList();
            foreach (var scope in missing)
            {
                var added = await addScope.HandleAsync(new AddScopeCommand(name, new ScopeDefinition(scope)), cancellationToken);
                if (added.IsFailure)
                {
                    errors.Add($"recurso '{name}', escopo '{scope}': {added.Error.Description}");
                }
            }

            updated++;
        }

        foreach (var (clientId, client) in declaration.Clients.OrderBy(c => c.Key, StringComparer.Ordinal))
        {
            var secret = string.IsNullOrEmpty(client.Secret) ? null : client.Secret;
            var existing = await clients.FindAsync(clientId, cancellationToken);
            if (existing is null)
            {
                var result = await registerClient.HandleAsync(new RegisterClientCommand(
                    clientId, client.Type, client.DisplayName, client.RedirectUris, client.PostLogoutRedirectUris,
                    client.GrantTypes, client.Scopes, secret, client.LogoUri, client.Color, client.ThirdParty, client.RequireMfa), cancellationToken);
                Collect(result.IsSuccess, ref created, errors, $"cliente '{clientId}'", result.IsFailure ? result.Error.Description : null);
                if (result.IsSuccess && !client.Active)
                {
                    await setClientActive.HandleAsync(clientId, false, cancellationToken);
                }

                continue;
            }

            if (existing.Type != client.Type)
            {
                errors.Add($"cliente '{clientId}': o tipo declarado ({client.Type}) difere do gravado ({existing.Type}) e nao muda.");
                continue;
            }

            var change = await updateClient.HandleAsync(new UpdateClientCommand(
                clientId, client.DisplayName, client.RedirectUris, client.PostLogoutRedirectUris,
                client.GrantTypes, client.Scopes, secret, client.LogoUri, client.Color, client.ThirdParty, client.RequireMfa), cancellationToken);
            Collect(change.IsSuccess, ref updated, errors, $"cliente '{clientId}'", change.IsFailure ? change.Error.Description : null);
            if (change.IsSuccess && change.Value.IsActive != client.Active)
            {
                await setClientActive.HandleAsync(clientId, client.Active, cancellationToken);
            }
        }

        foreach (var (key, user) in declaration.Users.OrderBy(u => u.Key, StringComparer.Ordinal))
        {
            var email = Email.Create(user.Email);
            if (email.IsFailure)
            {
                errors.Add($"usuario '{key}': {email.Error.Description}");
                continue;
            }

            if (await users.ExistsByEmailAsync(email.Value, cancellationToken))
            {
                continue;
            }

            var result = await registerUser.HandleAsync(new RegisterUserCommand(user.Email, user.Password, user.DisplayName), cancellationToken);
            Collect(result.IsSuccess, ref created, errors, $"usuario '{key}'", result.IsFailure ? result.Error.Description : null);
        }

        return new BootstrapReport(created, updated, errors);
    }

    private static void Collect(bool success, ref int counter, List<string> errors, string what, string? error)
    {
        if (success)
        {
            counter++;
        }
        else
        {
            errors.Add($"{what}: {error}");
        }
    }
}
