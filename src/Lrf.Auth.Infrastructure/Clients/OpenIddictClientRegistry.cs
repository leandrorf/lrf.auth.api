using System.Collections.Immutable;
using System.Text.Json;
using Lrf.Auth.Application.Clients;
using Lrf.Auth.Domain.Clients;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;
using DomainGrants = Lrf.Auth.Domain.Clients.GrantTypes;

namespace Lrf.Auth.Infrastructure.Clients;

/// <summary>
/// Grava o cliente como aplicacao do OpenIddict (ADR-0015: o dominio de clientes traduz para os managers dele).
/// Assim o proprio OpenIddict aplica no protocolo o que o cadastro diz:
/// <list type="bullet">
/// <item>redirect e post-logout so os cadastrados;</item>
/// <item>endpoints, grants e escopos pelas permissoes (<c>ept:</c>, <c>gt:</c>, <c>scp:</c>);</item>
/// <item>PKCE obrigatorio pelo requisito <c>ft:pkce</c>;</item>
/// <item>segredo do cliente confidencial guardado em hash pelo manager.</item>
/// </list>
/// </summary>
internal sealed class OpenIddictClientRegistry(IOpenIddictApplicationManager applications) : IClientRegistry
{
    internal const string ActiveProperty = "lrf_active";
    internal const string LogoProperty = "lrf_logo_uri";
    internal const string ColorProperty = "lrf_color";
    internal const string RequiresMfaProperty = "lrf_requires_mfa";

    public async Task<bool> ExistsAsync(string clientId, CancellationToken cancellationToken) =>
        await applications.FindByClientIdAsync(clientId, cancellationToken) is not null;

    public async Task<Client?> FindAsync(string clientId, CancellationToken cancellationToken)
    {
        var application = await applications.FindByClientIdAsync(clientId, cancellationToken);
        return application is null ? null : await ToClientAsync(application, cancellationToken);
    }

    public async Task<IReadOnlyList<Client>> ListAsync(CancellationToken cancellationToken)
    {
        var result = new List<Client>();
        await foreach (var application in applications.ListAsync(count: null, offset: null, cancellationToken))
        {
            result.Add(await ToClientAsync(application, cancellationToken));
        }

        return result.OrderBy(c => c.ClientId, StringComparer.Ordinal).ToList();
    }

    public async Task SaveAsync(Client client, string? newSecret, CancellationToken cancellationToken)
    {
        var application = await applications.FindByClientIdAsync(client.ClientId, cancellationToken);
        if (application is null)
        {
            var descriptor = new OpenIddictApplicationDescriptor
            {
                ClientSecret = client.Type == ClientType.Confidential ? newSecret : null,
            };
            Apply(client, descriptor);
            await applications.CreateAsync(descriptor, cancellationToken);
            return;
        }

        var current = new OpenIddictApplicationDescriptor();
        await applications.PopulateAsync(current, application, cancellationToken);
        Apply(client, current);
        await applications.UpdateAsync(application, current, cancellationToken);

        // O manager guarda o segredo novo em hash; sem segredo novo, o gravado continua.
        if (client.Type == ClientType.Confidential && !string.IsNullOrEmpty(newSecret))
        {
            await applications.UpdateAsync(application, newSecret, cancellationToken);
        }
    }

    public async Task<IReadOnlySet<string>> ListActiveRedirectOriginsAsync(CancellationToken cancellationToken)
    {
        var origins = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var client in await ListAsync(cancellationToken))
        {
            if (client.IsActive)
            {
                origins.UnionWith(client.RedirectOrigins);
            }
        }

        return origins;
    }

    /// <summary>Escreve no descritor tudo o que vem do cadastro (o segredo e tratado a parte).</summary>
    private static void Apply(Client client, OpenIddictApplicationDescriptor descriptor)
    {
        descriptor.ClientId = client.ClientId;
        descriptor.ClientType = client.Type == ClientType.Confidential ? ClientTypes.Confidential : ClientTypes.Public;
        descriptor.ApplicationType = ApplicationTypes.Web;
        // Apps do proprio dono: sem tela de consentimento. Apps de terceiros pedem consentimento (IDP-15).
        descriptor.ConsentType = client.IsThirdParty ? ConsentTypes.Explicit : ConsentTypes.Implicit;
        descriptor.DisplayName = client.DisplayName;

        descriptor.RedirectUris.Clear();
        foreach (var uri in client.RedirectUris)
        {
            descriptor.RedirectUris.Add(uri);
        }

        descriptor.PostLogoutRedirectUris.Clear();
        foreach (var uri in client.PostLogoutRedirectUris)
        {
            descriptor.PostLogoutRedirectUris.Add(uri);
        }

        descriptor.Permissions.Clear();
        descriptor.Requirements.Clear();

        if (client.GrantTypes.Contains(DomainGrants.AuthorizationCode))
        {
            descriptor.Permissions.Add(Permissions.Endpoints.Authorization);
            descriptor.Permissions.Add(Permissions.ResponseTypes.Code);
            descriptor.Permissions.Add(Permissions.GrantTypes.AuthorizationCode);
            descriptor.Requirements.Add(Requirements.Features.ProofKeyForCodeExchange);
        }

        if (client.GrantTypes.Contains(DomainGrants.RefreshToken))
        {
            descriptor.Permissions.Add(Permissions.GrantTypes.RefreshToken);
        }

        if (client.GrantTypes.Contains(DomainGrants.ClientCredentials))
        {
            descriptor.Permissions.Add(Permissions.GrantTypes.ClientCredentials);
        }

        descriptor.Permissions.Add(Permissions.Endpoints.Token);

        // IDP-7: todo app pode revogar os proprios tokens; o logout OIDC so com redirect de logout cadastrado.
        descriptor.Permissions.Add(Permissions.Endpoints.Revocation);
        if (client.PostLogoutRedirectUris.Count > 0)
        {
            descriptor.Permissions.Add(Permissions.Endpoints.EndSession);
        }

        foreach (var scope in client.AllowedScopes)
        {
            descriptor.Permissions.Add(Permissions.Prefixes.Scope + scope);
        }

        descriptor.Properties[ActiveProperty] = JsonSerializer.SerializeToElement(client.IsActive);

        // IDP-9: a marca fica nas propriedades da aplicacao, junto do resto do cadastro.
        SetOrRemove(descriptor, LogoProperty, client.Branding.LogoUri?.OriginalString);
        SetOrRemove(descriptor, ColorProperty, client.Branding.Color);
        if (client.RequiresMfa)
        {
            descriptor.Properties[RequiresMfaProperty] = JsonSerializer.SerializeToElement(true);
        }
        else
        {
            descriptor.Properties.Remove(RequiresMfaProperty);
        }
    }

    private static void SetOrRemove(OpenIddictApplicationDescriptor descriptor, string key, string? value)
    {
        if (value is null)
        {
            descriptor.Properties.Remove(key);
        }
        else
        {
            descriptor.Properties[key] = JsonSerializer.SerializeToElement(value);
        }
    }

    private static string? GetString(ImmutableDictionary<string, JsonElement> properties, string key) =>
        properties.TryGetValue(key, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private async Task<Client> ToClientAsync(object application, CancellationToken cancellationToken)
    {
        var permissions = await applications.GetPermissionsAsync(application, cancellationToken);
        var properties = await applications.GetPropertiesAsync(application, cancellationToken);

        var grants = new HashSet<string>(StringComparer.Ordinal);
        if (permissions.Contains(Permissions.GrantTypes.AuthorizationCode))
        {
            grants.Add(DomainGrants.AuthorizationCode);
        }

        if (permissions.Contains(Permissions.GrantTypes.RefreshToken))
        {
            grants.Add(DomainGrants.RefreshToken);
        }

        if (permissions.Contains(Permissions.GrantTypes.ClientCredentials))
        {
            grants.Add(DomainGrants.ClientCredentials);
        }

        var scopes = permissions
            .Where(p => p.StartsWith(Permissions.Prefixes.Scope, StringComparison.Ordinal))
            .Select(p => p[Permissions.Prefixes.Scope.Length..])
            .ToHashSet(StringComparer.Ordinal);

        return Client.FromTrusted(
            await applications.GetClientIdAsync(application, cancellationToken) ?? string.Empty,
            await applications.GetClientTypeAsync(application, cancellationToken) == ClientTypes.Confidential
                ? ClientType.Confidential
                : ClientType.Public,
            await applications.GetDisplayNameAsync(application, cancellationToken) ?? string.Empty,
            ToUris(await applications.GetRedirectUrisAsync(application, cancellationToken)),
            ToUris(await applications.GetPostLogoutRedirectUrisAsync(application, cancellationToken)),
            grants,
            scopes,
            IsActive(properties))
            .WithBranding(new ClientBranding(
                GetString(properties, LogoProperty) is { } logo ? new Uri(logo, UriKind.Absolute) : null,
                GetString(properties, ColorProperty)))
            .WithThirdParty(await applications.GetConsentTypeAsync(application, cancellationToken) == ConsentTypes.Explicit)
            .WithRequiresMfa(properties.TryGetValue(RequiresMfaProperty, out var mfa) && mfa.ValueKind == JsonValueKind.True);
    }

    private static List<Uri> ToUris(ImmutableArray<string> values) =>
        values.Select(v => new Uri(v, UriKind.Absolute)).ToList();

    // Sem a propriedade (cadastro antigo ou feito fora do provedor), o cliente conta como ativo.
    private static bool IsActive(ImmutableDictionary<string, JsonElement> properties) =>
        !properties.TryGetValue(ActiveProperty, out var value) || value.ValueKind != JsonValueKind.False;
}
