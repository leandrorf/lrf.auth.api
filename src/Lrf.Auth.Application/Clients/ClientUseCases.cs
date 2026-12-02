using Lrf.Auth.Application.Resources;
using Lrf.Auth.Domain.Clients;
using Lrf.Auth.Domain.Common;

namespace Lrf.Auth.Application.Clients;

/// <summary>Cadastro de clientes. O adaptador grava como aplicacao do OpenIddict, que guarda o segredo em hash.</summary>
public interface IClientRegistry
{
    Task<bool> ExistsAsync(string clientId, CancellationToken cancellationToken);

    Task<Client?> FindAsync(string clientId, CancellationToken cancellationToken);

    Task<IReadOnlyList<Client>> ListAsync(CancellationToken cancellationToken);

    /// <summary>Cria ou atualiza. <paramref name="newSecret"/> nulo mantem o segredo gravado.</summary>
    Task SaveAsync(Client client, string? newSecret, CancellationToken cancellationToken);

    /// <summary>Origens dos redirects dos clientes ativos (CORS do <c>/oauth/token</c>).</summary>
    Task<IReadOnlySet<string>> ListActiveRedirectOriginsAsync(CancellationToken cancellationToken);
}

public sealed record RegisterClientCommand(
    string? ClientId,
    ClientType Type,
    string? DisplayName,
    IReadOnlyList<string> RedirectUris,
    IReadOnlyList<string> PostLogoutRedirectUris,
    IReadOnlyList<string> GrantTypes,
    IReadOnlyList<string> AllowedScopes,
    string? Secret,
    string? LogoUri = null,
    string? Color = null,
    bool IsThirdParty = false,
    bool RequiresMfa = false);

public sealed record ClientSummary(
    string ClientId,
    ClientType Type,
    string DisplayName,
    IReadOnlyList<string> RedirectUris,
    IReadOnlyList<string> PostLogoutRedirectUris,
    IReadOnlyList<string> GrantTypes,
    IReadOnlyList<string> AllowedScopes,
    bool IsActive,
    string? LogoUri,
    string? Color,
    bool IsThirdParty,
    bool RequiresMfa = false)
{
    public static ClientSummary From(Client client) => new(
        client.ClientId,
        client.Type,
        client.DisplayName,
        client.RedirectUris.Select(u => u.OriginalString).ToList(),
        client.PostLogoutRedirectUris.Select(u => u.OriginalString).ToList(),
        client.GrantTypes.Order(StringComparer.Ordinal).ToList(),
        client.AllowedScopes.Order(StringComparer.Ordinal).ToList(),
        client.IsActive,
        client.Branding.LogoUri?.OriginalString,
        client.Branding.Color,
        client.IsThirdParty,
        client.RequiresMfa);
}

/// <summary>Cadastra um app (IDP-5). Os escopos permitidos precisam existir: de identidade ou de algum recurso.</summary>
public sealed class RegisterClientHandler(IClientRegistry clients, ScopeResolver scopeResolver)
{
    public async Task<Result<ClientSummary>> HandleAsync(RegisterClientCommand command, CancellationToken cancellationToken)
    {
        var created = Client.Create(
            command.ClientId,
            command.Type,
            command.DisplayName,
            command.RedirectUris,
            command.PostLogoutRedirectUris,
            command.GrantTypes,
            command.AllowedScopes,
            command.Secret);
        if (created.IsFailure)
        {
            return Result.Failure<ClientSummary>(created.Error);
        }

        var branding = ClientBranding.Create(command.LogoUri, command.Color);
        if (branding.IsFailure)
        {
            return Result.Failure<ClientSummary>(branding.Error);
        }

        var client = created.Value.WithBranding(branding.Value).WithThirdParty(command.IsThirdParty).WithRequiresMfa(command.RequiresMfa);
        var scopeError = await ClientScopes.ValidateAsync(scopeResolver, client, cancellationToken);
        if (scopeError is not null)
        {
            return Result.Failure<ClientSummary>(scopeError);
        }

        if (await clients.ExistsAsync(client.ClientId, cancellationToken))
        {
            return Result.Failure<ClientSummary>(Error.Conflict(
                "client.already_exists", $"Ja existe um cliente '{client.ClientId}'."));
        }

        await clients.SaveAsync(client, command.Secret, cancellationToken);
        return ClientSummary.From(client);
    }
}

public sealed record UpdateClientCommand(
    string ClientId,
    string? DisplayName,
    IReadOnlyList<string> RedirectUris,
    IReadOnlyList<string> PostLogoutRedirectUris,
    IReadOnlyList<string> GrantTypes,
    IReadOnlyList<string> AllowedScopes,
    string? NewSecret,
    string? LogoUri = null,
    string? Color = null,
    bool IsThirdParty = false,
    bool RequiresMfa = false);

/// <summary>Altera um app (IDP-8). Vale na proxima autorizacao, sem reiniciar o provedor.</summary>
public sealed class UpdateClientHandler(IClientRegistry clients, ScopeResolver scopeResolver)
{
    public async Task<Result<ClientSummary>> HandleAsync(UpdateClientCommand command, CancellationToken cancellationToken)
    {
        var current = await clients.FindAsync(command.ClientId, cancellationToken);
        if (current is null)
        {
            return Result.Failure<ClientSummary>(ClientErrors.NotFound(command.ClientId));
        }

        var updated = current.Update(
            command.DisplayName, command.RedirectUris, command.PostLogoutRedirectUris,
            command.GrantTypes, command.AllowedScopes, command.NewSecret);
        if (updated.IsFailure)
        {
            return Result.Failure<ClientSummary>(updated.Error);
        }

        // Alteracao substitui o cadastro inteiro (PUT): sem logo/cor informados, o app fica sem marca.
        var branding = ClientBranding.Create(command.LogoUri, command.Color);
        if (branding.IsFailure)
        {
            return Result.Failure<ClientSummary>(branding.Error);
        }

        var client = updated.Value.WithBranding(branding.Value).WithThirdParty(command.IsThirdParty).WithRequiresMfa(command.RequiresMfa);
        var scopeError = await ClientScopes.ValidateAsync(scopeResolver, client, cancellationToken);
        if (scopeError is not null)
        {
            return Result.Failure<ClientSummary>(scopeError);
        }

        await clients.SaveAsync(client, command.NewSecret, cancellationToken);
        return ClientSummary.From(client);
    }
}

/// <summary>Ativa ou desativa um app (IDP-8). Desativado, nao recebe codigo nem token e sai do CORS.</summary>
public sealed class SetClientActiveHandler(IClientRegistry clients)
{
    public async Task<Result<ClientSummary>> HandleAsync(string clientId, bool isActive, CancellationToken cancellationToken)
    {
        var current = await clients.FindAsync(clientId, cancellationToken);
        if (current is null)
        {
            return Result.Failure<ClientSummary>(ClientErrors.NotFound(clientId));
        }

        var changed = current.WithActive(isActive);
        await clients.SaveAsync(changed, newSecret: null, cancellationToken);
        return ClientSummary.From(changed);
    }
}

internal static class ClientScopes
{
    public static async Task<Error?> ValidateAsync(ScopeResolver scopeResolver, Client client, CancellationToken cancellationToken)
    {
        var scopes = await scopeResolver.ResolveAsync(client.AllowedScopes, allowedScopes: null, cancellationToken);
        return scopes.IsFailure ? Error.Validation("client.unknown_scope", scopes.Error.Description) : null;
    }
}

public static class ClientErrors
{
    public static Error NotFound(string clientId) => Error.NotFound("client.not_found", $"Cliente '{clientId}' nao encontrado.");
}
