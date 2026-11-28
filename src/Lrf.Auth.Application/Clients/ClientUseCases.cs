using Lrf.Auth.Application.Resources;
using Lrf.Auth.Domain.Clients;
using Lrf.Auth.Domain.Common;

namespace Lrf.Auth.Application.Clients;

/// <summary>Cadastro de clientes. O adaptador grava como aplicacao do OpenIddict, que guarda o segredo em hash.</summary>
public interface IClientRegistry
{
    Task<bool> ExistsAsync(string clientId, CancellationToken cancellationToken);

    Task<Client?> FindAsync(string clientId, CancellationToken cancellationToken);

    Task CreateAsync(Client client, string? secret, CancellationToken cancellationToken);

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
    string? Secret);

public sealed record ClientSummary(
    string ClientId,
    ClientType Type,
    string DisplayName,
    IReadOnlyList<string> RedirectUris,
    IReadOnlyList<string> GrantTypes,
    IReadOnlyList<string> AllowedScopes)
{
    public static ClientSummary From(Client client) => new(
        client.ClientId,
        client.Type,
        client.DisplayName,
        client.RedirectUris.Select(u => u.OriginalString).ToList(),
        client.GrantTypes.Order(StringComparer.Ordinal).ToList(),
        client.AllowedScopes.Order(StringComparer.Ordinal).ToList());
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

        var client = created.Value;
        var scopes = await scopeResolver.ResolveAsync(client.AllowedScopes, allowedScopes: null, cancellationToken);
        if (scopes.IsFailure)
        {
            return Result.Failure<ClientSummary>(Error.Validation("client.unknown_scope", scopes.Error.Description));
        }

        if (await clients.ExistsAsync(client.ClientId, cancellationToken))
        {
            return Result.Failure<ClientSummary>(Error.Conflict(
                "client.already_exists", $"Ja existe um cliente '{client.ClientId}'."));
        }

        await clients.CreateAsync(client, command.Secret, cancellationToken);
        return ClientSummary.From(client);
    }
}
