using Lrf.Auth.Api.Setup;
using Lrf.Auth.Application.Clients;
using Lrf.Auth.Application.Resources;
using Lrf.Auth.Domain.Clients;
using Lrf.Auth.Domain.Common;

namespace Lrf.Auth.Api.Endpoints;

public sealed record ScopeRequest(string? Name, string? DisplayName, string? Description);

public sealed record CreateResourceRequest(
    string? Name, string? Audience, string? DisplayName, string? Description, IReadOnlyList<ScopeRequest>? Scopes);

public sealed record UpdateResourceRequest(string? DisplayName, string? Description);

public sealed record CreateClientRequest(
    string? ClientId,
    ClientType Type,
    string? DisplayName,
    IReadOnlyList<string>? RedirectUris,
    IReadOnlyList<string>? PostLogoutRedirectUris,
    IReadOnlyList<string>? GrantTypes,
    IReadOnlyList<string>? Scopes,
    string? Secret,
    string? LogoUri = null,
    string? Color = null,
    bool ThirdParty = false,
    bool RequireMfa = false);

public sealed record UpdateClientRequest(
    string? DisplayName,
    IReadOnlyList<string>? RedirectUris,
    IReadOnlyList<string>? PostLogoutRedirectUris,
    IReadOnlyList<string>? GrantTypes,
    IReadOnlyList<string>? Scopes,
    string? Secret,
    string? LogoUri = null,
    string? Color = null,
    bool ThirdParty = false,
    bool RequireMfa = false);

/// <summary>
/// API de administracao (IDP-8), protegida pelo escopo <c>auth.admin</c>. Toda mudanca vale na proxima autorizacao,
/// sem reiniciar: o cadastro e lido a cada pedido. O segredo nunca volta nas respostas.
/// </summary>
public static class AdminEndpoints
{
    public static IEndpointRouteBuilder MapAdminEndpoints(this IEndpointRouteBuilder app)
    {
        var admin = app.MapGroup("/admin").RequireAuthorization(AdminSetup.Policy);

        // ---- Usuarios ----

        // MFA-6 (ADR-0022 do expense.tracking): desliga o segundo fator de quem perdeu o celular e os codigos de
        // recuperacao; a pessoa recebe um e-mail e as sessoes dela caem.
        admin.MapDelete("/users/{userId:guid}/mfa", async (Guid userId, Lrf.Auth.Application.Authentication.MfaSettingsHandler handler, CancellationToken ct) =>
        {
            var result = await handler.AdminResetAsync(userId, ct);
            return result.IsSuccess ? Results.NoContent() : ErrorResults.Problem(result.Error);
        });

        // ---- Recursos e escopos ----

        admin.MapGet("/resources", async (IResourceRepository resources, CancellationToken ct) =>
            Results.Ok((await resources.ListAsync(ct)).Select(ResourceSummary.From)));

        admin.MapGet("/resources/{name}", async (string name, IResourceRepository resources, CancellationToken ct) =>
            await resources.GetByNameAsync(name, ct) is { } resource
                ? Results.Ok(ResourceSummary.From(resource))
                : ErrorResults.Problem(ResourceErrors.NotFound(name)));

        admin.MapPost("/resources", async (CreateResourceRequest request, CreateResourceHandler handler, CancellationToken ct) =>
            Created(await handler.HandleAsync(new CreateResourceCommand(
                request.Name, request.Audience, request.DisplayName, request.Description,
                (request.Scopes ?? []).Select(s => new ScopeDefinition(s.Name, s.DisplayName, s.Description)).ToList()), ct),
                r => $"/admin/resources/{r.Name}"));

        admin.MapPut("/resources/{name}", async (string name, UpdateResourceRequest request, UpdateResourceHandler handler, CancellationToken ct) =>
            Ok(await handler.HandleAsync(new UpdateResourceCommand(name, request.DisplayName, request.Description), ct)));

        admin.MapPost("/resources/{name}/scopes", async (string name, ScopeRequest request, AddScopeHandler handler, CancellationToken ct) =>
            Ok(await handler.HandleAsync(new AddScopeCommand(name, new ScopeDefinition(request.Name, request.DisplayName, request.Description)), ct)));

        admin.MapDelete("/resources/{name}/scopes/{scope}", async (string name, string scope, RemoveScopeHandler handler, CancellationToken ct) =>
            Ok(await handler.HandleAsync(name, scope, ct)));

        // ---- Clientes ----

        admin.MapGet("/clients", async (IClientRegistry clients, CancellationToken ct) =>
            Results.Ok((await clients.ListAsync(ct)).Select(ClientSummary.From)));

        admin.MapGet("/clients/{clientId}", async (string clientId, IClientRegistry clients, CancellationToken ct) =>
            await clients.FindAsync(clientId, ct) is { } client
                ? Results.Ok(ClientSummary.From(client))
                : ErrorResults.Problem(ClientErrors.NotFound(clientId)));

        admin.MapPost("/clients", async (CreateClientRequest request, RegisterClientHandler handler, CancellationToken ct) =>
            Created(await handler.HandleAsync(new RegisterClientCommand(
                request.ClientId, request.Type, request.DisplayName,
                request.RedirectUris ?? [], request.PostLogoutRedirectUris ?? [],
                request.GrantTypes ?? [], request.Scopes ?? [], request.Secret, request.LogoUri, request.Color, request.ThirdParty, request.RequireMfa), ct),
                c => $"/admin/clients/{c.ClientId}"));

        admin.MapPut("/clients/{clientId}", async (string clientId, UpdateClientRequest request, UpdateClientHandler handler, CancellationToken ct) =>
            Ok(await handler.HandleAsync(new UpdateClientCommand(
                clientId, request.DisplayName,
                request.RedirectUris ?? [], request.PostLogoutRedirectUris ?? [],
                request.GrantTypes ?? [], request.Scopes ?? [], request.Secret, request.LogoUri, request.Color, request.ThirdParty, request.RequireMfa), ct)));

        admin.MapPost("/clients/{clientId}/deactivate", async (string clientId, SetClientActiveHandler handler, CancellationToken ct) =>
            Ok(await handler.HandleAsync(clientId, false, ct)));

        admin.MapPost("/clients/{clientId}/activate", async (string clientId, SetClientActiveHandler handler, CancellationToken ct) =>
            Ok(await handler.HandleAsync(clientId, true, ct)));

        return app;
    }

    private static IResult Ok<T>(Result<T> result) =>
        result.IsSuccess ? Results.Ok(result.Value) : ErrorResults.Problem(result.Error);

    private static IResult Created<T>(Result<T> result, Func<T, string> location) =>
        result.IsSuccess ? Results.Created(location(result.Value), result.Value) : ErrorResults.Problem(result.Error);
}
