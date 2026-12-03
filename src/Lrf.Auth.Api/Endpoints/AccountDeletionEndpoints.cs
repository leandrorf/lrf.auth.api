using System.Security.Claims;
using Lrf.Auth.Api.Setup;
using Lrf.Auth.Application.Clients;
using Lrf.Auth.Application.Users;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;

namespace Lrf.Auth.Api.Endpoints;

/// <summary>
/// BETA-6 (ADR-0031 do budgetplus.api): a pessoa exclui a propria conta. Generico para qualquer app: o app apaga os dados
/// dele antes e manda a pessoa para ca com <c>client_id</c> e <c>post_logout_redirect_uri</c> (um endereco ja cadastrado
/// no app), para onde ela volta no fim. Sem eles, ou com um endereco que o app nao cadastrou, a tela de "conta excluida"
/// fica no provedor. Excluir exige login de no maximo 10 minutos; senao, a pessoa entra de novo.
/// </summary>
public static class AccountDeletionEndpoints
{
    public const string DeletePath = "/account/delete";
    public const string ReauthenticatePath = "/account/delete/reauthenticate";
    private const string ClientIdParameter = "client_id";
    private const string PostLogoutRedirectUriParameter = "post_logout_redirect_uri";

    public static IEndpointRouteBuilder MapAccountDeletionEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet(DeletePath, (
            HttpContext http,
            IAntiforgery antiforgery,
            TimeProvider timeProvider,
            [FromQuery(Name = ClientIdParameter)] string? clientId,
            [FromQuery(Name = PostLogoutRedirectUriParameter)] string? postLogoutRedirectUri) =>
        {
            if (MfaEndpoints.UserId(http) is null)
            {
                return LoginAndComeBack(clientId, postLogoutRedirectUri);
            }

            var tokens = antiforgery.GetAndStoreTokens(http);
            return IsRecentLogin(http, timeProvider)
                ? AccountEndpoints.Html(AccountDeletionPages.Confirm(
                    http.User.FindFirstValue(AccountEndpoints.NameClaim) ?? string.Empty, http.User.FindFirstValue(AccountEndpoints.EmailClaim) ?? string.Empty,
                    clientId, postLogoutRedirectUri, tokens.FormFieldName, tokens.RequestToken!))
                : AccountEndpoints.Html(AccountDeletionPages.Reauthenticate(clientId, postLogoutRedirectUri, tokens.FormFieldName, tokens.RequestToken!));
        });

        // Encerra a sessao e manda ao login, que volta para a exclusao: o login novo vale como a confirmacao de quem e.
        app.MapPost(ReauthenticatePath, async (HttpContext http, IAntiforgery antiforgery, CancellationToken cancellationToken) =>
        {
            var (form, rejection) = await AccountEndpoints.ReadProtectedFormAsync(http, antiforgery, cancellationToken);
            if (form is null)
            {
                return rejection!;
            }

            await http.SignOutAsync(SessionSetup.Scheme);
            return LoginAndComeBack(form[ClientIdParameter], form[PostLogoutRedirectUriParameter]);
        });

        app.MapPost(DeletePath, async (
            HttpContext http,
            IAntiforgery antiforgery,
            TimeProvider timeProvider,
            DeleteAccountHandler handler,
            IClientRegistry clients,
            ILoggerFactory loggers,
            CancellationToken cancellationToken) =>
        {
            var (form, rejection) = await AccountEndpoints.ReadProtectedFormAsync(http, antiforgery, cancellationToken);
            if (form is null)
            {
                return rejection!;
            }

            string? clientId = form[ClientIdParameter];
            string? postLogoutRedirectUri = form[PostLogoutRedirectUriParameter];
            if (MfaEndpoints.UserId(http) is not { } userId)
            {
                return LoginAndComeBack(clientId, postLogoutRedirectUri);
            }

            var tokens = antiforgery.GetAndStoreTokens(http);
            if (!IsRecentLogin(http, timeProvider))
            {
                return AccountEndpoints.Html(
                    AccountDeletionPages.Reauthenticate(clientId, postLogoutRedirectUri, tokens.FormFieldName, tokens.RequestToken!),
                    StatusCodes.Status403Forbidden);
            }

            if (form["confirm"] != "on")
            {
                return AccountEndpoints.Html(
                    AccountDeletionPages.Confirm(
                        http.User.FindFirstValue(AccountEndpoints.NameClaim) ?? string.Empty, http.User.FindFirstValue(AccountEndpoints.EmailClaim) ?? string.Empty,
                        clientId, postLogoutRedirectUri, tokens.FormFieldName, tokens.RequestToken!,
                        error: "Marque que entende que a exclusão é imediata e não tem volta."),
                    StatusCodes.Status400BadRequest);
            }

            var target = await ReturnTargetAsync(clients, clientId, postLogoutRedirectUri, cancellationToken);
            var deletion = await handler.HandleAsync(userId, notify: true, record: true, cancellationToken);
            var logger = loggers.CreateLogger(typeof(AccountDeletionEndpoints).FullName!);
            logger.LogInformation("Conta {UserId} excluida pela propria pessoa.", userId);
            if (deletion.Existed && !deletion.Notified)
            {
                logger.LogWarning("Conta {UserId} excluida, mas o e-mail de confirmacao nao saiu.", userId);
            }

            await http.SignOutAsync(SessionSetup.Scheme);
            return target is null ? AccountEndpoints.Html(AccountDeletionPages.Deleted()) : Results.Redirect(target.AbsoluteUri);
        });

        return app;
    }

    private static bool IsRecentLogin(HttpContext http, TimeProvider timeProvider) =>
        DeleteAccountHandler.IsRecentLogin(AccountEndpoints.AuthTime(http.User), timeProvider.GetUtcNow());

    private static IResult LoginAndComeBack(string? clientId, string? postLogoutRedirectUri)
    {
        var deletePath = clientId is null || postLogoutRedirectUri is null
            ? DeletePath
            : $"{DeletePath}?{ClientIdParameter}={Uri.EscapeDataString(clientId)}&{PostLogoutRedirectUriParameter}={Uri.EscapeDataString(postLogoutRedirectUri)}";
        return Results.Redirect($"{SessionSetup.LoginPath}?{SessionSetup.ReturnUrlParameter}={Uri.EscapeDataString(deletePath)}");
    }

    /// <summary>So volta a um endereco que o app ativo cadastrou para depois do logout (como o end_session): sem open redirect.</summary>
    private static async Task<Uri?> ReturnTargetAsync(
        IClientRegistry clients, string? clientId, string? postLogoutRedirectUri, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(clientId) || !Uri.TryCreate(postLogoutRedirectUri, UriKind.Absolute, out var uri))
        {
            return null;
        }

        var client = await clients.FindAsync(clientId, cancellationToken);
        return client is { IsActive: true } && client.PostLogoutRedirectUris.Any(registered => registered.AbsoluteUri == uri.AbsoluteUri)
            ? uri
            : null;
    }
}
