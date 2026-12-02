using System.Security.Claims;
using System.Text.Json;
using Lrf.Auth.Application.Authentication;
using Microsoft.AspNetCore.Antiforgery;

namespace Lrf.Auth.Api.Endpoints;

public sealed record PasskeyLoginRequest(string? State, JsonElement? Credential, string? ReturnUrl);

public sealed record PasskeyBeginRequest(string? Password);

public sealed record PasskeyRegisterRequest(string? State, JsonElement? Credential, string? Name);

/// <summary>
/// PKY-3/PKY-4 (ADR-0026 do expense.tracking): as cerimonias de passkey em JSON, chamadas pelo script das telas. Todas
/// conferem o antiforgery (cabecalho <c>RequestVerificationToken</c>); JSON de outro site tambem esbarra no CORS.
/// </summary>
public static class PasskeyEndpoints
{
    public static IEndpointRouteBuilder MapPasskeyEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/account");

        // PKY-4: login sem e-mail nem senha.
        group.MapPost("/login/passkey/options", async (HttpContext http, IAntiforgery antiforgery, PasskeyLoginHandler handler) =>
        {
            if (await RejectAsync(http, antiforgery) is { } rejection)
            {
                return rejection;
            }

            return Ceremony(handler.Begin());
        });

        group.MapPost("/login/passkey", async (
            HttpContext http, IAntiforgery antiforgery, PasskeyLoginHandler handler, CancellationToken cancellationToken) =>
        {
            if (await RejectAsync(http, antiforgery) is { } rejection)
            {
                return rejection;
            }

            var request = await http.Request.ReadFromJsonAsync<PasskeyLoginRequest>(cancellationToken);
            var result = await handler.FinishAsync(request?.State, request?.Credential?.GetRawText(), cancellationToken);
            if (result.IsFailure)
            {
                return ErrorResults.Problem(result.Error);
            }

            await AccountEndpoints.SignInAsync(http, result.Value);
            return Results.Ok(new { redirect = AccountPages.SafeReturnUrl(request?.ReturnUrl) });
        });

        // PKY-3: cadastrar (com a sessao aberta e a senha de novo).
        group.MapPost("/security/passkeys/options", async (
            HttpContext http, IAntiforgery antiforgery, PasskeySettingsHandler handler, CancellationToken cancellationToken) =>
        {
            if (await RejectAsync(http, antiforgery, signedIn: true) is { } rejection)
            {
                return rejection;
            }

            var request = await http.Request.ReadFromJsonAsync<PasskeyBeginRequest>(cancellationToken);
            var result = await handler.BeginAsync(MfaEndpoints.UserId(http)!.Value, request?.Password, cancellationToken);
            return result.IsSuccess ? Ceremony(result.Value) : ErrorResults.Problem(result.Error);
        });

        group.MapPost("/security/passkeys", async (
            HttpContext http, IAntiforgery antiforgery, PasskeySettingsHandler handler, CancellationToken cancellationToken) =>
        {
            if (await RejectAsync(http, antiforgery, signedIn: true) is { } rejection)
            {
                return rejection;
            }

            var request = await http.Request.ReadFromJsonAsync<PasskeyRegisterRequest>(cancellationToken);
            var result = await handler.FinishAsync(
                MfaEndpoints.UserId(http)!.Value, request?.State, request?.Credential?.GetRawText(), request?.Name, cancellationToken);
            return result.IsSuccess
                ? Results.Created(MfaPages.SecurityPath, result.Value)
                : ErrorResults.Problem(result.Error);
        });

        // PKY-3: remover (formulario da tela de seguranca).
        group.MapPost("/security/passkeys/{id:guid}/remove", async (
            Guid id, HttpContext http, IAntiforgery antiforgery, PasskeySettingsHandler handler, MfaSettingsHandler mfa,
            CancellationToken cancellationToken) =>
        {
            var (userId, rejection) = await MfaEndpoints.SignedInFormAsync(http, antiforgery, cancellationToken);
            if (userId is null)
            {
                return rejection!;
            }

            var removed = await handler.RemoveAsync(userId.Value, id, cancellationToken);
            var tokens = antiforgery.GetAndStoreTokens(http);
            if (removed.IsFailure)
            {
                return await MfaEndpoints.SecurityPageAsync(
                    http, mfa, tokens, error: removed.Error.Description, status: ErrorResults.StatusFor(removed.Error), cancellationToken: cancellationToken);
            }

            // O carimbo mudou: esta sessao continua, com o carimbo novo e o mesmo jeito de ter entrado (as outras caem).
            var methods = http.User.FindAll(AccountEndpoints.AuthMethodClaim).Select(c => c.Value).ToList();
            await AccountEndpoints.SignInAsync(http, removed.Value with { Methods = methods.Count > 0 ? methods : null });
            return await MfaEndpoints.SecurityPageAsync(http, mfa, tokens, message: "Passkey removida.", cancellationToken: cancellationToken);
        });

        return app;
    }

    private static IResult Ceremony(PasskeyCeremony ceremony)
    {
        using var options = JsonDocument.Parse(ceremony.OptionsJson);
        return Results.Ok(new { options = options.RootElement.Clone(), state = ceremony.State });
    }

    private static async Task<IResult?> RejectAsync(HttpContext http, IAntiforgery antiforgery, bool signedIn = false)
    {
        if (!http.Request.HasJsonContentType())
        {
            return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);
        }

        if (signedIn && MfaEndpoints.UserId(http) is null)
        {
            return Results.Problem(title: "Entre de novo para continuar.", statusCode: StatusCodes.Status401Unauthorized);
        }

        return await antiforgery.IsRequestValidAsync(http)
            ? null
            : Results.Problem(
                title: "Pagina expirada. Recarregue e tente de novo.",
                statusCode: StatusCodes.Status400BadRequest);
    }
}
