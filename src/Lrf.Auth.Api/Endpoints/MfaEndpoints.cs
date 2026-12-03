using System.Security.Claims;
using Lrf.Auth.Api.Setup;
using Lrf.Auth.Application.Authentication;
using Lrf.Auth.Application.Clients;
using Microsoft.AspNetCore.Antiforgery;

namespace Lrf.Auth.Api.Endpoints;

public sealed record MfaLoginRequest(string? MfaToken, string? Code);

/// <summary>
/// MFA-3/MFA-4 (ADR-0022 do expense.tracking): o segundo passo do login e a tela de seguranca da conta. O formulario e
/// o JSON seguem as mesmas regras do login (antiforgery no formulario; JSON sem CORS para estas rotas).
/// </summary>
public static class MfaEndpoints
{
    public static IEndpointRouteBuilder MapMfaEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/account");

        // MFA-4: o codigo do app (ou de recuperacao) depois da senha. So aqui a sessao abre.
        group.MapPost("/login/mfa", async (
            HttpContext http, IAntiforgery antiforgery, VerifyMfaHandler handler, IClientRegistry clients, CancellationToken cancellationToken) =>
        {
            if (http.Request.HasJsonContentType())
            {
                var request = await http.Request.ReadFromJsonAsync<MfaLoginRequest>(cancellationToken);
                var apiResult = await handler.HandleAsync(new VerifyMfaCommand(request?.MfaToken, request?.Code), cancellationToken);
                if (apiResult.IsFailure)
                {
                    return ErrorResults.Problem(apiResult.Error);
                }

                await AccountEndpoints.SignInAsync(http, apiResult.Value);
                return Results.Ok(new { apiResult.Value.UserId, apiResult.Value.Email, apiResult.Value.DisplayName });
            }

            var (form, rejection) = await AccountEndpoints.ReadProtectedFormAsync(http, antiforgery, cancellationToken);
            if (form is null)
            {
                return rejection!;
            }

            var returnUrl = AccountPages.SafeReturnUrl(form["returnUrl"]);
            var mfaToken = form["mfaToken"].ToString();
            var result = await handler.HandleAsync(new VerifyMfaCommand(mfaToken, form["code"]), cancellationToken);
            if (result.IsFailure)
            {
                var tokens = antiforgery.GetAndStoreTokens(http);
                var branding = await AppBranding.FromReturnUrlAsync(returnUrl, clients, cancellationToken);
                // Desafio vencido ou conta bloqueada: volta para a senha; codigo errado: tenta de novo.
                var page = result.Error.Code == MfaErrors.InvalidCode.Code
                    ? MfaPages.Challenge(returnUrl, mfaToken, tokens.FormFieldName, tokens.RequestToken!, result.Error.Description, branding)
                    : AccountPages.Login(returnUrl, tokens.FormFieldName, tokens.RequestToken!, result.Error.Description, app: branding);
                return AccountEndpoints.Html(page, ErrorResults.StatusFor(result.Error));
            }

            await AccountEndpoints.SignInAsync(http, result.Value);
            return Results.Redirect(returnUrl);
        });

        // MFA-3: tela de seguranca (precisa da sessao: sem ela, o login volta para ca).
        group.MapGet("/security", async (
            HttpContext http, IAntiforgery antiforgery, MfaSettingsHandler handler, PasskeySettingsHandler passkeys, string? passkey,
            CancellationToken cancellationToken) =>
        {
            if (UserId(http) is not { } userId)
            {
                return Results.Redirect($"{SessionSetup.LoginPath}?returnUrl={Uri.EscapeDataString(MfaPages.SecurityPath)}");
            }

            var status = await handler.StatusAsync(userId, cancellationToken);
            if (status.IsFailure)
            {
                return Results.Redirect(SessionSetup.LoginPath);
            }

            var tokens = antiforgery.GetAndStoreTokens(http);
            return AccountEndpoints.Html(MfaPages.Security(
                http.User.FindFirstValue(AccountEndpoints.NameClaim) ?? string.Empty, status.Value.Enabled, status.Value.RecoveryCodesLeft,
                tokens.FormFieldName, tokens.RequestToken!, message: passkey == "added" ? "Passkey cadastrada." : null,
                passkeys: await passkeys.ListAsync(userId, cancellationToken)));
        });

        group.MapPost("/security/mfa/setup", async (
            HttpContext http, IAntiforgery antiforgery, MfaSettingsHandler handler, CancellationToken cancellationToken) =>
        {
            var (userId, rejection) = await SignedInFormAsync(http, antiforgery, cancellationToken);
            if (userId is null)
            {
                return rejection!;
            }

            var setup = await handler.BeginAsync(userId.Value, cancellationToken);
            var tokens = antiforgery.GetAndStoreTokens(http);
            return setup.IsSuccess
                ? AccountEndpoints.Html(MfaPages.Setup(setup.Value.ProvisioningUri, setup.Value.SecretBase32, tokens.FormFieldName, tokens.RequestToken!))
                : await SecurityPageAsync(http, handler, tokens, error: setup.Error.Description, cancellationToken: cancellationToken);
        });

        group.MapPost("/security/mfa/confirm", async (
            HttpContext http, IAntiforgery antiforgery, MfaSettingsHandler handler, CancellationToken cancellationToken) =>
        {
            var (userId, rejection) = await SignedInFormAsync(http, antiforgery, cancellationToken);
            if (userId is null)
            {
                return rejection!;
            }

            var form = await http.Request.ReadFormAsync(cancellationToken);
            var confirmed = await handler.ConfirmAsync(userId.Value, form["code"], cancellationToken);
            var tokens = antiforgery.GetAndStoreTokens(http);
            if (confirmed.IsFailure)
            {
                if (confirmed.Error.Code != MfaErrors.SetupCodeInvalid.Code)
                {
                    return await SecurityPageAsync(http, handler, tokens, error: confirmed.Error.Description, cancellationToken: cancellationToken);
                }

                // Mesmo segredo pendente: a pessoa so digita o codigo de novo (o QR continua o mesmo).
                var again = await handler.PendingSetupAsync(userId.Value, cancellationToken);
                return again is null
                    ? await SecurityPageAsync(http, handler, tokens, error: confirmed.Error.Description, cancellationToken: cancellationToken)
                    : AccountEndpoints.Html(
                        MfaPages.Setup(again.ProvisioningUri, again.SecretBase32, tokens.FormFieldName, tokens.RequestToken!, confirmed.Error.Description),
                        StatusCodes.Status400BadRequest);
            }

            // O carimbo mudou: esta sessao continua, com o carimbo novo (as outras caem).
            await AccountEndpoints.SignInAsync(http, confirmed.Value.User, keepAuthTime: true);
            return AccountEndpoints.Html(MfaPages.RecoveryCodes(confirmed.Value.RecoveryCodes));
        });

        group.MapPost("/security/mfa/disable", async (
            HttpContext http, IAntiforgery antiforgery, MfaSettingsHandler handler, CancellationToken cancellationToken) =>
        {
            var (userId, rejection) = await SignedInFormAsync(http, antiforgery, cancellationToken);
            if (userId is null)
            {
                return rejection!;
            }

            var form = await http.Request.ReadFormAsync(cancellationToken);
            var disabled = await handler.DisableAsync(userId.Value, form["password"], form["code"], cancellationToken);
            var tokens = antiforgery.GetAndStoreTokens(http);
            if (disabled.IsFailure)
            {
                return await SecurityPageAsync(http, handler, tokens, error: disabled.Error.Description, status: ErrorResults.StatusFor(disabled.Error),
                    cancellationToken: cancellationToken);
            }

            await AccountEndpoints.SignInAsync(http, disabled.Value, keepAuthTime: true);
            return await SecurityPageAsync(http, handler, tokens, message: "Verificação em duas etapas desligada.", cancellationToken: cancellationToken);
        });

        return app;
    }

    internal static Guid? UserId(HttpContext http) =>
        http.User.Identity?.IsAuthenticated == true && Guid.TryParse(http.User.FindFirstValue(AccountEndpoints.SubjectClaim), out var id) ? id : null;

    internal static async Task<(Guid? UserId, IResult? Rejection)> SignedInFormAsync(
        HttpContext http, IAntiforgery antiforgery, CancellationToken cancellationToken)
    {
        if (UserId(http) is not { } userId)
        {
            return (null, Results.Redirect($"{SessionSetup.LoginPath}?returnUrl={Uri.EscapeDataString(MfaPages.SecurityPath)}"));
        }

        var (form, rejection) = await AccountEndpoints.ReadProtectedFormAsync(http, antiforgery, cancellationToken);
        return form is null ? (null, rejection) : (userId, null);
    }

    internal static async Task<IResult> SecurityPageAsync(
        HttpContext http, MfaSettingsHandler handler, AntiforgeryTokenSet tokens, string? message = null, string? error = null,
        int status = StatusCodes.Status200OK, CancellationToken cancellationToken = default)
    {
        var userId = UserId(http)!.Value;
        var current = await handler.StatusAsync(userId, cancellationToken);
        var passkeys = await http.RequestServices.GetRequiredService<PasskeySettingsHandler>().ListAsync(userId, cancellationToken);
        return AccountEndpoints.Html(
            MfaPages.Security(
                http.User.FindFirstValue(AccountEndpoints.NameClaim) ?? string.Empty, current.IsSuccess && current.Value.Enabled,
                current.IsSuccess ? current.Value.RecoveryCodesLeft : 0, tokens.FormFieldName, tokens.RequestToken!, message, error, passkeys),
            status);
    }
}
