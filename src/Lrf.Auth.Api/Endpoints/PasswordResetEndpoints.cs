using Lrf.Auth.Api.Setup;
using Lrf.Auth.Application.Users;
using Microsoft.AspNetCore.Antiforgery;

namespace Lrf.Auth.Api.Endpoints;

/// <summary>
/// Recuperacao de senha por e-mail (IDP-14): pedir o link, abrir o link e escolher a senha nova. Os formularios
/// exigem antiforgery; o pedido do link responde igual exista ou nao a conta.
/// </summary>
public static class PasswordResetEndpoints
{
    public const string ForgotPath = "/account/forgot-password";
    public const string ResetPath = "/account/reset-password";

    public static IEndpointRouteBuilder MapPasswordResetEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet(ForgotPath, (HttpContext http, IAntiforgery antiforgery) =>
        {
            var tokens = antiforgery.GetAndStoreTokens(http);
            return Html(AccountPages.ForgotPassword(tokens.FormFieldName, tokens.RequestToken!));
        });

        app.MapPost(ForgotPath, async (
            HttpContext http,
            IAntiforgery antiforgery,
            IConfiguration configuration,
            RequestPasswordResetHandler handler,
            CancellationToken cancellationToken) =>
        {
            var form = await ReadProtectedFormAsync(http, antiforgery, cancellationToken);
            if (form is null)
            {
                return BadForm();
            }

            // O link aponta para a URL publica do provedor (o issuer), nao para o host da requisicao.
            var issuer = configuration[$"{AuthServerOptions.SectionName}:{nameof(AuthServerOptions.Issuer)}"]!.TrimEnd('/');
            await handler.HandleAsync(new RequestPasswordResetCommand(form["email"], issuer + ResetPath), cancellationToken);
            return Html(AccountPages.ForgotPasswordSent());
        });

        app.MapGet(ResetPath, async (HttpContext http, IAntiforgery antiforgery, IPasswordResetTokens resetTokens, string? token, CancellationToken cancellationToken) =>
        {
            if (string.IsNullOrEmpty(token) || await resetTokens.ValidateAsync(token, cancellationToken) is null)
            {
                return Html(AccountPages.ResetLinkInvalid(ResetPasswordHandler.InvalidLink.Description), StatusCodes.Status400BadRequest);
            }

            var tokens = antiforgery.GetAndStoreTokens(http);
            return Html(AccountPages.ResetPassword(token, tokens.FormFieldName, tokens.RequestToken!));
        });

        app.MapPost(ResetPath, async (
            HttpContext http,
            IAntiforgery antiforgery,
            ResetPasswordHandler handler,
            CancellationToken cancellationToken) =>
        {
            var form = await ReadProtectedFormAsync(http, antiforgery, cancellationToken);
            if (form is null)
            {
                return BadForm();
            }

            var token = form["token"].ToString();
            var result = await handler.HandleAsync(new ResetPasswordCommand(token, form["password"]), cancellationToken);
            if (result.IsSuccess)
            {
                return Html(AccountPages.ResetPasswordDone());
            }

            if (result.Error == ResetPasswordHandler.InvalidLink)
            {
                return Html(AccountPages.ResetLinkInvalid(result.Error.Description), StatusCodes.Status400BadRequest);
            }

            var tokens = antiforgery.GetAndStoreTokens(http);
            return Html(
                AccountPages.ResetPassword(token, tokens.FormFieldName, tokens.RequestToken!, result.Error.Description),
                ErrorResults.StatusFor(result.Error));
        });

        return app;
    }

    private static async Task<IFormCollection?> ReadProtectedFormAsync(HttpContext http, IAntiforgery antiforgery, CancellationToken cancellationToken) =>
        http.Request.HasFormContentType && await antiforgery.IsRequestValidAsync(http)
            ? await http.Request.ReadFormAsync(cancellationToken)
            : null;

    private static IResult BadForm() => Results.Problem(
        title: "Formulario expirado ou invalido.",
        detail: "Recarregue a pagina e tente de novo.",
        statusCode: StatusCodes.Status400BadRequest);

    private static IResult Html(string content, int statusCode = StatusCodes.Status200OK) =>
        Results.Content(content, AccountPages.ContentType, statusCode: statusCode);
}
