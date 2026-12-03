using System.Globalization;
using System.Security.Claims;
using Lrf.Auth.Api.Setup;
using Lrf.Auth.Application.Authentication;
using Lrf.Auth.Application.Clients;
using Lrf.Auth.Application.Users;
using Lrf.Auth.Domain.Common;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;

namespace Lrf.Auth.Api.Endpoints;

public sealed record LoginRequest(string? Email, string? Password);

public sealed record RegisterRequest(string? Email, string? Password, string? DisplayName);

/// <summary>
/// Cadastro, login e sessao (IDP-3). Cada POST aceita dois formatos:
/// <list type="bullet">
/// <item>formulario das telas do provedor, com antiforgery, que termina num redirect para o <c>returnUrl</c>;</item>
/// <item>JSON, para clientes sem navegador (como o smoke test do expense.tracking). JSON nao sai de um
/// formulario de outro site sem preflight de CORS, que o provedor nao libera para estas rotas.</item>
/// </list>
/// </summary>
public static class AccountEndpoints
{
    public const string SubjectClaim = "sub";
    public const string NameClaim = "name";
    public const string EmailClaim = "email";

    /// <summary>Carimbo de seguranca da conta (<see cref="Lrf.Auth.Domain.Users.User.SecurityStamp"/>) na sessao.</summary>
    public const string SecurityStampClaim = "lrf_security_stamp";

    /// <summary>MFA-5: como a pessoa entrou (RFC 8176): <c>pwd</c>, e <c>mfa</c>/<c>otp</c> com o segundo fator.</summary>
    public const string AuthMethodClaim = "amr";

    /// <summary>BETA-6: hora do login (segundos Unix, como no OIDC), que vai ao token para as exclusoes exigirem login recente.</summary>
    public const string AuthTimeClaim = "auth_time";

    public static IEndpointRouteBuilder MapAccountEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/", () => Results.Redirect(SessionSetup.LoginPath));

        var group = app.MapGroup("/account");

        group.MapGet("/login", async (HttpContext http, IAntiforgery antiforgery, IClientRegistry clients, string? returnUrl, CancellationToken cancellationToken) =>
        {
            var safeReturnUrl = AccountPages.SafeReturnUrl(returnUrl);
            if (IsSignedIn(http))
            {
                return AlreadySignedIn(http, safeReturnUrl);
            }

            var tokens = antiforgery.GetAndStoreTokens(http);
            var app = await AppBranding.FromReturnUrlAsync(safeReturnUrl, clients, cancellationToken);
            return Html(AccountPages.Login(safeReturnUrl, tokens.FormFieldName, tokens.RequestToken!, app: app));
        });

        group.MapPost("/login", async (
            HttpContext http,
            IAntiforgery antiforgery,
            AuthenticateUserHandler handler,
            IClientRegistry clients,
            IMfaChallenges challenges,
            TimeProvider timeProvider,
            CancellationToken cancellationToken) =>
        {
            if (http.Request.HasJsonContentType())
            {
                var request = await http.Request.ReadFromJsonAsync<LoginRequest>(cancellationToken);
                var apiResult = await handler.HandleAsync(new AuthenticateUserCommand(request?.Email, request?.Password), cancellationToken);
                if (apiResult.IsFailure)
                {
                    return ErrorResults.Problem(apiResult.Error);
                }

                // MFA-4: a senha conferiu, mas falta o codigo: 401 com o token de continuacao (POST /account/login/mfa).
                if (apiResult.Value.MfaRequired)
                {
                    return Results.Problem(
                        title: "Informe o codigo da verificacao em duas etapas.",
                        statusCode: StatusCodes.Status401Unauthorized,
                        extensions: new Dictionary<string, object?>
                        {
                            ["code"] = MfaRequiredCode,
                            ["mfaToken"] = IssueChallenge(challenges, timeProvider, apiResult.Value),
                        });
                }

                await SignInAsync(http, apiResult.Value);
                return Results.Ok(new { apiResult.Value.UserId, apiResult.Value.Email, apiResult.Value.DisplayName });
            }

            var (form, rejection) = await ReadProtectedFormAsync(http, antiforgery, cancellationToken);
            if (form is null)
            {
                return rejection!;
            }

            var returnUrl = AccountPages.SafeReturnUrl(form["returnUrl"]);
            var email = form["email"].ToString();
            var result = await handler.HandleAsync(new AuthenticateUserCommand(email, form["password"]), cancellationToken);
            if (result.IsFailure)
            {
                var tokens = antiforgery.GetAndStoreTokens(http);
                var app = await AppBranding.FromReturnUrlAsync(returnUrl, clients, cancellationToken);
                return Html(
                    AccountPages.Login(returnUrl, tokens.FormFieldName, tokens.RequestToken!, result.Error.Description, email, app),
                    ErrorResults.StatusFor(result.Error));
            }

            if (result.Value.MfaRequired)
            {
                var mfaTokens = antiforgery.GetAndStoreTokens(http);
                var branding = await AppBranding.FromReturnUrlAsync(returnUrl, clients, cancellationToken);
                return Html(MfaPages.Challenge(
                    returnUrl, IssueChallenge(challenges, timeProvider, result.Value), mfaTokens.FormFieldName, mfaTokens.RequestToken!, app: branding));
            }

            await SignInAsync(http, result.Value);
            return Results.Redirect(returnUrl);
        });

        group.MapGet("/register", async (HttpContext http, IAntiforgery antiforgery, IClientRegistry clients, RegistrationPolicy policy, string? returnUrl, CancellationToken cancellationToken) =>
        {
            var safeReturnUrl = AccountPages.SafeReturnUrl(returnUrl);
            if (IsSignedIn(http))
            {
                return AlreadySignedIn(http, safeReturnUrl);
            }

            var tokens = antiforgery.GetAndStoreTokens(http);
            var app = await AppBranding.FromReturnUrlAsync(safeReturnUrl, clients, cancellationToken);
            return Html(AccountPages.Register(safeReturnUrl, tokens.FormFieldName, tokens.RequestToken!, app: app, inviteOnly: policy.IsInviteOnly));
        });

        group.MapPost("/register", async (
            HttpContext http,
            IAntiforgery antiforgery,
            SignUpHandler handler,
            RegistrationPolicy policy,
            IClientRegistry clients,
            CancellationToken cancellationToken) =>
        {
            if (http.Request.HasJsonContentType())
            {
                var request = await http.Request.ReadFromJsonAsync<RegisterRequest>(cancellationToken);
                var apiResult = await handler.HandleAsync(
                    new RegisterUserCommand(request?.Email, request?.Password, request?.DisplayName), cancellationToken);
                return apiResult.IsSuccess
                    ? Results.Created($"/account/{apiResult.Value.UserId}", apiResult.Value)
                    : ErrorResults.Problem(apiResult.Error);
            }

            var (form, rejection) = await ReadProtectedFormAsync(http, antiforgery, cancellationToken);
            if (form is null)
            {
                return rejection!;
            }

            var returnUrl = AccountPages.SafeReturnUrl(form["returnUrl"]);
            var email = form["email"].ToString();
            var displayName = form["displayName"].ToString();
            var result = await handler.HandleAsync(new RegisterUserCommand(email, form["password"], displayName), cancellationToken);
            if (result.IsFailure)
            {
                var tokens = antiforgery.GetAndStoreTokens(http);
                var app = await AppBranding.FromReturnUrlAsync(returnUrl, clients, cancellationToken);
                return Html(
                    AccountPages.Register(returnUrl, tokens.FormFieldName, tokens.RequestToken!, result.Error.Description, email, displayName, app, policy.IsInviteOnly),
                    ErrorResults.StatusFor(result.Error));
            }

            // Quem acabou de criar a conta pelo navegador ja sai com a sessao aberta.
            var user = result.Value;
            await SignInAsync(http, new AuthenticatedUser(user.UserId, user.Email, user.DisplayName, user.SecurityStamp));
            return Results.Redirect(returnUrl);
        });

        // Encerra so a sessao do provedor. O logout OIDC (end_session), que volta ao app, e a IDP-7.
        group.MapPost("/logout", async (HttpContext http) =>
        {
            await http.SignOutAsync(SessionSetup.Scheme);
            return Results.NoContent();
        });

        group.MapGet("/me", (ClaimsPrincipal user) => Results.Ok(new
        {
            sub = user.FindFirstValue(SubjectClaim),
            email = user.FindFirstValue(EmailClaim),
            name = user.FindFirstValue(NameClaim),
        })).RequireAuthorization();

        return app;
    }

    private static bool IsSignedIn(HttpContext http) => http.User.Identity?.IsAuthenticated == true;

    private static IResult AlreadySignedIn(HttpContext http, string safeReturnUrl) =>
        safeReturnUrl == "/"
            ? Html(AccountPages.SignedIn(
                http.User.FindFirstValue(NameClaim) ?? string.Empty,
                http.User.FindFirstValue(EmailClaim) ?? string.Empty))
            : Results.Redirect(safeReturnUrl);

    /// <summary>MFA-4: o codigo do segundo fator esta faltando (JSON).</summary>
    public const string MfaRequiredCode = "auth.mfa_required";

    private static string IssueChallenge(IMfaChallenges challenges, TimeProvider timeProvider, AuthenticatedUser user) =>
        challenges.Issue(new MfaChallenge(user.UserId, user.SecurityStamp, timeProvider.GetUtcNow() + VerifyMfaHandler.ChallengeLifetime));

    internal static async Task<(IFormCollection? Form, IResult? Rejection)> ReadProtectedFormAsync(
        HttpContext http, IAntiforgery antiforgery, CancellationToken cancellationToken)
    {
        if (!http.Request.HasFormContentType)
        {
            return (null, Results.StatusCode(StatusCodes.Status415UnsupportedMediaType));
        }

        if (!await antiforgery.IsRequestValidAsync(http))
        {
            return (null, Results.Problem(
                title: "Formulario expirado ou invalido.",
                detail: "Recarregue a pagina e tente de novo.",
                statusCode: StatusCodes.Status400BadRequest));
        }

        return (await http.Request.ReadFormAsync(cancellationToken), null);
    }

    /// <summary>
    /// Abre (ou reabre) a sessao. <paramref name="keepAuthTime"/> e para quem so atualiza a sessao depois de mudar a conta
    /// (ligar ou desligar o segundo fator): a hora do login continua a do login, nao a da mudanca.
    /// </summary>
    internal static Task SignInAsync(HttpContext http, AuthenticatedUser user, bool keepAuthTime = false)
    {
        var now = http.RequestServices.GetRequiredService<TimeProvider>().GetUtcNow();
        var authTime = keepAuthTime && AuthTime(http.User) is { } kept ? kept : now;
        var identity = new ClaimsIdentity(
            [
                new Claim(SubjectClaim, user.UserId.ToString()),
                new Claim(NameClaim, user.DisplayName),
                new Claim(EmailClaim, user.Email),
                new Claim(SecurityStampClaim, user.SecurityStamp),
                new Claim(AuthTimeClaim, authTime.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64),
                .. (user.Methods ?? AuthMethods.PasswordOnly).Select(m => new Claim(AuthMethodClaim, m)),
            ],
            SessionSetup.Scheme,
            NameClaim,
            "role");

        return http.SignInAsync(SessionSetup.Scheme, new ClaimsPrincipal(identity));
    }

    /// <summary>A hora do login gravada na sessao; nula numa sessao aberta antes da 1.6.0.</summary>
    internal static DateTimeOffset? AuthTime(ClaimsPrincipal principal) =>
        long.TryParse(principal.FindFirstValue(AuthTimeClaim), NumberStyles.Integer, CultureInfo.InvariantCulture, out var seconds)
            ? DateTimeOffset.FromUnixTimeSeconds(seconds)
            : null;

    internal static IResult Html(string content, int statusCode = StatusCodes.Status200OK) =>
        Results.Content(content, AccountPages.ContentType, statusCode: statusCode);
}
