using System.Security.Claims;
using Lrf.Auth.Api.Setup;
using Lrf.Auth.Application.Abstractions;
using Lrf.Auth.Application.Clients;
using Lrf.Auth.Application.Resources;
using Microsoft.AspNetCore; // GetOpenIddictServerRequest
using Microsoft.AspNetCore.Authentication;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Lrf.Auth.Api.Endpoints;

/// <summary>
/// Fluxos OAuth 2.0 / OpenID Connect (IDP-6). O OpenIddict valida o protocolo (cliente, redirect, PKCE,
/// permissoes, codigo, refresh, segredo) e entrega aqui so pedidos validos; estes handlers decidem quem e a
/// pessoa (sessao do provedor), o que ela recebe (escopos e audiencias pelo <see cref="ScopeResolver"/>) e quais
/// claims vao em cada token.
/// </summary>
public static class OAuthEndpoints
{
    private const string OpenIddictScheme = OpenIddictServerAspNetCoreDefaults.AuthenticationScheme;

    public static IEndpointRouteBuilder MapOAuthEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapMethods("/" + AuthServerSetup.AuthorizationEndpoint, [HttpMethods.Get, HttpMethods.Post], AuthorizeAsync);
        app.MapPost("/" + AuthServerSetup.TokenEndpoint, TokenAsync);
        app.MapMethods("/" + AuthServerSetup.UserInfoEndpoint, [HttpMethods.Get, HttpMethods.Post], UserInfoAsync);
        app.MapMethods("/" + AuthServerSetup.EndSessionEndpoint, [HttpMethods.Get, HttpMethods.Post], EndSessionAsync);
        return app;
    }

    /// <summary>
    /// Logout OIDC (IDP-7). O OpenIddict ja conferiu o <c>post_logout_redirect_uri</c> contra os cadastrados do
    /// app; aqui a sessao do provedor fecha e o navegador volta para o app (ou para a tela do provedor, sem redirect).
    /// </summary>
    // SignOutAsync direto: com Results.SignOut o OpenIddict nao montava a resposta do end_session (200 vazio, sem
    // redirect); chamando o handler dele aqui, ele redireciona para o post_logout_redirect_uri validado.
    private static async Task EndSessionAsync(HttpContext http)
    {
        await http.SignOutAsync(SessionSetup.Scheme);
        await http.SignOutAsync(OpenIddictScheme, new AuthenticationProperties { RedirectUri = "/" });
    }

    private static async Task<IResult> AuthorizeAsync(
        HttpContext http,
        IUserRepository users,
        IClientRegistry clients,
        ScopeResolver scopeResolver,
        CancellationToken cancellationToken)
    {
        var request = http.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("O pedido de autorizacao nao foi extraido pelo OpenIddict.");

        // prompt=login: reabre a sessao mesmo que ela exista.
        if (request.HasPromptValue(PromptValues.Login))
        {
            await http.SignOutAsync(SessionSetup.Scheme);
            return ChallengeLogin(http, request, dropPrompt: true);
        }

        var session = await http.AuthenticateAsync(SessionSetup.Scheme);
        var user = session.Succeeded && Guid.TryParse(session.Principal?.FindFirstValue(AccountEndpoints.SubjectClaim), out var userId)
            ? await users.GetByIdAsync(userId, cancellationToken)
            : null;

        if (user is null)
        {
            return request.HasPromptValue(PromptValues.None)
                ? Forbid(Errors.LoginRequired, "A pessoa nao esta conectada ao provedor.")
                : ChallengeLogin(http, request, dropPrompt: false);
        }

        var client = await clients.FindAsync(request.ClientId!, cancellationToken);
        if (client is null || !client.IsActive)
        {
            return Forbid(Errors.UnauthorizedClient, "O app nao esta ativo no provedor.");
        }

        var grant = await scopeResolver.ResolveAsync(request.GetScopes(), client.AllowedScopes, cancellationToken);
        if (grant.IsFailure)
        {
            return Forbid(Errors.InvalidScope, grant.Error.Description);
        }

        var identity = NewIdentity();
        identity.SetClaim(Claims.Subject, user.Id.ToString())
            .SetClaim(Claims.Name, user.DisplayName)
            .SetClaim(Claims.Email, user.Email.Value)
            .SetClaim(Claims.ClientId, client.ClientId);
        identity.SetScopes(grant.Value.Scopes);
        identity.SetResources(grant.Value.Audiences);
        identity.SetDestinations(Destinations);

        return Results.SignIn(new ClaimsPrincipal(identity), authenticationScheme: OpenIddictScheme);
    }

    private static async Task<IResult> TokenAsync(
        HttpContext http,
        IUserRepository users,
        IClientRegistry clients,
        ScopeResolver scopeResolver,
        TimeProvider timeProvider,
        CancellationToken cancellationToken)
    {
        var request = http.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("O pedido de token nao foi extraido pelo OpenIddict.");

        var client = await clients.FindAsync(request.ClientId!, cancellationToken);
        if (client is null || !client.IsActive)
        {
            return Forbid(Errors.InvalidClient, "O app nao esta ativo no provedor.");
        }

        if (request.IsClientCredentialsGrantType())
        {
            var grant = await scopeResolver.ResolveAsync(request.GetScopes(), client.AllowedScopes, cancellationToken);
            if (grant.IsFailure)
            {
                return Forbid(Errors.InvalidScope, grant.Error.Description);
            }

            // Sem pessoa: o sujeito e o proprio app.
            var identity = NewIdentity();
            identity.SetClaim(Claims.Subject, client.ClientId).SetClaim(Claims.ClientId, client.ClientId);
            identity.SetScopes(grant.Value.Scopes);
            identity.SetResources(grant.Value.Audiences);
            identity.SetDestinations(Destinations);
            return Results.SignIn(new ClaimsPrincipal(identity), authenticationScheme: OpenIddictScheme);
        }

        if (request.IsAuthorizationCodeGrantType() || request.IsRefreshTokenGrantType())
        {
            // Principal guardado no codigo/refresh token, ja validado pelo OpenIddict (cliente, PKCE, validade).
            var stored = (await http.AuthenticateAsync(OpenIddictScheme)).Principal;
            var user = Guid.TryParse(stored?.GetClaim(Claims.Subject), out var userId)
                ? await users.GetByIdAsync(userId, cancellationToken)
                : null;

            if (stored is null || user is null)
            {
                return Forbid(Errors.InvalidGrant, "A conta nao existe mais.");
            }

            if (user.IsLockedOut(timeProvider.GetUtcNow()))
            {
                return Forbid(Errors.InvalidGrant, "A conta esta bloqueada.");
            }

            // Recalcula a audiencia e os dados da pessoa: o recurso ou o perfil podem ter mudado desde o login.
            var grant = await scopeResolver.ResolveAsync(stored.GetScopes(), client.AllowedScopes, cancellationToken);
            if (grant.IsFailure)
            {
                return Forbid(Errors.InvalidGrant, grant.Error.Description);
            }

            var identity = new ClaimsIdentity(stored.Claims, TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
            identity.SetClaim(Claims.Name, user.DisplayName)
                .SetClaim(Claims.Email, user.Email.Value)
                .SetClaim(Claims.ClientId, client.ClientId);
            identity.SetScopes(grant.Value.Scopes);
            identity.SetResources(grant.Value.Audiences);
            identity.SetDestinations(Destinations);
            return Results.SignIn(new ClaimsPrincipal(identity), authenticationScheme: OpenIddictScheme);
        }

        return Forbid(Errors.UnsupportedGrantType, "Grant nao suportado.");
    }

    private static async Task<IResult> UserInfoAsync(HttpContext http, IUserRepository users, CancellationToken cancellationToken)
    {
        var principal = (await http.AuthenticateAsync(OpenIddictScheme)).Principal;
        var user = Guid.TryParse(principal?.GetClaim(Claims.Subject), out var userId)
            ? await users.GetByIdAsync(userId, cancellationToken)
            : null;

        if (principal is null || user is null)
        {
            return Results.Challenge(
                new AuthenticationProperties(new Dictionary<string, string?>
                {
                    [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.InvalidToken,
                    [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = "A conta nao existe mais.",
                }),
                [OpenIddictScheme]);
        }

        var claims = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            [Claims.Subject] = user.Id.ToString(),
        };

        if (principal.HasScope(Scopes.Profile))
        {
            claims[Claims.Name] = user.DisplayName;
        }

        if (principal.HasScope(Scopes.Email))
        {
            claims[Claims.Email] = user.Email.Value;
            claims[Claims.EmailVerified] = false;
        }

        return Results.Ok(claims);
    }

    /// <summary>
    /// Destino de cada claim. O access token leva so o que as APIs usam (<c>sub</c>, <c>client_id</c>, alem de
    /// <c>scope</c> e <c>aud</c>, que o OpenIddict poe); nome e e-mail vao no <c>id_token</c> quando o app pediu
    /// <c>profile</c>/<c>email</c>, e o <c>userinfo</c> le da conta.
    /// </summary>
    private static IEnumerable<string> Destinations(Claim claim) => claim.Type switch
    {
        Claims.Subject => [OpenIddictConstants.Destinations.AccessToken, OpenIddictConstants.Destinations.IdentityToken],
        Claims.ClientId => [OpenIddictConstants.Destinations.AccessToken],
        Claims.Name when claim.Subject?.HasScope(Scopes.Profile) == true => [OpenIddictConstants.Destinations.IdentityToken],
        Claims.Email when claim.Subject?.HasScope(Scopes.Email) == true => [OpenIddictConstants.Destinations.IdentityToken],
        _ => [],
    };

    private static ClaimsIdentity NewIdentity() =>
        new(TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);

    /// <summary>Manda para a tela de login e volta para este mesmo pedido de autorizacao depois.</summary>
    private static IResult ChallengeLogin(HttpContext http, OpenIddictRequest request, bool dropPrompt)
    {
        var parameters = request.GetParameters()
            .Where(p => !(dropPrompt && p.Key == Parameters.Prompt))
            .Select(p => KeyValuePair.Create(p.Key, (string?)p.Value.ToString()));

        var returnUrl = http.Request.PathBase + http.Request.Path + QueryString.Create(parameters);
        return Results.Challenge(new AuthenticationProperties { RedirectUri = returnUrl }, [SessionSetup.Scheme]);
    }

    private static IResult Forbid(string error, string description) =>
        Results.Forbid(
            new AuthenticationProperties(new Dictionary<string, string?>
            {
                [OpenIddictServerAspNetCoreConstants.Properties.Error] = error,
                [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = description,
            }),
            [OpenIddictScheme]);
}
