using System.Collections.Immutable;
using System.Security.Claims;
using Lrf.Auth.Api.Setup;
using Lrf.Auth.Application.Abstractions;
using Lrf.Auth.Application.Clients;
using Lrf.Auth.Application.Resources;
using Microsoft.AspNetCore; // GetOpenIddictServerRequest
using Microsoft.AspNetCore.Antiforgery;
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
        IOpenIddictApplicationManager applications,
        IOpenIddictAuthorizationManager authorizations,
        IResourceRepository resources,
        IAntiforgery antiforgery,
        IPasskeyRepository passkeys,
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

        // MFA-8 (ADR-0022 do expense.tracking): app que exige o segundo fator. Sem MFA ligado, a pessoa ve o porque e o
        // caminho para ligar; com MFA ligado mas sessao so de senha (aberta antes de ligar), entra de novo.
        if (client.RequiresMfa && !session.Principal!.HasClaim(AccountEndpoints.AuthMethodClaim, "otp")
            && !session.Principal.HasClaim(AccountEndpoints.AuthMethodClaim, "mfa"))
        {
            // PKY-4: com passkey cadastrada, entrar de novo ja resolve (pela passkey).
            if (!user.IsMfaEnabled && !await passkeys.AnyAsync(user.Id, cancellationToken))
            {
                return Results.Content(MfaPages.Required(client.DisplayName), AccountPages.ContentType, statusCode: StatusCodes.Status403Forbidden);
            }

            await http.SignOutAsync(SessionSetup.Scheme);
            return ChallengeLogin(http, request, dropPrompt: false);
        }

        // IDP-15: app de terceiros so recebe o codigo com o consentimento da pessoa, pedido uma vez e guardado como
        // autorizacao permanente do OpenIddict (que tambem prende os refresh tokens a ela).
        string? applicationId = null;
        string? authorizationId = null;
        var scopes = grant.Value.Scopes.ToImmutableArray();
        if (client.IsThirdParty)
        {
            var application = await applications.FindByClientIdAsync(client.ClientId, cancellationToken);
            applicationId = await applications.GetIdAsync(application!, cancellationToken);
            authorizationId = request.HasPromptValue(PromptValues.Consent)
                ? null
                : await FindConsentAsync(authorizations, user.Id.ToString(), applicationId!, scopes, cancellationToken);

            if (authorizationId is null)
            {
                var decision = await ReadConsentDecisionAsync(http, antiforgery);
                if (decision == ConsentDecision.Deny)
                {
                    return Forbid(Errors.AccessDenied, "A pessoa nao autorizou o acesso.");
                }

                if (decision != ConsentDecision.Accept)
                {
                    if (request.HasPromptValue(PromptValues.None))
                    {
                        return Forbid(Errors.ConsentRequired, "O app precisa do consentimento da pessoa.");
                    }

                    var tokens = antiforgery.GetAndStoreTokens(http);
                    var items = await ConsentItemsAsync(grant.Value.Scopes, resources, cancellationToken);
                    var fields = request.GetParameters()
                        .Where(p => p.Key is not (ConsentField or "__RequestVerificationToken") && p.Key != Parameters.Prompt)
                        .Select(p => KeyValuePair.Create(p.Key, p.Value.ToString() ?? string.Empty));
                    return Results.Content(
                        AccountPages.Consent(
                            new AppBranding(client.DisplayName, client.Branding.LogoUri, client.Branding.Color),
                            user.DisplayName, items, fields, tokens.FormFieldName, tokens.RequestToken!),
                        AccountPages.ContentType);
                }
            }
        }

        var identity = NewIdentity();
        identity.SetClaim(Claims.Subject, user.Id.ToString())
            .SetClaim(Claims.Name, user.DisplayName)
            .SetClaim(Claims.Email, user.Email.Value)
            .SetClaim(Claims.ClientId, client.ClientId)
            // Fica so no codigo e no refresh token (sem destino): trocar a senha invalida os dois.
            .SetClaim(AccountEndpoints.SecurityStampClaim, user.SecurityStamp);
        // MFA-5 (RFC 8176): como a pessoa entrou nesta sessao (pwd; com o segundo fator, tambem mfa e otp).
        var methods = session.Principal!.FindAll(AccountEndpoints.AuthMethodClaim).Select(c => c.Value).Distinct().ToImmutableArray();
        identity.SetClaims(Claims.AuthenticationMethodReference, methods.IsEmpty ? ["pwd"] : methods);
        // BETA-6 (RFC 9068): a hora do login vai ao token, para uma API exigir login recente antes de algo irreversivel.
        // A renovacao pelo refresh token mantem a hora do login, que nao muda sem entrar de novo.
        if (AccountEndpoints.AuthTime(session.Principal) is { } authTime)
        {
            identity.SetClaim(Claims.AuthenticationTime, authTime.ToUnixTimeSeconds());
        }

        identity.SetScopes(grant.Value.Scopes);
        identity.SetResources(grant.Value.Audiences);
        identity.SetDestinations(Destinations);

        if (client.IsThirdParty)
        {
            if (authorizationId is null)
            {
                var authorization = await authorizations.CreateAsync(
                    new ClaimsPrincipal(identity), user.Id.ToString(), applicationId!, AuthorizationTypes.Permanent, scopes, cancellationToken);
                authorizationId = await authorizations.GetIdAsync(authorization, cancellationToken);
            }

            identity.SetAuthorizationId(authorizationId);
        }

        return Results.SignIn(new ClaimsPrincipal(identity), authenticationScheme: OpenIddictScheme);
    }

    private const string ConsentField = "consent";

    private enum ConsentDecision
    {
        None,
        Accept,
        Deny,
    }

    /// <summary>A resposta da tela de consentimento: so vale num POST com o antiforgery da propria tela.</summary>
    private static async Task<ConsentDecision> ReadConsentDecisionAsync(HttpContext http, IAntiforgery antiforgery)
    {
        if (!HttpMethods.IsPost(http.Request.Method) || !http.Request.HasFormContentType)
        {
            return ConsentDecision.None;
        }

        var form = await http.Request.ReadFormAsync();
        if (!form.ContainsKey(ConsentField) || !await antiforgery.IsRequestValidAsync(http))
        {
            return ConsentDecision.None;
        }

        return form[ConsentField] == "accept" ? ConsentDecision.Accept : ConsentDecision.Deny;
    }

    /// <summary>Consentimento ja dado a este app que cobre todos os escopos pedidos.</summary>
    private static async Task<string?> FindConsentAsync(
        IOpenIddictAuthorizationManager authorizations, string subject, string applicationId,
        System.Collections.Immutable.ImmutableArray<string> scopes, CancellationToken cancellationToken)
    {
        await foreach (var authorization in authorizations.FindAsync(
                           subject, applicationId, Statuses.Valid, AuthorizationTypes.Permanent, scopes, cancellationToken))
        {
            return await authorizations.GetIdAsync(authorization, cancellationToken);
        }

        return null;
    }

    /// <summary>O que cada escopo significa para a pessoa: identidade em texto fixo; os das APIs pelo cadastro do recurso.</summary>
    private static async Task<IReadOnlyList<(string Title, string? Detail)>> ConsentItemsAsync(
        IReadOnlyList<string> scopes, IResourceRepository resources, CancellationToken cancellationToken)
    {
        var owners = await resources.FindByScopeNamesAsync(scopes, cancellationToken);
        var described = owners
            .SelectMany(r => r.Scopes.Select(s => (s.Name, Title: $"{r.DisplayName}: {s.DisplayName}", s.Description)))
            .ToDictionary(x => x.Name, x => (x.Title, x.Description), StringComparer.Ordinal);

        return scopes.Select(scope => scope switch
        {
            Scopes.OpenId => ("Saber quem é você", (string?)"O app recebe um identificador da sua conta."),
            Scopes.Profile => ("Ver seu nome", null),
            Scopes.Email => ("Ver seu e-mail", null),
            Scopes.OfflineAccess => ("Continuar com acesso quando você não estiver usando o app", null),
            _ => described.TryGetValue(scope, out var item) ? (item.Title, item.Description) : (scope, null),
        }).ToList();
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

            if (!user.MatchesSecurityStamp(stored.GetClaim(AccountEndpoints.SecurityStampClaim)))
            {
                return Forbid(Errors.InvalidGrant, "A senha da conta foi redefinida. Entre de novo.");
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
        Claims.AuthenticationMethodReference => [OpenIddictConstants.Destinations.AccessToken, OpenIddictConstants.Destinations.IdentityToken],
        Claims.AuthenticationTime => [OpenIddictConstants.Destinations.AccessToken, OpenIddictConstants.Destinations.IdentityToken],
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
