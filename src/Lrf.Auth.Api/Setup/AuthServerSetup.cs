using Lrf.Auth.Infrastructure.Security;

namespace Lrf.Auth.Api.Setup;

/// <summary>Configuracao do servidor (secao <c>Server</c>).</summary>
public sealed class AuthServerOptions
{
    public const string SectionName = "Server";

    /// <summary>Issuer publico dos tokens (ex.: <c>http://localhost:5080</c>). Obrigatorio.</summary>
    public string? Issuer { get; set; }

    /// <summary>Exige HTTPS nos endpoints do protocolo. Desligado so em ambiente local sem TLS.</summary>
    public bool RequireHttps { get; set; } = true;
}

/// <summary>
/// Servidor OAuth 2.0 / OpenID Connect sobre o OpenIddict (ADR-0015, decisao 1). A IDP-2 deixa o servidor
/// configurado: issuer, rotas, fluxos, chaves e access token JWT nao cifrado. O tratamento dos pedidos de
/// autorizacao e de token (login, emissao das claims) entra na IDP-6.
/// </summary>
public static class AuthServerSetup
{
    public const string AuthorizationEndpoint = "oauth/authorize";
    public const string TokenEndpoint = "oauth/token";
    public const string UserInfoEndpoint = "oauth/userinfo";
    public const string RevocationEndpoint = "oauth/revoke";
    public const string EndSessionEndpoint = "oauth/logout";

    public static readonly TimeSpan AccessTokenLifetime = TimeSpan.FromHours(1);
    public static readonly TimeSpan AuthorizationCodeLifetime = TimeSpan.FromMinutes(2);
    public static readonly TimeSpan RefreshTokenLifetime = TimeSpan.FromDays(14);

    public static OpenIddictBuilder AddAuthServer(
        this OpenIddictBuilder builder,
        IConfiguration configuration,
        IHostEnvironment environment)
    {
        var server = configuration.GetSection(AuthServerOptions.SectionName).Get<AuthServerOptions>()
            ?? new AuthServerOptions();
        if (!Uri.TryCreate(server.Issuer, UriKind.Absolute, out var issuer))
        {
            throw new InvalidOperationException(
                $"{AuthServerOptions.SectionName}:{nameof(AuthServerOptions.Issuer)} precisa ser uma URL absoluta.");
        }

        var keyOptions = configuration.GetSection(AuthKeyOptions.SectionName).Get<AuthKeyOptions>()
            ?? new AuthKeyOptions();
        var keys = AuthKeys.Load(keyOptions, allowEphemeral: environment.IsDevelopment());

        return builder.AddServer(options =>
        {
            options.SetIssuer(issuer);

            // As rotas do expense-identity continuam, para o expense.tracking migrar sem mudar codigo
            // (ADR-0015, decisao 9). Discovery e JWKS ficam nas rotas padrao do OIDC.
            options
                .SetAuthorizationEndpointUris(AuthorizationEndpoint)
                .SetTokenEndpointUris(TokenEndpoint)
                .SetUserInfoEndpointUris(UserInfoEndpoint)
                .SetRevocationEndpointUris(RevocationEndpoint)
                .SetEndSessionEndpointUris(EndSessionEndpoint);

            options
                .AllowAuthorizationCodeFlow()
                .RequireProofKeyForCodeExchange()
                .AllowRefreshTokenFlow()
                .AllowClientCredentialsFlow();

            // PKCE so com S256: o metodo "plain" manda o verificador sem hash e nao protege nada.
            options.Configure(server => server.CodeChallengeMethods.Remove(
                OpenIddict.Abstractions.OpenIddictConstants.CodeChallengeMethods.Plain));

            // Os escopos ficam nas tabelas proprias de recursos (IDP-4), nao no store do OpenIddict: a existencia
            // e conferida pelo ScopeResolver na emissao (IDP-6). A permissao de cada escopo por cliente (scp:)
            // continua sendo conferida pelo OpenIddict (IDP-5).
            options.DisableScopeValidation();

            options
                .SetAccessTokenLifetime(AccessTokenLifetime)
                .SetAuthorizationCodeLifetime(AuthorizationCodeLifetime)
                .SetRefreshTokenLifetime(RefreshTokenLifetime);

            // Rotacao estrita (IDP-6): o refresh token usado deixa de valer na hora, sem janela de reuso.
            options.SetRefreshTokenReuseLeeway(TimeSpan.Zero);

            // As APIs validam o access token com JwtBearer + JWKS, entao ele sai assinado e nao cifrado.
            options.DisableAccessTokenEncryption();

            // A primeira chave registrada assina/cifra; as seguintes so validam/abrem (rotacao, IDP-13). O JWKS
            // publica todas as de assinatura.
            if (keys.SigningKey is null)
            {
                options.AddEphemeralSigningKey();
            }
            else
            {
                options.AddSigningKey(keys.SigningKey);
                if (keys.PreviousSigningKey is not null)
                {
                    options.AddSigningKey(keys.PreviousSigningKey);
                }
            }

            if (keys.EncryptionKey is null)
            {
                options.AddEphemeralEncryptionKey();
            }
            else
            {
                options.AddEncryptionKey(keys.EncryptionKey);
                if (keys.PreviousEncryptionKey is not null)
                {
                    options.AddEncryptionKey(keys.PreviousEncryptionKey);
                }
            }

            var aspNetCore = options.UseAspNetCore()
                .EnableAuthorizationEndpointPassthrough()
                .EnableTokenEndpointPassthrough()
                .EnableUserInfoEndpointPassthrough()
                .EnableEndSessionEndpointPassthrough();
            if (!server.RequireHttps)
            {
                aspNetCore.DisableTransportSecurityRequirement();
            }
        });
    }
}
