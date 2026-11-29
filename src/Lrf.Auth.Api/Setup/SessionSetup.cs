using Lrf.Auth.Api.Endpoints;
using Lrf.Auth.Application.Abstractions;
using Lrf.Auth.Infrastructure.Persistence;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;

namespace Lrf.Auth.Api.Setup;

/// <summary>Configuracao da sessao (secao <c>Session</c>).</summary>
public sealed class SessionOptions
{
    public const string SectionName = "Session";

    /// <summary>Validade da sessao sem uso; cada requisicao renova (expiracao deslizante).</summary>
    public int LifetimeHours { get; set; } = 8;
}

/// <summary>
/// Sessao do provedor por cookie (IDP-3): aberta no login, vale para qualquer app que mandar a pessoa ao
/// provedor (login unico). As chaves do Data Protection, que cifram o cookie e o antiforgery, ficam no banco
/// para a sessao sobreviver a um restart e valer em mais de uma instancia.
/// </summary>
public static class SessionSetup
{
    public const string Scheme = "lrf.auth.session";
    public const string LoginPath = "/account/login";
    public const string ReturnUrlParameter = "returnUrl";

    public static IServiceCollection AddProviderSession(this IServiceCollection services, IConfiguration configuration)
    {
        var server = configuration.GetSection(AuthServerOptions.SectionName).Get<AuthServerOptions>() ?? new AuthServerOptions();
        var session = configuration.GetSection(SessionOptions.SectionName).Get<SessionOptions>() ?? new SessionOptions();
        var securePolicy = server.RequireHttps ? CookieSecurePolicy.Always : CookieSecurePolicy.SameAsRequest;

        services.AddDataProtection()
            .SetApplicationName("lrf.auth.api")
            .PersistKeysToDbContext<AuthDbContext>();

        services.AddAntiforgery(options =>
        {
            options.Cookie.Name = "lrf.auth.antiforgery";
            options.Cookie.SameSite = SameSiteMode.Strict;
            options.Cookie.SecurePolicy = securePolicy;
            options.FormFieldName = "__RequestVerificationToken";
        });

        services
            .AddAuthentication(Scheme)
            .AddCookie(Scheme, options =>
            {
                options.Cookie.Name = Scheme;
                options.Cookie.HttpOnly = true;
                // Lax: o cookie vai junto quando um app redireciona a pessoa para o /oauth/authorize.
                options.Cookie.SameSite = SameSiteMode.Lax;
                options.Cookie.SecurePolicy = securePolicy;
                options.ExpireTimeSpan = TimeSpan.FromHours(session.LifetimeHours);
                options.SlidingExpiration = true;
                options.LoginPath = LoginPath;
                options.ReturnUrlParameter = ReturnUrlParameter;

                // So o fluxo do navegador (/oauth/*) vai para a tela de login; o resto responde 401/403.
                options.Events.OnRedirectToLogin = context =>
                {
                    if (context.Request.Path.StartsWithSegments("/oauth"))
                    {
                        context.Response.Redirect(context.RedirectUri);
                    }
                    else
                    {
                        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                    }

                    return Task.CompletedTask;
                };
                // A conta ainda existe e a senha nao foi redefinida depois do login? Se nao, a sessao acaba aqui.
                options.Events.OnValidatePrincipal = async context =>
                {
                    var users = context.HttpContext.RequestServices.GetRequiredService<IUserRepository>();
                    var user = Guid.TryParse(context.Principal?.FindFirst(AccountEndpoints.SubjectClaim)?.Value, out var userId)
                        ? await users.GetByIdAsync(userId, context.HttpContext.RequestAborted)
                        : null;

                    if (user is null || !user.MatchesSecurityStamp(context.Principal!.FindFirst(AccountEndpoints.SecurityStampClaim)?.Value))
                    {
                        context.RejectPrincipal();
                        await context.HttpContext.SignOutAsync(Scheme);
                    }
                };
                options.Events.OnRedirectToAccessDenied = context =>
                {
                    context.Response.StatusCode = StatusCodes.Status403Forbidden;
                    return Task.CompletedTask;
                };
            });

        return services;
    }
}
