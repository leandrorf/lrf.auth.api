using System.Net;
using Microsoft.AspNetCore.HttpOverrides;

namespace Lrf.Auth.Api.Setup;

/// <summary>Proxies reversos confiaveis (secao <c>ForwardedHeaders</c>).</summary>
public sealed class TrustedProxyOptions
{
    public const string SectionName = "ForwardedHeaders";

    /// <summary>IPs dos proxies, como <c>10.0.0.5</c>.</summary>
    public string[] KnownProxies { get; set; } = [];

    /// <summary>Redes dos proxies em CIDR, como <c>172.16.0.0/12</c>.</summary>
    public string[] KnownNetworks { get; set; } = [];

    public bool IsConfigured => KnownProxies.Length > 0 || KnownNetworks.Length > 0;
}

/// <summary>
/// Endurecimento HTTP:
/// <list type="bullet">
/// <item>cabecalhos de seguranca em toda resposta: as telas de login e consentimento nao abrem dentro de outro site
/// (clickjacking), o navegador nao adivinha o tipo do conteudo e o link de redefinicao de senha nao vaza no
/// <c>Referer</c>;</item>
/// <item>IP do cliente atras de proxy reverso: com <c>ForwardedHeaders</c> configurado, o <c>X-Forwarded-For</c> dos
/// proxies listados vira o <c>RemoteIpAddress</c>, que o limite de requisicoes usa. Sem a lista, o cabecalho e
/// ignorado, para ninguem escolher o proprio IP.</item>
/// </list>
/// </summary>
public static class HttpHardeningSetup
{
    // Sem default-src: o form_post do OpenIddict usa script inline. O que importa aqui e nao ser embutido.
    public const string ContentSecurityPolicy = "frame-ancestors 'none'; base-uri 'none'; object-src 'none'";

    public static IServiceCollection AddTrustedProxies(this IServiceCollection services, IConfiguration configuration)
    {
        var proxies = configuration.GetSection(TrustedProxyOptions.SectionName).Get<TrustedProxyOptions>() ?? new TrustedProxyOptions();
        services.AddSingleton(proxies);
        services.Configure<ForwardedHeadersOptions>(options =>
        {
            options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
            options.KnownProxies.Clear();
            options.KnownIPNetworks.Clear();
            foreach (var proxy in proxies.KnownProxies)
            {
                options.KnownProxies.Add(IPAddress.Parse(proxy));
            }

            foreach (var network in proxies.KnownNetworks)
            {
                options.KnownIPNetworks.Add(System.Net.IPNetwork.Parse(network));
            }
        });

        return services;
    }

    public static WebApplication UseHttpHardening(this WebApplication app)
    {
        if (app.Services.GetRequiredService<TrustedProxyOptions>().IsConfigured)
        {
            app.UseForwardedHeaders();
        }

        app.Use((context, next) =>
        {
            var headers = context.Response.Headers;
            headers.XContentTypeOptions = "nosniff";
            headers.XFrameOptions = "DENY";
            headers.ContentSecurityPolicy = ContentSecurityPolicy;
            headers["Referrer-Policy"] = "no-referrer";
            return next(context);
        });

        return app;
    }
}
