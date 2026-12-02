using System.Globalization;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.RateLimiting;

namespace Lrf.Auth.Api.Setup;

/// <summary>Limite de uma rota: quantas requisicoes por IP numa janela.</summary>
public sealed class RateLimitRule
{
    public int PermitLimit { get; set; }

    public int WindowSeconds { get; set; } = 60;
}

/// <summary>Configuracao do limite de requisicoes (secao <c>RateLimiting</c>).</summary>
public sealed class RateLimitOptions
{
    public const string SectionName = "RateLimiting";

    public RateLimitRule Login { get; set; } = new() { PermitLimit = 30 };

    public RateLimitRule Register { get; set; } = new() { PermitLimit = 10 };

    public RateLimitRule Token { get; set; } = new() { PermitLimit = 120 };

    /// <summary>IDP-14: pedidos de link de recuperacao (cada um pode mandar um e-mail).</summary>
    public RateLimitRule PasswordReset { get; set; } = new() { PermitLimit = 5 };
}

/// <summary>
/// Limite de requisicoes por IP (ADR-0015, decisao 6; IDP-12) em <c>/oauth/token</c>, <c>/account/login</c> (e o codigo do
/// segundo fator, <c>/account/login/mfa</c>) e
/// <c>/account/register</c>. Complementa o bloqueio por conta (IDP-3): o bloqueio protege uma conta de forca bruta;
/// o limite deixa caro varrer muitas contas a partir do mesmo IP. Estourou, a resposta e <c>429</c> com
/// <c>Retry-After</c>.
/// </summary>
/// <remarks>
/// O limitador e global e roda antes da autenticacao, porque o OpenIddict trata o token fora do roteamento. O IP e o
/// <c>RemoteIpAddress</c>: atras de um proxy reverso, configure <c>ForwardedHeaders</c> (<see cref="HttpHardeningSetup"/>).
/// </remarks>
public static class RateLimitSetup
{
    public static IServiceCollection AddProviderRateLimiting(this IServiceCollection services, IConfiguration configuration)
    {
        var options = configuration.GetSection(RateLimitOptions.SectionName).Get<RateLimitOptions>() ?? new RateLimitOptions();

        services.AddRateLimiter(limiter =>
        {
            limiter.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            limiter.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(context =>
            {
                var (group, rule) = RuleFor(context.Request, options);
                if (rule is null || rule.PermitLimit <= 0)
                {
                    return RateLimitPartition.GetNoLimiter(string.Empty);
                }

                var ip = context.Connection.RemoteIpAddress?.ToString() ?? "unknown";
                return RateLimitPartition.GetFixedWindowLimiter($"{group}:{ip}", _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = rule.PermitLimit,
                    Window = TimeSpan.FromSeconds(Math.Max(1, rule.WindowSeconds)),
                    QueueLimit = 0,
                });
            });
            limiter.OnRejected = (context, _) =>
            {
                if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter))
                {
                    context.HttpContext.Response.Headers.RetryAfter =
                        Math.Ceiling(retryAfter.TotalSeconds).ToString(CultureInfo.InvariantCulture);
                }

                return ValueTask.CompletedTask;
            };
        });

        return services;
    }

    // So o POST conta: abrir a tela de login nao gasta o limite de quem tenta entrar.
    private static (string Group, RateLimitRule? Rule) RuleFor(HttpRequest request, RateLimitOptions options)
    {
        if (!HttpMethods.IsPost(request.Method))
        {
            return (string.Empty, null);
        }

        if (request.Path.Equals("/" + AuthServerSetup.TokenEndpoint, StringComparison.OrdinalIgnoreCase))
        {
            return ("token", options.Token);
        }

        // MFA-4: o codigo do segundo fator divide o limite do login (o mesmo balde por IP).
        if (request.Path.Equals("/account/login", StringComparison.OrdinalIgnoreCase)
            || request.Path.Equals("/account/login/mfa", StringComparison.OrdinalIgnoreCase)
            // PKY-4: a resposta da passkey tambem (as opcoes nao tocam o banco).
            || request.Path.Equals("/account/login/passkey", StringComparison.OrdinalIgnoreCase))
        {
            return ("login", options.Login);
        }

        if (request.Path.Equals("/account/forgot-password", StringComparison.OrdinalIgnoreCase))
        {
            return ("password-reset", options.PasswordReset);
        }

        return request.Path.Equals("/account/register", StringComparison.OrdinalIgnoreCase)
            ? ("register", options.Register)
            : (string.Empty, null);
    }
}
