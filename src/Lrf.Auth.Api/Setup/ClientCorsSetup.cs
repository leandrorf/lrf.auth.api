using Lrf.Auth.Application.Clients;
using Microsoft.AspNetCore.Cors.Infrastructure;

namespace Lrf.Auth.Api.Setup;

/// <summary>
/// CORS do <c>/oauth/token</c>, <c>/oauth/revoke</c> e <c>/oauth/userinfo</c> (IDP-5, IDP-7): aceita so as origens dos redirects dos clientes ativos, lidas do cadastro
/// a cada requisicao. Um app cadastrado (ou desativado) vale na hora, sem reiniciar o provedor.
/// </summary>
/// <remarks>
/// O OpenIddict trata os endpoints do protocolo dentro do middleware de autenticacao, fora do roteamento; por
/// isso o CORS entra como middleware no caminho do token, antes da autenticacao, e responde o preflight.
/// </remarks>
public static class ClientCorsSetup
{
    public const string PolicyName = "oauth-clients";

    private static readonly PathString[] Paths = ["/oauth/token", "/oauth/revoke", "/oauth/userinfo"];

    public static IServiceCollection AddClientCors(this IServiceCollection services)
    {
        services.AddCors();
        services.AddTransient<ICorsPolicyProvider, ClientCorsPolicyProvider>();
        return services;
    }

    public static IApplicationBuilder UseClientCors(this IApplicationBuilder app) =>
        app.UseWhen(
            context => Paths.Any(p => context.Request.Path.Equals(p, StringComparison.OrdinalIgnoreCase)),
            branch => branch.UseCors(PolicyName));

    private sealed class ClientCorsPolicyProvider(IClientRegistry clients) : ICorsPolicyProvider
    {
        public async Task<CorsPolicy?> GetPolicyAsync(HttpContext context, string? policyName)
        {
            if (policyName != PolicyName)
            {
                return null;
            }

            var origins = await clients.ListActiveRedirectOriginsAsync(context.RequestAborted);
            return new CorsPolicyBuilder()
                .WithOrigins([.. origins])
                .WithMethods(HttpMethods.Get, HttpMethods.Post)
                .WithHeaders("Content-Type", "Authorization")
                .Build();
        }
    }
}
