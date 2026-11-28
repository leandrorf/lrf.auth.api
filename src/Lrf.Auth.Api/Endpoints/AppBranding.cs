using Lrf.Auth.Application.Clients;
using Microsoft.AspNetCore.WebUtilities;

namespace Lrf.Auth.Api.Endpoints;

/// <summary>O que a tela mostra do app que mandou a pessoa ao provedor (IDP-9).</summary>
public sealed record AppBranding(string Name, Uri? LogoUri, string? Color)
{
    /// <summary>
    /// O app vem do <c>client_id</c> do pedido de autorizacao que esta no <c>returnUrl</c>. Sem pedido, com app
    /// desconhecido ou desativado, a tela fica com a cara do provedor.
    /// </summary>
    public static async Task<AppBranding?> FromReturnUrlAsync(string returnUrl, IClientRegistry clients, CancellationToken cancellationToken)
    {
        var separator = returnUrl.IndexOf('?', StringComparison.Ordinal);
        if (separator < 0 || !returnUrl[..separator].Equals("/oauth/authorize", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var clientId = QueryHelpers.ParseQuery(returnUrl[separator..])["client_id"].ToString();
        if (string.IsNullOrEmpty(clientId))
        {
            return null;
        }

        var client = await clients.FindAsync(clientId, cancellationToken);
        return client is { IsActive: true }
            ? new AppBranding(client.DisplayName, client.Branding.LogoUri, client.Branding.Color)
            : null;
    }
}
