using System.Net;
using System.Text.RegularExpressions;
using Lrf.Auth.Domain.Common;

namespace Lrf.Auth.Domain.Clients;

/// <summary>
/// Marca do app na tela de login e de cadastro (ADR-0015, decisao 5; IDP-9): logo e cor. O nome e o
/// <see cref="Client.DisplayName"/>. Sem outro tema por app.
/// </summary>
public sealed partial record ClientBranding(Uri? LogoUri, string? Color)
{
    public const int LogoUriMaxLength = 500;

    public static readonly ClientBranding None = new(null, null);

    /// <summary>Logo em https (http so para localhost); cor em <c>#RRGGBB</c>. Os dois sao opcionais.</summary>
    public static Result<ClientBranding> Create(string? logoUri, string? color)
    {
        Uri? logo = null;
        if (!string.IsNullOrWhiteSpace(logoUri))
        {
            var raw = logoUri.Trim();
            var valid = raw.Length <= LogoUriMaxLength
                && Uri.TryCreate(raw, UriKind.Absolute, out logo)
                && string.IsNullOrEmpty(logo.UserInfo)
                && (logo.Scheme == Uri.UriSchemeHttps || (logo.Scheme == Uri.UriSchemeHttp && IsLoopback(logo)));
            if (!valid)
            {
                return Result.Failure<ClientBranding>(Error.Validation(
                    "client.invalid_logo", $"A logo precisa ser uma URL https de ate {LogoUriMaxLength} caracteres (http so para localhost)."));
            }
        }

        string? normalizedColor = null;
        if (!string.IsNullOrWhiteSpace(color))
        {
            normalizedColor = color.Trim().ToLowerInvariant();
            if (!ColorRegex().IsMatch(normalizedColor))
            {
                return Result.Failure<ClientBranding>(Error.Validation("client.invalid_color", "A cor precisa estar no formato #RRGGBB."));
            }
        }

        return new ClientBranding(logo, normalizedColor);
    }

    private static bool IsLoopback(Uri uri) =>
        uri.IsLoopback || (IPAddress.TryParse(uri.DnsSafeHost, out var ip) && IPAddress.IsLoopback(ip));

    [GeneratedRegex("^#[0-9a-f]{6}$", RegexOptions.CultureInvariant)]
    private static partial Regex ColorRegex();
}
