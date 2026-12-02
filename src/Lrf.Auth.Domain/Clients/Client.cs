using System.Net;
using System.Text.RegularExpressions;
using Lrf.Auth.Domain.Common;

namespace Lrf.Auth.Domain.Clients;

public enum ClientType
{
    /// <summary>Roda no navegador ou no aparelho (SPA, app nativo): nao guarda segredo, usa PKCE.</summary>
    Public,

    /// <summary>Roda num servidor: autentica com segredo.</summary>
    Confidential,
}

public static class GrantTypes
{
    public const string AuthorizationCode = "authorization_code";
    public const string RefreshToken = "refresh_token";
    public const string ClientCredentials = "client_credentials";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal)
    {
        AuthorizationCode, RefreshToken, ClientCredentials,
    };
}

/// <summary>
/// Um app cadastrado no provedor (ADR-0015, decisao 4; IDP-5). Guarda as regras do cadastro; quem aplica no
/// protocolo (redirect cadastrado, PKCE, escopos permitidos, segredo) e o OpenIddict, pelo adaptador de
/// infraestrutura. A existencia dos escopos e conferida pelo caso de uso, que conhece os recursos.
/// </summary>
public sealed partial class Client
{
    public const int ClientIdMaxLength = 100;
    public const int DisplayNameMaxLength = 200;
    public const int MinimumSecretLength = 32;

    private Client(
        string clientId,
        ClientType type,
        string displayName,
        IReadOnlyList<Uri> redirectUris,
        IReadOnlyList<Uri> postLogoutRedirectUris,
        IReadOnlySet<string> grantTypes,
        IReadOnlySet<string> allowedScopes,
        bool isActive)
    {
        ClientId = clientId;
        Type = type;
        DisplayName = displayName;
        RedirectUris = redirectUris;
        PostLogoutRedirectUris = postLogoutRedirectUris;
        GrantTypes = grantTypes;
        AllowedScopes = allowedScopes;
        IsActive = isActive;
    }

    public string ClientId { get; }

    public ClientType Type { get; }

    public string DisplayName { get; }

    public IReadOnlyList<Uri> RedirectUris { get; }

    public IReadOnlyList<Uri> PostLogoutRedirectUris { get; }

    public IReadOnlySet<string> GrantTypes { get; }

    public IReadOnlySet<string> AllowedScopes { get; }

    public bool IsActive { get; }

    /// <summary>Logo e cor na tela de login (IDP-9).</summary>
    public ClientBranding Branding { get; private init; } = ClientBranding.None;

    public Client WithBranding(ClientBranding branding) =>
        new(ClientId, Type, DisplayName, RedirectUris, PostLogoutRedirectUris, GrantTypes, AllowedScopes, IsActive)
        {
            Branding = branding,
            IsThirdParty = IsThirdParty,
            RequiresMfa = RequiresMfa,
        };

    /// <summary>
    /// App de terceiros (IDP-15): na primeira vez que pede escopos, a pessoa ve e aprova o que ele vai acessar, e a
    /// aprovacao fica guardada. Apps do proprio dono (padrao) entram sem essa tela.
    /// </summary>
    public bool IsThirdParty { get; private init; }

    public Client WithThirdParty(bool isThirdParty) =>
        new(ClientId, Type, DisplayName, RedirectUris, PostLogoutRedirectUris, GrantTypes, AllowedScopes, IsActive)
        {
            Branding = Branding,
            IsThirdParty = isThirdParty,
            RequiresMfa = RequiresMfa,
        };

    /// <summary>
    /// MFA-8 (ADR-0022 do expense.tracking): o app so recebe codigo de quem entrou com o segundo fator. Quem nao tem o MFA
    /// ligado ve a tela que manda liga-lo; quem tem e entrou so com a senha (sessao antiga) entra de novo.
    /// </summary>
    public bool RequiresMfa { get; private init; }

    public Client WithRequiresMfa(bool requiresMfa) =>
        new(ClientId, Type, DisplayName, RedirectUris, PostLogoutRedirectUris, GrantTypes, AllowedScopes, IsActive)
        {
            Branding = Branding,
            IsThirdParty = IsThirdParty,
            RequiresMfa = requiresMfa,
        };

    /// <summary>
    /// Origens (esquema + host + porta) dos redirects, que o CORS do <c>/oauth/token</c> aceita para clientes
    /// que trocam o codigo pelo navegador (IDP-5).
    /// </summary>
    public IEnumerable<string> RedirectOrigins =>
        RedirectUris.Select(u => u.GetLeftPart(UriPartial.Authority)).Distinct(StringComparer.OrdinalIgnoreCase);

    public static Result<Client> Create(
        string? clientId,
        ClientType type,
        string? displayName,
        IEnumerable<string>? redirectUris,
        IEnumerable<string>? postLogoutRedirectUris,
        IEnumerable<string>? grantTypes,
        IEnumerable<string>? allowedScopes,
        string? secret,
        bool secretAlreadyStored = false)
    {
        var id = clientId?.Trim() ?? string.Empty;
        if (!ClientIdRegex().IsMatch(id) || id.Length > ClientIdMaxLength)
        {
            return Failure("client.invalid_id",
                $"O client_id deve ter de 1 a {ClientIdMaxLength} caracteres: letras minusculas, numeros, '.', '_', ':' ou '-'.");
        }

        var display = string.IsNullOrWhiteSpace(displayName) ? id : displayName.Trim();
        if (display.Length > DisplayNameMaxLength)
        {
            return Failure("client.display_name_too_long", $"O nome do app deve ter no maximo {DisplayNameMaxLength} caracteres.");
        }

        var grants = (grantTypes ?? []).Select(g => g.Trim()).Where(g => g.Length > 0).ToHashSet(StringComparer.Ordinal);
        var unknownGrant = grants.FirstOrDefault(g => !Clients.GrantTypes.All.Contains(g));
        if (unknownGrant is not null)
        {
            return Failure("client.unsupported_grant", $"Grant nao suportado: '{unknownGrant}'.");
        }

        if (grants.Count == 0)
        {
            return Failure("client.no_grant", "Informe pelo menos um grant.");
        }

        if (grants.Contains(Clients.GrantTypes.RefreshToken) && !grants.Contains(Clients.GrantTypes.AuthorizationCode))
        {
            return Failure("client.refresh_without_code", "O refresh token so vale junto com o authorization_code.");
        }

        if (type == ClientType.Public && grants.Contains(Clients.GrantTypes.ClientCredentials))
        {
            return Failure("client.public_client_credentials", "Cliente publico nao guarda segredo e nao pode usar client_credentials.");
        }

        var hasSecret = !string.IsNullOrEmpty(secret);
        if (type == ClientType.Public && hasSecret)
        {
            return Failure("client.public_with_secret", "Cliente publico nao tem segredo.");
        }

        // Na alteracao de um confidencial, o segredo gravado continua valendo quando nao vem outro.
        if (type == ClientType.Confidential && hasSecret && secret!.Length < MinimumSecretLength
            || type == ClientType.Confidential && !hasSecret && !secretAlreadyStored)
        {
            return Failure("client.weak_secret", $"Cliente confidencial precisa de segredo com pelo menos {MinimumSecretLength} caracteres.");
        }

        var redirects = ParseUris(redirectUris, "redirect");
        if (redirects.IsFailure)
        {
            return Result.Failure<Client>(redirects.Error);
        }

        var postLogout = ParseUris(postLogoutRedirectUris, "post_logout_redirect");
        if (postLogout.IsFailure)
        {
            return Result.Failure<Client>(postLogout.Error);
        }

        if (grants.Contains(Clients.GrantTypes.AuthorizationCode) && redirects.Value.Count == 0)
        {
            return Failure("client.no_redirect", "O authorization_code precisa de pelo menos um redirect cadastrado.");
        }

        if (!grants.Contains(Clients.GrantTypes.AuthorizationCode) && (redirects.Value.Count > 0 || postLogout.Value.Count > 0))
        {
            return Failure("client.redirect_without_code", "Redirects so valem para clientes com authorization_code.");
        }

        var scopes = (allowedScopes ?? []).Select(s => s.Trim()).Where(s => s.Length > 0).ToHashSet(StringComparer.Ordinal);

        return new Client(id, type, display, redirects.Value, postLogout.Value, grants, scopes, isActive: true);
    }

    /// <summary>
    /// Alteracao pelo administrador ou pelo bootstrap (IDP-8): valida tudo de novo com as mesmas regras do
    /// cadastro. O tipo nao muda (publico e confidencial tratam segredo de jeitos diferentes).
    /// </summary>
    public Result<Client> Update(
        string? displayName,
        IEnumerable<string>? redirectUris,
        IEnumerable<string>? postLogoutRedirectUris,
        IEnumerable<string>? grantTypes,
        IEnumerable<string>? allowedScopes,
        string? newSecret)
    {
        var updated = Create(ClientId, Type, displayName, redirectUris, postLogoutRedirectUris, grantTypes, allowedScopes,
            newSecret, secretAlreadyStored: Type == ClientType.Confidential);
        return updated.IsSuccess ? updated.Value.WithActive(IsActive).WithBranding(Branding).WithThirdParty(IsThirdParty).WithRequiresMfa(RequiresMfa) : updated;
    }

    /// <summary>Ativa ou desativa (IDP-8). Desativado, o app nao recebe codigo nem token, e sai do CORS.</summary>
    public Client WithActive(bool isActive) =>
        new(ClientId, Type, DisplayName, RedirectUris, PostLogoutRedirectUris, GrantTypes, AllowedScopes, isActive)
        {
            Branding = Branding,
            IsThirdParty = IsThirdParty,
            RequiresMfa = RequiresMfa,
        };

    /// <summary>Reconstrucao a partir do que ja foi validado e gravado (adaptador de persistencia).</summary>
    public static Client FromTrusted(
        string clientId,
        ClientType type,
        string displayName,
        IReadOnlyList<Uri> redirectUris,
        IReadOnlyList<Uri> postLogoutRedirectUris,
        IReadOnlySet<string> grantTypes,
        IReadOnlySet<string> allowedScopes,
        bool isActive) =>
        new(clientId, type, displayName, redirectUris, postLogoutRedirectUris, grantTypes, allowedScopes, isActive);

    /// <summary>
    /// Redirect absoluto em https, sem fragmento (RFC 6749, 3.1.2). http so para o proprio aparelho
    /// (<c>localhost</c>, <c>127.0.0.1</c>, <c>[::1]</c>), como no desenvolvimento local.
    /// </summary>
    private static Result<IReadOnlyList<Uri>> ParseUris(IEnumerable<string>? values, string kind)
    {
        var uris = new List<Uri>();
        foreach (var raw in (values ?? []).Select(v => v.Trim()).Where(v => v.Length > 0).Distinct(StringComparer.Ordinal))
        {
            // So http/https: no Linux, "/callback" vira file:///callback com UriKind.Absolute.
            if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri)
                || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp)
                || uri.Fragment.Length > 0
                || !string.IsNullOrEmpty(uri.UserInfo))
            {
                return Result.Failure<IReadOnlyList<Uri>>(Error.Validation(
                    $"client.invalid_{kind}", $"'{raw}' nao e uma URI absoluta valida (sem fragmento e sem usuario)."));
            }

            var isHttps = uri.Scheme == Uri.UriSchemeHttps;
            var isLoopbackHttp = uri.Scheme == Uri.UriSchemeHttp && IsLoopback(uri);
            if (!isHttps && !isLoopbackHttp)
            {
                return Result.Failure<IReadOnlyList<Uri>>(Error.Validation(
                    $"client.insecure_{kind}", $"'{raw}' precisa usar https (http so para localhost)."));
            }

            uris.Add(uri);
        }

        return uris;
    }

    private static bool IsLoopback(Uri uri) =>
        uri.IsLoopback || (IPAddress.TryParse(uri.DnsSafeHost, out var ip) && IPAddress.IsLoopback(ip));

    private static Result<Client> Failure(string code, string description) =>
        Result.Failure<Client>(Error.Validation(code, description));

    [GeneratedRegex("^[a-z0-9][a-z0-9._:-]*$", RegexOptions.CultureInvariant)]
    private static partial Regex ClientIdRegex();
}
