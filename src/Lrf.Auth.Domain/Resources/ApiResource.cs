using System.Text.RegularExpressions;
using Lrf.Auth.Domain.Common;

namespace Lrf.Auth.Domain.Resources;

/// <summary>
/// Uma API protegida pelo provedor (ADR-0015, decisao 3): tem nome, audiencia e os seus escopos. Um token
/// com escopos deste recurso sai com a <see cref="Audience"/> dele no <c>aud</c>, e so a dele.
/// </summary>
public sealed partial class ApiResource
{
    public const int NameMaxLength = 100;
    public const int AudienceMaxLength = 200;
    public const int DisplayNameMaxLength = 200;
    public const int DescriptionMaxLength = 1000;

    private readonly List<ApiScope> _scopes = [];

    // Construtor usado pelo EF Core na materializacao.
    private ApiResource(Guid id, string name, string audience, string displayName, string? description, DateTimeOffset createdAtUtc)
    {
        Id = id;
        Name = name;
        Audience = audience;
        DisplayName = displayName;
        Description = description;
        CreatedAtUtc = createdAtUtc;
        UpdatedAtUtc = createdAtUtc;
    }

    public Guid Id { get; private set; }

    /// <summary>Identificador do recurso (ex.: <c>expense-tracking-api</c>), unico.</summary>
    public string Name { get; private set; }

    /// <summary>Valor do <c>aud</c> nos tokens, unico. Sem valor informado, e o proprio nome.</summary>
    public string Audience { get; private set; }

    public string DisplayName { get; private set; }

    public string? Description { get; private set; }

    public DateTimeOffset CreatedAtUtc { get; private set; }

    public DateTimeOffset UpdatedAtUtc { get; private set; }

    public IReadOnlyCollection<ApiScope> Scopes => _scopes;

    public static Result<ApiResource> Create(
        string? name, string? audience, string? displayName, string? description, DateTimeOffset nowUtc)
    {
        var trimmedName = name?.Trim() ?? string.Empty;
        if (!IdentifierRegex().IsMatch(trimmedName) || trimmedName.Length > NameMaxLength)
        {
            return Result.Failure<ApiResource>(Error.Validation(
                "resource.invalid_name",
                $"O nome do recurso deve ter de 1 a {NameMaxLength} caracteres: letras minusculas, numeros, '.', '_', ':' ou '-'."));
        }

        var trimmedAudience = string.IsNullOrWhiteSpace(audience) ? trimmedName : audience.Trim();
        if (trimmedAudience.Length > AudienceMaxLength || trimmedAudience.Any(char.IsWhiteSpace))
        {
            return Result.Failure<ApiResource>(Error.Validation(
                "resource.invalid_audience",
                $"A audiencia deve ter ate {AudienceMaxLength} caracteres, sem espacos."));
        }

        var display = string.IsNullOrWhiteSpace(displayName) ? trimmedName : displayName.Trim();
        var textError = ValidateTexts(display, description);
        if (textError is not null)
        {
            return Result.Failure<ApiResource>(textError);
        }

        return new ApiResource(Guid.NewGuid(), trimmedName, trimmedAudience, display, Normalize(description), nowUtc);
    }

    /// <summary>
    /// Acrescenta um escopo. A unicidade do nome entre todos os recursos (um escopo pertence a um recurso so) e
    /// conferida pelo caso de uso, que enxerga os outros recursos; aqui so dentro deste.
    /// </summary>
    public Result<ApiScope> AddScope(string? name, string? displayName, string? description, DateTimeOffset nowUtc)
    {
        var trimmedName = name?.Trim() ?? string.Empty;
        if (!IdentifierRegex().IsMatch(trimmedName) || trimmedName.Length > ApiScope.NameMaxLength)
        {
            return Result.Failure<ApiScope>(Error.Validation(
                "scope.invalid_name",
                $"O nome do escopo deve ter de 1 a {ApiScope.NameMaxLength} caracteres: letras minusculas, numeros, '.', '_', ':' ou '-'."));
        }

        if (IdentityScopes.IsIdentityScope(trimmedName))
        {
            return Result.Failure<ApiScope>(Error.Validation(
                "scope.reserved", $"'{trimmedName}' e um escopo de identidade do OpenID Connect e nao pertence a recurso."));
        }

        if (_scopes.Any(s => s.Name == trimmedName))
        {
            return Result.Failure<ApiScope>(Error.Conflict(
                "scope.duplicate", $"O recurso ja tem o escopo '{trimmedName}'."));
        }

        var display = string.IsNullOrWhiteSpace(displayName) ? trimmedName : displayName.Trim();
        var textError = ValidateTexts(display, description);
        if (textError is not null)
        {
            return Result.Failure<ApiScope>(textError);
        }

        var scope = new ApiScope(Guid.NewGuid(), Id, trimmedName, display, Normalize(description));
        _scopes.Add(scope);
        UpdatedAtUtc = nowUtc;
        return scope;
    }

    /// <summary>Troca nome de exibicao e descricao (IDP-8). Nome e audiencia nao mudam: estao nos tokens ja emitidos.</summary>
    public Result UpdateDetails(string? displayName, string? description, DateTimeOffset nowUtc)
    {
        var display = string.IsNullOrWhiteSpace(displayName) ? Name : displayName.Trim();
        var textError = ValidateTexts(display, description);
        if (textError is not null)
        {
            return Result.Failure(textError);
        }

        DisplayName = display;
        Description = Normalize(description);
        UpdatedAtUtc = nowUtc;
        return Result.Success();
    }

    public Result RemoveScope(string name, DateTimeOffset nowUtc)
    {
        var scope = _scopes.FirstOrDefault(s => s.Name == name);
        if (scope is null)
        {
            return Result.Failure(Error.NotFound("scope.not_found", $"O recurso nao tem o escopo '{name}'."));
        }

        _scopes.Remove(scope);
        UpdatedAtUtc = nowUtc;
        return Result.Success();
    }

    private static Error? ValidateTexts(string displayName, string? description)
    {
        if (displayName.Length > DisplayNameMaxLength)
        {
            return Error.Validation("resource.display_name_too_long", $"O nome de exibicao deve ter no maximo {DisplayNameMaxLength} caracteres.");
        }

        return description?.Trim().Length > DescriptionMaxLength
            ? Error.Validation("resource.description_too_long", $"A descricao deve ter no maximo {DescriptionMaxLength} caracteres.")
            : null;
    }

    private static string? Normalize(string? text) => string.IsNullOrWhiteSpace(text) ? null : text.Trim();

    // Sem espaco, aspas nem barra invertida: o escopo viaja num parametro separado por espaco (RFC 6749, 3.3).
    [GeneratedRegex("^[a-z0-9][a-z0-9._:-]*$", RegexOptions.CultureInvariant)]
    private static partial Regex IdentifierRegex();
}

/// <summary>Escopo de um recurso (ex.: <c>expenses.read</c>). O nome e unico entre todos os recursos.</summary>
public sealed class ApiScope
{
    public const int NameMaxLength = 100;

    internal ApiScope(Guid id, Guid resourceId, string name, string displayName, string? description)
    {
        Id = id;
        ResourceId = resourceId;
        Name = name;
        DisplayName = displayName;
        Description = description;
    }

    public Guid Id { get; private set; }

    public Guid ResourceId { get; private set; }

    public string Name { get; private set; }

    public string DisplayName { get; private set; }

    public string? Description { get; private set; }
}

/// <summary>Escopos do OpenID Connect, que falam da pessoa e nao de uma API: nao pertencem a recurso nem geram audiencia.</summary>
public static class IdentityScopes
{
    public const string OpenId = "openid";
    public const string Profile = "profile";
    public const string Email = "email";
    public const string OfflineAccess = "offline_access";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal)
    {
        OpenId, Profile, Email, OfflineAccess,
    };

    public static bool IsIdentityScope(string scope) => All.Contains(scope);
}
