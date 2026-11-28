using Lrf.Auth.Domain.Common;
using Lrf.Auth.Domain.Resources;

namespace Lrf.Auth.Application.Resources;

/// <summary>
/// O que um pedido pode receber: os escopos concedidos e as audiencias dos recursos deles.
/// <see cref="ScopeValue"/> e a claim <c>scope</c> do token, numa string unica separada por espaco, que e o que
/// os servicos do expense.tracking leem (ADR-0015, decisao 1).
/// </summary>
public sealed record ScopeGrant(IReadOnlyList<string> Scopes, IReadOnlyList<string> Audiences)
{
    public string ScopeValue => string.Join(' ', Scopes);
}

/// <summary>
/// Regra de escopos e audiencia (ADR-0015, decisao 3; IDP-4). A emissao do token (IDP-6) chama esta regra e
/// poe <see cref="ScopeGrant.Audiences"/> no <c>aud</c>:
/// <list type="bullet">
/// <item>cada escopo pedido precisa existir (escopo de identidade ou escopo de algum recurso);</item>
/// <item>quando o cliente tem lista de escopos permitidos (IDP-5), cada escopo pedido precisa estar nela;</item>
/// <item>a audiencia e a dos recursos dos escopos concedidos, sem repeticao; escopos de identidade nao geram
/// audiencia.</item>
/// </list>
/// Qualquer falha e <c>invalid_scope</c> (RFC 6749, 5.2), sem conceder parte do pedido.
/// </summary>
public sealed class ScopeResolver(IResourceRepository resources)
{
    public const string InvalidScopeCode = "invalid_scope";

    /// <summary>Separa o parametro <c>scope</c> (RFC 6749, 3.3): por espaco, sem vazios nem repeticao, diferenciando maiusculas.</summary>
    public static IReadOnlyList<string> Parse(string? scopeParameter) =>
        (scopeParameter ?? string.Empty)
            .Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .Distinct(StringComparer.Ordinal)
            .ToList();

    public async Task<Result<ScopeGrant>> ResolveAsync(
        IReadOnlyCollection<string> requestedScopes,
        IReadOnlySet<string>? allowedScopes,
        CancellationToken cancellationToken)
    {
        var requested = requestedScopes.Distinct(StringComparer.Ordinal).ToList();

        if (allowedScopes is not null)
        {
            var notAllowed = requested.Where(s => !allowedScopes.Contains(s)).ToList();
            if (notAllowed.Count > 0)
            {
                return Invalid($"Escopo nao permitido para este cliente: {string.Join(", ", notAllowed)}.");
            }
        }

        var resourceScopes = requested.Where(s => !IdentityScopes.IsIdentityScope(s)).ToList();
        var owners = resourceScopes.Count == 0
            ? []
            : await resources.FindByScopeNamesAsync(resourceScopes, cancellationToken);

        var audienceByScope = owners
            .SelectMany(r => r.Scopes.Select(s => (Scope: s.Name, r.Audience)))
            .ToDictionary(x => x.Scope, x => x.Audience, StringComparer.Ordinal);

        var unknown = resourceScopes.Where(s => !audienceByScope.ContainsKey(s)).ToList();
        if (unknown.Count > 0)
        {
            return Invalid($"Escopo desconhecido: {string.Join(", ", unknown)}.");
        }

        var audiences = resourceScopes
            .Select(s => audienceByScope[s])
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)
            .ToList();

        return new ScopeGrant(requested, audiences);
    }

    private static Result<ScopeGrant> Invalid(string description) =>
        Result.Failure<ScopeGrant>(Error.Validation(InvalidScopeCode, description));
}
