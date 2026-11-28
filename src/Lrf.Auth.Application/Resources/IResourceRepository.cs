using Lrf.Auth.Domain.Resources;

namespace Lrf.Auth.Application.Resources;

/// <summary>Repositorio de recursos (APIs) e dos seus escopos.</summary>
public interface IResourceRepository
{
    Task<ApiResource?> GetByNameAsync(string name, CancellationToken cancellationToken);

    Task<IReadOnlyList<ApiResource>> ListAsync(CancellationToken cancellationToken);

    Task<bool> ExistsByNameOrAudienceAsync(string name, string audience, CancellationToken cancellationToken);

    /// <summary>Dos nomes informados, os que ja sao escopo de algum recurso.</summary>
    Task<IReadOnlyCollection<string>> FindTakenScopeNamesAsync(IReadOnlyCollection<string> scopeNames, CancellationToken cancellationToken);

    /// <summary>Recursos (com os escopos) que tem pelo menos um dos escopos informados.</summary>
    Task<IReadOnlyList<ApiResource>> FindByScopeNamesAsync(IReadOnlyCollection<string> scopeNames, CancellationToken cancellationToken);

    Task AddAsync(ApiResource resource, CancellationToken cancellationToken);
}
