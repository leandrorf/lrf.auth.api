using Lrf.Auth.Application.Resources;
using Lrf.Auth.Domain.Resources;
using Microsoft.EntityFrameworkCore;

namespace Lrf.Auth.Infrastructure.Persistence;

internal sealed class ResourceRepository(AuthDbContext db) : IResourceRepository
{
    public Task<ApiResource?> GetByNameAsync(string name, CancellationToken cancellationToken) =>
        db.ApiResources.FirstOrDefaultAsync(r => r.Name == name, cancellationToken);

    public async Task<IReadOnlyList<ApiResource>> ListAsync(CancellationToken cancellationToken) =>
        await db.ApiResources.AsNoTracking().OrderBy(r => r.Name).ToListAsync(cancellationToken);

    public Task<bool> ExistsByNameOrAudienceAsync(string name, string audience, CancellationToken cancellationToken) =>
        db.ApiResources.AnyAsync(r => r.Name == name || r.Audience == audience, cancellationToken);

    public async Task<IReadOnlyCollection<string>> FindTakenScopeNamesAsync(
        IReadOnlyCollection<string> scopeNames, CancellationToken cancellationToken) =>
        scopeNames.Count == 0
            ? []
            : await db.ApiScopes.Where(s => scopeNames.Contains(s.Name)).Select(s => s.Name).ToListAsync(cancellationToken);

    public async Task<IReadOnlyList<ApiResource>> FindByScopeNamesAsync(
        IReadOnlyCollection<string> scopeNames, CancellationToken cancellationToken) =>
        scopeNames.Count == 0
            ? []
            : await db.ApiResources
                .AsNoTracking()
                .Where(r => r.Scopes.Any(s => scopeNames.Contains(s.Name)))
                .ToListAsync(cancellationToken);

    public async Task AddAsync(ApiResource resource, CancellationToken cancellationToken) =>
        await db.ApiResources.AddAsync(resource, cancellationToken);
}
