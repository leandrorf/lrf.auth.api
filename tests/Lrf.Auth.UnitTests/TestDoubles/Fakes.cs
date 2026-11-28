using Lrf.Auth.Application.Abstractions;
using Lrf.Auth.Application.Resources;
using Lrf.Auth.Domain.Resources;
using Lrf.Auth.Domain.Users;

namespace Lrf.Auth.UnitTests.TestDoubles;

internal sealed class FakeTimeProvider(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = now;

    public override DateTimeOffset GetUtcNow() => Now;

    public void Advance(TimeSpan by) => Now += by;
}

internal sealed class InMemoryUserRepository : IUserRepository
{
    public List<User> Users { get; } = [];

    public Task<User?> GetByIdAsync(Guid id, CancellationToken cancellationToken) =>
        Task.FromResult(Users.FirstOrDefault(u => u.Id == id));

    public Task<User?> GetByEmailAsync(Email email, CancellationToken cancellationToken) =>
        Task.FromResult(Users.FirstOrDefault(u => u.Email.Equals(email)));

    public Task<bool> ExistsByEmailAsync(Email email, CancellationToken cancellationToken) =>
        Task.FromResult(Users.Any(u => u.Email.Equals(email)));

    public Task AddAsync(User user, CancellationToken cancellationToken)
    {
        Users.Add(user);
        return Task.CompletedTask;
    }
}

/// <summary>
/// Repositorio e unidade de trabalho juntos, como o EF: as consultas so enxergam o que foi gravado
/// (<see cref="SaveChangesAsync"/>), e <see cref="GetByNameAsync"/> devolve o objeto vivo, que o caso de uso
/// altera e depois grava.
/// </summary>
internal sealed class InMemoryResourceStore : IResourceRepository, IUnitOfWork
{
    private readonly List<ApiResource> _pending = [];
    private List<(ApiResource Resource, string[] Scopes)> _saved = [];

    public int Saves { get; private set; }

    public IReadOnlyList<ApiResource> SavedResources => _saved.Select(s => s.Resource).ToList();

    public Task<ApiResource?> GetByNameAsync(string name, CancellationToken cancellationToken) =>
        Task.FromResult(_saved.Select(s => s.Resource).FirstOrDefault(r => r.Name == name));

    public Task<IReadOnlyList<ApiResource>> ListAsync(CancellationToken cancellationToken) =>
        Task.FromResult(SavedResources);

    public Task<bool> ExistsByNameOrAudienceAsync(string name, string audience, CancellationToken cancellationToken) =>
        Task.FromResult(_saved.Any(s => s.Resource.Name == name || s.Resource.Audience == audience));

    public Task<IReadOnlyCollection<string>> FindTakenScopeNamesAsync(IReadOnlyCollection<string> scopeNames, CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlyCollection<string>>(_saved.SelectMany(s => s.Scopes).Where(scopeNames.Contains).ToList());

    public Task<IReadOnlyList<ApiResource>> FindByScopeNamesAsync(IReadOnlyCollection<string> scopeNames, CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlyList<ApiResource>>(_saved
            .Where(s => s.Scopes.Any(scopeNames.Contains))
            .Select(s => s.Resource)
            .ToList());

    public Task AddAsync(ApiResource resource, CancellationToken cancellationToken)
    {
        _pending.Add(resource);
        return Task.CompletedTask;
    }

    public Task SaveChangesAsync(CancellationToken cancellationToken)
    {
        Saves++;
        _saved = _saved.Select(s => s.Resource).Concat(_pending)
            .Select(r => (r, r.Scopes.Select(s => s.Name).ToArray()))
            .ToList();
        _pending.Clear();
        return Task.CompletedTask;
    }
}

internal sealed class InMemoryClientRegistry : Lrf.Auth.Application.Clients.IClientRegistry
{
    public Dictionary<string, (Lrf.Auth.Domain.Clients.Client Client, string? Secret)> Clients { get; } = [];

    public Task<bool> ExistsAsync(string clientId, CancellationToken cancellationToken) =>
        Task.FromResult(Clients.ContainsKey(clientId));

    public Task<Lrf.Auth.Domain.Clients.Client?> FindAsync(string clientId, CancellationToken cancellationToken) =>
        Task.FromResult(Clients.TryGetValue(clientId, out var entry) ? entry.Client : null);

    public Task<IReadOnlyList<Lrf.Auth.Domain.Clients.Client>> ListAsync(CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlyList<Lrf.Auth.Domain.Clients.Client>>(Clients.Values.Select(e => e.Client).ToList());

    public Task SaveAsync(Lrf.Auth.Domain.Clients.Client client, string? newSecret, CancellationToken cancellationToken)
    {
        var secret = newSecret ?? (Clients.TryGetValue(client.ClientId, out var current) ? current.Secret : null);
        Clients[client.ClientId] = (client, secret);
        return Task.CompletedTask;
    }

    public Task<IReadOnlySet<string>> ListActiveRedirectOriginsAsync(CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlySet<string>>(Clients.Values
            .Where(e => e.Client.IsActive)
            .SelectMany(e => e.Client.RedirectOrigins)
            .ToHashSet(StringComparer.OrdinalIgnoreCase));
}

internal sealed class CountingUnitOfWork : IUnitOfWork
{
    public int Saves { get; private set; }

    public Task SaveChangesAsync(CancellationToken cancellationToken)
    {
        Saves++;
        return Task.CompletedTask;
    }
}

/// <summary>Hash legivel para os testes; <see cref="RehashNeeded"/> simula parametros antigos.</summary>
internal sealed class FakePasswordHasher : IPasswordHasher
{
    public bool RehashNeeded { get; set; }

    public int Verifications { get; private set; }

    public string Hash(string password) => $"hash:{password}";

    public PasswordVerification Verify(string encodedHash, string password)
    {
        Verifications++;
        if (encodedHash != Hash(password))
        {
            return PasswordVerification.Failed;
        }

        return RehashNeeded ? PasswordVerification.SuccessRehashNeeded : PasswordVerification.Success;
    }
}
