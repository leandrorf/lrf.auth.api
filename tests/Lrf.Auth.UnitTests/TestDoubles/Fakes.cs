using Lrf.Auth.Application.Abstractions;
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
