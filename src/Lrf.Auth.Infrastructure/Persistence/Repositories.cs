using Lrf.Auth.Application.Abstractions;
using Lrf.Auth.Domain.Users;
using Microsoft.EntityFrameworkCore;

namespace Lrf.Auth.Infrastructure.Persistence;

internal sealed class UserRepository(AuthDbContext db) : IUserRepository
{
    public Task<User?> GetByIdAsync(Guid id, CancellationToken cancellationToken) =>
        db.Users.FirstOrDefaultAsync(u => u.Id == id, cancellationToken);

    public Task<User?> GetByEmailAsync(Email email, CancellationToken cancellationToken) =>
        db.Users.FirstOrDefaultAsync(u => u.Email == email, cancellationToken);

    public Task<bool> ExistsByEmailAsync(Email email, CancellationToken cancellationToken) =>
        db.Users.AnyAsync(u => u.Email == email, cancellationToken);

    public async Task AddAsync(User user, CancellationToken cancellationToken) =>
        await db.Users.AddAsync(user, cancellationToken);
}

/// <summary>PKY-2: passkeys das contas.</summary>
internal sealed class PasskeyRepository(AuthDbContext db) : IPasskeyRepository
{
    public async Task<IReadOnlyList<Passkey>> ListByUserAsync(Guid userId, CancellationToken cancellationToken) =>
        await db.Passkeys.Where(p => p.UserId == userId).OrderBy(p => p.CreatedAtUtc).ToListAsync(cancellationToken);

    public Task<Passkey?> GetByCredentialIdAsync(byte[] credentialId, CancellationToken cancellationToken) =>
        db.Passkeys.FirstOrDefaultAsync(p => p.CredentialId == credentialId, cancellationToken);

    public Task<bool> AnyAsync(Guid userId, CancellationToken cancellationToken) =>
        db.Passkeys.AnyAsync(p => p.UserId == userId, cancellationToken);

    public async Task AddAsync(Passkey passkey, CancellationToken cancellationToken) =>
        await db.Passkeys.AddAsync(passkey, cancellationToken);

    public void Remove(Passkey passkey) => db.Passkeys.Remove(passkey);
}

internal sealed class UnitOfWork(AuthDbContext db) : IUnitOfWork
{
    public Task SaveChangesAsync(CancellationToken cancellationToken) => db.SaveChangesAsync(cancellationToken);
}
