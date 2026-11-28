using Lrf.Auth.Domain.Users;

namespace Lrf.Auth.Application.Abstractions;

/// <summary>Repositorio de usuarios. Implementado por um adaptador de infraestrutura.</summary>
public interface IUserRepository
{
    Task<User?> GetByIdAsync(Guid id, CancellationToken cancellationToken);

    Task<User?> GetByEmailAsync(Email email, CancellationToken cancellationToken);

    Task<bool> ExistsByEmailAsync(Email email, CancellationToken cancellationToken);

    Task AddAsync(User user, CancellationToken cancellationToken);
}

/// <summary>Confirma as alteracoes acumuladas na unidade de trabalho atual.</summary>
public interface IUnitOfWork
{
    Task SaveChangesAsync(CancellationToken cancellationToken);
}

public enum PasswordVerification
{
    Failed,
    Success,

    /// <summary>A senha confere, mas o hash usa parametros antigos e deve ser refeito.</summary>
    SuccessRehashNeeded,
}

/// <summary>Hash de senha (adaptador: PasswordHasher do ASP.NET Core Identity, PBKDF2).</summary>
public interface IPasswordHasher
{
    string Hash(string password);

    PasswordVerification Verify(string encodedHash, string password);
}
