using Lrf.Auth.Application.Abstractions;
using Lrf.Auth.Application.Users;
using Lrf.Auth.Domain.Common;
using Lrf.Auth.Domain.Users;

namespace Lrf.Auth.Application.Authentication;

public sealed record AuthenticateUserCommand(string? Email, string? Password);

public sealed record AuthenticatedUser(Guid UserId, string Email, string DisplayName, string SecurityStamp);

/// <summary>
/// Confere e-mail e senha (IDP-3). E-mail inexistente e senha errada dao a mesma resposta, e o tempo gasto e
/// parecido (verificacao contra um hash descartavel), para nao revelar quais contas existem. A 5a senha errada
/// seguida bloqueia a conta por 15 minutos (<see cref="LockoutPolicy"/>).
/// </summary>
public sealed class AuthenticateUserHandler(
    IUserRepository users,
    IPasswordHasher passwordHasher,
    IUnitOfWork unitOfWork,
    TimeProvider timeProvider)
{
    public static readonly Error InvalidCredentials =
        Error.Unauthorized("auth.invalid_credentials", "E-mail ou senha invalidos.");

    public const string LockedOutCode = "auth.locked_out";

    private static string? _dummyHash;

    public async Task<Result<AuthenticatedUser>> HandleAsync(AuthenticateUserCommand command, CancellationToken cancellationToken)
    {
        var password = command.Password ?? string.Empty;
        var emailResult = Email.Create(command.Email);
        var user = emailResult.IsSuccess
            ? await users.GetByEmailAsync(emailResult.Value, cancellationToken)
            : null;

        if (user is null)
        {
            passwordHasher.Verify(DummyHash(), password);
            return Result.Failure<AuthenticatedUser>(InvalidCredentials);
        }

        var now = timeProvider.GetUtcNow();
        if (user.IsLockedOut(now))
        {
            return Result.Failure<AuthenticatedUser>(LockedOut(user.LockoutEndUtc!.Value, now));
        }

        var verification = password.Length > RegisterUserHandler.MaximumPasswordLength
            ? PasswordVerification.Failed
            : passwordHasher.Verify(user.PasswordHash.Value, password);

        if (verification == PasswordVerification.Failed)
        {
            var lockedNow = user.RecordFailedLogin(now);
            await unitOfWork.SaveChangesAsync(cancellationToken);
            return Result.Failure<AuthenticatedUser>(lockedNow
                ? LockedOut(user.LockoutEndUtc!.Value, now)
                : InvalidCredentials);
        }

        user.RecordSuccessfulLogin(now);
        if (verification == PasswordVerification.SuccessRehashNeeded)
        {
            user.UpgradePasswordHash(PasswordHash.FromTrusted(passwordHasher.Hash(password)), now);
        }

        await unitOfWork.SaveChangesAsync(cancellationToken);
        return new AuthenticatedUser(user.Id, user.Email.Value, user.DisplayName, user.SecurityStamp);
    }

    private static Error LockedOut(DateTimeOffset lockoutEnd, DateTimeOffset now)
    {
        var minutes = Math.Max(1, (int)Math.Ceiling((lockoutEnd - now).TotalMinutes));
        return Error.Forbidden(
            LockedOutCode,
            $"Conta bloqueada por excesso de tentativas. Tente de novo em {minutes} minuto{(minutes == 1 ? "" : "s")}.");
    }

    // Gerado uma vez com o proprio hasher, para custar o mesmo que uma verificacao de verdade.
    private string DummyHash() =>
        LazyInitializer.EnsureInitialized(ref _dummyHash, () => passwordHasher.Hash(Guid.NewGuid().ToString("N")));
}
