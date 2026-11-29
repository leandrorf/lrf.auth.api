using Lrf.Auth.Application.Abstractions;
using Lrf.Auth.Domain.Common;
using Lrf.Auth.Domain.Users;

namespace Lrf.Auth.Application.Users;

public sealed record RegisterUserCommand(string? Email, string? Password, string? DisplayName);

public sealed record RegisteredUser(Guid UserId, string Email, string DisplayName, string SecurityStamp);

/// <summary>Cria a conta com a senha em hash forte e um <c>sub</c> estavel (IDP-3).</summary>
public sealed class RegisterUserHandler(
    IUserRepository users,
    IPasswordHasher passwordHasher,
    IUnitOfWork unitOfWork,
    TimeProvider timeProvider)
{
    public const int MinimumPasswordLength = 8;

    // Limite alto o bastante para frases-senha e baixo o bastante para nao virar custo de CPU no hash.
    public const int MaximumPasswordLength = 128;

    public async Task<Result<RegisteredUser>> HandleAsync(RegisterUserCommand command, CancellationToken cancellationToken)
    {
        var emailResult = Email.Create(command.Email);
        if (emailResult.IsFailure)
        {
            return Result.Failure<RegisteredUser>(emailResult.Error);
        }

        var password = command.Password ?? string.Empty;
        if (password.Length < MinimumPasswordLength)
        {
            return Result.Failure<RegisteredUser>(Error.Validation(
                "password.too_short", $"A senha deve ter ao menos {MinimumPasswordLength} caracteres."));
        }

        if (password.Length > MaximumPasswordLength)
        {
            return Result.Failure<RegisteredUser>(Error.Validation(
                "password.too_long", $"A senha deve ter no maximo {MaximumPasswordLength} caracteres."));
        }

        var email = emailResult.Value;
        if (await users.ExistsByEmailAsync(email, cancellationToken))
        {
            return Result.Failure<RegisteredUser>(Error.Conflict(
                "user.email_in_use", "Ja existe uma conta com este e-mail."));
        }

        var userResult = User.Register(
            email,
            PasswordHash.FromTrusted(passwordHasher.Hash(password)),
            command.DisplayName,
            timeProvider.GetUtcNow());
        if (userResult.IsFailure)
        {
            return Result.Failure<RegisteredUser>(userResult.Error);
        }

        var user = userResult.Value;
        await users.AddAsync(user, cancellationToken);
        await unitOfWork.SaveChangesAsync(cancellationToken);

        return new RegisteredUser(user.Id, user.Email.Value, user.DisplayName, user.SecurityStamp);
    }
}
