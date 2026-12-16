using Lrf.Auth.Application.Abstractions;
using Lrf.Auth.Domain.Common;
using Lrf.Auth.Domain.Users;

namespace Lrf.Auth.Application.Users;

/// <summary>Envio de e-mail (adaptador: SMTP com MailKit; sem servidor configurado, nada sai).</summary>
public interface IEmailSender
{
    Task SendAsync(string to, string subject, string textBody, CancellationToken cancellationToken);
}

public static class EmailSenderExtensions
{
    /// <summary>
    /// Envia sem deixar uma falha no SMTP chegar a resposta: os avisos saem depois de a mudanca estar gravada, e o
    /// pedido de link responde igual exista ou nao a conta (um erro so para quem tem cadastro revelaria a conta). O
    /// adaptador registra a falha no log. Devolve se o e-mail saiu.
    /// </summary>
    public static async Task<bool> TrySendAsync(
        this IEmailSender email, string to, string subject, string textBody, CancellationToken cancellationToken)
    {
        try
        {
            await email.SendAsync(to, subject, textBody, cancellationToken);
            return true;
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            return false;
        }
    }
}

/// <summary>
/// Link de recuperacao de senha (IDP-14). O token e cifrado e leva o usuario, a validade e uma impressao do hash da
/// senha atual: trocou a senha, todos os links ja enviados deixam de valer (uso unico).
/// </summary>
public interface IPasswordResetTokens
{
    string Issue(User user, DateTimeOffset expiresAtUtc);

    /// <summary>O usuario do token, ou <c>null</c> se o token e invalido, venceu ou a senha ja mudou.</summary>
    Task<User?> ValidateAsync(string token, CancellationToken cancellationToken);
}

public sealed record RequestPasswordResetCommand(string? Email, string ResetPageUrl);

/// <summary>
/// "Esqueci a senha" (IDP-14): se a conta existe, manda por e-mail um link que vale 30 minutos. A resposta e a mesma
/// exista ou nao a conta, para nao revelar quais e-mails tem cadastro.
/// </summary>
public sealed class RequestPasswordResetHandler(
    IUserRepository users,
    IPasswordResetTokens tokens,
    IEmailSender email,
    TimeProvider timeProvider)
{
    public static readonly TimeSpan LinkLifetime = TimeSpan.FromMinutes(30);

    public async Task HandleAsync(RequestPasswordResetCommand command, CancellationToken cancellationToken)
    {
        var address = Email.Create(command.Email);
        if (address.IsFailure)
        {
            return;
        }

        var user = await users.GetByEmailAsync(address.Value, cancellationToken);
        if (user is null)
        {
            return;
        }

        var token = tokens.Issue(user, timeProvider.GetUtcNow() + LinkLifetime);
        var link = $"{command.ResetPageUrl}?token={Uri.EscapeDataString(token)}";
        await email.TrySendAsync(
            user.Email.Value,
            "Redefinir sua senha",
            $"""
            Ola, {user.DisplayName}.

            Recebemos um pedido para redefinir a senha da sua conta. Para escolher uma senha nova, abra o link abaixo
            em ate {(int)LinkLifetime.TotalMinutes} minutos:

            {link}

            O link so funciona uma vez. Se nao foi voce, ignore este e-mail: sua senha continua a mesma.
            """,
            cancellationToken);
    }
}

public sealed record ResetPasswordCommand(string? Token, string? NewPassword);

/// <summary>Troca a senha pelo link do e-mail (IDP-14). A senha segue as mesmas regras do cadastro.</summary>
public sealed class ResetPasswordHandler(
    IPasswordResetTokens tokens,
    IPasswordHasher passwordHasher,
    IUnitOfWork unitOfWork,
    TimeProvider timeProvider)
{
    public static readonly Error InvalidLink = Error.Validation(
        "reset.invalid_link", "O link de redefinicao e invalido, ja foi usado ou venceu. Peca um novo.");

    public async Task<Result> HandleAsync(ResetPasswordCommand command, CancellationToken cancellationToken)
    {
        var user = string.IsNullOrEmpty(command.Token) ? null : await tokens.ValidateAsync(command.Token, cancellationToken);
        if (user is null)
        {
            return Result.Failure(InvalidLink);
        }

        var password = command.NewPassword ?? string.Empty;
        if (password.Length < RegisterUserHandler.MinimumPasswordLength)
        {
            return Result.Failure(Error.Validation(
                "password.too_short", $"A senha deve ter ao menos {RegisterUserHandler.MinimumPasswordLength} caracteres."));
        }

        if (password.Length > RegisterUserHandler.MaximumPasswordLength)
        {
            return Result.Failure(Error.Validation(
                "password.too_long", $"A senha deve ter no maximo {RegisterUserHandler.MaximumPasswordLength} caracteres."));
        }

        user.ResetPassword(PasswordHash.FromTrusted(passwordHasher.Hash(password)), timeProvider.GetUtcNow());
        await unitOfWork.SaveChangesAsync(cancellationToken);
        return Result.Success();
    }
}
