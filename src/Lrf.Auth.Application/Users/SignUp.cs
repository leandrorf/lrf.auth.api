using Lrf.Auth.Domain.Common;
using Lrf.Auth.Domain.Users;

namespace Lrf.Auth.Application.Users;

/// <summary>
/// Quem pode criar a propria conta (secao <c>Registration</c>). Com <see cref="AllowedEmails"/> vazio, o cadastro e
/// aberto, como sempre foi; com a lista, so os e-mails dela se cadastram (beta fechado por convite).
/// </summary>
public sealed class RegistrationPolicy
{
    public const string SectionName = "Registration";

    private readonly HashSet<string> _allowedEmails;

    public RegistrationPolicy(IEnumerable<string> allowedEmails)
    {
        _allowedEmails = new HashSet<string>(StringComparer.Ordinal);
        foreach (var entry in allowedEmails.Where(e => !string.IsNullOrWhiteSpace(e)))
        {
            var email = Email.Create(entry);
            if (email.IsFailure)
            {
                // Falha na subida: um convite digitado errado viraria um convidado que nao consegue entrar.
                throw new InvalidOperationException(
                    $"{SectionName}:AllowedEmails tem um e-mail invalido: '{entry.Trim()}' ({email.Error.Description})");
            }

            _allowedEmails.Add(email.Value.Value);
        }
    }

    public static RegistrationPolicy Open { get; } = new([]);

    public bool IsInviteOnly => _allowedEmails.Count > 0;

    public int InvitedCount => _allowedEmails.Count;

    public bool Allows(Email email) => !IsInviteOnly || _allowedEmails.Contains(email.Value);

    /// <summary>
    /// Le a lista como array (<c>Registration:AllowedEmails:0</c>, ...) ou como um texto so, separado por virgula,
    /// ponto e virgula ou espaco (<c>Registration__AllowedEmails=a@x.com,b@y.com</c>, mais pratico no <c>.env</c>).
    /// </summary>
    public static RegistrationPolicy FromEntries(string? single, IEnumerable<string?> items)
    {
        var entries = new List<string>();
        if (!string.IsNullOrWhiteSpace(single))
        {
            entries.AddRange(single.Split([',', ';', ' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries));
        }

        entries.AddRange(items.Where(i => !string.IsNullOrWhiteSpace(i))!);
        return new RegistrationPolicy(entries);
    }
}

/// <summary>
/// BETA-2: cadastro feito pela propria pessoa (tela e JSON). Aplica a <see cref="RegistrationPolicy"/> antes do
/// <see cref="RegisterUserHandler"/>. O bootstrap declarativo chama o <see cref="RegisterUserHandler"/> direto e nao passa
/// pela lista.
/// </summary>
public sealed class SignUpHandler(RegisterUserHandler register, RegistrationPolicy policy)
{
    public const string NotInvitedCode = "registration.not_invited";

    public async Task<Result<RegisteredUser>> HandleAsync(RegisterUserCommand command, CancellationToken cancellationToken)
    {
        if (policy.IsInviteOnly)
        {
            var email = Email.Create(command.Email);
            if (email.IsFailure)
            {
                return Result.Failure<RegisteredUser>(email.Error);
            }

            // Antes de olhar se a conta existe: fora da lista, a resposta e sempre a mesma, exista a conta ou nao.
            // A mensagem nao diz quem esta na lista.
            if (!policy.Allows(email.Value))
            {
                return Result.Failure<RegisteredUser>(Error.Forbidden(
                    NotInvitedCode, "O cadastro esta aberto so para convidados. Peca o convite a quem te indicou o app."));
            }
        }

        return await register.HandleAsync(command, cancellationToken);
    }
}
