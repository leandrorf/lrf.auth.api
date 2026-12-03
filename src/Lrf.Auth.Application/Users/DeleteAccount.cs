using Lrf.Auth.Application.Abstractions;

namespace Lrf.Auth.Application.Users;

/// <summary>
/// BETA-6 (ADR-0031 do budgetplus.api): apaga a conta e tudo o que o provedor guarda dela (usuario, passkeys, tokens e
/// autorizacoes do OpenIddict). Implementado por um adaptador de infraestrutura.
/// </summary>
public interface IUserErasure
{
    /// <summary>Apaga a conta. Falso quando ela ja nao existia (a exclusao e idempotente).</summary>
    Task<bool> EraseAsync(Guid userId, CancellationToken cancellationToken);
}

/// <summary>
/// Registro das exclusoes fora do banco (so o id e a data, sem e-mail), para uma restauracao de backup reaplicar as
/// exclusoes feitas depois dele. Sem destino configurado, nao registra nada.
/// </summary>
public interface IErasureLog
{
    Task RecordAsync(Guid userId, DateTimeOffset erasedAtUtc, CancellationToken cancellationToken);
}

/// <summary>Resultado da exclusao: se a conta existia e se o e-mail de confirmacao saiu.</summary>
public sealed record AccountDeletion(bool Existed, bool Notified);

/// <summary>
/// Exclusao da propria conta (pagina <c>/account/delete</c>) e o comando <c>erase</c>, que roda a mesma exclusao numa
/// restauracao de backup. Quem chama confere antes o login recente; aqui so se apaga.
/// </summary>
public sealed class DeleteAccountHandler(
    IUserRepository users,
    IUserErasure erasure,
    IErasureLog erasureLog,
    IEmailSender email,
    TimeProvider timeProvider)
{
    /// <summary>Quanto tempo depois do login a pessoa ainda pode excluir a conta sem entrar de novo.</summary>
    public static readonly TimeSpan RecentLoginWindow = TimeSpan.FromMinutes(10);

    /// <summary>O login (<c>auth_time</c>) foi ha no maximo <see cref="RecentLoginWindow"/>?</summary>
    public static bool IsRecentLogin(DateTimeOffset? authTime, DateTimeOffset now) =>
        authTime is { } at && at <= now + TimeSpan.FromMinutes(1) && now - at <= RecentLoginWindow;

    /// <summary>
    /// Apaga a conta. <paramref name="notify"/> e <paramref name="record"/> sao falsos no comando <c>erase</c>: a
    /// restauracao reaplica exclusoes ja registradas e avisadas.
    /// </summary>
    public async Task<AccountDeletion> HandleAsync(Guid userId, bool notify, bool record, CancellationToken cancellationToken)
    {
        var user = await users.GetByIdAsync(userId, cancellationToken);
        var to = user?.Email.Value;
        var name = user?.DisplayName;

        var existed = await erasure.EraseAsync(userId, cancellationToken);
        if (!existed)
        {
            return new AccountDeletion(Existed: false, Notified: false);
        }

        if (record)
        {
            await erasureLog.RecordAsync(userId, timeProvider.GetUtcNow(), cancellationToken);
        }

        if (!notify || to is null)
        {
            return new AccountDeletion(Existed: true, Notified: false);
        }

        try
        {
            await email.SendAsync(
                to,
                "Sua conta foi excluida",
                $"""
                Ola, {name}.

                Sua conta foi excluida, como voce pediu. O login, as passkeys e as sessoes abertas deixaram de existir, e
                nenhum app consegue mais entrar com ela.
                Se nao foi voce, procure quem administra o app.
                """,
                CancellationToken.None);
            return new AccountDeletion(Existed: true, Notified: true);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            // A conta ja foi apagada: uma falha no SMTP nao desfaz nem impede a exclusao. Quem chama registra.
            return new AccountDeletion(Existed: true, Notified: false);
        }
    }
}
