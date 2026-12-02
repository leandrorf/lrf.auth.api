using Lrf.Auth.Domain.Common;

namespace Lrf.Auth.Domain.Users;

/// <summary>
/// Conta de usuario do provedor, unica entre todos os apps (ADR-0015, decisao 2). O <see cref="Id"/> e o
/// <c>sub</c> dos tokens: estavel e igual para todo app. Papeis e perfil de cada app ficam no proprio app.
/// </summary>
public sealed class User
{
    public const int DisplayNameMaxLength = 200;

    // Construtor usado pelo EF Core na materializacao.
    private User(Guid id, Email email, PasswordHash passwordHash, string displayName, DateTimeOffset createdAtUtc)
    {
        Id = id;
        Email = email;
        PasswordHash = passwordHash;
        DisplayName = displayName;
        CreatedAtUtc = createdAtUtc;
        UpdatedAtUtc = createdAtUtc;
        SecurityStamp = NewSecurityStamp();
    }

    public const int SecurityStampLength = 32;

    public Guid Id { get; private set; }

    public Email Email { get; private set; }

    public PasswordHash PasswordHash { get; private set; }

    public string DisplayName { get; private set; }

    public DateTimeOffset CreatedAtUtc { get; private set; }

    public DateTimeOffset UpdatedAtUtc { get; private set; }

    /// <summary>Senhas erradas seguidas desde o ultimo login certo ou o ultimo bloqueio.</summary>
    public int FailedLoginCount { get; private set; }

    /// <summary>Ate quando a conta fica bloqueada. <c>null</c>: nao bloqueada.</summary>
    public DateTimeOffset? LockoutEndUtc { get; private set; }

    /// <summary>
    /// Carimbo de seguranca: vai na sessao e nos codigos/refresh tokens, e muda quando a senha e redefinida. Sessao ou
    /// token com carimbo antigo deixa de valer. Vazio: conta criada antes do carimbo e ainda sem troca de senha.
    /// </summary>
    public string SecurityStamp { get; private set; } = string.Empty;

    public static Result<User> Register(Email email, PasswordHash passwordHash, string? displayName, DateTimeOffset nowUtc)
    {
        var name = string.IsNullOrWhiteSpace(displayName) ? email.Value : displayName.Trim();
        if (name.Length > DisplayNameMaxLength)
        {
            return Result.Failure<User>(Error.Validation(
                "user.display_name_too_long", $"O nome deve ter no maximo {DisplayNameMaxLength} caracteres."));
        }

        return new User(Guid.NewGuid(), email, passwordHash, name, nowUtc);
    }

    public bool IsLockedOut(DateTimeOffset nowUtc) => LockoutEndUtc is { } end && end > nowUtc;

    /// <summary>
    /// Registra uma senha errada. Na <see cref="LockoutPolicy.MaxFailedAttempts"/>-esima seguida, a conta fica
    /// bloqueada por <see cref="LockoutPolicy.Duration"/> e a contagem recomeca. Tentativas durante o bloqueio
    /// nao chegam aqui (nem estendem o bloqueio), para que um atacante nao mantenha a conta travada para sempre.
    /// </summary>
    /// <returns><c>true</c> quando esta tentativa bloqueou a conta.</returns>
    public bool RecordFailedLogin(DateTimeOffset nowUtc)
    {
        FailedLoginCount++;
        UpdatedAtUtc = nowUtc;

        if (FailedLoginCount < LockoutPolicy.MaxFailedAttempts)
        {
            return false;
        }

        LockoutEndUtc = nowUtc + LockoutPolicy.Duration;
        FailedLoginCount = 0;
        return true;
    }

    public void RecordSuccessfulLogin(DateTimeOffset nowUtc)
    {
        if (FailedLoginCount == 0 && LockoutEndUtc is null)
        {
            return;
        }

        FailedLoginCount = 0;
        LockoutEndUtc = null;
        UpdatedAtUtc = nowUtc;
    }

    /// <summary>
    /// Senha nova (IDP-14, recuperacao por e-mail). Quem provou ser dono do e-mail sai do bloqueio por tentativas, e
    /// o carimbo novo derruba as sessoes e os refresh tokens abertos com a senha antiga.
    /// </summary>
    public void ResetPassword(PasswordHash newHash, DateTimeOffset nowUtc)
    {
        PasswordHash = newHash;
        FailedLoginCount = 0;
        LockoutEndUtc = null;
        SecurityStamp = NewSecurityStamp();
        UpdatedAtUtc = nowUtc;
    }

    /// <summary>
    /// A sessao ou o token ainda vale para esta conta. Sem carimbo (emitido antes dele existir), so vale enquanto a
    /// conta tambem nao tem carimbo, ou seja, enquanto a senha nao foi redefinida.
    /// </summary>
    public bool MatchesSecurityStamp(string? stamp) =>
        string.Equals(stamp ?? string.Empty, SecurityStamp, StringComparison.Ordinal);

    /// <summary>
    /// PKY-2: troca o carimbo (as outras sessoes e os refresh tokens caem), por exemplo ao remover uma passkey que pode
    /// estar com outra pessoa.
    /// </summary>
    public void RevokeSessions(DateTimeOffset nowUtc)
    {
        SecurityStamp = NewSecurityStamp();
        UpdatedAtUtc = nowUtc;
    }

    private static string NewSecurityStamp() => Guid.NewGuid().ToString("N");

    // ---------- MFA (ADR-0022 do expense.tracking): segundo fator por TOTP ----------

    /// <summary>Segredo TOTP ativo, cifrado (o dominio so guarda; quem cifra e decifra e a aplicacao).</summary>
    public string? MfaSecretProtected { get; private set; }

    /// <summary>Segredo gerado na ativacao, ainda nao confirmado por um codigo.</summary>
    public string? PendingMfaSecretProtected { get; private set; }

    public DateTimeOffset? MfaEnabledAtUtc { get; private set; }

    /// <summary>Ultimo passo TOTP aceito: o mesmo codigo nao entra duas vezes.</summary>
    public long? MfaLastUsedStep { get; private set; }

    /// <summary>Hashes dos codigos de recuperacao ainda nao usados, separados por quebra de linha.</summary>
    public string? RecoveryCodeHashes { get; private set; }

    public bool IsMfaEnabled => MfaSecretProtected is not null && MfaEnabledAtUtc is not null;

    public int RecoveryCodesLeft =>
        string.IsNullOrEmpty(RecoveryCodeHashes) ? 0 : RecoveryCodeHashes.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length;

    /// <summary>MFA-3: guarda o segredo novo ate a pessoa confirmar com um codigo (refazer a ativacao troca o segredo).</summary>
    public void StartMfaEnrollment(string protectedSecret, DateTimeOffset nowUtc)
    {
        PendingMfaSecretProtected = protectedSecret;
        UpdatedAtUtc = nowUtc;
    }

    /// <summary>
    /// MFA-3: o codigo do app conferiu: o segredo pendente vira o ativo, os codigos de recuperacao sao trocados e o carimbo
    /// muda (as outras sessoes caem).
    /// </summary>
    public void EnableMfa(long confirmedStep, IEnumerable<string> recoveryCodeHashes, DateTimeOffset nowUtc)
    {
        MfaSecretProtected = PendingMfaSecretProtected ?? throw new InvalidOperationException("Nao ha ativacao pendente.");
        PendingMfaSecretProtected = null;
        MfaEnabledAtUtc = nowUtc;
        MfaLastUsedStep = confirmedStep;
        RecoveryCodeHashes = string.Join('\n', recoveryCodeHashes);
        SecurityStamp = NewSecurityStamp();
        UpdatedAtUtc = nowUtc;
    }

    /// <summary>MFA-3/MFA-6: desliga o segundo fator (pela pessoa, ou pela administracao) e derruba as outras sessoes.</summary>
    public void DisableMfa(DateTimeOffset nowUtc)
    {
        MfaSecretProtected = null;
        PendingMfaSecretProtected = null;
        MfaEnabledAtUtc = null;
        MfaLastUsedStep = null;
        RecoveryCodeHashes = null;
        SecurityStamp = NewSecurityStamp();
        UpdatedAtUtc = nowUtc;
    }

    /// <summary>MFA-4: o codigo TOTP deste passo foi aceito; passos anteriores ou iguais nao valem mais.</summary>
    public void RecordMfaStep(long step, DateTimeOffset nowUtc)
    {
        MfaLastUsedStep = step;
        FailedLoginCount = 0;
        LockoutEndUtc = null;
        UpdatedAtUtc = nowUtc;
    }

    /// <summary>MFA-4: usa um codigo de recuperacao (uma vez so); devolve <c>false</c> se ele nao existe ou ja foi usado.</summary>
    public bool UseRecoveryCode(string codeHash, DateTimeOffset nowUtc)
    {
        var hashes = (RecoveryCodeHashes ?? string.Empty).Split('\n', StringSplitOptions.RemoveEmptyEntries).ToList();
        if (!hashes.Remove(codeHash))
        {
            return false;
        }

        RecoveryCodeHashes = string.Join('\n', hashes);
        FailedLoginCount = 0;
        LockoutEndUtc = null;
        UpdatedAtUtc = nowUtc;
        return true;
    }

    /// <summary>Troca o hash quando o algoritmo ou os parametros ficaram mais fortes (mesma senha).</summary>
    public void UpgradePasswordHash(PasswordHash newHash, DateTimeOffset nowUtc)
    {
        PasswordHash = newHash;
        UpdatedAtUtc = nowUtc;
    }
}

/// <summary>Bloqueio por tentativas (ADR-0015, decisao 6).</summary>
public static class LockoutPolicy
{
    public const int MaxFailedAttempts = 5;

    public static readonly TimeSpan Duration = TimeSpan.FromMinutes(15);
}
