using Lrf.Auth.Domain.Common;

namespace Lrf.Auth.Domain.Users;

/// <summary>
/// PKY-2 (ADR-0026 do expense.tracking): uma passkey (credencial WebAuthn detectavel) de uma conta. Guarda so a chave
/// publica: a privada nunca sai do aparelho (ou do gerenciador de senhas, quando sincronizada).
/// </summary>
public sealed class Passkey
{
    public const int NameMaxLength = 60;

    /// <summary>WebAuthn: o id da credencial tem no maximo 1023 bytes.</summary>
    public const int CredentialIdMaxLength = 1023;

    public const int PublicKeyMaxLength = 2048;

    /// <summary>Limite por conta: basta para os aparelhos de uma pessoa e evita encher a tabela.</summary>
    public const int MaxPerUser = 10;

    private Passkey()
    {
        CredentialId = [];
        PublicKey = [];
        Name = string.Empty;
    }

    public Guid Id { get; private set; }

    public Guid UserId { get; private set; }

    public byte[] CredentialId { get; private set; }

    /// <summary>A chave publica em COSE, como o autenticador mandou.</summary>
    public byte[] PublicKey { get; private set; }

    /// <summary>O contador de assinaturas; uma assinatura com contador que nao avanca indica clone (e e recusada).</summary>
    public uint SignCount { get; private set; }

    public string Name { get; private set; }

    /// <summary>Pode ser sincronizada entre aparelhos (gerenciador de senhas): <c>swk</c> no <c>amr</c>; senao <c>hwk</c>.</summary>
    public bool BackupEligible { get; private set; }

    public bool BackedUp { get; private set; }

    public DateTimeOffset CreatedAtUtc { get; private set; }

    public DateTimeOffset? LastUsedAtUtc { get; private set; }

    public static Result<Passkey> Create(
        Guid userId, byte[] credentialId, byte[] publicKey, uint signCount, string? name, bool backupEligible, bool backedUp,
        DateTimeOffset nowUtc)
    {
        if (credentialId.Length is 0 or > CredentialIdMaxLength || publicKey.Length is 0 or > PublicKeyMaxLength)
        {
            return Result.Failure<Passkey>(Error.Validation("passkey.credential_invalid", "Credencial invalida."));
        }

        var trimmed = string.IsNullOrWhiteSpace(name) ? $"Passkey de {nowUtc:dd/MM/yyyy}" : name.Trim();
        if (trimmed.Length > NameMaxLength)
        {
            return Result.Failure<Passkey>(Error.Validation(
                "passkey.name_too_long", $"O nome da passkey tem no maximo {NameMaxLength} caracteres."));
        }

        return new Passkey
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            CredentialId = credentialId,
            PublicKey = publicKey,
            SignCount = signCount,
            Name = trimmed,
            BackupEligible = backupEligible,
            BackedUp = backedUp,
            CreatedAtUtc = nowUtc,
        };
    }

    public void RecordUse(uint signCount, bool backedUp, DateTimeOffset nowUtc)
    {
        SignCount = signCount;
        BackedUp = backedUp;
        LastUsedAtUtc = nowUtc;
    }
}
