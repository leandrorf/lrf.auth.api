using System.Security.Cryptography;
using System.Text.Json;
using Lrf.Auth.Application.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.IdentityModel.Tokens;

namespace Lrf.Auth.Infrastructure.Security;

/// <summary>
/// MFA-2 (ADR-0022 do expense.tracking, decisao 6): o segredo TOTP vai para o banco cifrado pelo Data Protection (as
/// mesmas chaves da sessao, no banco). Quem le so o banco nao gera codigos.
/// </summary>
internal sealed class DataProtectionSecretProtector(IDataProtectionProvider dataProtection) : ISecretProtector
{
    private readonly IDataProtector _protector = dataProtection.CreateProtector("Lrf.Auth.MfaSecret.v1");

    public string Protect(string plainText) => _protector.Protect(plainText);

    public string? Unprotect(string protectedText)
    {
        try
        {
            return _protector.Unprotect(protectedText);
        }
        catch (CryptographicException)
        {
            return null;
        }
    }
}

/// <summary>
/// MFA-4: o token entre a senha e o codigo, cifrado e assinado pelo Data Protection: diz de quem e, ate quando vale e o
/// carimbo da conta (trocou a senha ou o MFA no meio, o token cai). Nao precisa de tabela.
/// </summary>
internal sealed class DataProtectionMfaChallenges(IDataProtectionProvider dataProtection) : IMfaChallenges
{
    private readonly IDataProtector _protector = dataProtection.CreateProtector("Lrf.Auth.MfaChallenge.v1");

    public string Issue(MfaChallenge challenge) =>
        Base64UrlEncoder.Encode(_protector.Protect(JsonSerializer.SerializeToUtf8Bytes(
            new Payload(challenge.UserId, challenge.SecurityStamp, challenge.ExpiresAtUtc.ToUnixTimeSeconds()))));

    public MfaChallenge? Read(string? token)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            return null;
        }

        try
        {
            var payload = JsonSerializer.Deserialize<Payload>(_protector.Unprotect(Base64UrlEncoder.DecodeBytes(token)));
            return payload is null
                ? null
                : new MfaChallenge(payload.UserId, payload.SecurityStamp, DateTimeOffset.FromUnixTimeSeconds(payload.ExpiresAt));
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException or JsonException or ArgumentException)
        {
            return null;
        }
    }

    private sealed record Payload(Guid UserId, string SecurityStamp, long ExpiresAt);
}
