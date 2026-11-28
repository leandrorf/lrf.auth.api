using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Lrf.Auth.Application.Abstractions;
using Lrf.Auth.Application.Users;
using Lrf.Auth.Domain.Users;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.IdentityModel.Tokens;

namespace Lrf.Auth.Infrastructure.Security;

/// <summary>
/// Token do link de recuperacao de senha (IDP-14), cifrado pelo Data Protection (as mesmas chaves da sessao, no
/// banco). Nao precisa de tabela: o conteudo diz de quem e, ate quando vale e qual era a senha. Trocar a senha muda
/// a impressao do hash, e qualquer link anterior deixa de valer.
/// </summary>
internal sealed class DataProtectionPasswordResetTokens(
    IDataProtectionProvider dataProtection,
    IUserRepository users,
    TimeProvider timeProvider) : IPasswordResetTokens
{
    private readonly IDataProtector _protector = dataProtection.CreateProtector("Lrf.Auth.PasswordReset.v1");

    public string Issue(User user, DateTimeOffset expiresAtUtc)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(new Payload(user.Id, expiresAtUtc.ToUnixTimeSeconds(), Fingerprint(user)));
        return Base64UrlEncoder.Encode(_protector.Protect(payload));
    }

    public async Task<User?> ValidateAsync(string token, CancellationToken cancellationToken)
    {
        Payload? payload;
        try
        {
            payload = JsonSerializer.Deserialize<Payload>(_protector.Unprotect(Base64UrlEncoder.DecodeBytes(token)));
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException or JsonException or ArgumentException)
        {
            return null;
        }

        if (payload is null || DateTimeOffset.FromUnixTimeSeconds(payload.ExpiresAt) <= timeProvider.GetUtcNow())
        {
            return null;
        }

        var user = await users.GetByIdAsync(payload.UserId, cancellationToken);
        return user is not null && CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(Fingerprint(user)), Encoding.ASCII.GetBytes(payload.PasswordFingerprint))
            ? user
            : null;
    }

    // Impressao do hash atual, sem levar o hash em si para dentro do link.
    private static string Fingerprint(User user) =>
        Base64UrlEncoder.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(user.PasswordHash.Value)))[..22];

    private sealed record Payload(Guid UserId, long ExpiresAt, string PasswordFingerprint);
}
