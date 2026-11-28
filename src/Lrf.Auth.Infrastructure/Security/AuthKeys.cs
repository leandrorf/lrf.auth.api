using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;

namespace Lrf.Auth.Infrastructure.Security;

/// <summary>Configuracao das chaves do provedor (secao <c>Keys</c>). Os valores vem de variavel de ambiente.</summary>
public sealed class AuthKeyOptions
{
    public const string SectionName = "Keys";

    /// <summary>Chave RSA privada em PEM que assina os tokens (publicada no JWKS).</summary>
    public string? SigningKeyPem { get; set; }

    /// <summary><c>kid</c> da chave de assinatura. Vazio: derivado da chave publica.</summary>
    public string? SigningKeyId { get; set; }

    /// <summary>Chave simetrica de 256 bits em base64 que cifra codigos de autorizacao e refresh tokens.</summary>
    public string? EncryptionKey { get; set; }
}

/// <summary>Chaves carregadas. <c>null</c> numa chave significa usar chave efemera (so em desenvolvimento).</summary>
public sealed record AuthKeys(RsaSecurityKey? SigningKey, SymmetricSecurityKey? EncryptionKey)
{
    private const int EncryptionKeyBytes = 32;
    private const int DerivedKeyIdLength = 16;

    /// <summary>
    /// ADR-0015, decisao 6: fora de desenvolvimento o provedor nao sobe sem as duas chaves configuradas,
    /// porque uma chave gerada a cada subida invalida todos os tokens emitidos antes.
    /// </summary>
    public static AuthKeys Load(AuthKeyOptions options, bool allowEphemeral)
    {
        var signing = LoadSigningKey(options);
        var encryption = LoadEncryptionKey(options);

        if (!allowEphemeral)
        {
            var missing = new List<string>();
            if (signing is null)
            {
                missing.Add($"{AuthKeyOptions.SectionName}:{nameof(AuthKeyOptions.SigningKeyPem)}");
            }

            if (encryption is null)
            {
                missing.Add($"{AuthKeyOptions.SectionName}:{nameof(AuthKeyOptions.EncryptionKey)}");
            }

            if (missing.Count > 0)
            {
                throw new InvalidOperationException(
                    $"Chaves do provedor nao configuradas: {string.Join(", ", missing)}. " +
                    "Fora de desenvolvimento elas sao obrigatorias (veja o README).");
            }
        }

        return new AuthKeys(signing, encryption);
    }

    private static RsaSecurityKey? LoadSigningKey(AuthKeyOptions options)
    {
        if (string.IsNullOrWhiteSpace(options.SigningKeyPem))
        {
            return null;
        }

        var rsa = RSA.Create();
        try
        {
            rsa.ImportFromPem(options.SigningKeyPem);
        }
        catch (ArgumentException ex)
        {
            rsa.Dispose();
            throw new InvalidOperationException(
                $"{AuthKeyOptions.SectionName}:{nameof(AuthKeyOptions.SigningKeyPem)} nao e uma chave RSA em PEM.", ex);
        }

        if (rsa.KeySize < 2048)
        {
            rsa.Dispose();
            throw new InvalidOperationException("A chave de assinatura precisa ter pelo menos 2048 bits.");
        }

        var keyId = string.IsNullOrWhiteSpace(options.SigningKeyId)
            ? DeriveKeyId(rsa)
            : options.SigningKeyId;

        return new RsaSecurityKey(rsa) { KeyId = keyId };
    }

    private static SymmetricSecurityKey? LoadEncryptionKey(AuthKeyOptions options)
    {
        if (string.IsNullOrWhiteSpace(options.EncryptionKey))
        {
            return null;
        }

        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(options.EncryptionKey);
        }
        catch (FormatException ex)
        {
            throw new InvalidOperationException(
                $"{AuthKeyOptions.SectionName}:{nameof(AuthKeyOptions.EncryptionKey)} nao esta em base64.", ex);
        }

        if (bytes.Length != EncryptionKeyBytes)
        {
            throw new InvalidOperationException(
                $"{AuthKeyOptions.SectionName}:{nameof(AuthKeyOptions.EncryptionKey)} precisa ter 256 bits (32 bytes).");
        }

        return new SymmetricSecurityKey(bytes);
    }

    // Estavel para a mesma chave: o kid muda so quando a chave muda (base para a rotacao da IDP-13).
    private static string DeriveKeyId(RSA rsa)
    {
        var hash = SHA256.HashData(rsa.ExportSubjectPublicKeyInfo());
        return Base64UrlEncoder.Encode(hash)[..DerivedKeyIdLength];
    }
}
