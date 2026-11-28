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

    /// <summary>
    /// Rotacao (IDP-13): a chave de assinatura anterior. Nao assina mais nada, mas continua no JWKS para os tokens
    /// emitidos com ela valerem ate vencer. Pode sair quando o access token mais longo emitido com ela vencer.
    /// </summary>
    public string? PreviousSigningKeyPem { get; set; }

    public string? PreviousSigningKeyId { get; set; }

    /// <summary>
    /// Rotacao (IDP-13): a chave de cifra anterior. Nao cifra mais nada, mas ainda abre os codigos e refresh tokens
    /// emitidos com ela. Pode sair quando o refresh token mais longo emitido com ela vencer.
    /// </summary>
    public string? PreviousEncryptionKey { get; set; }
}

/// <summary>
/// Chaves carregadas. <c>null</c> numa chave atual significa usar chave efemera (so em desenvolvimento); as
/// anteriores sao opcionais.
/// </summary>
public sealed record AuthKeys(
    RsaSecurityKey? SigningKey,
    SymmetricSecurityKey? EncryptionKey,
    RsaSecurityKey? PreviousSigningKey = null,
    SymmetricSecurityKey? PreviousEncryptionKey = null)
{
    private const int EncryptionKeyBytes = 32;
    private const int DerivedKeyIdLength = 16;

    /// <summary>
    /// ADR-0015, decisao 6: fora de desenvolvimento o provedor nao sobe sem as duas chaves atuais configuradas,
    /// porque uma chave gerada a cada subida invalida todos os tokens emitidos antes.
    /// </summary>
    public static AuthKeys Load(AuthKeyOptions options, bool allowEphemeral)
    {
        var signing = LoadSigningKey(options.SigningKeyPem, options.SigningKeyId, nameof(AuthKeyOptions.SigningKeyPem));
        var encryption = LoadEncryptionKey(options.EncryptionKey, nameof(AuthKeyOptions.EncryptionKey));
        var previousSigning = LoadSigningKey(
            options.PreviousSigningKeyPem, options.PreviousSigningKeyId, nameof(AuthKeyOptions.PreviousSigningKeyPem));
        var previousEncryption = LoadEncryptionKey(options.PreviousEncryptionKey, nameof(AuthKeyOptions.PreviousEncryptionKey));

        if (!allowEphemeral)
        {
            var missing = new List<string>();
            if (signing is null)
            {
                missing.Add(Setting(nameof(AuthKeyOptions.SigningKeyPem)));
            }

            if (encryption is null)
            {
                missing.Add(Setting(nameof(AuthKeyOptions.EncryptionKey)));
            }

            if (missing.Count > 0)
            {
                throw new InvalidOperationException(
                    $"Chaves do provedor nao configuradas: {string.Join(", ", missing)}. " +
                    "Fora de desenvolvimento elas sao obrigatorias (veja o README).");
            }
        }

        if (previousSigning is not null && signing is null)
        {
            throw new InvalidOperationException(
                $"{Setting(nameof(AuthKeyOptions.PreviousSigningKeyPem))} so vale junto com {Setting(nameof(AuthKeyOptions.SigningKeyPem))}.");
        }

        if (previousEncryption is not null && encryption is null)
        {
            throw new InvalidOperationException(
                $"{Setting(nameof(AuthKeyOptions.PreviousEncryptionKey))} so vale junto com {Setting(nameof(AuthKeyOptions.EncryptionKey))}.");
        }

        // Dois kids iguais no JWKS deixariam o validador sem saber qual chave usar.
        if (previousSigning is not null && previousSigning.KeyId == signing!.KeyId)
        {
            throw new InvalidOperationException(
                "A chave de assinatura anterior tem o mesmo kid da atual: e a mesma chave, ou os kids informados se repetem.");
        }

        return new AuthKeys(signing, encryption, previousSigning, previousEncryption);
    }

    private static string Setting(string name) => $"{AuthKeyOptions.SectionName}:{name}";

    private static RsaSecurityKey? LoadSigningKey(string? pem, string? keyId, string settingName)
    {
        if (string.IsNullOrWhiteSpace(pem))
        {
            return null;
        }

        var rsa = RSA.Create();
        try
        {
            rsa.ImportFromPem(pem);
        }
        catch (ArgumentException ex)
        {
            rsa.Dispose();
            throw new InvalidOperationException($"{Setting(settingName)} nao e uma chave RSA em PEM.", ex);
        }

        if (rsa.KeySize < 2048)
        {
            rsa.Dispose();
            throw new InvalidOperationException($"{Setting(settingName)}: a chave de assinatura precisa ter pelo menos 2048 bits.");
        }

        return new RsaSecurityKey(rsa) { KeyId = string.IsNullOrWhiteSpace(keyId) ? DeriveKeyId(rsa) : keyId };
    }

    private static SymmetricSecurityKey? LoadEncryptionKey(string? value, string settingName)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(value);
        }
        catch (FormatException ex)
        {
            throw new InvalidOperationException($"{Setting(settingName)} nao esta em base64.", ex);
        }

        if (bytes.Length != EncryptionKeyBytes)
        {
            throw new InvalidOperationException($"{Setting(settingName)} precisa ter 256 bits (32 bytes).");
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
