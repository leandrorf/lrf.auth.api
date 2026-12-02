using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.IdentityModel.Tokens;

namespace Lrf.Auth.IntegrationTests;

/// <summary>
/// Um autenticador WebAuthn em software para os testes (PKY): chave ES256, atestacao <c>none</c>, credencial detectavel.
/// Monta as mesmas respostas que o navegador manda (base64url), com a origem e o RP ID do provedor dos testes.
/// </summary>
internal sealed class SoftPasskey : IDisposable
{
    public const string Origin = AuthApiFactory.Issuer;
    public const string RpId = "localhost";

    private const byte UserPresent = 0x01;
    private const byte UserVerifiedFlag = 0x04;
    private const byte BackupEligibleFlag = 0x08;
    private const byte AttestedData = 0x40;

    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public byte[] CredentialId { get; } = RandomNumberGenerator.GetBytes(16);

    public byte[]? UserHandle { get; private set; }

    /// <summary>O contador de assinaturas; os testes voltam ele para simular um clone.</summary>
    public uint Counter { get; set; }

    public bool Synced { get; init; }

    public void Dispose() => _key.Dispose();

    /// <summary>A resposta de <c>navigator.credentials.create</c> para estas opcoes.</summary>
    public JsonObject Create(JsonElement options, string? origin = null)
    {
        UserHandle = Base64UrlEncoder.DecodeBytes(options.GetProperty("user").GetProperty("id").GetString()!);
        var clientData = ClientData("webauthn.create", options.GetProperty("challenge").GetString()!, origin);
        var parameters = _key.ExportParameters(includePrivateParameters: false);
        var coseKey = Cbor.Map(
            (Cbor.Int(1), Cbor.Int(2)), (Cbor.Int(3), Cbor.Int(-7)), (Cbor.Int(-1), Cbor.Int(1)),
            (Cbor.Int(-2), Cbor.Bytes(parameters.Q.X!)), (Cbor.Int(-3), Cbor.Bytes(parameters.Q.Y!)));
        var credentialLength = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(credentialLength, (ushort)CredentialId.Length);
        var authData = AuthData((byte)(UserPresent | UserVerifiedFlag | AttestedData | (Synced ? BackupEligibleFlag : 0)),
            [.. new byte[16], .. credentialLength, .. CredentialId, .. coseKey]);
        var attestation = Cbor.Map(
            (Cbor.Text("fmt"), Cbor.Text("none")), (Cbor.Text("attStmt"), Cbor.Map()), (Cbor.Text("authData"), Cbor.Bytes(authData)));

        return Credential(new JsonObject
        {
            ["attestationObject"] = B64(attestation),
            ["clientDataJSON"] = B64(clientData),
        });
    }

    /// <summary>A resposta de <c>navigator.credentials.get</c> para estas opcoes.</summary>
    public JsonObject Get(JsonElement options, bool userVerified = true, byte[]? userHandle = null)
    {
        Counter++;
        var clientData = ClientData("webauthn.get", options.GetProperty("challenge").GetString()!, origin: null);
        var authData = AuthData((byte)(UserPresent | (userVerified ? UserVerifiedFlag : 0) | (Synced ? BackupEligibleFlag : 0)), []);
        var signature = _key.SignData([.. authData, .. SHA256.HashData(clientData)], HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        return Credential(new JsonObject
        {
            ["authenticatorData"] = B64(authData),
            ["clientDataJSON"] = B64(clientData),
            ["signature"] = B64(signature),
            ["userHandle"] = B64(userHandle ?? UserHandle!),
        });
    }

    private JsonObject Credential(JsonObject response) => new()
    {
        ["id"] = B64(CredentialId),
        ["rawId"] = B64(CredentialId),
        ["type"] = "public-key",
        ["response"] = response,
        ["clientExtensionResults"] = new JsonObject(),
    };

    private byte[] AuthData(byte flags, byte[] attested)
    {
        var counter = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(counter, Counter);
        return [.. SHA256.HashData(Encoding.UTF8.GetBytes(RpId)), flags, .. counter, .. attested];
    }

    private static byte[] ClientData(string type, string challenge, string? origin) =>
        JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object>
        {
            ["type"] = type,
            ["challenge"] = challenge,
            ["origin"] = origin ?? Origin,
            ["crossOrigin"] = false,
        });

    private static string B64(byte[] bytes) => Base64UrlEncoder.Encode(bytes);

    /// <summary>O pedaco de CBOR que o WebAuthn usa (inteiros, bytes, texto e mapas, na ordem canonica dada).</summary>
    private static class Cbor
    {
        public static byte[] Int(long value) => value >= 0 ? Head(0, (ulong)value) : Head(1, (ulong)(-1 - value));

        public static byte[] Bytes(byte[] value) => [.. Head(2, (ulong)value.Length), .. value];

        public static byte[] Text(string value) => [.. Head(3, (ulong)Encoding.UTF8.GetByteCount(value)), .. Encoding.UTF8.GetBytes(value)];

        public static byte[] Map(params (byte[] Key, byte[] Value)[] entries) =>
            [.. Head(5, (ulong)entries.Length), .. entries.SelectMany(e => e.Key.Concat(e.Value))];

        private static byte[] Head(int major, ulong value) => value switch
        {
            < 24 => [(byte)((major << 5) | (int)value)],
            < 256 => [(byte)((major << 5) | 24), (byte)value],
            _ => [(byte)((major << 5) | 25), (byte)(value >> 8), (byte)value],
        };
    }
}
