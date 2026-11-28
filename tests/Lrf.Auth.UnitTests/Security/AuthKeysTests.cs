using System.Security.Cryptography;
using Lrf.Auth.Infrastructure.Security;

namespace Lrf.Auth.UnitTests.Security;

public sealed class AuthKeysTests
{
    private static readonly string ValidEncryptionKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    private static string NewPem(int bits = 2048)
    {
        using var rsa = RSA.Create(bits);
        return rsa.ExportRSAPrivateKeyPem();
    }

    [Fact]
    public void WithoutKeys_InDevelopment_UsesEphemeralKeys()
    {
        var keys = AuthKeys.Load(new AuthKeyOptions(), allowEphemeral: true);

        Assert.Null(keys.SigningKey);
        Assert.Null(keys.EncryptionKey);
    }

    [Fact]
    public void WithoutKeys_OutsideDevelopment_RefusesToStart_AndNamesBothSettings()
    {
        var ex = Assert.Throws<InvalidOperationException>(
            () => AuthKeys.Load(new AuthKeyOptions(), allowEphemeral: false));

        Assert.Contains("Keys:SigningKeyPem", ex.Message);
        Assert.Contains("Keys:EncryptionKey", ex.Message);
    }

    [Fact]
    public void WithOnlySigningKey_OutsideDevelopment_RefusesToStart()
    {
        var options = new AuthKeyOptions { SigningKeyPem = NewPem() };

        var ex = Assert.Throws<InvalidOperationException>(() => AuthKeys.Load(options, allowEphemeral: false));

        Assert.DoesNotContain("Keys:SigningKeyPem", ex.Message);
        Assert.Contains("Keys:EncryptionKey", ex.Message);
    }

    [Fact]
    public void WithBothKeys_LoadsThem()
    {
        var options = new AuthKeyOptions { SigningKeyPem = NewPem(), EncryptionKey = ValidEncryptionKey };

        var keys = AuthKeys.Load(options, allowEphemeral: false);

        Assert.NotNull(keys.SigningKey);
        Assert.NotNull(keys.EncryptionKey);
        Assert.Equal(256, keys.EncryptionKey.KeySize);
    }

    [Fact]
    public void WithoutKeyId_DerivesTheSameKidForTheSameKey()
    {
        var pem = NewPem();

        var first = AuthKeys.Load(new AuthKeyOptions { SigningKeyPem = pem }, allowEphemeral: true);
        var second = AuthKeys.Load(new AuthKeyOptions { SigningKeyPem = pem }, allowEphemeral: true);
        var other = AuthKeys.Load(new AuthKeyOptions { SigningKeyPem = NewPem() }, allowEphemeral: true);

        Assert.False(string.IsNullOrEmpty(first.SigningKey!.KeyId));
        Assert.Equal(first.SigningKey.KeyId, second.SigningKey!.KeyId);
        Assert.NotEqual(first.SigningKey.KeyId, other.SigningKey!.KeyId);
    }

    [Fact]
    public void WithKeyId_UsesIt()
    {
        var options = new AuthKeyOptions { SigningKeyPem = NewPem(), SigningKeyId = "2026-11" };

        var keys = AuthKeys.Load(options, allowEphemeral: true);

        Assert.Equal("2026-11", keys.SigningKey!.KeyId);
    }

    [Fact]
    public void Rotation_LoadsThePreviousKeys()
    {
        var options = new AuthKeyOptions
        {
            SigningKeyPem = NewPem(),
            EncryptionKey = ValidEncryptionKey,
            PreviousSigningKeyPem = NewPem(),
            PreviousSigningKeyId = "old",
            PreviousEncryptionKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
        };

        var keys = AuthKeys.Load(options, allowEphemeral: false);

        Assert.Equal("old", keys.PreviousSigningKey!.KeyId);
        Assert.NotNull(keys.PreviousEncryptionKey);
    }

    [Fact]
    public void Rotation_RejectsAPreviousKeyWithTheSameKid()
    {
        var pem = NewPem();
        var options = new AuthKeyOptions { SigningKeyPem = pem, EncryptionKey = ValidEncryptionKey, PreviousSigningKeyPem = pem };

        var ex = Assert.Throws<InvalidOperationException>(() => AuthKeys.Load(options, allowEphemeral: false));

        Assert.Contains("mesmo kid", ex.Message);
    }

    [Fact]
    public void Rotation_RejectsAPreviousKeyWithoutACurrentOne()
    {
        var options = new AuthKeyOptions { PreviousSigningKeyPem = NewPem() };

        var ex = Assert.Throws<InvalidOperationException>(() => AuthKeys.Load(options, allowEphemeral: true));

        Assert.Contains("Keys:PreviousSigningKeyPem", ex.Message);
    }

    [Fact]
    public void SigningKeyShorterThan2048Bits_IsRejected()
    {
        var options = new AuthKeyOptions { SigningKeyPem = NewPem(1024) };

        Assert.Throws<InvalidOperationException>(() => AuthKeys.Load(options, allowEphemeral: true));
    }

    [Fact]
    public void SigningKeyThatIsNotPem_IsRejected()
    {
        var options = new AuthKeyOptions { SigningKeyPem = "not a key" };

        Assert.Throws<InvalidOperationException>(() => AuthKeys.Load(options, allowEphemeral: true));
    }

    [Theory]
    [InlineData("not base64!")]
    [InlineData("AAAA")] // 3 bytes
    public void EncryptionKeyThatIsNot256BitBase64_IsRejected(string value)
    {
        var options = new AuthKeyOptions { EncryptionKey = value };

        Assert.Throws<InvalidOperationException>(() => AuthKeys.Load(options, allowEphemeral: true));
    }
}
