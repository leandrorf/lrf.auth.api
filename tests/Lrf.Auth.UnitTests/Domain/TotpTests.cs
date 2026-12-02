using System.Text;
using Lrf.Auth.Domain.Users;

namespace Lrf.Auth.UnitTests.Domain;

/// <summary>MFA-2 (ADR-0022 do expense.tracking): TOTP pela RFC 6238 e os codigos de recuperacao.</summary>
public sealed class TotpTests
{
    // Apendice B da RFC 6238 (SHA-1): segredo "12345678901234567890"; os 6 ultimos digitos dos codigos de 8.
    private static readonly byte[] RfcSecret = Encoding.ASCII.GetBytes("12345678901234567890");

    [Theory]
    [InlineData(59L, "287082")]
    [InlineData(1111111109L, "081804")]
    [InlineData(1111111111L, "050471")]
    [InlineData(1234567890L, "005924")]
    [InlineData(2000000000L, "279037")]
    [InlineData(20000000000L, "353130")]
    public void Code_MatchesTheRfc6238Vectors(long unixSeconds, string expected) =>
        Assert.Equal(expected, Totp.Code(RfcSecret, Totp.StepAt(DateTimeOffset.FromUnixTimeSeconds(unixSeconds))));

    [Fact]
    public void Verify_AcceptsTheNeighbourSteps_NotFurther_AndNeverAStepAlreadyUsed()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);
        var step = Totp.StepAt(now);
        string At(long s) => Totp.Code(RfcSecret, s);

        Assert.Equal(step, Totp.Verify(RfcSecret, At(step), now, lastUsedStep: null));
        Assert.Equal(step - 1, Totp.Verify(RfcSecret, At(step - 1), now, null));
        Assert.Equal(step + 1, Totp.Verify(RfcSecret, " " + At(step + 1)[..3] + " " + At(step + 1)[3..], now, null));
        Assert.Null(Totp.Verify(RfcSecret, At(step - 2), now, null));
        Assert.Null(Totp.Verify(RfcSecret, At(step), now, lastUsedStep: step));
        Assert.Null(Totp.Verify(RfcSecret, At(step - 1), now, lastUsedStep: step - 1));
        Assert.Null(Totp.Verify(RfcSecret, "12345", now, null));
        Assert.Null(Totp.Verify(RfcSecret, "abcdef", now, null));
    }

    [Fact]
    public void Base32_RoundTrips_AndTheUriCarriesTheSecret()
    {
        var secret = Totp.NewSecret();
        var base32 = Totp.ToBase32(secret);

        Assert.Equal(32, base32.Length);
        Assert.Equal(secret, Totp.FromBase32(base32.ToLowerInvariant()));
        Assert.Equal("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", Totp.ToBase32(RfcSecret));
        Assert.Equal(
            "otpauth://totp/lrf.auth:ana%40example.test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=lrf.auth&algorithm=SHA1&digits=6&period=30",
            Totp.ProvisioningUri("lrf.auth", "ana@example.test", RfcSecret));
    }

    [Fact]
    public void RecoveryCodes_AreTenUniqueCodes_HashedWithoutDashSpacesOrCase()
    {
        var codes = RecoveryCodes.Generate();

        Assert.Equal(10, codes.Distinct().Count());
        Assert.All(codes, c => Assert.Matches("^[a-z2-9]{5}-[a-z2-9]{5}$", c));
        Assert.Equal(RecoveryCodes.Hash("abcde-fghjk"), RecoveryCodes.Hash(" ABCDE FGHJK "));
    }

    [Fact]
    public void User_UsesARecoveryCodeOnce_AndEnablingChangesTheSecurityStamp()
    {
        var now = DateTimeOffset.Parse("2026-12-02T12:00:00Z");
        var user = User.Register(Email.Create("ana@example.test").Value, PasswordHash.FromTrusted("hash"), "Ana", now).Value;
        var stamp = user.SecurityStamp;
        user.StartMfaEnrollment("protegido", now);

        user.EnableMfa(42, [RecoveryCodes.Hash("aaaaa-bbbbb"), RecoveryCodes.Hash("ccccc-ddddd")], now);

        Assert.True(user.IsMfaEnabled);
        Assert.NotEqual(stamp, user.SecurityStamp);
        Assert.True(user.UseRecoveryCode(RecoveryCodes.Hash("AAAAA-BBBBB"), now));
        Assert.False(user.UseRecoveryCode(RecoveryCodes.Hash("aaaaa-bbbbb"), now));
        Assert.Equal(1, user.RecoveryCodesLeft);

        user.DisableMfa(now);
        Assert.Equal((false, 0), (user.IsMfaEnabled, user.RecoveryCodesLeft));
    }
}
