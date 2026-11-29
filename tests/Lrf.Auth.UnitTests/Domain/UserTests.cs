using Lrf.Auth.Domain.Users;

namespace Lrf.Auth.UnitTests.Domain;

public sealed class UserTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 28, 12, 0, 0, TimeSpan.Zero);

    private static User NewUser(string? displayName = null) =>
        User.Register(Email.Create("ana@example.test").Value, PasswordHash.FromTrusted("h"), displayName, Now).Value;

    [Fact]
    public void Register_GivesAStableSub_AndUsesTheEmailWhenThereIsNoName()
    {
        var user = NewUser();

        Assert.NotEqual(Guid.Empty, user.Id);
        Assert.Equal("ana@example.test", user.DisplayName);
        Assert.Equal(0, user.FailedLoginCount);
        Assert.False(user.IsLockedOut(Now));
    }

    [Fact]
    public void Register_RejectsANameLongerThan200Characters()
    {
        var result = User.Register(Email.Create("a@b.co").Value, PasswordHash.FromTrusted("h"), new string('x', 201), Now);

        Assert.True(result.IsFailure);
        Assert.Equal("user.display_name_too_long", result.Error.Code);
    }

    [Fact]
    public void FourFailures_DoNotLock_TheFifthLocksFor15Minutes()
    {
        var user = NewUser();

        for (var i = 0; i < 4; i++)
        {
            Assert.False(user.RecordFailedLogin(Now));
        }

        Assert.False(user.IsLockedOut(Now));
        Assert.True(user.RecordFailedLogin(Now));
        Assert.True(user.IsLockedOut(Now));
        Assert.True(user.IsLockedOut(Now.AddMinutes(14).AddSeconds(59)));
        Assert.False(user.IsLockedOut(Now.AddMinutes(15)));
        Assert.Equal(0, user.FailedLoginCount);
    }

    [Fact]
    public void ASuccessfulLogin_ResetsTheCount()
    {
        var user = NewUser();
        user.RecordFailedLogin(Now);
        user.RecordFailedLogin(Now);

        user.RecordSuccessfulLogin(Now);

        Assert.Equal(0, user.FailedLoginCount);
        for (var i = 0; i < 4; i++)
        {
            Assert.False(user.RecordFailedLogin(Now));
        }
    }

    [Fact]
    public void ResetPassword_ChangesTheSecurityStamp_SoOlderSessionsStopMatching()
    {
        var user = NewUser();
        var before = user.SecurityStamp;
        Assert.Equal(User.SecurityStampLength, before.Length);
        Assert.True(user.MatchesSecurityStamp(before));

        user.ResetPassword(PasswordHash.FromTrusted("h2"), Now);

        Assert.NotEqual(before, user.SecurityStamp);
        Assert.False(user.MatchesSecurityStamp(before));
        Assert.True(user.MatchesSecurityStamp(user.SecurityStamp));
    }

    [Fact]
    public void AMissingStamp_OnlyMatchesAnAccountWithoutOne()
    {
        // Sessao/token emitido antes do carimbo existir nao vale para uma conta que ja tem carimbo.
        Assert.False(NewUser().MatchesSecurityStamp(null));
    }

    [Fact]
    public void UpgradingTheHash_KeepsTheStamp()
    {
        var user = NewUser();
        var stamp = user.SecurityStamp;

        user.UpgradePasswordHash(PasswordHash.FromTrusted("h2"), Now);

        Assert.Equal(stamp, user.SecurityStamp);
    }
}
