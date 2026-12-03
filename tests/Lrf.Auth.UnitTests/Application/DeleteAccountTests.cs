using Lrf.Auth.Application.Users;

namespace Lrf.Auth.UnitTests.Application;

/// <summary>BETA-6: a janela de login recente que a exclusao da conta exige (10 minutos).</summary>
public sealed class DeleteAccountTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);

    [Theory]
    [InlineData(0, true)]
    [InlineData(9, true)]
    [InlineData(10, true)]
    [InlineData(11, false)]
    [InlineData(600, false)]
    public void RecentLogin_IsAtMostTenMinutesOld(int minutesAgo, bool recent) =>
        Assert.Equal(recent, DeleteAccountHandler.IsRecentLogin(Now.AddMinutes(-minutesAgo), Now));

    [Fact]
    public void RecentLogin_WithoutTheLoginTime_IsNotRecent() =>
        Assert.False(DeleteAccountHandler.IsRecentLogin(null, Now));

    [Fact]
    public void RecentLogin_InTheFuture_IsNotRecent()
    {
        // Um minuto de folga para relogios; alem disso, a hora e suspeita.
        Assert.True(DeleteAccountHandler.IsRecentLogin(Now.AddSeconds(30), Now));
        Assert.False(DeleteAccountHandler.IsRecentLogin(Now.AddMinutes(5), Now));
    }
}
