using Lrf.Auth.Domain.Users;
using Lrf.Auth.Infrastructure.Security;
using Lrf.Auth.UnitTests.TestDoubles;
using Microsoft.AspNetCore.DataProtection;

namespace Lrf.Auth.UnitTests.Security;

public sealed class PasswordResetTokensTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 28, 12, 0, 0, TimeSpan.Zero);

    private readonly FakeTimeProvider _time = new(Now);
    private readonly InMemoryUserRepository _users = new();
    private readonly User _user;
    private readonly DataProtectionPasswordResetTokens _tokens;

    public PasswordResetTokensTests()
    {
        _user = User.Register(Email.Create("ana@example.test").Value, PasswordHash.FromTrusted("hash-1"), null, Now).Value;
        _users.Users.Add(_user);
        _tokens = new DataProtectionPasswordResetTokens(new EphemeralDataProtectionProvider(), _users, _time);
    }

    [Fact]
    public async Task AFreshToken_IsValid()
    {
        var token = _tokens.Issue(_user, Now.AddMinutes(30));

        Assert.Same(_user, await _tokens.ValidateAsync(token, default));
    }

    [Fact]
    public async Task AfterThirtyMinutes_TheTokenExpires()
    {
        var token = _tokens.Issue(_user, Now.AddMinutes(30));

        _time.Advance(TimeSpan.FromMinutes(29));
        Assert.NotNull(await _tokens.ValidateAsync(token, default));
        _time.Advance(TimeSpan.FromMinutes(1));
        Assert.Null(await _tokens.ValidateAsync(token, default));
    }

    [Fact]
    public async Task WhenThePasswordChanges_TheTokenDies()
    {
        var token = _tokens.Issue(_user, Now.AddMinutes(30));

        _user.ResetPassword(PasswordHash.FromTrusted("hash-2"), Now);

        Assert.Null(await _tokens.ValidateAsync(token, default));
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-a-token")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    public async Task GarbageIsRejected(string token) => Assert.Null(await _tokens.ValidateAsync(token, default));

    [Fact]
    public async Task ATokenOfADeletedUser_IsRejected()
    {
        var token = _tokens.Issue(_user, Now.AddMinutes(30));
        _users.Users.Clear();

        Assert.Null(await _tokens.ValidateAsync(token, default));
    }

    [Fact]
    public void ResetPassword_EndsTheLockout()
    {
        for (var i = 0; i < 5; i++)
        {
            _user.RecordFailedLogin(Now);
        }

        _user.ResetPassword(PasswordHash.FromTrusted("hash-2"), Now);

        Assert.False(_user.IsLockedOut(Now));
        Assert.Equal(0, _user.FailedLoginCount);
    }
}
