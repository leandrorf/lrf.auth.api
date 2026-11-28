using Lrf.Auth.Application.Authentication;
using Lrf.Auth.Application.Users;
using Lrf.Auth.UnitTests.TestDoubles;

namespace Lrf.Auth.UnitTests.Application;

public sealed class UserUseCaseTests
{
    private const string Password = "Correct-horse-1";

    private readonly InMemoryUserRepository _users = new();
    private readonly CountingUnitOfWork _unitOfWork = new();
    private readonly FakePasswordHasher _hasher = new();
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero));

    private RegisterUserHandler Register => new(_users, _hasher, _unitOfWork, _time);

    private AuthenticateUserHandler Authenticate => new(_users, _hasher, _unitOfWork, _time);

    private async Task<RegisteredUser> RegisterAnaAsync() =>
        (await Register.HandleAsync(new RegisterUserCommand(" Ana@Example.test ", Password, "Ana"), default)).Value;

    private Task<Lrf.Auth.Domain.Common.Result<AuthenticatedUser>> LoginAsync(string password, string email = "ana@example.test") =>
        Authenticate.HandleAsync(new AuthenticateUserCommand(email, password), default);

    [Fact]
    public async Task Register_NormalizesTheEmail_AndStoresOnlyTheHash()
    {
        var registered = await RegisterAnaAsync();

        Assert.Equal("ana@example.test", registered.Email);
        var user = Assert.Single(_users.Users);
        Assert.Equal(registered.UserId, user.Id);
        Assert.Equal($"hash:{Password}", user.PasswordHash.Value);
        Assert.Equal(1, _unitOfWork.Saves);
    }

    [Theory]
    [InlineData("short", "password.too_short")]
    [InlineData(null, "password.too_short")]
    public async Task Register_RejectsWeakPasswords(string? password, string code)
    {
        var result = await Register.HandleAsync(new RegisterUserCommand("a@b.co", password, null), default);

        Assert.Equal(code, result.Error.Code);
        Assert.Empty(_users.Users);
    }

    [Fact]
    public async Task Register_RejectsPasswordsLongerThan128Characters()
    {
        var result = await Register.HandleAsync(new RegisterUserCommand("a@b.co", new string('x', 129), null), default);

        Assert.Equal("password.too_long", result.Error.Code);
    }

    [Fact]
    public async Task Register_RejectsAnEmailAlreadyInUse_IgnoringCase()
    {
        await RegisterAnaAsync();

        var result = await Register.HandleAsync(new RegisterUserCommand("ANA@example.test", Password, null), default);

        Assert.Equal("user.email_in_use", result.Error.Code);
        Assert.Single(_users.Users);
    }

    [Fact]
    public async Task Login_WithTheRightPassword_ReturnsTheUser()
    {
        var registered = await RegisterAnaAsync();

        var result = await LoginAsync(Password, "ANA@example.test");

        Assert.True(result.IsSuccess);
        Assert.Equal(registered.UserId, result.Value.UserId);
    }

    [Fact]
    public async Task Login_UnknownEmailAndWrongPassword_GetTheSameAnswer_AndBothSpendAVerification()
    {
        await RegisterAnaAsync();

        var unknown = await LoginAsync(Password, "nobody@example.test");
        var wrong = await LoginAsync("wrong-password");

        Assert.Equal(AuthenticateUserHandler.InvalidCredentials, unknown.Error);
        Assert.Equal(AuthenticateUserHandler.InvalidCredentials, wrong.Error);
        Assert.Equal(2, _hasher.Verifications);
    }

    [Fact]
    public async Task FiveWrongPasswords_LockTheAccount_EvenForTheRightPassword_For15Minutes()
    {
        await RegisterAnaAsync();

        for (var i = 0; i < 4; i++)
        {
            Assert.Equal(AuthenticateUserHandler.InvalidCredentials, (await LoginAsync("wrong-password")).Error);
        }

        var fifth = await LoginAsync("wrong-password");
        Assert.Equal(AuthenticateUserHandler.LockedOutCode, fifth.Error.Code);
        Assert.Contains("15 minutos", fifth.Error.Description);

        _time.Advance(TimeSpan.FromMinutes(10));
        var whileLocked = await LoginAsync(Password);
        Assert.Equal(AuthenticateUserHandler.LockedOutCode, whileLocked.Error.Code);
        Assert.Contains("5 minutos", whileLocked.Error.Description);

        _time.Advance(TimeSpan.FromMinutes(5));
        Assert.True((await LoginAsync(Password)).IsSuccess);
    }

    [Fact]
    public async Task AttemptsDuringTheLockout_DoNotExtendIt()
    {
        await RegisterAnaAsync();
        for (var i = 0; i < 5; i++)
        {
            await LoginAsync("wrong-password");
        }

        _time.Advance(TimeSpan.FromMinutes(14));
        for (var i = 0; i < 5; i++)
        {
            await LoginAsync("wrong-password");
        }

        _time.Advance(TimeSpan.FromMinutes(1));
        Assert.True((await LoginAsync(Password)).IsSuccess);
    }

    [Fact]
    public async Task Login_WhenTheHashIsOutdated_RehashesWithTheSamePassword()
    {
        await RegisterAnaAsync();
        _hasher.RehashNeeded = true;
        var savesBefore = _unitOfWork.Saves;

        var result = await LoginAsync(Password);

        Assert.True(result.IsSuccess);
        Assert.Equal(savesBefore + 1, _unitOfWork.Saves);
        Assert.Equal($"hash:{Password}", _users.Users[0].PasswordHash.Value);
    }
}
