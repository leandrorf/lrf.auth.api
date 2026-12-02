using Lrf.Auth.Application.Users;
using Lrf.Auth.Domain.Common;
using Lrf.Auth.UnitTests.TestDoubles;

namespace Lrf.Auth.UnitTests.Application;

/// <summary>BETA-2: cadastro so por convite.</summary>
public sealed class SignUpTests
{
    private const string Password = "Correct-horse-1";

    private readonly InMemoryUserRepository _users = new();
    private readonly CountingUnitOfWork _unitOfWork = new();
    private readonly FakePasswordHasher _hasher = new();
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 2, 12, 0, 0, TimeSpan.Zero));

    private SignUpHandler SignUp(RegistrationPolicy policy) =>
        new(new RegisterUserHandler(_users, _hasher, _unitOfWork, _time), policy);

    private static RegisterUserCommand Command(string email) => new(email, Password, "Ana");

    [Fact]
    public async Task WithoutAList_AnyoneSignsUp()
    {
        var result = await SignUp(RegistrationPolicy.Open).HandleAsync(Command("qualquer@example.test"), default);

        Assert.True(result.IsSuccess);
        Assert.Single(_users.Users);
    }

    [Fact]
    public async Task WithAList_AnInvitedEmailSignsUp_IgnoringCaseAndSpaces()
    {
        var policy = new RegistrationPolicy([" Ana@Example.test "]);

        var result = await SignUp(policy).HandleAsync(Command("ANA@example.TEST"), default);

        Assert.True(result.IsSuccess);
        Assert.Equal("ana@example.test", result.Value.Email);
    }

    [Fact]
    public async Task WithAList_AnEmailOutsideIt_IsRefused_WithoutCreatingTheAccount()
    {
        var policy = new RegistrationPolicy(["ana@example.test"]);

        var result = await SignUp(policy).HandleAsync(Command("bia@example.test"), default);

        Assert.True(result.IsFailure);
        Assert.Equal(SignUpHandler.NotInvitedCode, result.Error.Code);
        Assert.Equal(ErrorType.Forbidden, result.Error.Type);
        Assert.DoesNotContain("ana@example.test", result.Error.Description, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(_users.Users);
        Assert.Equal(0, _unitOfWork.Saves);
    }

    [Fact]
    public async Task WithAList_AnExistingAccountOutsideIt_GetsTheSameRefusal_NotEmailInUse()
    {
        await new RegisterUserHandler(_users, _hasher, _unitOfWork, _time).HandleAsync(Command("bia@example.test"), default);
        var policy = new RegistrationPolicy(["ana@example.test"]);

        var result = await SignUp(policy).HandleAsync(Command("bia@example.test"), default);

        Assert.Equal(SignUpHandler.NotInvitedCode, result.Error.Code);
    }

    [Fact]
    public async Task WithAList_AnInvalidEmail_StillGetsTheValidationError()
    {
        var policy = new RegistrationPolicy(["ana@example.test"]);

        var result = await SignUp(policy).HandleAsync(Command("nao-e-email"), default);

        Assert.Equal("email.invalid", result.Error.Code);
    }

    [Fact]
    public void AnInvalidEntryInTheList_FailsAtStartup()
    {
        var error = Assert.Throws<InvalidOperationException>(() => new RegistrationPolicy(["ana@example.test", "bia@"]));

        Assert.Contains("bia@", error.Message);
    }

    [Theory]
    [InlineData("ana@example.test,bia@example.test")]
    [InlineData("ana@example.test; bia@example.test")]
    [InlineData(" ana@example.test  bia@example.test ")]
    public void FromEntries_AcceptsASingleSeparatedText(string text)
    {
        var policy = RegistrationPolicy.FromEntries(text, []);

        Assert.Equal(2, policy.InvitedCount);
    }

    [Fact]
    public void FromEntries_AcceptsAnArray_AndBlankMeansOpen()
    {
        Assert.Equal(2, RegistrationPolicy.FromEntries(null, ["ana@example.test", "bia@example.test"]).InvitedCount);
        Assert.False(RegistrationPolicy.FromEntries("  ", [null, ""]).IsInviteOnly);
    }
}
