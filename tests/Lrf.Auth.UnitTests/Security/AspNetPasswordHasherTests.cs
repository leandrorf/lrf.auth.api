using Lrf.Auth.Application.Abstractions;
using Lrf.Auth.Infrastructure.Security;

namespace Lrf.Auth.UnitTests.Security;

public sealed class AspNetPasswordHasherTests
{
    private readonly AspNetPasswordHasher _hasher = new();

    [Fact]
    public void Hash_IsSaltedPbkdf2_AndVerifies()
    {
        var first = _hasher.Hash("Correct-horse-1");
        var second = _hasher.Hash("Correct-horse-1");

        Assert.NotEqual(first, second);
        Assert.DoesNotContain("Correct-horse-1", first);
        // Formato v3 do ASP.NET Core Identity: primeiro byte 0x01.
        Assert.Equal(0x01, Convert.FromBase64String(first)[0]);
        Assert.Equal(PasswordVerification.Success, _hasher.Verify(first, "Correct-horse-1"));
        Assert.Equal(PasswordVerification.Failed, _hasher.Verify(first, "correct-horse-1"));
    }
}
