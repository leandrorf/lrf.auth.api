using Lrf.Auth.Application.Abstractions;
using Microsoft.AspNetCore.Identity;
using IdentityResult = Microsoft.AspNetCore.Identity.PasswordVerificationResult;

namespace Lrf.Auth.Infrastructure.Security;

/// <summary>
/// Adaptador do <see cref="PasswordHasher{TUser}"/> do ASP.NET Core Identity (PBKDF2 com HMAC-SHA512,
/// formato v3). Quando a Microsoft sobe as iteracoes padrao, a verificacao pede rehash e o login refaz o hash.
/// </summary>
internal sealed class AspNetPasswordHasher : IPasswordHasher
{
    private static readonly object Subject = new();
    private readonly PasswordHasher<object> _inner = new();

    public string Hash(string password) => _inner.HashPassword(Subject, password);

    public PasswordVerification Verify(string encodedHash, string password) =>
        _inner.VerifyHashedPassword(Subject, encodedHash, password) switch
        {
            IdentityResult.Success => PasswordVerification.Success,
            IdentityResult.SuccessRehashNeeded => PasswordVerification.SuccessRehashNeeded,
            _ => PasswordVerification.Failed,
        };
}
