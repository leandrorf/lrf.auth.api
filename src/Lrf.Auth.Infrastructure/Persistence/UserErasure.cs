using Lrf.Auth.Application.Users;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;

namespace Lrf.Auth.Infrastructure.Persistence;

/// <summary>
/// BETA-6: apaga a conta de verdade (nao so revoga). A ordem deixa repetir depois de uma falha no meio: primeiro os tokens
/// e as autorizacoes do OpenIddict, por ultimo as passkeys e o usuario, que e o que diz se a conta ainda existe.
/// </summary>
internal sealed class UserErasure(
    AuthDbContext db,
    IOpenIddictTokenManager tokens,
    IOpenIddictAuthorizationManager authorizations) : IUserErasure
{
    public async Task<bool> EraseAsync(Guid userId, CancellationToken cancellationToken)
    {
        var subject = userId.ToString();

        // Lidos antes de apagar: o enumerador do OpenIddict le do banco enquanto anda.
        var tokenList = new List<object>();
        await foreach (var token in tokens.FindBySubjectAsync(subject, cancellationToken))
        {
            tokenList.Add(token);
        }

        foreach (var token in tokenList)
        {
            await tokens.DeleteAsync(token, cancellationToken);
        }

        var authorizationList = new List<object>();
        await foreach (var authorization in authorizations.FindBySubjectAsync(subject, cancellationToken))
        {
            authorizationList.Add(authorization);
        }

        foreach (var authorization in authorizationList)
        {
            await authorizations.DeleteAsync(authorization, cancellationToken);
        }

        var user = await db.Users.FirstOrDefaultAsync(u => u.Id == userId, cancellationToken);
        // As passkeys apagam em cascata no MySQL; aqui tambem saem explicitamente (o EF InMemory nao tem cascata no banco).
        db.Passkeys.RemoveRange(await db.Passkeys.Where(p => p.UserId == userId).ToListAsync(cancellationToken));
        if (user is not null)
        {
            db.Users.Remove(user);
        }

        await db.SaveChangesAsync(cancellationToken);
        return user is not null;
    }
}
