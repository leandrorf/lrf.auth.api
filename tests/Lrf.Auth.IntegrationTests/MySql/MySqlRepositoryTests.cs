using Lrf.Auth.Application.Authentication;
using Lrf.Auth.Application.Resources;
using Lrf.Auth.Application.Users;
using Lrf.Auth.Domain.Resources;
using Lrf.Auth.Infrastructure.Persistence;
using Lrf.Auth.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;

namespace Lrf.Auth.IntegrationTests.MySql;

/// <summary>Repositorios contra MySQL real pelo provider da Oracle (consultas traduzidas para SQL e indices unicos).</summary>
[Trait("Category", "MySql")]
[Collection(MySqlCollection.Name)]
public sealed class MySqlRepositoryTests(MySqlDatabase database) : IClassFixture<MySqlDatabase>
{
    // Cada teste usa nomes proprios: o banco e compartilhado pela classe.
    private readonly string _id = Guid.NewGuid().ToString("N")[..8];

    private async Task<T> InContextAsync<T>(Func<AuthDbContext, Task<T>> action)
    {
        await using var db = database.NewContext();
        return await action(db);
    }

    private Task<Lrf.Auth.Domain.Common.Result<ResourceSummary>> CreateResourceAsync(string name, params string[] scopes) =>
        InContextAsync(db =>
        {
            var repository = new ResourceRepository(db);
            return new CreateResourceHandler(repository, new UnitOfWork(db), TimeProvider.System).HandleAsync(
                new CreateResourceCommand(name, null, null, null, scopes.Select(s => new ScopeDefinition(s)).ToList()),
                default);
        });

    [MySqlFact]
    public async Task ScopesOfTwoResources_ResolveToBothAudiences()
    {
        Assert.True((await CreateResourceAsync($"expense-{_id}", $"expenses.read.{_id}", $"expenses.write.{_id}")).IsSuccess);
        Assert.True((await CreateResourceAsync($"billing-{_id}", $"billing.read.{_id}")).IsSuccess);

        var grant = await InContextAsync(db => new ScopeResolver(new ResourceRepository(db))
            .ResolveAsync(["openid", $"expenses.read.{_id}", $"billing.read.{_id}"], null, default));

        Assert.Equal([$"billing-{_id}", $"expense-{_id}"], grant.Value.Audiences);
    }

    [MySqlFact]
    public async Task UnknownScope_IsInvalidScope()
    {
        await CreateResourceAsync($"expense-{_id}", $"expenses.read.{_id}");

        var result = await InContextAsync(db => new ScopeResolver(new ResourceRepository(db))
            .ResolveAsync([$"expenses.read.{_id}", $"expenses.delete.{_id}"], null, default));

        Assert.Equal(ScopeResolver.InvalidScopeCode, result.Error.Code);
    }

    [MySqlFact]
    public async Task DuplicatedNameOrScope_AreRejectedBeforeTheDatabase()
    {
        await CreateResourceAsync($"expense-{_id}", $"expenses.read.{_id}");

        Assert.Equal("resource.already_exists", (await CreateResourceAsync($"expense-{_id}")).Error.Code);
        Assert.Equal("scope.in_use", (await CreateResourceAsync($"other-{_id}", $"expenses.read.{_id}")).Error.Code);
    }

    [MySqlFact]
    public async Task ScopeName_IsUniqueInTheDatabase_EvenWithoutTheUseCase()
    {
        await using var db = database.NewContext();
        var now = DateTimeOffset.UtcNow;
        var first = ApiResource.Create($"a-{_id}", null, null, null, now).Value;
        first.AddScope($"shared.{_id}", null, null, now);
        var second = ApiResource.Create($"b-{_id}", null, null, null, now).Value;
        second.AddScope($"shared.{_id}", null, null, now);
        db.ApiResources.AddRange(first, second);

        await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());
    }

    [MySqlFact]
    public async Task AddScope_ToALoadedResource_IsInserted()
    {
        await CreateResourceAsync($"expense-{_id}", $"expenses.read.{_id}");

        var added = await InContextAsync(db => new AddScopeHandler(new ResourceRepository(db), new UnitOfWork(db), TimeProvider.System)
            .HandleAsync(new AddScopeCommand($"expense-{_id}", new ScopeDefinition($"expenses.write.{_id}")), default));

        Assert.True(added.IsSuccess, added.IsFailure ? added.Error.Description : null);
        var reloaded = await InContextAsync(db => new ResourceRepository(db).GetByNameAsync($"expense-{_id}", default));
        Assert.Equal([$"expenses.read.{_id}", $"expenses.write.{_id}"], reloaded!.Scopes.Select(s => s.Name).Order());
    }

    [MySqlFact]
    public async Task UserLockout_RoundTripsInUtc()
    {
        var email = $"ana-{_id}@example.test";
        var hasher = new AspNetPasswordHasher();
        await InContextAsync(db => new RegisterUserHandler(new UserRepository(db), hasher, new UnitOfWork(db), TimeProvider.System)
            .HandleAsync(new RegisterUserCommand(email, "Correct-horse-1", null), default));

        var before = DateTimeOffset.UtcNow;
        for (var i = 0; i < 5; i++)
        {
            await InContextAsync(db => new AuthenticateUserHandler(new UserRepository(db), hasher, new UnitOfWork(db), TimeProvider.System)
                .HandleAsync(new AuthenticateUserCommand(email, "wrong-password"), default));
        }

        var user = await InContextAsync(db => db.Users.AsNoTracking().SingleAsync(u => u.Email == Lrf.Auth.Domain.Users.Email.FromTrusted(email)));
        Assert.NotNull(user.LockoutEndUtc);
        Assert.InRange(user.LockoutEndUtc.Value, before.AddMinutes(15).AddSeconds(-5), DateTimeOffset.UtcNow.AddMinutes(15).AddSeconds(5));
        Assert.Equal(TimeSpan.Zero, user.LockoutEndUtc.Value.Offset);
    }

    /// <summary>PKY-2: o id da credencial (varbinary) e achado por igualdade de bytes, e e unico no banco.</summary>
    [MySqlFact]
    public async Task Passkey_IsFoundByCredentialId_AndTheIdIsUnique()
    {
        var email = $"pk-{_id}@example.test";
        var registered = await InContextAsync(db => new RegisterUserHandler(new UserRepository(db), new AspNetPasswordHasher(), new UnitOfWork(db), TimeProvider.System)
            .HandleAsync(new RegisterUserCommand(email, "Correct-horse-1", null), default));
        var credentialId = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        Lrf.Auth.Domain.Users.Passkey NewPasskey() => Lrf.Auth.Domain.Users.Passkey.Create(
            registered.Value.UserId, credentialId, [1, 2, 3], 0, "Celular", backupEligible: true, backedUp: true, DateTimeOffset.UtcNow).Value;

        await InContextAsync(async db =>
        {
            await new PasskeyRepository(db).AddAsync(NewPasskey(), default);
            return await db.SaveChangesAsync();
        });

        var found = await InContextAsync(db => new PasskeyRepository(db).GetByCredentialIdAsync([.. credentialId], default));
        Assert.Equal(registered.Value.UserId, found!.UserId);
        Assert.Null(await InContextAsync(db => new PasskeyRepository(db).GetByCredentialIdAsync([9, 9, 9], default)));
        await Assert.ThrowsAsync<DbUpdateException>(() => InContextAsync(async db =>
        {
            await new PasskeyRepository(db).AddAsync(NewPasskey(), default);
            return await db.SaveChangesAsync();
        }));
    }
}
