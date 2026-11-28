using Lrf.Auth.Application.Resources;
using Lrf.Auth.UnitTests.TestDoubles;

namespace Lrf.Auth.UnitTests.Application;

public sealed class ResourceUseCaseTests
{
    private readonly InMemoryResourceStore _store = new();
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero));

    private CreateResourceHandler Create => new(_store, _store, _time);

    private AddScopeHandler AddScope => new(_store, _store, _time);

    private ScopeResolver Resolver => new(_store);

    private Task CreateAsync(string name, params string[] scopes) =>
        Create.HandleAsync(new CreateResourceCommand(name, null, null, null, scopes.Select(s => new ScopeDefinition(s)).ToList()), default);

    private async Task SeedExpenseTrackingAndBillingAsync()
    {
        await CreateAsync("expense-tracking-api", "expenses.read", "expenses.write");
        await CreateAsync("billing-api", "billing.read");
    }

    // ---- Cadastro ----

    [Fact]
    public async Task Create_SavesTheResourceWithItsScopes()
    {
        var result = await Create.HandleAsync(new CreateResourceCommand(
            "expense-tracking-api", null, "Expense Tracking", null,
            [new ScopeDefinition("expenses.write"), new ScopeDefinition("expenses.read", "Ler gastos")]), default);

        Assert.True(result.IsSuccess);
        Assert.Equal("expense-tracking-api", result.Value.Audience);
        Assert.Equal(["expenses.read", "expenses.write"], result.Value.Scopes);
        Assert.Single(_store.SavedResources);
    }

    [Fact]
    public async Task Create_RejectsANameOrAudienceAlreadyInUse()
    {
        await CreateAsync("expense-tracking-api");

        var sameName = await CreateAsync2("expense-tracking-api", "other-audience");
        var sameAudience = await CreateAsync2("other-api", "expense-tracking-api");

        Assert.Equal("resource.already_exists", sameName.Error.Code);
        Assert.Equal("resource.already_exists", sameAudience.Error.Code);
        Assert.Single(_store.SavedResources);

        Task<Lrf.Auth.Domain.Common.Result<ResourceSummary>> CreateAsync2(string name, string audience) =>
            Create.HandleAsync(new CreateResourceCommand(name, audience, null, null, []), default);
    }

    [Fact]
    public async Task Create_RejectsAScopeThatBelongsToAnotherResource()
    {
        await CreateAsync("expense-tracking-api", "expenses.read");

        var result = await Create.HandleAsync(new CreateResourceCommand(
            "other-api", null, null, null, [new ScopeDefinition("expenses.read")]), default);

        Assert.Equal("scope.in_use", result.Error.Code);
        Assert.Single(_store.SavedResources);
    }

    [Fact]
    public async Task Create_StopsAtTheFirstInvalidScope()
    {
        var result = await Create.HandleAsync(new CreateResourceCommand(
            "expense-tracking-api", null, null, null, [new ScopeDefinition("expenses.read"), new ScopeDefinition("openid")]), default);

        Assert.Equal("scope.reserved", result.Error.Code);
        Assert.Empty(_store.SavedResources);
    }

    [Fact]
    public async Task AddScope_AddsToAnExistingResource()
    {
        await CreateAsync("expense-tracking-api", "expenses.read");

        var result = await AddScope.HandleAsync(new AddScopeCommand("expense-tracking-api", new ScopeDefinition("expenses.write")), default);

        Assert.Equal(["expenses.read", "expenses.write"], result.Value.Scopes);
        Assert.Equal(2, _store.Saves);
    }

    [Fact]
    public async Task AddScope_RejectsAnUnknownResource_OrAScopeOfAnotherResource()
    {
        await SeedExpenseTrackingAndBillingAsync();

        var unknown = await AddScope.HandleAsync(new AddScopeCommand("nope", new ScopeDefinition("x.read")), default);
        var taken = await AddScope.HandleAsync(new AddScopeCommand("billing-api", new ScopeDefinition("expenses.read")), default);

        Assert.Equal("resource.not_found", unknown.Error.Code);
        Assert.Equal("scope.in_use", taken.Error.Code);
    }

    // ---- Regra de escopos e audiencia (criterios da IDP-4) ----

    [Fact]
    public async Task ScopesOfOneResource_GiveItsAudience_AndTheGrantedScopesInOneString()
    {
        await SeedExpenseTrackingAndBillingAsync();

        var grant = (await Resolver.ResolveAsync(["expenses.read", "expenses.write"], null, default)).Value;

        Assert.Equal(["expense-tracking-api"], grant.Audiences);
        Assert.Equal("expenses.read expenses.write", grant.ScopeValue);
    }

    [Fact]
    public async Task ScopesOfTwoResources_GiveBothAudiences()
    {
        await SeedExpenseTrackingAndBillingAsync();

        var grant = (await Resolver.ResolveAsync(["expenses.read", "billing.read"], null, default)).Value;

        Assert.Equal(["billing-api", "expense-tracking-api"], grant.Audiences);
    }

    [Fact]
    public async Task IdentityScopes_AreGranted_WithoutAudience()
    {
        await SeedExpenseTrackingAndBillingAsync();

        var onlyIdentity = (await Resolver.ResolveAsync(["openid", "profile", "email", "offline_access"], null, default)).Value;
        var mixed = (await Resolver.ResolveAsync(["openid", "expenses.read"], null, default)).Value;

        Assert.Empty(onlyIdentity.Audiences);
        Assert.Equal(["expense-tracking-api"], mixed.Audiences);
        Assert.Equal("openid expenses.read", mixed.ScopeValue);
    }

    [Fact]
    public async Task AnUnknownScope_IsInvalidScope_AndNothingIsGranted()
    {
        await SeedExpenseTrackingAndBillingAsync();

        var result = await Resolver.ResolveAsync(["expenses.read", "expenses.delete"], null, default);

        Assert.Equal(ScopeResolver.InvalidScopeCode, result.Error.Code);
        Assert.Contains("expenses.delete", result.Error.Description);
    }

    [Fact]
    public async Task AScopeTheClientCannotAskFor_IsInvalidScope()
    {
        await SeedExpenseTrackingAndBillingAsync();
        var allowed = new HashSet<string> { "openid", "expenses.read" };

        var result = await Resolver.ResolveAsync(["openid", "expenses.read", "billing.read"], allowed, default);

        Assert.Equal(ScopeResolver.InvalidScopeCode, result.Error.Code);
        Assert.Contains("billing.read", result.Error.Description);
        Assert.True((await Resolver.ResolveAsync(["openid", "expenses.read"], allowed, default)).IsSuccess);
    }

    [Fact]
    public void Parse_SplitsBySpace_DropsEmptiesAndRepeats_AndKeepsCase()
    {
        Assert.Equal(["openid", "expenses.read", "Expenses.Read"], ScopeResolver.Parse("  openid expenses.read  openid Expenses.Read "));
        Assert.Empty(ScopeResolver.Parse(null));
    }
}
