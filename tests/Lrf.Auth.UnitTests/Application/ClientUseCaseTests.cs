using Lrf.Auth.Application.Clients;
using Lrf.Auth.Application.Resources;
using Lrf.Auth.Domain.Clients;
using Lrf.Auth.UnitTests.TestDoubles;

namespace Lrf.Auth.UnitTests.Application;

public sealed class ClientUseCaseTests
{
    private readonly InMemoryResourceStore _resources = new();
    private readonly InMemoryClientRegistry _clients = new();
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero));

    private RegisterClientHandler Register => new(_clients, new ScopeResolver(_resources));

    private async Task SeedResourceAsync() =>
        await new CreateResourceHandler(_resources, _resources, _time).HandleAsync(new CreateResourceCommand(
            "expense-tracking-api", null, null, null, [new ScopeDefinition("expenses.read")]), default);

    private Task<Lrf.Auth.Domain.Common.Result<ClientSummary>> RegisterSpaAsync(params string[] scopes) =>
        Register.HandleAsync(new RegisterClientCommand(
            "expense-tracking-spa", ClientType.Public, "Expense Tracking",
            ["http://localhost:5173/callback"], [], [GrantTypes.AuthorizationCode], scopes, null), default);

    [Fact]
    public async Task Register_SavesTheClient_WithIdentityAndResourceScopes()
    {
        await SeedResourceAsync();

        var result = await RegisterSpaAsync("openid", "profile", "expenses.read");

        Assert.True(result.IsSuccess);
        Assert.Equal(["expenses.read", "openid", "profile"], result.Value.AllowedScopes);
        Assert.True(_clients.Clients.ContainsKey("expense-tracking-spa"));
    }

    [Fact]
    public async Task Register_RejectsAScopeThatDoesNotExist()
    {
        await SeedResourceAsync();

        var result = await RegisterSpaAsync("openid", "expenses.delete");

        Assert.Equal("client.unknown_scope", result.Error.Code);
        Assert.Contains("expenses.delete", result.Error.Description);
        Assert.Empty(_clients.Clients);
    }

    [Fact]
    public async Task Register_RejectsADuplicateClientId()
    {
        await SeedResourceAsync();
        await RegisterSpaAsync("openid");

        var result = await RegisterSpaAsync("openid");

        Assert.Equal("client.already_exists", result.Error.Code);
    }

    [Fact]
    public async Task Register_PassesTheSecretOnlyForConfidentialClients()
    {
        await SeedResourceAsync();
        const string secret = "a-confidential-secret-of-32-chars!!";

        await Register.HandleAsync(new RegisterClientCommand(
            "svc", ClientType.Confidential, null, [], [], [GrantTypes.ClientCredentials], ["expenses.read"], secret), default);

        Assert.Equal(secret, _clients.Clients["svc"].Secret);
    }
}
