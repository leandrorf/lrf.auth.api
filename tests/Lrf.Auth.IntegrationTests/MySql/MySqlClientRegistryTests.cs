using Lrf.Auth.Application.Clients;
using Lrf.Auth.Application.Resources;
using Lrf.Auth.Domain.Clients;
using Lrf.Auth.Infrastructure;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Lrf.Auth.IntegrationTests.MySql;

/// <summary>Clientes gravados como aplicacoes do OpenIddict no MySQL real (chaves Guid, JSON de permissoes e redirects).</summary>
[Trait("Category", "MySql")]
[Collection(MySqlCollection.Name)]
public sealed class MySqlClientRegistryTests(MySqlDatabase database) : IClassFixture<MySqlDatabase>
{
    private readonly string _id = Guid.NewGuid().ToString("N")[..8];

    private ServiceProvider BuildServices()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [$"ConnectionStrings:{DependencyInjection.ConnectionStringName}"] = database.ConnectionString,
            })
            .Build();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAuthInfrastructure(configuration);
        return services.BuildServiceProvider();
    }

    [MySqlFact]
    public async Task Clients_RoundTrip_WithHashedSecret_AndActiveOrigins()
    {
        await using var provider = BuildServices();
        using (var scope = provider.CreateScope())
        {
            var created = await scope.ServiceProvider.GetRequiredService<CreateResourceHandler>().HandleAsync(
                new CreateResourceCommand($"api-{_id}", null, null, null, [new ScopeDefinition($"data.read.{_id}")]), default);
            Assert.True(created.IsSuccess, created.IsFailure ? created.Error.Description : null);

            var register = scope.ServiceProvider.GetRequiredService<RegisterClientHandler>();
            var spa = await register.HandleAsync(new RegisterClientCommand(
                $"spa-{_id}", ClientType.Public, "Meu App",
                [$"https://app-{_id}.example.test/callback"], [$"https://app-{_id}.example.test/"],
                [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken],
                ["openid", "offline_access", $"data.read.{_id}"], null), default);
            Assert.True(spa.IsSuccess, spa.IsFailure ? spa.Error.Description : null);

            var service = await register.HandleAsync(new RegisterClientCommand(
                $"svc-{_id}", ClientType.Confidential, null, [], [], [GrantTypes.ClientCredentials],
                [$"data.read.{_id}"], "a-confidential-secret-of-32-chars!!"), default);
            Assert.True(service.IsSuccess, service.IsFailure ? service.Error.Description : null);
        }

        using (var scope = provider.CreateScope())
        {
            var registry = scope.ServiceProvider.GetRequiredService<IClientRegistry>();

            var spa = await registry.FindAsync($"spa-{_id}", default);
            Assert.NotNull(spa);
            Assert.Equal(ClientType.Public, spa.Type);
            Assert.Equal("Meu App", spa.DisplayName);
            Assert.Equal([$"https://app-{_id}.example.test/callback"], spa.RedirectUris.Select(u => u.OriginalString));
            Assert.Equal([$"https://app-{_id}.example.test/"], spa.PostLogoutRedirectUris.Select(u => u.OriginalString));
            Assert.Equal([GrantTypes.AuthorizationCode, GrantTypes.RefreshToken], spa.GrantTypes.Order());
            Assert.Equal([$"data.read.{_id}", "offline_access", "openid"], spa.AllowedScopes.Order(StringComparer.Ordinal));
            Assert.True(spa.IsActive);

            var service = await registry.FindAsync($"svc-{_id}", default);
            Assert.Equal(ClientType.Confidential, service!.Type);
            Assert.Equal([GrantTypes.ClientCredentials], service.GrantTypes);

            Assert.Contains($"https://app-{_id}.example.test", await registry.ListActiveRedirectOriginsAsync(default));
        }

        await using var db = database.NewContext();
        var secret = db.Set<OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreApplication<Guid>>()
            .Where(a => a.ClientId == $"svc-{_id}")
            .Select(a => a.ClientSecret)
            .Single();
        Assert.False(string.IsNullOrEmpty(secret));
        Assert.DoesNotContain("a-confidential-secret-of-32-chars!!", secret);
    }
}
