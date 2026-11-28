using Lrf.Auth.Application.Clients;
using Lrf.Auth.Application.Resources;
using Lrf.Auth.Domain.Clients;
using Microsoft.Extensions.DependencyInjection;

namespace Lrf.Auth.IntegrationTests;

/// <summary>Cadastra recursos e clientes pelos casos de uso, como o bootstrap e a API de administracao farao (IDP-8).</summary>
internal static class ClientSeed
{
    public const string SpaClientId = "expense-tracking-spa";
    public const string SpaRedirect = "http://localhost:5173/callback";
    public const string SpaOrigin = "http://localhost:5173";
    public const string SpaPostLogoutRedirect = "http://localhost:5173/";
    public const string ServiceClientId = "expense-tracking-service";
    public const string ServiceSecret = "service-secret-with-at-least-32-chars!";

    public static async Task SeedExpenseTrackingAsync(this AuthApiFactory factory)
    {
        using var scope = factory.Services.CreateScope();
        var services = scope.ServiceProvider;

        var resource = await services.GetRequiredService<CreateResourceHandler>().HandleAsync(new CreateResourceCommand(
            "expense-tracking-api", null, "Expense Tracking", null,
            [new ScopeDefinition("expenses.read"), new ScopeDefinition("expenses.write"), new ScopeDefinition("events.read")]),
            default);
        Assert.True(resource.IsSuccess, resource.IsFailure ? resource.Error.Description : null);

        var register = services.GetRequiredService<RegisterClientHandler>();
        var spa = await register.HandleAsync(new RegisterClientCommand(
            SpaClientId, ClientType.Public, "Expense Tracking",
            [SpaRedirect], [SpaPostLogoutRedirect], [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken],
            ["openid", "profile", "offline_access", "expenses.read", "expenses.write"], null), default);
        Assert.True(spa.IsSuccess, spa.IsFailure ? spa.Error.Description : null);

        var service = await register.HandleAsync(new RegisterClientCommand(
            ServiceClientId, ClientType.Confidential, null,
            [], [], [GrantTypes.ClientCredentials], ["events.read"], ServiceSecret), default);
        Assert.True(service.IsSuccess, service.IsFailure ? service.Error.Description : null);
    }
}
