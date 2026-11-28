using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Lrf.Auth.Application.Bootstrap;
using Lrf.Auth.Application.Clients;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Lrf.Auth.IntegrationTests;

/// <summary>IDP-8: bootstrap declarativo pela configuracao e API de administracao protegida por <c>auth.admin</c>.</summary>
public sealed class AdminAndBootstrapTests : IDisposable
{
    private const string AdminClientId = "admin-cli";
    private const string AdminSecret = "admin-secret-with-at-least-32-characters";

    /// <summary>Configuracao no formato que um compose declara (variaveis Bootstrap__...).</summary>
    private static Dictionary<string, string?> Declaration() => new()
    {
        ["Bootstrap:Resources:expense-tracking-api:DisplayName"] = "Expense Tracking",
        ["Bootstrap:Resources:expense-tracking-api:Scopes:0"] = "expenses.read",
        ["Bootstrap:Resources:expense-tracking-api:Scopes:1"] = "expenses.write",
        ["Bootstrap:Clients:expense-tracking-spa:Type"] = "Public",
        ["Bootstrap:Clients:expense-tracking-spa:DisplayName"] = "Expense Tracking",
        ["Bootstrap:Clients:expense-tracking-spa:RedirectUris:0"] = ClientSeed.SpaRedirect,
        ["Bootstrap:Clients:expense-tracking-spa:PostLogoutRedirectUris:0"] = ClientSeed.SpaPostLogoutRedirect,
        ["Bootstrap:Clients:expense-tracking-spa:GrantTypes:0"] = "authorization_code",
        ["Bootstrap:Clients:expense-tracking-spa:GrantTypes:1"] = "refresh_token",
        ["Bootstrap:Clients:expense-tracking-spa:Scopes:0"] = "openid",
        ["Bootstrap:Clients:expense-tracking-spa:Scopes:1"] = "offline_access",
        ["Bootstrap:Clients:expense-tracking-spa:Scopes:2"] = "expenses.read",
        [$"Bootstrap:Clients:{AdminClientId}:Type"] = "Confidential",
        [$"Bootstrap:Clients:{AdminClientId}:GrantTypes:0"] = "client_credentials",
        [$"Bootstrap:Clients:{AdminClientId}:Scopes:0"] = AdminApi.Scope,
        [$"Bootstrap:Clients:{AdminClientId}:Secret"] = AdminSecret,
        ["Bootstrap:Users:demo:Email"] = OAuthBrowser.Email,
        ["Bootstrap:Users:demo:Password"] = OAuthBrowser.Password,
        ["Bootstrap:Users:demo:DisplayName"] = "Demo",
    };

    private readonly AuthApiFactory _factory = new(Environments.Development, Declaration());

    public void Dispose() => _factory.Dispose();

    private async Task<HttpClient> AdminClientAsync()
    {
        var http = _factory.CreateClient();
        var token = await ClientCredentialsTokenAsync(http, AdminClientId, AdminSecret, AdminApi.Scope);
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return http;
    }

    private static async Task<string> ClientCredentialsTokenAsync(HttpClient http, string clientId, string secret, string scope)
    {
        var response = await http.PostAsync("/oauth/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = clientId,
            ["client_secret"] = secret,
            ["scope"] = scope,
        }));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("access_token").GetString()!;
    }

    private async Task<BootstrapReport> RunBootstrapAsync(Dictionary<string, string?> settings)
    {
        var declaration = new ConfigurationBuilder().AddInMemoryCollection(settings).Build()
            .GetSection(BootstrapDeclaration.SectionName).Get<BootstrapDeclaration>()!;
        using var scope = _factory.Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<ReconcileBootstrapHandler>().HandleAsync(declaration, default);
    }

    // ---- Bootstrap ----

    [Fact]
    public async Task Bootstrap_CreatesWhatTheConfigurationDeclares_AndTheDemoUserLogsIn()
    {
        var admin = await AdminClientAsync();

        var clients = await admin.GetFromJsonAsync<JsonElement>("/admin/clients");
        Assert.Equal([AdminClientId, "expense-tracking-spa"], clients.EnumerateArray().Select(c => c.GetProperty("clientId").GetString()).Order());
        var resources = await admin.GetFromJsonAsync<JsonElement>("/admin/resources");
        Assert.Equal(["expense-tracking-api", AdminApi.ResourceName], resources.EnumerateArray().Select(r => r.GetProperty("name").GetString()).Order());

        var tokens = await new OAuthBrowser(_factory).SignInAndGetTokensAsync("openid offline_access expenses.read");
        Assert.False(string.IsNullOrEmpty(tokens.GetProperty("access_token").GetString()));
    }

    [Fact]
    public async Task Bootstrap_IsIdempotent()
    {
        var report = await RunBootstrapAsync(Declaration());

        Assert.True(report.IsSuccess, string.Join("; ", report.Errors));
        Assert.Equal(0, report.Created);
        using var scope = _factory.Services.CreateScope();
        Assert.Equal(2, (await scope.ServiceProvider.GetRequiredService<IClientRegistry>().ListAsync(default)).Count);
    }

    [Fact]
    public async Task Bootstrap_ReconcilesTheDeclaredClient_AndAddsMissingScopes()
    {
        var changed = Declaration();
        changed["Bootstrap:Resources:expense-tracking-api:Scopes:2"] = "events.read";
        changed["Bootstrap:Clients:expense-tracking-spa:RedirectUris:1"] = "https://app.example.test/callback";
        changed["Bootstrap:Clients:expense-tracking-spa:Scopes:3"] = "expenses.write";

        var report = await RunBootstrapAsync(changed);

        Assert.True(report.IsSuccess, string.Join("; ", report.Errors));
        var admin = await AdminClientAsync();
        var spa = await admin.GetFromJsonAsync<JsonElement>("/admin/clients/expense-tracking-spa");
        Assert.Contains("https://app.example.test/callback", spa.GetProperty("redirectUris").EnumerateArray().Select(u => u.GetString()));
        Assert.Contains("expenses.write", spa.GetProperty("allowedScopes").EnumerateArray().Select(s => s.GetString()));
        var resource = await admin.GetFromJsonAsync<JsonElement>("/admin/resources/expense-tracking-api");
        Assert.Contains("events.read", resource.GetProperty("scopes").EnumerateArray().Select(s => s.GetString()));
    }

    [Fact]
    public async Task Bootstrap_ReportsEveryConfigurationError()
    {
        var broken = Declaration();
        broken["Bootstrap:Clients:broken-app:Type"] = "Public";
        broken["Bootstrap:Clients:broken-app:RedirectUris:0"] = "http://evil.example.test/cb";
        broken["Bootstrap:Clients:broken-app:GrantTypes:0"] = "authorization_code";
        broken["Bootstrap:Clients:other-app:Type"] = "Public";
        broken["Bootstrap:Clients:other-app:RedirectUris:0"] = ClientSeed.SpaRedirect;
        broken["Bootstrap:Clients:other-app:GrantTypes:0"] = "authorization_code";
        broken["Bootstrap:Clients:other-app:Scopes:0"] = "does.not.exist";

        var report = await RunBootstrapAsync(broken);

        Assert.Equal(2, report.Errors.Count);
        Assert.Contains(report.Errors, e => e.StartsWith("cliente 'broken-app'", StringComparison.Ordinal));
        Assert.Contains(report.Errors, e => e.StartsWith("cliente 'other-app'", StringComparison.Ordinal) && e.Contains("does.not.exist"));
    }

    [Fact]
    public void Bootstrap_WithAnError_StopsTheStartup()
    {
        var broken = Declaration();
        broken["Bootstrap:Clients:broken-app:Type"] = "Confidential";
        broken["Bootstrap:Clients:broken-app:GrantTypes:0"] = "client_credentials";
        using var factory = new AuthApiFactory(Environments.Development, broken);

        var ex = Assert.Throws<InvalidOperationException>(() => factory.CreateClient());

        Assert.Contains("Bootstrap com erro", ex.Message);
        Assert.Contains("broken-app", ex.Message);
    }

    // ---- Protecao da API ----

    [Fact]
    public async Task AdminApi_WithoutToken_Is401()
    {
        var response = await _factory.CreateClient().GetAsync("/admin/clients");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task AdminApi_WithATokenForAnotherApi_Is401()
    {
        await RunBootstrapAsync(new Dictionary<string, string?>(Declaration())
        {
            ["Bootstrap:Clients:svc:Type"] = "Confidential",
            ["Bootstrap:Clients:svc:GrantTypes:0"] = "client_credentials",
            ["Bootstrap:Clients:svc:Scopes:0"] = "expenses.read",
            ["Bootstrap:Clients:svc:Secret"] = AdminSecret,
        });
        var http = _factory.CreateClient();
        var token = await ClientCredentialsTokenAsync(http, "svc", AdminSecret, "expenses.read");
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var response = await http.GetAsync("/admin/clients");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    // ---- Cadastro pela API, valendo sem reiniciar ----

    [Fact]
    public async Task AppRegisteredThroughTheApi_AuthenticatesRightAway()
    {
        var admin = await AdminClientAsync();
        var resource = await admin.PostAsJsonAsync("/admin/resources", new
        {
            name = "billing-api",
            scopes = new[] { new { name = "billing.read" } },
        });
        Assert.Equal(HttpStatusCode.Created, resource.StatusCode);

        var client = await admin.PostAsJsonAsync("/admin/clients", new
        {
            clientId = "billing-spa",
            type = "Public",
            displayName = "Billing",
            redirectUris = new[] { ClientSeed.SpaRedirect },
            grantTypes = new[] { "authorization_code" },
            scopes = new[] { "openid", "billing.read" },
        });
        Assert.Equal(HttpStatusCode.Created, client.StatusCode);

        var browser = new OAuthBrowser(_factory);
        var callback = await browser.AuthorizeAsync(browser.AuthorizeUrl("openid billing.read", clientId: "billing-spa"));
        var tokens = await (await browser.ExchangeCodeAsync(callback["code"], clientId: "billing-spa")).Content.ReadFromJsonAsync<JsonElement>();
        await browser.ValidateAccessTokenAsync(tokens.GetProperty("access_token").GetString()!, "billing-api");
    }

    [Fact]
    public async Task ADeactivatedApp_GetsNoCode_AndLeavesTheCors()
    {
        var admin = await AdminClientAsync();

        var response = await admin.PostAsync("/admin/clients/expense-tracking-spa/deactivate", null);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.False((await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("isActive").GetBoolean());

        var browser = new OAuthBrowser(_factory);
        var callback = await browser.AuthorizeAsync(browser.AuthorizeUrl("openid expenses.read"));
        Assert.Equal("unauthorized_client", callback["error"]);

        var preflight = new HttpRequestMessage(HttpMethod.Options, "/oauth/token");
        preflight.Headers.Add("Origin", ClientSeed.SpaOrigin);
        preflight.Headers.Add("Access-Control-Request-Method", "POST");
        Assert.False((await browser.Http.SendAsync(preflight)).Headers.Contains("Access-Control-Allow-Origin"));

        Assert.Equal(HttpStatusCode.OK, (await admin.PostAsync("/admin/clients/expense-tracking-spa/activate", null)).StatusCode);
        var again = await new OAuthBrowser(_factory).AuthorizeAsync(browser.AuthorizeUrl("openid expenses.read"));
        Assert.True(again.ContainsKey("code"));
    }

    [Fact]
    public async Task UpdatingAnApp_ChangesWhatItCanAskFor()
    {
        var admin = await AdminClientAsync();

        var response = await admin.PutAsJsonAsync("/admin/clients/expense-tracking-spa", new
        {
            displayName = "Expense Tracking",
            redirectUris = new[] { ClientSeed.SpaRedirect },
            grantTypes = new[] { "authorization_code" },
            scopes = new[] { "openid", "expenses.read", "expenses.write" },
        });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var tokens = await new OAuthBrowser(_factory).SignInAndGetTokensAsync("openid expenses.write");
        Assert.Contains("expenses.write", OAuthBrowser.Read(tokens.GetProperty("access_token").GetString()!).GetClaim("scope").Value);
        Assert.False(tokens.TryGetProperty("refresh_token", out _)); // refresh_token saiu dos grants
    }

    [Fact]
    public async Task RemovingAScope_MakesItInvalidScope()
    {
        var admin = await AdminClientAsync();

        Assert.Equal(HttpStatusCode.OK, (await admin.DeleteAsync("/admin/resources/expense-tracking-api/scopes/expenses.read")).StatusCode);

        var callback = await new OAuthBrowser(_factory).AuthorizeAsync(new OAuthBrowser(_factory).AuthorizeUrl("openid expenses.read"));
        Assert.Equal("invalid_scope", callback["error"]);
    }

    [Fact]
    public async Task AdminApi_ValidatesInput_AndNeverReturnsSecrets()
    {
        var admin = await AdminClientAsync();

        var invalid = await admin.PostAsJsonAsync("/admin/clients", new
        {
            clientId = "x",
            type = "Confidential",
            grantTypes = new[] { "client_credentials" },
            secret = "short",
        });
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
        Assert.Equal("client.weak_secret", (await invalid.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("code").GetString());

        var body = await admin.GetStringAsync($"/admin/clients/{AdminClientId}");
        Assert.DoesNotContain(AdminSecret, body);
        Assert.DoesNotContain("secret", body, StringComparison.OrdinalIgnoreCase);
    }
}
