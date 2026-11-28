using System.Net;
using System.Net.Http.Json;
using System.Text.Json;

namespace Lrf.Auth.IntegrationTests.MySql;

/// <summary>
/// Os fluxos da IDP-6 com o MySQL real: codigos, autorizacoes e refresh tokens gravados nas tabelas do OpenIddict
/// pelo provider da Oracle, e a rotacao do refresh token valendo no banco.
/// </summary>
[Trait("Category", "MySql")]
[Collection(MySqlCollection.Name)]
public sealed class MySqlOAuthFlowTests(MySqlDatabase database) : IClassFixture<MySqlDatabase>
{
    [MySqlFact]
    public async Task CodeRefreshAndClientCredentials_WorkOnMySql()
    {
        using var factory = AuthApiFactory.ForMySql(database.ConnectionString);
        await factory.SeedExpenseTrackingAsync();
        await OAuthBrowser.RegisterUserAsync(factory);
        var browser = new OAuthBrowser(factory);

        var tokens = await browser.SignInAndGetTokensAsync("openid profile offline_access expenses.read");
        await browser.ValidateAccessTokenAsync(tokens.GetProperty("access_token").GetString()!, "expense-tracking-api");

        var oldRefresh = tokens.GetProperty("refresh_token").GetString()!;
        var refreshed = await browser.RefreshAsync(oldRefresh);
        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
        var newRefresh = (await refreshed.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("refresh_token").GetString()!;
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.RefreshAsync(oldRefresh)).StatusCode);
        // Deteccao de reuso no MySQL: a revogacao da cadeia nao pode cair no UPDATE ... FROM.
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.RefreshAsync(newRefresh)).StatusCode);

        var service = await browser.Http.PostAsync("/oauth/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = ClientSeed.ServiceClientId,
            ["client_secret"] = ClientSeed.ServiceSecret,
            ["scope"] = "events.read",
        }));
        Assert.Equal(HttpStatusCode.OK, service.StatusCode);
        var serviceToken = (await service.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("access_token").GetString()!;
        await browser.ValidateAccessTokenAsync(serviceToken, "expense-tracking-api");
    }
}
