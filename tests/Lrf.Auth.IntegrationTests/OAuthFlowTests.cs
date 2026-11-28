using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Lrf.Auth.Application.Clients;
using Lrf.Auth.Application.Resources;
using Lrf.Auth.Domain.Clients;
using Lrf.Auth.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Lrf.Auth.IntegrationTests;

/// <summary>IDP-6: os fluxos de ponta a ponta, com os tokens validados como as APIs do expense.tracking validam.</summary>
public sealed class OAuthFlowTests : IAsyncLifetime
{
    private const string SpaScopes = "openid profile offline_access expenses.read";

    private readonly AuthApiFactory _factory = new();
    private Guid _userId;

    public async Task InitializeAsync()
    {
        await _factory.SeedExpenseTrackingAsync();
        _userId = await OAuthBrowser.RegisterUserAsync(_factory);
    }

    public Task DisposeAsync()
    {
        _factory.Dispose();
        return Task.CompletedTask;
    }

    private OAuthBrowser NewBrowser() => new(_factory);

    // ---- Authorization Code + PKCE ----

    [Fact]
    public async Task AuthorizationCode_LogsIn_AndReturnsTheCodeToTheApp()
    {
        var callback = await NewBrowser().AuthorizeAsync(NewBrowser().AuthorizeUrl(SpaScopes));

        Assert.False(string.IsNullOrEmpty(callback["code"]));
        Assert.Equal("xyz", callback["state"]);
    }

    [Fact]
    public async Task AuthorizationCode_GivesAccessIdAndRefreshTokens()
    {
        var tokens = await NewBrowser().SignInAndGetTokensAsync(SpaScopes);

        Assert.Equal("Bearer", tokens.GetProperty("token_type").GetString());
        Assert.InRange(tokens.GetProperty("expires_in").GetInt32(), 3500, 3600);
        Assert.False(string.IsNullOrEmpty(tokens.GetProperty("id_token").GetString()));
        Assert.False(string.IsNullOrEmpty(tokens.GetProperty("refresh_token").GetString()));
    }

    [Fact]
    public async Task AccessToken_IsAcceptedTheWayTheExpenseTrackingApisValidate()
    {
        var browser = NewBrowser();
        var tokens = await browser.SignInAndGetTokensAsync(SpaScopes);

        var token = await browser.ValidateAccessTokenAsync(tokens.GetProperty("access_token").GetString()!, "expense-tracking-api");

        Assert.Equal(_userId.ToString(), token.Subject);
        Assert.Equal(["expense-tracking-api"], token.Audiences);
        Assert.Equal(ClientSeed.SpaClientId, token.GetClaim("client_id").Value);
    }

    [Fact]
    public async Task AccessToken_HasTheScopeAsOneSpaceSeparatedString_LikeTheServicesRead()
    {
        var tokens = await NewBrowser().SignInAndGetTokensAsync(SpaScopes);
        var token = OAuthBrowser.Read(tokens.GetProperty("access_token").GetString()!);

        var scopeClaims = token.Claims.Where(c => c.Type == "scope").ToList();
        var scope = Assert.Single(scopeClaims).Value;
        Assert.Equal(SpaScopes.Split(' ').Order(), scope.Split(' ').Order());
    }

    [Fact]
    public async Task AccessToken_DoesNotCarryNameOrEmail()
    {
        var tokens = await NewBrowser().SignInAndGetTokensAsync(SpaScopes);
        var token = OAuthBrowser.Read(tokens.GetProperty("access_token").GetString()!);

        Assert.False(token.TryGetClaim("email", out _));
        Assert.False(token.TryGetClaim("name", out _));
    }

    [Fact]
    public async Task IdToken_IsForTheApp_WithNonceAndName()
    {
        var tokens = await NewBrowser().SignInAndGetTokensAsync(SpaScopes);
        var idToken = OAuthBrowser.Read(tokens.GetProperty("id_token").GetString()!);

        Assert.Equal(_userId.ToString(), idToken.Subject);
        Assert.Equal([ClientSeed.SpaClientId], idToken.Audiences);
        Assert.Equal("n-0S6", idToken.GetClaim("nonce").Value);
        Assert.Equal("Ana", idToken.GetClaim("name").Value);
        Assert.False(idToken.TryGetClaim("email", out _)); // o app nao pediu o escopo email
    }

    [Fact]
    public async Task Code_WithTheWrongVerifier_IsRejected()
    {
        var browser = NewBrowser();
        var callback = await browser.AuthorizeAsync(browser.AuthorizeUrl(SpaScopes));

        var response = await browser.ExchangeCodeAsync(callback["code"], verifier: new string('a', 43));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_grant", (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
    }

    [Fact]
    public async Task Code_CanOnlyBeUsedOnce()
    {
        var browser = NewBrowser();
        var callback = await browser.AuthorizeAsync(browser.AuthorizeUrl(SpaScopes));
        Assert.Equal(HttpStatusCode.OK, (await browser.ExchangeCodeAsync(callback["code"])).StatusCode);

        var second = await browser.ExchangeCodeAsync(callback["code"]);

        Assert.Equal(HttpStatusCode.BadRequest, second.StatusCode);
    }

    [Fact]
    public async Task WithAnOpenSession_TheSecondAuthorizationDoesNotAskForLogin()
    {
        var browser = NewBrowser();
        await browser.AuthorizeAsync(browser.AuthorizeUrl(SpaScopes));

        var again = await browser.AuthorizeAsync(browser.AuthorizeUrl("openid expenses.read"), loginIfAsked: false);

        Assert.False(string.IsNullOrEmpty(again["code"]));
    }

    [Fact]
    public async Task PromptNone_WithoutSession_ReturnsLoginRequiredToTheApp()
    {
        var browser = NewBrowser();

        var response = await browser.Http.GetAsync(browser.AuthorizeUrl("openid", extra: "&prompt=none"));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith(ClientSeed.SpaRedirect, response.Headers.Location!.OriginalString);
        Assert.Contains("error=login_required", response.Headers.Location.Query);
    }

    [Fact]
    public async Task PromptLogin_AsksForTheLoginEvenWithASession()
    {
        var browser = NewBrowser();
        await browser.AuthorizeAsync(browser.AuthorizeUrl(SpaScopes));

        var response = await browser.Http.GetAsync(browser.AuthorizeUrl("openid", extra: "&prompt=login"));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.True(OAuthBrowser.IsLoginPage(response.Headers.Location!));
        Assert.DoesNotContain("prompt", Uri.UnescapeDataString(response.Headers.Location!.Query));
    }

    // ---- Refresh token com rotacao ----

    [Fact]
    public async Task RefreshToken_GivesANewPair_AndTheOldOneStopsWorking()
    {
        var browser = NewBrowser();
        var tokens = await browser.SignInAndGetTokensAsync(SpaScopes);
        var oldRefresh = tokens.GetProperty("refresh_token").GetString()!;

        var refreshed = await browser.RefreshAsync(oldRefresh);
        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
        var newTokens = await refreshed.Content.ReadFromJsonAsync<JsonElement>();
        var newRefresh = newTokens.GetProperty("refresh_token").GetString()!;
        Assert.NotEqual(oldRefresh, newRefresh);
        await browser.ValidateAccessTokenAsync(newTokens.GetProperty("access_token").GetString()!, "expense-tracking-api");

        var reused = await browser.RefreshAsync(oldRefresh);
        Assert.Equal(HttpStatusCode.BadRequest, reused.StatusCode);
        Assert.Equal("invalid_grant", (await reused.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
    }

    [Fact]
    public async Task ReusingAnOldRefreshToken_AlsoRevokesTheNewOne()
    {
        // Deteccao de reuso: um refresh token ja trocado voltando e sinal de roubo; a cadeia inteira cai.
        var browser = NewBrowser();
        var tokens = await browser.SignInAndGetTokensAsync(SpaScopes);
        var first = tokens.GetProperty("refresh_token").GetString()!;
        var second = (await (await browser.RefreshAsync(first)).Content.ReadFromJsonAsync<JsonElement>())
            .GetProperty("refresh_token").GetString()!;

        Assert.Equal(HttpStatusCode.BadRequest, (await browser.RefreshAsync(first)).StatusCode);

        Assert.Equal(HttpStatusCode.BadRequest, (await browser.RefreshAsync(second)).StatusCode);
    }

    [Fact]
    public async Task WithoutOfflineAccess_ThereIsNoRefreshToken()
    {
        var tokens = await NewBrowser().SignInAndGetTokensAsync("openid expenses.read");

        Assert.False(tokens.TryGetProperty("refresh_token", out _));
    }

    // ---- Client credentials ----

    [Fact]
    public async Task ClientCredentials_GivesAnAccessTokenWithoutPerson()
    {
        var browser = NewBrowser();
        var response = await browser.Http.PostAsync("/oauth/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = ClientSeed.ServiceClientId,
            ["client_secret"] = ClientSeed.ServiceSecret,
            ["scope"] = "events.read",
        }));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var tokens = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.False(tokens.TryGetProperty("refresh_token", out _));
        Assert.False(tokens.TryGetProperty("id_token", out _));

        var token = await browser.ValidateAccessTokenAsync(tokens.GetProperty("access_token").GetString()!, "expense-tracking-api");
        Assert.Equal(ClientSeed.ServiceClientId, token.Subject);
        Assert.Equal("events.read", token.GetClaim("scope").Value);
    }

    // ---- userinfo ----

    [Theory]
    [InlineData("openid profile expenses.read", true)]
    [InlineData("openid expenses.read", false)]
    public async Task UserInfo_ReturnsTheSub_AndTheNameOnlyWithProfile(string scope, bool hasName)
    {
        var browser = NewBrowser();
        var tokens = await browser.SignInAndGetTokensAsync(scope);
        var request = new HttpRequestMessage(HttpMethod.Get, "/oauth/userinfo");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokens.GetProperty("access_token").GetString());

        var response = await browser.Http.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var info = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(_userId.ToString(), info.GetProperty("sub").GetString());
        Assert.Equal(hasName, info.TryGetProperty("name", out _));
    }

    [Fact]
    public async Task Discovery_AnnouncesTheUserInfoEndpoint()
    {
        var discovery = await NewBrowser().Http.GetFromJsonAsync<JsonElement>("/.well-known/openid-configuration");

        Assert.Equal("/oauth/userinfo", new Uri(discovery.GetProperty("userinfo_endpoint").GetString()!).AbsolutePath);
    }

    // ---- Escopos e audiencia (criterios da IDP-4, agora no token) ----

    [Fact]
    public async Task ScopesOfTwoResources_PutBothAudiencesInTheToken()
    {
        using (var scope = _factory.Services.CreateScope())
        {
            var services = scope.ServiceProvider;
            await services.GetRequiredService<CreateResourceHandler>().HandleAsync(
                new CreateResourceCommand("billing-api", null, null, null, [new ScopeDefinition("billing.read")]), default);
            var registered = await services.GetRequiredService<RegisterClientHandler>().HandleAsync(new RegisterClientCommand(
                "multi-app", ClientType.Public, null, [ClientSeed.SpaRedirect], [], [GrantTypes.AuthorizationCode],
                ["openid", "expenses.read", "billing.read"], null), default);
            Assert.True(registered.IsSuccess);
        }

        var browser = NewBrowser();
        var callback = await browser.AuthorizeAsync(browser.AuthorizeUrl("openid expenses.read billing.read", clientId: "multi-app"));
        var response = await browser.ExchangeCodeAsync(callback["code"], clientId: "multi-app");
        var tokens = await response.Content.ReadFromJsonAsync<JsonElement>();

        var token = OAuthBrowser.Read(tokens.GetProperty("access_token").GetString()!);
        Assert.Equal(["billing-api", "expense-tracking-api"], token.Audiences.Order());
        await browser.ValidateAccessTokenAsync(tokens.GetProperty("access_token").GetString()!, "billing-api");
    }

    [Fact]
    public async Task OnlyIdentityScopes_GiveATokenWithoutApiAudience()
    {
        var tokens = await NewBrowser().SignInAndGetTokensAsync("openid profile");
        var token = OAuthBrowser.Read(tokens.GetProperty("access_token").GetString()!);

        Assert.DoesNotContain("expense-tracking-api", token.Audiences);
    }

    [Fact]
    public async Task AScopeRemovedFromItsResource_IsInvalidScope()
    {
        // O cliente ainda tem a permissao, mas o escopo deixou de existir: o ScopeResolver recusa.
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();
            db.ApiScopes.Remove(await db.ApiScopes.SingleAsync(s => s.Name == "expenses.write"));
            await db.SaveChangesAsync();
        }

        var browser = NewBrowser();
        var callback = await browser.AuthorizeAsync(browser.AuthorizeUrl("openid expenses.write"));

        Assert.Equal("invalid_scope", callback["error"]);
        Assert.False(callback.ContainsKey("code"));
    }
}
