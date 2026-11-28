using System.Net;
using System.Net.Http.Json;
using System.Text.Json;

namespace Lrf.Auth.IntegrationTests;

/// <summary>IDP-7: revogacao do refresh token e logout OIDC (end_session).</summary>
public sealed class RevocationAndLogoutTests : IAsyncLifetime
{
    private readonly AuthApiFactory _factory = new();

    public async Task InitializeAsync()
    {
        await _factory.SeedExpenseTrackingAsync();
        await OAuthBrowser.RegisterUserAsync(_factory);
    }

    public Task DisposeAsync()
    {
        _factory.Dispose();
        return Task.CompletedTask;
    }

    private Task<HttpResponseMessage> RevokeAsync(OAuthBrowser browser, string token, string? hint = "refresh_token") =>
        browser.Http.PostAsync("/oauth/revoke", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = token,
            ["token_type_hint"] = hint ?? string.Empty,
            ["client_id"] = ClientSeed.SpaClientId,
        }));

    [Fact]
    public async Task RevokedRefreshToken_StopsWorking()
    {
        var browser = new OAuthBrowser(_factory);
        var tokens = await browser.SignInAndGetTokensAsync("openid offline_access expenses.read");
        var refresh = tokens.GetProperty("refresh_token").GetString()!;

        var revoked = await RevokeAsync(browser, refresh);
        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);

        var response = await browser.RefreshAsync(refresh);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_grant", (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
    }

    [Fact]
    public async Task RevokingAnUnknownToken_IsStillOk()
    {
        // RFC 7009, 2.2: o app nao fica sabendo se o token existia.
        var response = await RevokeAsync(new OAuthBrowser(_factory), "nao-e-um-token");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task EndSession_ClosesTheProviderSession_AndReturnsToTheApp()
    {
        var browser = new OAuthBrowser(_factory);
        var tokens = await browser.SignInAndGetTokensAsync("openid expenses.read");
        Assert.Equal(HttpStatusCode.OK, (await browser.Http.GetAsync("/account/me")).StatusCode);

        var response = await browser.Http.GetAsync(
            "/oauth/logout?client_id=" + ClientSeed.SpaClientId
            + "&id_token_hint=" + tokens.GetProperty("id_token").GetString()
            + "&post_logout_redirect_uri=" + Uri.EscapeDataString(ClientSeed.SpaPostLogoutRedirect)
            + "&state=bye");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(ClientSeed.SpaPostLogoutRedirect + "?state=bye", response.Headers.Location!.OriginalString);
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.Http.GetAsync("/account/me")).StatusCode);

        // Sem sessao, o proximo pedido de autorizacao volta a pedir login.
        var authorize = await browser.Http.GetAsync(browser.AuthorizeUrl("openid"));
        Assert.True(OAuthBrowser.IsLoginPage(authorize.Headers.Location!));
    }

    [Fact]
    public async Task EndSession_WithAnUnregisteredRedirect_IsRejected()
    {
        var browser = new OAuthBrowser(_factory);
        await browser.SignInAndGetTokensAsync("openid expenses.read");

        var response = await browser.Http.GetAsync(
            "/oauth/logout?client_id=" + ClientSeed.SpaClientId
            + "&post_logout_redirect_uri=" + Uri.EscapeDataString("http://evil.test/"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
        Assert.Equal(HttpStatusCode.OK, (await browser.Http.GetAsync("/account/me")).StatusCode);
    }

    [Fact]
    public async Task EndSession_WithoutRedirect_ClosesTheSession_AndStaysOnTheProvider()
    {
        var browser = new OAuthBrowser(_factory);
        await browser.SignInAndGetTokensAsync("openid expenses.read");

        var response = await browser.Http.GetAsync("/oauth/logout");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/", OAuthBrowser.PathAndQuery(response.Headers.Location!));
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.Http.GetAsync("/account/me")).StatusCode);
    }

    [Fact]
    public async Task Discovery_AnnouncesRevocationAndEndSession()
    {
        var discovery = await new OAuthBrowser(_factory).Http.GetFromJsonAsync<JsonElement>("/.well-known/openid-configuration");

        Assert.Equal("/oauth/revoke", new Uri(discovery.GetProperty("revocation_endpoint").GetString()!).AbsolutePath);
        Assert.Equal("/oauth/logout", new Uri(discovery.GetProperty("end_session_endpoint").GetString()!).AbsolutePath);
    }
}
