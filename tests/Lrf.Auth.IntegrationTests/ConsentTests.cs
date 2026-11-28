using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using Lrf.Auth.Application.Clients;
using Lrf.Auth.Domain.Clients;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;

namespace Lrf.Auth.IntegrationTests;

/// <summary>IDP-15: app de terceiros pede consentimento na primeira vez, e a aprovacao fica guardada.</summary>
public sealed partial class ConsentTests : IAsyncLifetime
{
    private const string Partner = "partner-app";

    private readonly AuthApiFactory _factory = new();

    public async Task InitializeAsync()
    {
        await _factory.SeedExpenseTrackingAsync();
        await OAuthBrowser.RegisterUserAsync(_factory);
        using var scope = _factory.Services.CreateScope();
        var partner = await scope.ServiceProvider.GetRequiredService<RegisterClientHandler>().HandleAsync(new RegisterClientCommand(
            Partner, ClientType.Public, "Parceiro", [ClientSeed.SpaRedirect], [],
            [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken],
            ["openid", "profile", "offline_access", "expenses.read", "expenses.write"], null, IsThirdParty: true), default);
        Assert.True(partner.IsSuccess, partner.IsFailure ? partner.Error.Description : null);
    }

    public Task DisposeAsync()
    {
        _factory.Dispose();
        return Task.CompletedTask;
    }

    /// <summary>Pede autorizacao (fazendo login se for pedido) e devolve a resposta final do /oauth/authorize.</summary>
    private static async Task<HttpResponseMessage> AuthorizeAsync(OAuthBrowser browser, string scope, string? extra = null)
    {
        var response = await browser.Http.GetAsync(browser.AuthorizeUrl(scope, clientId: Partner, extra: extra));
        if (response.StatusCode == HttpStatusCode.Redirect && OAuthBrowser.IsLoginPage(response.Headers.Location!))
        {
            var returnUrl = QueryHelpers.ParseQuery(OAuthBrowser.PathAndQuery(response.Headers.Location!).Split('?', 2)[1])["returnUrl"].ToString();
            var login = await browser.LoginAsync(OAuthBrowser.Email, returnUrl);
            response = await browser.Http.GetAsync(login.Headers.Location);
        }

        return response;
    }

    private static async Task<HttpResponseMessage> AnswerAsync(OAuthBrowser browser, HttpResponseMessage consentPage, string decision)
    {
        var html = await consentPage.Content.ReadAsStringAsync();
        var fields = HiddenRegex().Matches(html).ToDictionary(
            m => WebUtility.HtmlDecode(m.Groups[1].Value), m => WebUtility.HtmlDecode(m.Groups[2].Value));
        fields["consent"] = decision;
        return await browser.Http.PostAsync("/oauth/authorize", new FormUrlEncodedContent(fields));
    }

    private static Dictionary<string, string> Callback(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith(ClientSeed.SpaRedirect, response.Headers.Location!.OriginalString);
        return QueryHelpers.ParseQuery(response.Headers.Location.Query).ToDictionary(p => p.Key, p => p.Value.ToString());
    }

    [Fact]
    public async Task FirstTime_ThePersonSeesWhatTheThirdPartyAppWants()
    {
        var page = await AuthorizeAsync(new OAuthBrowser(_factory), "openid profile expenses.read");

        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        var html = await page.Content.ReadAsStringAsync();
        Assert.Contains("Autorizar em <span class=\"app\">Parceiro</span>", html);
        Assert.Contains("Ver seu nome", html);
        Assert.Contains("Expense Tracking: expenses.read", html);
        Assert.Contains("value=\"accept\"", html);
        Assert.Contains("value=\"deny\"", html);
    }

    [Fact]
    public async Task Accepting_GivesTheCode_AndTheTokensWork()
    {
        var browser = new OAuthBrowser(_factory);
        var page = await AuthorizeAsync(browser, "openid offline_access expenses.read");

        var callback = Callback(await AnswerAsync(browser, page, "accept"));

        var tokens = await (await browser.ExchangeCodeAsync(callback["code"], clientId: Partner)).Content.ReadFromJsonAsync<JsonElement>();
        await browser.ValidateAccessTokenAsync(tokens.GetProperty("access_token").GetString()!, "expense-tracking-api");
        Assert.Equal(HttpStatusCode.OK, (await browser.Http.PostAsync("/oauth/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = tokens.GetProperty("refresh_token").GetString()!,
            ["client_id"] = Partner,
        }))).StatusCode);
    }

    [Fact]
    public async Task TheApprovalIsStored_TheNextTimeGoesStraightToTheApp()
    {
        var browser = new OAuthBrowser(_factory);
        await AnswerAsync(browser, await AuthorizeAsync(browser, "openid expenses.read"), "accept");

        var again = await AuthorizeAsync(browser, "openid expenses.read");

        Assert.True(Callback(again).ContainsKey("code"));
    }

    [Fact]
    public async Task ANewScope_AsksAgain()
    {
        var browser = new OAuthBrowser(_factory);
        await AnswerAsync(browser, await AuthorizeAsync(browser, "openid expenses.read"), "accept");

        var more = await AuthorizeAsync(browser, "openid expenses.read expenses.write");

        Assert.Equal(HttpStatusCode.OK, more.StatusCode);
        Assert.Contains("expenses.write", await more.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Denying_SendsAccessDeniedToTheApp()
    {
        var browser = new OAuthBrowser(_factory);

        var callback = Callback(await AnswerAsync(browser, await AuthorizeAsync(browser, "openid expenses.read"), "deny"));

        Assert.Equal("access_denied", callback["error"]);
        Assert.False(callback.ContainsKey("code"));
    }

    [Fact]
    public async Task PromptNone_WithoutConsent_IsConsentRequired()
    {
        var browser = new OAuthBrowser(_factory);
        await browser.AuthorizeAsync(browser.AuthorizeUrl("openid")); // abre a sessao pelo app do proprio dono

        var callback = Callback(await AuthorizeAsync(browser, "openid expenses.read", "&prompt=none"));

        Assert.Equal("consent_required", callback["error"]);
    }

    [Fact]
    public async Task PromptConsent_AsksAgainEvenWithAStoredApproval()
    {
        var browser = new OAuthBrowser(_factory);
        await AnswerAsync(browser, await AuthorizeAsync(browser, "openid expenses.read"), "accept");

        var page = await AuthorizeAsync(browser, "openid expenses.read", "&prompt=consent");

        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.True(Callback(await AnswerAsync(browser, page, "accept")).ContainsKey("code"));
    }

    [Fact]
    public async Task AForgedApproval_WithoutTheAntiforgery_IsNotAccepted()
    {
        var browser = new OAuthBrowser(_factory);
        var page = await AuthorizeAsync(browser, "openid expenses.read");
        var html = await page.Content.ReadAsStringAsync();
        var fields = HiddenRegex().Matches(html)
            .Where(m => m.Groups[1].Value != "__RequestVerificationToken")
            .ToDictionary(m => WebUtility.HtmlDecode(m.Groups[1].Value), m => WebUtility.HtmlDecode(m.Groups[2].Value));
        fields["consent"] = "accept";

        var response = await browser.Http.PostAsync("/oauth/authorize", new FormUrlEncodedContent(fields));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode); // volta para a tela, sem codigo
        Assert.Contains("value=\"accept\"", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task FirstPartyApps_DoNotAskForConsent()
    {
        var browser = new OAuthBrowser(_factory);

        var callback = await browser.AuthorizeAsync(browser.AuthorizeUrl("openid expenses.read"));

        Assert.True(callback.ContainsKey("code"));
    }

    [GeneratedRegex("<input type=\"hidden\" name=\"([^\"]+)\" value=\"([^\"]*)\" />")]
    private static partial Regex HiddenRegex();
}
