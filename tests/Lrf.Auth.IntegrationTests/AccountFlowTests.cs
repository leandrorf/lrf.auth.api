using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc.Testing;

namespace Lrf.Auth.IntegrationTests;

/// <summary>IDP-3: cadastro, login com sessao por cookie (login unico) e bloqueio por tentativas.</summary>
public sealed partial class AccountFlowTests : IDisposable
{
    private const string Password = "Correct-horse-1";
    private const string ReturnUrl = "/oauth/authorize?client_id=app";

    private readonly AuthApiFactory _factory = new();

    public void Dispose() => _factory.Dispose();

    // Cada client guarda os proprios cookies, como um navegador.
    private HttpClient NewBrowser() => _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

    private static async Task<string> AntiforgeryTokenAsync(HttpClient browser, string page)
    {
        var html = await browser.GetStringAsync(page);
        return TokenRegex().Match(html).Groups[1].Value;
    }

    private static async Task<HttpResponseMessage> SubmitAsync(HttpClient browser, string page, string action, Dictionary<string, string> fields)
    {
        fields["__RequestVerificationToken"] = await AntiforgeryTokenAsync(browser, page);
        return await browser.PostAsync(action, new FormUrlEncodedContent(fields));
    }

    private static Task<HttpResponseMessage> RegisterAsync(HttpClient browser, string email, string returnUrl = ReturnUrl) =>
        SubmitAsync(browser, "/account/register", "/account/register", new()
        {
            ["email"] = email,
            ["password"] = Password,
            ["displayName"] = "Ana",
            ["returnUrl"] = returnUrl,
        });

    private static Task<HttpResponseMessage> LoginAsync(HttpClient browser, string email, string password, string returnUrl = ReturnUrl) =>
        SubmitAsync(browser, "/account/login", "/account/login", new()
        {
            ["email"] = email,
            ["password"] = password,
            ["returnUrl"] = returnUrl,
        });

    [Fact]
    public async Task LoginPage_KeepsTheFieldIdsThatTheExpenseTrackingCypressUses()
    {
        var html = await NewBrowser().GetStringAsync("/account/login?returnUrl=%2Foauth%2Fauthorize");

        Assert.Contains("id=\"email\"", html);
        Assert.Contains("id=\"password\"", html);
        Assert.Contains("type=\"submit\"", html);
        Assert.Contains("value=\"/oauth/authorize\"", html);
    }

    [Fact]
    public async Task Register_CreatesTheAccount_OpensTheSession_AndReturnsToTheApp()
    {
        var browser = NewBrowser();

        var response = await RegisterAsync(browser, "ana@example.test");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(ReturnUrl, response.Headers.Location?.OriginalString);
        var me = await browser.GetFromJsonAsync<JsonElement>("/account/me");
        Assert.Equal("ana@example.test", me.GetProperty("email").GetString());
        Assert.True(Guid.TryParse(me.GetProperty("sub").GetString(), out _));
    }

    [Fact]
    public async Task Register_WithAnEmailInUse_ShowsTheError()
    {
        await RegisterAsync(NewBrowser(), "ana@example.test");

        var response = await RegisterAsync(NewBrowser(), "ANA@example.test");

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Contains("Ja existe uma conta com este e-mail.", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Login_OpensASessionThatServesAnyApp()
    {
        await RegisterAsync(NewBrowser(), "ana@example.test");
        var browser = NewBrowser();

        var login = await LoginAsync(browser, "ana@example.test", Password);

        Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
        Assert.Equal(ReturnUrl, login.Headers.Location?.OriginalString);
        Assert.Contains(login.Headers.GetValues("Set-Cookie"), c => c.StartsWith("lrf.auth.session=", StringComparison.Ordinal) && c.Contains("httponly", StringComparison.OrdinalIgnoreCase));

        // Outro app manda a pessoa ao provedor: com a sessao aberta, ela nao ve a tela de login de novo.
        var otherApp = await browser.GetAsync("/account/login?returnUrl=%2Foauth%2Fauthorize%3Fclient_id%3Doutro");
        Assert.Equal(HttpStatusCode.Redirect, otherApp.StatusCode);
        Assert.Equal("/oauth/authorize?client_id=outro", otherApp.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task Login_WithAWrongPasswordOrUnknownEmail_ShowsTheSameGenericError()
    {
        await RegisterAsync(NewBrowser(), "ana@example.test");

        var wrong = await LoginAsync(NewBrowser(), "ana@example.test", "wrong-password");
        var unknown = await LoginAsync(NewBrowser(), "nobody@example.test", Password);

        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, unknown.StatusCode);
        Assert.Contains("E-mail ou senha invalidos.", await wrong.Content.ReadAsStringAsync());
        Assert.Contains("E-mail ou senha invalidos.", await unknown.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task FiveWrongPasswords_LockTheAccount_EvenForTheRightPassword()
    {
        await RegisterAsync(NewBrowser(), "ana@example.test");
        var browser = NewBrowser();
        for (var i = 0; i < 5; i++)
        {
            await LoginAsync(browser, "ana@example.test", "wrong-password");
        }

        var response = await LoginAsync(browser, "ana@example.test", Password);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("Conta bloqueada por excesso de tentativas", await response.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.GetAsync("/account/me")).StatusCode);
    }

    [Theory]
    [InlineData("https://evil.example/")]
    [InlineData("//evil.example/")]
    [InlineData("/\\evil.example/")]
    [InlineData("/\t/evil.example/")]   // o navegador apaga o tab: //evil.example
    [InlineData("/\n/evil.example/")]
    [InlineData("/\r/evil.example/")]
    [InlineData("/ok\\..\\..\\evil")]
    [InlineData(" //evil.example/")]
    public async Task Login_NeverRedirectsToAnotherSite(string returnUrl)
    {
        await RegisterAsync(NewBrowser(), "ana@example.test");

        var response = await LoginAsync(NewBrowser(), "ana@example.test", Password, returnUrl);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/", response.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task FormPostWithoutTheAntiforgeryToken_IsRejected()
    {
        await RegisterAsync(NewBrowser(), "ana@example.test");

        var response = await NewBrowser().PostAsync("/account/login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["email"] = "ana@example.test",
            ["password"] = Password,
        }));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.False(response.Headers.TryGetValues("Set-Cookie", out var cookies)
            && cookies.Any(c => c.StartsWith("lrf.auth.session=", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task JsonLogin_OpensTheSession_LikeTheExpenseTrackingSmokeTestExpects()
    {
        var api = NewBrowser();
        var created = await api.PostAsJsonAsync("/account/register", new { email = "ana@example.test", password = Password });
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);

        var login = await api.PostAsJsonAsync("/account/login", new { email = "ana@example.test", password = Password });

        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        Assert.Contains(login.Headers.GetValues("Set-Cookie"), c => c.StartsWith("lrf.auth.session=", StringComparison.Ordinal));
        Assert.Equal(HttpStatusCode.OK, (await api.GetAsync("/account/me")).StatusCode);
    }

    [Fact]
    public async Task JsonLogin_WithAWrongPassword_ReturnsAProblemWithTheCode()
    {
        var login = await NewBrowser().PostAsJsonAsync("/account/login", new { email = "nobody@example.test", password = Password });

        Assert.Equal(HttpStatusCode.Unauthorized, login.StatusCode);
        var problem = await login.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("auth.invalid_credentials", problem.GetProperty("code").GetString());
    }

    [Fact]
    public async Task Logout_ClosesTheSession()
    {
        var browser = NewBrowser();
        await RegisterAsync(browser, "ana@example.test");

        var logout = await browser.PostAsync("/account/logout", null);

        Assert.Equal(HttpStatusCode.NoContent, logout.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.GetAsync("/account/me")).StatusCode);
    }

    [GeneratedRegex("name=\"__RequestVerificationToken\" value=\"([^\"]+)\"")]
    private static partial Regex TokenRegex();
}
