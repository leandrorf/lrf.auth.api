using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Lrf.Auth.Application.Users;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;

namespace Lrf.Auth.IntegrationTests;

/// <summary>
/// PKY (ADR-0026 do expense.tracking): cadastrar passkey pela tela de seguranca, com a senha de novo (PKY-3), entrar com
/// ela sem e-mail nem senha (PKY-4), o <c>amr</c> com <c>mfa</c>, o contador contra clone, a origem errada e remover.
/// </summary>
public sealed partial class PasskeyFlowTests : IAsyncLifetime
{
    private readonly AuthApiFactory _base = new();
    private readonly CapturingEmailSender _emails = new();
    private WebApplicationFactory<Program> _factory = null!;

    public async Task InitializeAsync()
    {
        await _base.SeedExpenseTrackingAsync();
        _factory = _base.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services => services.AddSingleton<IEmailSender>(_emails)));
        using var scope = _factory.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<RegisterUserHandler>()
            .HandleAsync(new RegisterUserCommand(OAuthBrowser.Email, OAuthBrowser.Password, "Ana"), default);
    }

    public Task DisposeAsync()
    {
        _factory.Dispose();
        _base.Dispose();
        return Task.CompletedTask;
    }

    private HttpClient NewBrowser() => _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

    [GeneratedRegex("name=\"__RequestVerificationToken\" value=\"([^\"]+)\"")]
    private static partial Regex TokenRegex();

    private static string Antiforgery(string html) => TokenRegex().Match(html).Groups[1].Value;

    private static async Task<HttpResponseMessage> PostJsonAsync(HttpClient browser, string url, string antiforgery, object body)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = JsonContent.Create(body) };
        request.Headers.Add("RequestVerificationToken", antiforgery);
        return await browser.SendAsync(request);
    }

    private static async Task<JsonElement> Json(HttpResponseMessage response) => await response.Content.ReadFromJsonAsync<JsonElement>();

    private static async Task SignInWithPasswordAsync(HttpClient browser)
    {
        var page = await browser.GetStringAsync("/account/login");
        var response = await browser.PostAsync("/account/login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["email"] = OAuthBrowser.Email,
            ["password"] = OAuthBrowser.Password,
            ["returnUrl"] = "/account/security",
            ["__RequestVerificationToken"] = Antiforgery(page),
        }));
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
    }

    /// <summary>Entra com a senha e cadastra a passkey pela tela de seguranca; devolve o navegador com a sessao.</summary>
    private async Task<HttpClient> RegisterAsync(SoftPasskey passkey, string? name = "Celular")
    {
        var browser = NewBrowser();
        await SignInWithPasswordAsync(browser);
        var security = await browser.GetStringAsync("/account/security");
        var options = await Json(await PostJsonAsync(browser, "/account/security/passkeys/options", Antiforgery(security),
            new { password = OAuthBrowser.Password }));
        var created = await PostJsonAsync(browser, "/account/security/passkeys", Antiforgery(security), new
        {
            state = options.GetProperty("state").GetString(),
            name,
            credential = passkey.Create(options.GetProperty("options")),
        });
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        return browser;
    }

    /// <summary>O login com passkey num navegador sem sessao; devolve a resposta da segunda chamada.</summary>
    private static async Task<HttpResponseMessage> PasskeyLoginAsync(
        HttpClient browser, SoftPasskey passkey, string returnUrl = "/account/security", Func<JsonElement, JsonObject>? answer = null)
    {
        var page = await browser.GetStringAsync("/account/login?returnUrl=" + Uri.EscapeDataString(returnUrl));
        Assert.Contains("id=\"passkey-login-button\"", page);
        var options = await Json(await PostJsonAsync(browser, "/account/login/passkey/options", Antiforgery(page), new { }));
        Assert.Equal("required", options.GetProperty("options").GetProperty("userVerification").GetString());
        return await PostJsonAsync(browser, "/account/login/passkey", Antiforgery(page), new
        {
            state = options.GetProperty("state").GetString(),
            returnUrl,
            credential = (answer ?? (o => passkey.Get(o)))(options.GetProperty("options")),
        });
    }

    [Fact]
    public async Task Register_NeedsThePassword_ThenThePasskeySignsInWithoutEmailOrPassword()
    {
        using var passkey = new SoftPasskey();
        var browser = NewBrowser();
        await SignInWithPasswordAsync(browser);
        var security = await browser.GetStringAsync("/account/security");
        Assert.Contains("id=\"passkeys-empty\"", security);
        var wrong = await PostJsonAsync(browser, "/account/security/passkeys/options", Antiforgery(security), new { password = "errada" });
        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
        var noToken = await PostJsonAsync(browser, "/account/security/passkeys/options", "x", new { password = OAuthBrowser.Password });
        Assert.Equal(HttpStatusCode.BadRequest, noToken.StatusCode);

        await RegisterAsync(passkey);
        Assert.Contains(_emails.Sent, e => e.Subject == "Passkey cadastrada");

        var other = NewBrowser();
        var login = await PasskeyLoginAsync(other, passkey, "/account/security?x=1");
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        Assert.Equal("/account/security?x=1", (await Json(login)).GetProperty("redirect").GetString());
        var me = await other.GetFromJsonAsync<JsonElement>("/account/me");
        Assert.Equal(OAuthBrowser.Email, me.GetProperty("email").GetString());
        var listed = await other.GetStringAsync("/account/security");
        Assert.Contains("<strong>Celular</strong>", listed);
        Assert.Contains("último uso em", listed);
    }

    [Fact]
    public async Task PasskeyLogin_CountsAsMfa_InTheTokens()
    {
        using var passkey = new SoftPasskey { Synced = true };
        await RegisterAsync(passkey);

        var browser = new OAuthBrowser(_base);
        var authorize = await browser.Http.GetAsync(browser.AuthorizeUrl("openid expenses.read"));
        var returnUrl = QueryHelpers.ParseQuery(OAuthBrowser.PathAndQuery(authorize.Headers.Location!).Split('?', 2)[1])["returnUrl"].ToString();
        var login = await PasskeyLoginAsync(browser.Http, passkey, returnUrl);
        var callback = await browser.Http.GetAsync((await Json(login)).GetProperty("redirect").GetString());
        var code = QueryHelpers.ParseQuery(callback.Headers.Location!.Query)["code"].ToString();
        var tokens = await (await browser.ExchangeCodeAsync(code)).Content.ReadFromJsonAsync<JsonElement>();

        var access = OAuthBrowser.Read(tokens.GetProperty("access_token").GetString()!);
        Assert.Equal(["swk", "mfa"], access.Claims.Where(c => c.Type == "amr").Select(c => c.Value));
    }

    [Fact]
    public async Task WrongOrigin_NoUserVerification_ClonedCounter_OrUnknownPasskey_AreRefused()
    {
        using var passkey = new SoftPasskey();
        await RegisterAsync(passkey);
        using var stranger = new SoftPasskey();

        async Task<string?> RefusedAsync(SoftPasskey key, Func<JsonElement, JsonObject> answer)
        {
            var response = await PasskeyLoginAsync(NewBrowser(), key, answer: answer);
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            return (await Json(response)).GetProperty("code").GetString();
        }

        Assert.Equal("auth.passkey_invalid", await RefusedAsync(passkey, o => passkey.Get(o, userVerified: false)));
        Assert.Equal("auth.passkey_invalid", await RefusedAsync(stranger, o => stranger.Get(o, userHandle: Guid.NewGuid().ToByteArray())));

        var bad = NewBrowser();
        var page = await bad.GetStringAsync("/account/login");
        var expired = await PostJsonAsync(bad, "/account/login/passkey", Antiforgery(page), new { state = "adulterado", credential = new { } });
        Assert.Equal("auth.passkey_expired", (await Json(expired)).GetProperty("code").GetString());

        Assert.Equal(HttpStatusCode.OK, (await PasskeyLoginAsync(NewBrowser(), passkey)).StatusCode);
        passkey.Counter = 0;
        Assert.Equal("auth.passkey_invalid", await RefusedAsync(passkey, o => passkey.Get(o)));
    }

    [Fact]
    public async Task RegisteringWithAnotherOrigin_Fails_AndRemoving_DropsTheOtherSessions()
    {
        using var passkey = new SoftPasskey();
        var browser = NewBrowser();
        await SignInWithPasswordAsync(browser);
        var security = await browser.GetStringAsync("/account/security");
        var options = await Json(await PostJsonAsync(browser, "/account/security/passkeys/options", Antiforgery(security),
            new { password = OAuthBrowser.Password }));
        var phishing = await PostJsonAsync(browser, "/account/security/passkeys", Antiforgery(security), new
        {
            state = options.GetProperty("state").GetString(),
            credential = passkey.Create(options.GetProperty("options"), origin: "https://phishing.example"),
        });
        Assert.Equal(HttpStatusCode.BadRequest, phishing.StatusCode);

        var owner = await RegisterAsync(passkey, name: null);
        var other = NewBrowser();
        Assert.Equal(HttpStatusCode.OK, (await PasskeyLoginAsync(other, passkey)).StatusCode);

        var page = await owner.GetStringAsync("/account/security");
        var id = Regex.Match(page, "data-passkey-remove=\"([0-9a-f-]{36})\"").Groups[1].Value;
        var removed = await owner.PostAsync($"/account/security/passkeys/{id}/remove", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = Antiforgery(page),
        }));
        Assert.Equal(HttpStatusCode.OK, removed.StatusCode);
        var after = await removed.Content.ReadAsStringAsync();
        Assert.Contains("Passkey removida.", after);
        Assert.Contains("id=\"passkeys-empty\"", after);
        Assert.Contains(_emails.Sent, e => e.Subject == "Passkey removida");

        Assert.Equal(HttpStatusCode.OK, (await owner.GetAsync("/account/me")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await other.GetAsync("/account/me")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await PasskeyLoginAsync(NewBrowser(), passkey)).StatusCode);
    }

    private sealed class CapturingEmailSender : IEmailSender
    {
        public ConcurrentBag<(string To, string Subject, string Body)> Sent { get; } = [];

        public Task SendAsync(string to, string subject, string textBody, CancellationToken cancellationToken)
        {
            Sent.Add((to, subject, textBody));
            return Task.CompletedTask;
        }
    }
}
