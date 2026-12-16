using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using Lrf.Auth.Application.Users;
using Lrf.Auth.Domain.Users;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;

namespace Lrf.Auth.IntegrationTests;

/// <summary>
/// MFA (ADR-0022 do expense.tracking): ligar o segundo fator pela tela de seguranca (MFA-3), o login em dois passos com o
/// codigo do app ou um de recuperacao, o bloqueio e a anti-repeticao (MFA-4), a claim <c>amr</c> (MFA-5) e os avisos por
/// e-mail (MFA-6).
/// </summary>
public sealed partial class MfaFlowTests : IAsyncLifetime
{
    private const string ReturnUrl = "/account/security";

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

    [GeneratedRegex("name=\"mfaToken\" value=\"([^\"]+)\"")]
    private static partial Regex MfaTokenRegex();

    [GeneratedRegex("<code id=\"mfa-secret\">([^<]+)</code>")]
    private static partial Regex SecretRegex();

    [GeneratedRegex("<li><code>([a-z2-9]{5}-[a-z2-9]{5})</code></li>")]
    private static partial Regex RecoveryCodeRegex();

    private static string Antiforgery(string html) => TokenRegex().Match(html).Groups[1].Value;

    /// <summary>O codigo de um passo a frente: o da ativacao (passo atual) ja foi usado, e o vizinho ainda vale.</summary>
    private static string NextCode(byte[] secret, int ahead = 1) => Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow) + ahead);

    private static async Task<HttpResponseMessage> PostFormAsync(HttpClient browser, string action, string antiforgery, Dictionary<string, string> fields)
    {
        fields["__RequestVerificationToken"] = antiforgery;
        return await browser.PostAsync(action, new FormUrlEncodedContent(fields));
    }

    private static async Task<HttpResponseMessage> PasswordAsync(HttpClient browser, string returnUrl = ReturnUrl)
    {
        var page = await browser.GetStringAsync("/account/login?returnUrl=" + Uri.EscapeDataString(returnUrl));
        return await PostFormAsync(browser, "/account/login", Antiforgery(page), new()
        {
            ["email"] = OAuthBrowser.Email,
            ["password"] = OAuthBrowser.Password,
            ["returnUrl"] = returnUrl,
        });
    }

    private static async Task<HttpResponseMessage> CodeAsync(HttpClient browser, string challengePage, string code, string returnUrl = ReturnUrl) =>
        await PostFormAsync(browser, "/account/login/mfa", Antiforgery(challengePage), new()
        {
            ["mfaToken"] = MfaTokenRegex().Match(challengePage).Groups[1].Value,
            ["code"] = code,
            ["returnUrl"] = returnUrl,
        });

    /// <summary>Entra so com a senha (MFA ainda desligado), liga pela tela e devolve o segredo e os codigos de recuperacao.</summary>
    private async Task<(HttpClient Browser, byte[] Secret, string[] RecoveryCodes)> EnableMfaAsync()
    {
        var browser = NewBrowser();
        Assert.Equal(HttpStatusCode.Redirect, (await PasswordAsync(browser)).StatusCode);

        var security = await browser.GetStringAsync("/account/security");
        Assert.Contains("data-enabled=\"false\"", security);
        var setup = await (await PostFormAsync(browser, "/account/security/mfa/setup", Antiforgery(security), [])).Content.ReadAsStringAsync();
        var secret = Totp.FromBase32(SecretRegex().Match(setup).Groups[1].Value.Replace(" ", string.Empty));
        Assert.Contains("<svg", setup);

        var wrong = await PostFormAsync(browser, "/account/security/mfa/confirm", Antiforgery(setup), new() { ["code"] = "000000" });
        Assert.Equal(HttpStatusCode.BadRequest, wrong.StatusCode);
        var retry = await wrong.Content.ReadAsStringAsync();
        var confirmed = await PostFormAsync(browser, "/account/security/mfa/confirm", Antiforgery(retry),
            new() { ["code"] = Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow)) });
        Assert.Equal(HttpStatusCode.OK, confirmed.StatusCode);
        var codes = RecoveryCodeRegex().Matches(await confirmed.Content.ReadAsStringAsync()).Select(m => m.Groups[1].Value).ToArray();
        Assert.Equal(10, codes.Length);

        // A propria sessao continua (o carimbo novo foi para ela) e a tela mostra ligado.
        Assert.Contains("data-enabled=\"true\"", await browser.GetStringAsync("/account/security"));
        return (browser, secret, codes);
    }

    [Fact]
    public async Task Login_AsksForTheCode_AfterThePassword_AndOpensTheSessionOnlyWithIt()
    {
        var (_, secret, _) = await EnableMfaAsync();
        Assert.Contains(_emails.Sent, e => e.Subject == "Verificacao em duas etapas ligada");

        var browser = NewBrowser();
        var password = await PasswordAsync(browser);
        Assert.Equal(HttpStatusCode.OK, password.StatusCode);
        var challenge = await password.Content.ReadAsStringAsync();
        Assert.Contains("autocomplete=\"one-time-code\"", challenge);
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.GetAsync("/account/me")).StatusCode);

        var wrong = await CodeAsync(browser, challenge, "000000");
        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
        var again = await wrong.Content.ReadAsStringAsync();
        Assert.Contains("Codigo invalido", again);

        var code = NextCode(secret);
        var right = await CodeAsync(browser, again, code);
        Assert.Equal((HttpStatusCode.Redirect, ReturnUrl), (right.StatusCode, right.Headers.Location!.OriginalString));
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/account/me")).StatusCode);

        // O mesmo codigo nao entra de novo. Guardado numa variavel: calcular de novo pode cair no passo seguinte (a
        // janela de 30 s vira no meio do teste) e dar um codigo ainda nao usado.
        var other = NewBrowser();
        var replay = await CodeAsync(other, await (await PasswordAsync(other)).Content.ReadAsStringAsync(), code);
        Assert.Equal(HttpStatusCode.Unauthorized, replay.StatusCode);
    }

    [Fact]
    public async Task Json_ReturnsAContinuationToken_AndARecoveryCodeWorksOnce()
    {
        var (_, _, codes) = await EnableMfaAsync();
        var api = _factory.CreateClient();

        async Task<string> MfaTokenAsync()
        {
            var login = await api.PostAsJsonAsync("/account/login", new { email = OAuthBrowser.Email, password = OAuthBrowser.Password });
            Assert.Equal(HttpStatusCode.Unauthorized, login.StatusCode);
            var problem = await login.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal("auth.mfa_required", problem.GetProperty("code").GetString());
            return problem.GetProperty("mfaToken").GetString()!;
        }

        var ok = await api.PostAsJsonAsync("/account/login/mfa", new { mfaToken = await MfaTokenAsync(), code = codes[0].ToUpperInvariant() });
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        Assert.Contains(_emails.Sent, e => e.Subject == "Codigo de recuperacao usado" && e.Body.Contains("Restam 9"));

        var reused = await api.PostAsJsonAsync("/account/login/mfa", new { mfaToken = await MfaTokenAsync(), code = codes[0] });
        Assert.Equal("auth.mfa_invalid", (await reused.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("code").GetString());

        var forged = await api.PostAsJsonAsync("/account/login/mfa", new { mfaToken = "nao-e-um-token", code = codes[1] });
        Assert.Equal("auth.mfa_expired", (await forged.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("code").GetString());
    }

    [Fact]
    public async Task WithTheEmailDown_EnablingShowsTheRecoveryCodes_AndARecoveryCodeStillSignsIn()
    {
        // Os avisos saem depois de a mudanca estar gravada: uma falha no SMTP nao pode esconder os codigos de
        // recuperacao (o MFA ja ficou ligado) nem barrar o login com um codigo que ja foi gasto.
        _emails.Fail = true;
        var (_, _, codes) = await EnableMfaAsync();

        var api = _factory.CreateClient();
        var login = await api.PostAsJsonAsync("/account/login", new { email = OAuthBrowser.Email, password = OAuthBrowser.Password });
        var mfaToken = (await login.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("mfaToken").GetString();
        var ok = await api.PostAsJsonAsync("/account/login/mfa", new { mfaToken, code = codes[0] });

        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        Assert.Contains(_emails.Sent, e => e.Subject == "Codigo de recuperacao usado");
    }

    [Fact]
    public async Task WrongCodes_LockTheAccount_AndThePasswordDoesNotResetTheCount()
    {
        await EnableMfaAsync();
        var api = _factory.CreateClient();

        async Task<HttpResponseMessage> WrongCodeAsync()
        {
            var login = await api.PostAsJsonAsync("/account/login", new { email = OAuthBrowser.Email, password = OAuthBrowser.Password });
            var token = (await login.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("mfaToken").GetString();
            return await api.PostAsJsonAsync("/account/login/mfa", new { mfaToken = token, code = "000000" });
        }

        // Cada tentativa entra de novo com a senha: mesmo assim, a 5a errada bloqueia.
        for (var i = 0; i < 4; i++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await WrongCodeAsync()).StatusCode);
        }

        var locked = await WrongCodeAsync();
        Assert.Equal((HttpStatusCode.Forbidden, "auth.locked_out"),
            (locked.StatusCode, (await locked.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("code").GetString()));
    }

    [Fact]
    public async Task Tokens_CarryHowThePersonSignedIn()
    {
        var plain = new OAuthBrowser(_base);
        var plainTokens = await plain.SignInAndGetTokensAsync("openid expenses.read");
        var plainAccess = OAuthBrowser.Read(plainTokens.GetProperty("access_token").GetString()!);
        Assert.Equal(["pwd"], plainAccess.Claims.Where(c => c.Type == "amr").Select(c => c.Value));

        var (_, secret, _) = await EnableMfaAsync();
        var browser = new OAuthBrowser(_base);
        var authorize = await browser.Http.GetAsync(browser.AuthorizeUrl("openid expenses.read"));
        var returnUrl = QueryHelpers.ParseQuery(OAuthBrowser.PathAndQuery(authorize.Headers.Location!).Split('?', 2)[1])["returnUrl"].ToString();
        var challenge = await (await PasswordAsync(browser.Http, returnUrl)).Content.ReadAsStringAsync();
        var signedIn = await CodeAsync(browser.Http, challenge, NextCode(secret), returnUrl);
        var callback = await browser.Http.GetAsync(signedIn.Headers.Location);
        var code = QueryHelpers.ParseQuery(callback.Headers.Location!.Query)["code"].ToString();
        var tokens = await (await browser.ExchangeCodeAsync(code)).Content.ReadFromJsonAsync<JsonElement>();

        var access = OAuthBrowser.Read(tokens.GetProperty("access_token").GetString()!);
        Assert.Equal(["pwd", "mfa", "otp"], access.Claims.Where(c => c.Type == "amr").Select(c => c.Value));
        var id = OAuthBrowser.Read(tokens.GetProperty("id_token").GetString()!);
        Assert.Contains(id.Claims, c => c.Type == "amr" && c.Value == "otp");
    }

    [Fact]
    public async Task Disable_NeedsThePasswordAndACode_AndDropsTheOtherSessions()
    {
        var (browser, secret, codes) = await EnableMfaAsync();
        var other = NewBrowser();
        await CodeAsync(other, await (await PasswordAsync(other)).Content.ReadAsStringAsync(), NextCode(secret));
        Assert.Equal(HttpStatusCode.OK, (await other.GetAsync("/account/me")).StatusCode);

        var page = await browser.GetStringAsync("/account/security");
        var wrongPassword = await PostFormAsync(browser, "/account/security/mfa/disable", Antiforgery(page),
            new() { ["password"] = "errada-123", ["code"] = NextCode(secret, 0) });
        Assert.Equal(HttpStatusCode.Unauthorized, wrongPassword.StatusCode);

        // O codigo do app ja foi usado pela outra sessao neste passo: desliga com um de recuperacao.
        var page2 = await wrongPassword.Content.ReadAsStringAsync();
        var disabled = await PostFormAsync(browser, "/account/security/mfa/disable", Antiforgery(page2),
            new() { ["password"] = OAuthBrowser.Password, ["code"] = codes[0] });

        Assert.Contains("data-enabled=\"false\"", await disabled.Content.ReadAsStringAsync());
        Assert.Contains(_emails.Sent, e => e.Subject == "Verificacao em duas etapas desligada");
        Assert.Equal(HttpStatusCode.Unauthorized, (await other.GetAsync("/account/me")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/account/me")).StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, (await PasswordAsync(NewBrowser())).StatusCode);
    }

    [Fact]
    public async Task SecurityPage_NeedsASession()
    {
        var response = await NewBrowser().GetAsync("/account/security");
        Assert.Equal("/account/login?returnUrl=%2Faccount%2Fsecurity", response.Headers.Location!.OriginalString);
    }

    private sealed class CapturingEmailSender : IEmailSender
    {
        public ConcurrentBag<(string To, string Subject, string Body)> Sent { get; } = [];

        public Task SendAsync(string to, string subject, string textBody, CancellationToken cancellationToken)
        {
            Sent.Add((to, subject, textBody));
            return Fail ? throw new IOException("SMTP fora do ar (teste)") : Task.CompletedTask;
        }

        /// <summary>Simula o SMTP fora do ar: o envio fica registrado e falha.</summary>
        public bool Fail { get; set; }
    }
}
