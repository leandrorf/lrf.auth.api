using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text.RegularExpressions;
using Lrf.Auth.Application.Users;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace Lrf.Auth.IntegrationTests;

/// <summary>IDP-14: recuperacao de senha por e-mail, com link de uso unico.</summary>
public sealed partial class PasswordResetTests : IAsyncLifetime
{
    private const string NewPassword = "Brand-new-pass-2";

    private readonly AuthApiFactory _base = new();
    private readonly CapturingEmailSender _emails = new();
    private WebApplicationFactory<Program> _factory = null!;

    public async Task InitializeAsync()
    {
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

    private HttpClient Browser() => _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

    private static async Task<HttpResponseMessage> SubmitAsync(HttpClient browser, string page, string action, Dictionary<string, string> fields)
    {
        var html = await browser.GetStringAsync(page);
        fields["__RequestVerificationToken"] = TokenRegex().Match(html).Groups[1].Value;
        return await browser.PostAsync(action, new FormUrlEncodedContent(fields));
    }

    private Task<HttpResponseMessage> ForgotAsync(string email) =>
        SubmitAsync(Browser(), "/account/forgot-password", "/account/forgot-password", new() { ["email"] = email });

    private async Task<string> RequestLinkAsync()
    {
        await ForgotAsync(OAuthBrowser.Email);
        var link = LinkRegex().Match(Assert.Single(_emails.Sent).Body).Value;
        Assert.StartsWith($"{AuthApiFactory.Issuer}/account/reset-password?token=", link);
        return new Uri(link).PathAndQuery;
    }

    private static Task<HttpResponseMessage> ResetAsync(HttpClient browser, string linkPathAndQuery, string password)
    {
        var token = Uri.UnescapeDataString(linkPathAndQuery.Split("token=")[1]);
        return SubmitAsync(browser, linkPathAndQuery, "/account/reset-password", new() { ["token"] = token, ["password"] = password });
    }

    private Task<HttpResponseMessage> LoginAsync(string password) =>
        Browser().PostAsJsonAsync("/account/login", new { email = OAuthBrowser.Email, password });

    [Fact]
    public async Task LoginPage_LinksToForgotPassword() =>
        Assert.Contains("href=\"/account/forgot-password\"", await Browser().GetStringAsync("/account/login"));

    [Fact]
    public async Task ForgotPassword_SendsAThirtyMinuteLink_ToAnExistingAccount()
    {
        var response = await ForgotAsync(OAuthBrowser.Email);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var email = Assert.Single(_emails.Sent);
        Assert.Equal(OAuthBrowser.Email, email.To);
        Assert.Contains("30 minutos", email.Body);
        Assert.Matches(LinkRegex(), email.Body);
    }

    [Fact]
    public async Task ForgotPassword_AnswersTheSame_ForAnUnknownEmail_AndSendsNothing()
    {
        var known = await (await ForgotAsync(OAuthBrowser.Email)).Content.ReadAsStringAsync();
        _emails.Sent.Clear();

        var unknown = await (await ForgotAsync("nobody@example.test")).Content.ReadAsStringAsync();

        Assert.Empty(_emails.Sent);
        Assert.Contains("Se existir uma conta com esse e-mail", unknown);
        Assert.Equal(StripTokens(known), StripTokens(unknown));
    }

    [Fact]
    public async Task ForgotPassword_AnswersTheSame_WhenTheEmailFails()
    {
        // Um 500 so para quem tem cadastro revelaria a conta; a falha fica no log do adaptador SMTP.
        _emails.Fail = true;

        var known = await ForgotAsync(OAuthBrowser.Email);
        var unknown = await ForgotAsync("nobody@example.test");

        Assert.Single(_emails.Sent);
        Assert.Equal(HttpStatusCode.OK, known.StatusCode);
        Assert.Equal(StripTokens(await unknown.Content.ReadAsStringAsync()), StripTokens(await known.Content.ReadAsStringAsync()));
    }

    [Fact]
    public async Task TheLink_ChangesThePassword()
    {
        var link = await RequestLinkAsync();

        var response = await ResetAsync(Browser(), link, NewPassword);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("Senha alterada", await response.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.OK, (await LoginAsync(NewPassword)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await LoginAsync(OAuthBrowser.Password)).StatusCode);
    }

    [Fact]
    public async Task TheLink_WorksOnlyOnce()
    {
        var link = await RequestLinkAsync();
        await ResetAsync(Browser(), link, NewPassword);

        var again = await Browser().GetAsync(link);

        Assert.Equal(HttpStatusCode.BadRequest, again.StatusCode);
        Assert.Contains("Link inválido", await again.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task AnOlderLink_DiesWhenANewerOneIsUsed()
    {
        var first = await RequestLinkAsync();
        _emails.Sent.Clear();
        var second = await RequestLinkAsync();

        await ResetAsync(Browser(), second, NewPassword);

        Assert.Equal(HttpStatusCode.BadRequest, (await Browser().GetAsync(first)).StatusCode);
    }

    [Fact]
    public async Task Reset_EndsTheLockout()
    {
        for (var i = 0; i < 5; i++)
        {
            await LoginAsync("wrong-password");
        }

        Assert.Equal(HttpStatusCode.Forbidden, (await LoginAsync(OAuthBrowser.Password)).StatusCode);

        await ResetAsync(Browser(), await RequestLinkAsync(), NewPassword);

        Assert.Equal(HttpStatusCode.OK, (await LoginAsync(NewPassword)).StatusCode);
    }

    [Fact]
    public async Task AWeakPassword_IsRejected_AndTheLinkStillWorks()
    {
        var link = await RequestLinkAsync();

        var weak = await ResetAsync(Browser(), link, "short");

        Assert.Equal(HttpStatusCode.BadRequest, weak.StatusCode);
        Assert.Contains("ao menos 8 caracteres", await weak.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.OK, (await ResetAsync(Browser(), link, NewPassword)).StatusCode);
    }

    [Theory]
    [InlineData("/account/reset-password?token=forged")]
    [InlineData("/account/reset-password")]
    public async Task AForgedOrMissingToken_IsAnInvalidLink(string url) =>
        Assert.Equal(HttpStatusCode.BadRequest, (await Browser().GetAsync(url)).StatusCode);

    private static string StripTokens(string html) => TokenRegex().Replace(html, string.Empty);

    [GeneratedRegex("name=\"__RequestVerificationToken\" value=\"([^\"]+)\"")]
    private static partial Regex TokenRegex();

    [GeneratedRegex(@"http://\S+/account/reset-password\?token=\S+")]
    private static partial Regex LinkRegex();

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
