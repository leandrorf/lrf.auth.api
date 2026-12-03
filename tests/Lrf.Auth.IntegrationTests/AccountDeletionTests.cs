using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using Lrf.Auth.Api.Setup;
using Lrf.Auth.Application.Abstractions;
using Lrf.Auth.Application.Users;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;

namespace Lrf.Auth.IntegrationTests;

/// <summary>
/// BETA-6 (ADR-0031 do budgetplus.api): a hora do login no token (<c>auth_time</c>), a exclusao da propria conta em
/// <c>/account/delete</c> (login recente, confirmacao, volta ao app so por endereco cadastrado, e-mail e registro) e o
/// comando <c>erase</c> da restauracao.
/// </summary>
public sealed partial class AccountDeletionTests : IAsyncLifetime
{
    private const string Scope = "openid profile offline_access expenses.read";
    private static readonly string AppReturn = ClientSeed.SpaPostLogoutRedirect;

    private readonly MutableClock _clock = new(TimeProvider.System.GetUtcNow());
    private readonly CapturingEmailSender _emails = new();
    private readonly string _erasureLog = Path.Combine(Path.GetTempPath(), $"lrf-erasures-{Guid.NewGuid():N}.log");
    private readonly AuthApiFactory _factory;
    private Guid _userId;

    public AccountDeletionTests()
    {
        _factory = new AuthApiFactory(Environments.Development, new() { ["Erasure:LogPath"] = _erasureLog })
        {
            TestServices = services =>
            {
                services.AddSingleton<TimeProvider>(_clock);
                services.AddSingleton<IEmailSender>(_emails);
            },
        };
    }

    public async Task InitializeAsync()
    {
        await _factory.SeedExpenseTrackingAsync();
        _userId = await OAuthBrowser.RegisterUserAsync(_factory);
    }

    public Task DisposeAsync()
    {
        _factory.Dispose();
        File.Delete(_erasureLog);
        return Task.CompletedTask;
    }

    [Fact]
    public async Task Tokens_CarryTheLoginTime_AndRefreshKeepsIt()
    {
        var loginAt = _clock.GetUtcNow().ToUnixTimeSeconds();
        var browser = new OAuthBrowser(_factory);
        var tokens = await browser.SignInAndGetTokensAsync(Scope);

        var access = Payload(tokens.GetProperty("access_token").GetString()!);
        Assert.Equal(JsonValueKind.Number, access.GetProperty("auth_time").ValueKind);
        Assert.InRange(access.GetProperty("auth_time").GetInt64(), loginAt - 5, loginAt + 5);
        Assert.Equal(access.GetProperty("auth_time").GetInt64(), Payload(tokens.GetProperty("id_token").GetString()!).GetProperty("auth_time").GetInt64());

        // Renovar nao e entrar de novo: a hora do login continua a mesma.
        _clock.Advance(TimeSpan.FromMinutes(5));
        var refreshed = await browser.RefreshAsync(tokens.GetProperty("refresh_token").GetString()!);
        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
        var renewed = await refreshed.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(
            access.GetProperty("auth_time").GetInt64(),
            Payload(renewed.GetProperty("access_token").GetString()!).GetProperty("auth_time").GetInt64());
    }

    [Fact]
    public async Task DeletePage_WithoutSession_GoesToLoginAndComesBack()
    {
        var browser = new OAuthBrowser(_factory);
        var response = await browser.Http.GetAsync(DeleteUrl(withApp: true));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = OAuthBrowser.PathAndQuery(response.Headers.Location!);
        Assert.StartsWith("/account/login?", location, StringComparison.Ordinal);
        Assert.Equal(DeleteUrl(withApp: true), QueryHelpers.ParseQuery(location.Split('?', 2)[1])["returnUrl"].ToString());
    }

    [Fact]
    public async Task Delete_RecentLogin_RemovesEverythingAndReturnsToTheApp()
    {
        var browser = new OAuthBrowser(_factory);
        var tokens = await browser.SignInAndGetTokensAsync(Scope);

        var page = await browser.Http.GetStringAsync(DeleteUrl(withApp: true));
        Assert.Contains("id=\"delete-confirm\"", page);
        Assert.Contains("ana@example.test", page);

        var response = await PostDeleteAsync(browser, page, confirm: true, ClientSeed.SpaClientId, AppReturn);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(AppReturn, response.Headers.Location!.AbsoluteUri);

        using (var scope = _factory.Services.CreateScope())
        {
            Assert.Null(await scope.ServiceProvider.GetRequiredService<IUserRepository>().GetByIdAsync(_userId, default));
            Assert.Empty(await ToListAsync(scope.ServiceProvider.GetRequiredService<IOpenIddictTokenManager>().FindBySubjectAsync(_userId.ToString())));
            Assert.Empty(await ToListAsync(scope.ServiceProvider.GetRequiredService<IOpenIddictAuthorizationManager>().FindBySubjectAsync(_userId.ToString())));
        }

        // A sessao, o refresh token e a senha deixam de valer.
        var security = await browser.Http.GetAsync("/account/security");
        Assert.True(OAuthBrowser.IsLoginPage(security.Headers.Location!));
        var refreshed = await browser.RefreshAsync(tokens.GetProperty("refresh_token").GetString()!);
        Assert.Equal(HttpStatusCode.BadRequest, refreshed.StatusCode);
        var login = await new OAuthBrowser(_factory).LoginAsync(OAuthBrowser.Email, "/account/security");
        Assert.NotEqual(HttpStatusCode.Redirect, login.StatusCode);

        var email = Assert.Single(_emails.Sent);
        Assert.Equal(OAuthBrowser.Email, email.To);
        Assert.Equal("Sua conta foi excluida", email.Subject);

        // So o id e a data no registro, sem o e-mail.
        var line = Assert.Single(await File.ReadAllLinesAsync(_erasureLog));
        Assert.StartsWith(_userId.ToString("D") + " ", line, StringComparison.Ordinal);
        Assert.DoesNotContain("@", line, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Delete_WithoutTheConfirmation_IsRefused()
    {
        var browser = new OAuthBrowser(_factory);
        await browser.SignInAndGetTokensAsync(Scope);
        var page = await browser.Http.GetStringAsync(DeleteUrl(withApp: false));

        var response = await PostDeleteAsync(browser, page, confirm: false);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("Marque que entende", await response.Content.ReadAsStringAsync());
        await AssertUserExistsAsync();
    }

    [Fact]
    public async Task Delete_ReturnAddressTheAppDidNotRegister_StaysOnTheProvider()
    {
        var browser = new OAuthBrowser(_factory);
        await browser.SignInAndGetTokensAsync(Scope);
        var page = await browser.Http.GetStringAsync(DeleteUrl(withApp: false));

        var response = await PostDeleteAsync(browser, page, confirm: true, ClientSeed.SpaClientId, "https://evil.example/");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("id=\"account-deleted\"", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Delete_OldLogin_AsksToSignInAgain()
    {
        var browser = new OAuthBrowser(_factory);
        await browser.SignInAndGetTokensAsync(Scope);
        _clock.Advance(TimeSpan.FromMinutes(11));

        var page = await browser.Http.GetStringAsync(DeleteUrl(withApp: true));
        Assert.Contains("id=\"delete-reauthenticate\"", page);

        // Mesmo forjando o POST com a confirmacao, sem login recente nada e apagado.
        var forced = await PostDeleteAsync(browser, page, confirm: true, ClientSeed.SpaClientId, AppReturn);
        Assert.Equal(HttpStatusCode.Forbidden, forced.StatusCode);
        await AssertUserExistsAsync();

        // "Entrar de novo" encerra a sessao e manda ao login, que volta para a exclusao.
        var again = await browser.Http.PostAsync(AccountDeletionPathFor("reauthenticate"), new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = Antiforgery(page),
            ["client_id"] = ClientSeed.SpaClientId,
            ["post_logout_redirect_uri"] = AppReturn,
        }));
        Assert.Equal(HttpStatusCode.Redirect, again.StatusCode);
        var returnUrl = QueryHelpers.ParseQuery(OAuthBrowser.PathAndQuery(again.Headers.Location!).Split('?', 2)[1])["returnUrl"].ToString();
        Assert.Equal(DeleteUrl(withApp: true), returnUrl);

        var login = await browser.LoginAsync(OAuthBrowser.Email, returnUrl);
        Assert.Equal(DeleteUrl(withApp: true), OAuthBrowser.PathAndQuery(login.Headers.Location!));
        Assert.Contains("id=\"delete-confirm\"", await browser.Http.GetStringAsync(returnUrl));
    }

    [Fact]
    public async Task SecurityPage_LinksToTheDeletion()
    {
        var browser = new OAuthBrowser(_factory);
        await browser.SignInAndGetTokensAsync(Scope);

        Assert.Contains("id=\"account-delete-link\"", await browser.Http.GetStringAsync("/account/security"));
    }

    [Fact]
    public async Task EraseCommand_DeletesWithoutEmailOrRecord_AndIsIdempotent()
    {
        var output = new StringWriter();

        Assert.Equal(0, await EraseCommand.RunAsync(_factory.Services, _userId.ToString(), output));
        Assert.Equal(0, await EraseCommand.RunAsync(_factory.Services, _userId.ToString(), output));
        Assert.Equal(2, await EraseCommand.RunAsync(_factory.Services, "nao-e-um-id", output));

        using var scope = _factory.Services.CreateScope();
        Assert.Null(await scope.ServiceProvider.GetRequiredService<IUserRepository>().GetByIdAsync(_userId, default));
        Assert.Empty(_emails.Sent);
        Assert.False(File.Exists(_erasureLog));
        Assert.Contains($"Conta {_userId} excluida.", output.ToString());
        Assert.Contains($"Conta {_userId} nao existe", output.ToString());
    }

    [Fact]
    public void EraseCommand_IsTakenOutOfTheArguments()
    {
        string[] args = ["erase", "abc", "--Logging:LogLevel:Default=Warning"];

        Assert.Equal("abc", EraseCommand.Parse(ref args));
        Assert.Equal(["--Logging:LogLevel:Default=Warning"], args);

        string[] server = ["--urls", "http://+:8080"];
        Assert.Null(EraseCommand.Parse(ref server));
        Assert.Equal(2, server.Length);
    }

    private static string DeleteUrl(bool withApp) =>
        withApp
            ? $"/account/delete?client_id={Uri.EscapeDataString(ClientSeed.SpaClientId)}&post_logout_redirect_uri={Uri.EscapeDataString(AppReturn)}"
            : "/account/delete";

    private static string AccountDeletionPathFor(string action) => $"/account/delete/{action}";

    private static Task<HttpResponseMessage> PostDeleteAsync(
        OAuthBrowser browser, string page, bool confirm, string? clientId = null, string? postLogoutRedirectUri = null)
    {
        var fields = new Dictionary<string, string> { ["__RequestVerificationToken"] = Antiforgery(page) };
        if (confirm)
        {
            fields["confirm"] = "on";
        }

        if (clientId is not null && postLogoutRedirectUri is not null)
        {
            fields["client_id"] = clientId;
            fields["post_logout_redirect_uri"] = postLogoutRedirectUri;
        }

        return browser.Http.PostAsync("/account/delete", new FormUrlEncodedContent(fields));
    }

    private async Task AssertUserExistsAsync()
    {
        using var scope = _factory.Services.CreateScope();
        Assert.NotNull(await scope.ServiceProvider.GetRequiredService<IUserRepository>().GetByIdAsync(_userId, default));
    }

    private static JsonElement Payload(string jwt) =>
        JsonDocument.Parse(Base64UrlEncoder.Decode(jwt.Split('.')[1])).RootElement;

    private static async Task<List<object>> ToListAsync(IAsyncEnumerable<object> items)
    {
        var list = new List<object>();
        await foreach (var item in items)
        {
            list.Add(item);
        }

        return list;
    }

    private static string Antiforgery(string html) => TokenRegex().Match(html).Groups[1].Value;

    [GeneratedRegex("name=\"__RequestVerificationToken\" value=\"([^\"]+)\"")]
    private static partial Regex TokenRegex();

    private sealed class MutableClock(DateTimeOffset start) : TimeProvider
    {
        private DateTimeOffset _now = start;

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan by) => _now += by;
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
