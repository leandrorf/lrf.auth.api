using System.Net;
using Lrf.Auth.Api.Endpoints;
using Lrf.Auth.Application.Clients;
using Lrf.Auth.Domain.Clients;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace Lrf.Auth.IntegrationTests;

/// <summary>IDP-9: a tela de login e a de cadastro mostram o app que pediu o acesso, com logo e cor.</summary>
public sealed class BrandingTests : IAsyncLifetime
{
    private const string Logo = "https://cdn.example.test/meu-app.png";

    private readonly AuthApiFactory _factory = new();
    private HttpClient _http = null!;

    public async Task InitializeAsync()
    {
        await _factory.SeedExpenseTrackingAsync();
        using var scope = _factory.Services.CreateScope();
        var register = scope.ServiceProvider.GetRequiredService<RegisterClientHandler>();
        var branded = await register.HandleAsync(new RegisterClientCommand(
            "meu-app", ClientType.Public, "Meu <App>", [ClientSeed.SpaRedirect], [], [GrantTypes.AuthorizationCode],
            ["openid"], null, Logo, "#10B981"), default);
        Assert.True(branded.IsSuccess, branded.IsFailure ? branded.Error.Description : null);

        _http = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
    }

    public Task DisposeAsync()
    {
        _factory.Dispose();
        return Task.CompletedTask;
    }

    private static string ReturnUrl(string clientId) =>
        Uri.EscapeDataString($"/oauth/authorize?response_type=code&client_id={clientId}&redirect_uri={Uri.EscapeDataString(ClientSeed.SpaRedirect)}");

    [Fact]
    public async Task Login_ShowsTheAppName_LogoAndColor()
    {
        var html = await _http.GetStringAsync("/account/login?returnUrl=" + ReturnUrl("meu-app"));

        Assert.Contains("<title>Entrar em Meu &lt;App&gt;</title>", html);
        Assert.Contains("Entrar em <span class=\"app\">Meu &lt;App&gt;</span>", html);
        Assert.Contains($"<img class=\"logo\" src=\"{Logo}\" alt=\"\"", html);
        Assert.Contains("background: #10b981; color: #0f172a;", html);
        Assert.DoesNotContain("<App>", html);
    }

    [Fact]
    public async Task Register_ShowsTheAppToo()
    {
        var html = await _http.GetStringAsync("/account/register?returnUrl=" + ReturnUrl("meu-app"));

        Assert.Contains("Criar conta em <span class=\"app\">Meu &lt;App&gt;</span>", html);
        Assert.Contains(Logo, html);
    }

    [Fact]
    public async Task AppWithoutLogoOrColor_ShowsOnlyTheName()
    {
        var html = await _http.GetStringAsync("/account/login?returnUrl=" + ReturnUrl(ClientSeed.SpaClientId));

        Assert.Contains("Entrar em <span class=\"app\">Expense Tracking</span>", html);
        Assert.DoesNotContain("<img", html);
        Assert.DoesNotContain("button, button:hover", html);
    }

    [Theory]
    [InlineData("/account/login")]
    [InlineData("/account/login?returnUrl=%2Foauth%2Fauthorize%3Fclient_id%3Dnope")]
    [InlineData("/account/login?returnUrl=%2Fsomewhere-else%3Fclient_id%3Dmeu-app")]
    public async Task WithoutAKnownApp_TheScreenHasTheProviderLook(string url)
    {
        var html = await _http.GetStringAsync(url);

        Assert.Contains("<h1>Entrar</h1>", html);
        Assert.DoesNotContain("Entrar em", html);
    }

    [Fact]
    public async Task ADeactivatedApp_IsNotShown()
    {
        using (var scope = _factory.Services.CreateScope())
        {
            await scope.ServiceProvider.GetRequiredService<SetClientActiveHandler>().HandleAsync("meu-app", false, default);
        }

        var html = await _http.GetStringAsync("/account/login?returnUrl=" + ReturnUrl("meu-app"));

        Assert.Contains("<h1>Entrar</h1>", html);
    }

    [Fact]
    public async Task TheAuthorizationFlow_LandsOnTheBrandedLogin()
    {
        var browser = new OAuthBrowser(_factory);
        var authorize = await browser.Http.GetAsync(browser.AuthorizeUrl("openid", clientId: "meu-app"));
        Assert.Equal(HttpStatusCode.Redirect, authorize.StatusCode);

        var html = await browser.Http.GetStringAsync(authorize.Headers.Location);

        Assert.Contains("Entrar em <span class=\"app\">Meu &lt;App&gt;</span>", html);
    }

    [Theory]
    [InlineData("#ffffff", "#0f172a")]
    [InlineData("#000000", "#ffffff")]
    [InlineData("#10b981", "#0f172a")]
    [InlineData("#1e3a8a", "#ffffff")]
    public void ButtonText_UsesTheColorWithMoreContrast(string background, string expected) =>
        Assert.Equal(expected, AccountPages.ContrastText(background));
}
