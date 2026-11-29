using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Lrf.Auth.Application.Abstractions;
using Lrf.Auth.Application.Users;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Lrf.Auth.IntegrationTests;

/// <summary>
/// Endurecimento: cabecalhos de seguranca, IP do cliente atras de proxy e senha redefinida derrubando sessoes e
/// refresh tokens.
/// </summary>
public sealed class HardeningTests : IAsyncLifetime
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

    private async Task ResetPasswordAsync()
    {
        using var scope = _factory.Services.CreateScope();
        var services = scope.ServiceProvider;
        var user = (await services.GetRequiredService<IUserRepository>().GetByEmailAsync(
            Lrf.Auth.Domain.Users.Email.Create(OAuthBrowser.Email).Value, default))!;
        var token = services.GetRequiredService<IPasswordResetTokens>().Issue(user, DateTimeOffset.UtcNow.AddMinutes(5));
        var result = await services.GetRequiredService<ResetPasswordHandler>()
            .HandleAsync(new ResetPasswordCommand(token, "Brand-new-pass-2"), default);
        Assert.True(result.IsSuccess);
    }

    [Theory]
    [InlineData("/account/login")]
    [InlineData("/account/forgot-password")]
    [InlineData("/.well-known/openid-configuration")]
    public async Task EveryResponse_CarriesTheSecurityHeaders(string path)
    {
        var response = await _factory.CreateClient().GetAsync(path);

        Assert.Equal("DENY", Assert.Single(response.Headers.GetValues("X-Frame-Options")));
        Assert.Equal("nosniff", Assert.Single(response.Headers.GetValues("X-Content-Type-Options")));
        Assert.Equal("no-referrer", Assert.Single(response.Headers.GetValues("Referrer-Policy")));
        Assert.Contains("frame-ancestors 'none'", Assert.Single(response.Headers.GetValues("Content-Security-Policy")));
    }

    [Fact]
    public async Task ResettingThePassword_EndsTheOpenSessions()
    {
        var browser = new OAuthBrowser(_factory);
        Assert.Equal(HttpStatusCode.Redirect, (await browser.LoginAsync(OAuthBrowser.Email, "/")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await browser.Http.GetAsync("/account/me")).StatusCode);

        await ResetPasswordAsync();

        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.Http.GetAsync("/account/me")).StatusCode);
    }

    [Fact]
    public async Task ResettingThePassword_KillsTheRefreshTokens()
    {
        var browser = new OAuthBrowser(_factory);
        var tokens = await browser.SignInAndGetTokensAsync("openid offline_access expenses.read");
        var refresh = tokens.GetProperty("refresh_token").GetString()!;

        await ResetPasswordAsync();

        var response = await browser.RefreshAsync(refresh);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_grant", (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
    }

    [Fact]
    public async Task WithoutAReset_TheRefreshTokenKeepsWorking()
    {
        var browser = new OAuthBrowser(_factory);
        var tokens = await browser.SignInAndGetTokensAsync("openid offline_access expenses.read");

        var response = await browser.RefreshAsync(tokens.GetProperty("refresh_token").GetString()!);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Theory]
    [InlineData(true, HttpStatusCode.Unauthorized)]   // cada X-Forwarded-For e um cliente: o segundo ainda cabe
    [InlineData(false, HttpStatusCode.TooManyRequests)] // sem proxy confiavel o cabecalho e ignorado: mesmo IP
    public async Task TheRateLimit_UsesTheForwardedIp_OnlyFromATrustedProxy(bool trustProxy, HttpStatusCode second)
    {
        var settings = new Dictionary<string, string?> { ["RateLimiting:Login:PermitLimit"] = "1" };
        if (trustProxy)
        {
            settings["ForwardedHeaders:KnownProxies:0"] = "10.0.0.1";
        }

        using var factory = new AuthApiFactory(Environments.Development, settings);
        // O TestServer nao tem conexao de verdade: a requisicao chega "do proxy" 10.0.0.1.
        using var proxied = factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.AddSingleton<IStartupFilter, FromProxy>()));
        var http = proxied.CreateClient();

        Task<HttpResponseMessage> LoginFrom(string ip)
        {
            var request = new HttpRequestMessage(HttpMethod.Post, "/account/login")
            {
                Content = JsonContent.Create(new { email = "nobody@example.test", password = "whatever-123" }),
            };
            request.Headers.Add("X-Forwarded-For", ip);
            return http.SendAsync(request);
        }

        Assert.Equal(HttpStatusCode.Unauthorized, (await LoginFrom("203.0.113.1")).StatusCode);
        Assert.Equal(second, (await LoginFrom("203.0.113.2")).StatusCode);
    }

    private sealed class FromProxy : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((context, nextMiddleware) =>
            {
                context.Connection.RemoteIpAddress = IPAddress.Parse("10.0.0.1");
                return nextMiddleware(context);
            });
            next(app);
        };
    }
}
