using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.Hosting;

namespace Lrf.Auth.IntegrationTests;

/// <summary>IDP-12: limite de requisicoes por IP em /oauth/token, /account/login e /account/register.</summary>
public sealed class RateLimitTests : IDisposable
{
    private readonly AuthApiFactory _factory = new(Environments.Development, new()
    {
        ["RateLimiting:Login:PermitLimit"] = "3",
        ["RateLimiting:Register:PermitLimit"] = "2",
        ["RateLimiting:Token:PermitLimit"] = "2",
    });

    public void Dispose() => _factory.Dispose();

    private Task<HttpResponseMessage> LoginAsync(HttpClient http) =>
        http.PostAsJsonAsync("/account/login", new { email = "nobody@example.test", password = "whatever-123" });

    [Fact]
    public async Task Login_OverTheLimit_Is429WithRetryAfter()
    {
        var http = _factory.CreateClient();
        for (var i = 0; i < 3; i++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await LoginAsync(http)).StatusCode);
        }

        var response = await LoginAsync(http);

        Assert.Equal(HttpStatusCode.TooManyRequests, response.StatusCode);
        Assert.True(response.Headers.RetryAfter?.Delta > TimeSpan.Zero, "Retry-After em segundos");
    }

    [Fact]
    public async Task Register_HasItsOwnLimit()
    {
        var http = _factory.CreateClient();
        for (var i = 0; i < 2; i++)
        {
            await http.PostAsJsonAsync("/account/register", new { email = $"u{i}@example.test", password = "Correct-horse-1" });
        }

        var response = await http.PostAsJsonAsync("/account/register", new { email = "u9@example.test", password = "Correct-horse-1" });

        Assert.Equal(HttpStatusCode.TooManyRequests, response.StatusCode);
        // O limite do login e outro: continua livre.
        Assert.Equal(HttpStatusCode.Unauthorized, (await LoginAsync(http)).StatusCode);
    }

    [Fact]
    public async Task Token_OverTheLimit_Is429()
    {
        var http = _factory.CreateClient();
        HttpContent Form() => new FormUrlEncodedContent(new Dictionary<string, string> { ["grant_type"] = "client_credentials", ["client_id"] = "x" });
        for (var i = 0; i < 2; i++)
        {
            Assert.NotEqual(HttpStatusCode.TooManyRequests, (await http.PostAsync("/oauth/token", Form())).StatusCode);
        }

        Assert.Equal(HttpStatusCode.TooManyRequests, (await http.PostAsync("/oauth/token", Form())).StatusCode);
    }

    [Fact]
    public async Task OpeningTheLoginPage_AndOtherRoutes_AreNotLimited()
    {
        var http = _factory.CreateClient();

        for (var i = 0; i < 10; i++)
        {
            Assert.Equal(HttpStatusCode.OK, (await http.GetAsync("/account/login")).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await http.GetAsync("/.well-known/openid-configuration")).StatusCode);
        }
    }
}
