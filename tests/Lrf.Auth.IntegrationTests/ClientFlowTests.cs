using System.Net;
using System.Text.Json;
using Lrf.Auth.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Lrf.Auth.IntegrationTests;

/// <summary>
/// IDP-5: o que o cadastro do cliente impoe no protocolo, aplicado pelo OpenIddict (redirect cadastrado, PKCE,
/// escopos permitidos, segredo em hash) e pelo CORS do token. Ate a IDP-6 os fluxos nao sao tratados: um pedido
/// que passa em todas as validacoes para em "not handled".
/// </summary>
public sealed class ClientFlowTests : IAsyncLifetime
{
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    private readonly AuthApiFactory _factory = new();
    private HttpClient _http = null!;

    public async Task InitializeAsync()
    {
        await _factory.SeedExpenseTrackingAsync();
        _http = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
    }

    public Task DisposeAsync()
    {
        _factory.Dispose();
        return Task.CompletedTask;
    }

    private static string Authorize(
        string clientId = ClientSeed.SpaClientId,
        string redirect = ClientSeed.SpaRedirect,
        string scope = "openid expenses.read",
        bool pkce = true) =>
        "/oauth/authorize?response_type=code&state=s"
        + $"&client_id={Uri.EscapeDataString(clientId)}"
        + $"&redirect_uri={Uri.EscapeDataString(redirect)}"
        + $"&scope={Uri.EscapeDataString(scope)}"
        + (pkce ? $"&code_challenge={Challenge}&code_challenge_method=S256" : string.Empty);

    private static async Task AssertPassedValidationAsync(HttpResponseMessage response)
    {
        // Passou em todas as validacoes do OpenIddict; a emissao do codigo/token e a IDP-6.
        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Contains("was not handled", await response.Content.ReadAsStringAsync());
    }

    private static async Task AssertRejectedAsync(HttpResponseMessage response, string error, string descriptionFragment)
    {
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains($"error:{error}", body);
        Assert.Contains(descriptionFragment, body);
    }

    // ---- Cliente publico (SPA) ----

    [Fact]
    public async Task PublicClient_WithItsRedirect_Pkce_AndAllowedScopes_PassesValidation() =>
        await AssertPassedValidationAsync(await _http.GetAsync(Authorize(scope: "openid profile offline_access expenses.read expenses.write")));

    [Fact]
    public async Task PublicClient_WithAnotherRedirect_IsRejectedWithoutRedirecting() =>
        await AssertRejectedAsync(await _http.GetAsync(Authorize(redirect: "http://localhost:5173/other")), "invalid_request", "'redirect_uri'");

    [Fact]
    public async Task PublicClient_WithoutPkce_IsRejected() =>
        await AssertRejectedAsync(await _http.GetAsync(Authorize(pkce: false)), "invalid_request", "'code_challenge'");

    [Fact]
    public async Task PublicClient_AskingForAScopeItIsNotAllowed_IsRejected() =>
        // events.read existe (recurso expense-tracking-api), mas e so do cliente de servico.
        await AssertRejectedAsync(await _http.GetAsync(Authorize(scope: "openid events.read")), "invalid_request", "not allowed to use the specified scope");

    [Fact]
    public async Task UnknownClient_IsRejected() =>
        await AssertRejectedAsync(await _http.GetAsync(Authorize(clientId: "nope")), "invalid_request", "'client_id'");

    [Fact]
    public async Task ConfidentialClient_WithoutTheAuthorizationCodeGrant_CannotUseTheAuthorizationEndpoint()
    {
        var response = await _http.GetAsync(Authorize(clientId: ClientSeed.ServiceClientId, scope: "events.read"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    // ---- Cliente confidencial ----

    private Task<HttpResponseMessage> ClientCredentialsAsync(string secret, string clientId = ClientSeed.ServiceClientId) =>
        _http.PostAsync("/oauth/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = clientId,
            ["client_secret"] = secret,
            ["scope"] = "events.read",
        }));

    [Fact]
    public async Task ConfidentialClient_WithTheRightSecret_PassesAuthentication() =>
        await AssertPassedValidationAsync(await ClientCredentialsAsync(ClientSeed.ServiceSecret));

    [Fact]
    public async Task ConfidentialClient_WithAWrongSecret_IsInvalidClient()
    {
        var response = await ClientCredentialsAsync("wrong-secret-wrong-secret-wrong-secret");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;
        Assert.Equal("invalid_client", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task PublicClient_CannotUseClientCredentials()
    {
        var response = await ClientCredentialsAsync("anything", ClientSeed.SpaClientId);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task ConfidentialSecret_IsStoredHashed()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();

        var stored = await db.Set<OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreApplication<Guid>>()
            .Where(a => a.ClientId == ClientSeed.ServiceClientId)
            .Select(a => a.ClientSecret)
            .SingleAsync();

        Assert.False(string.IsNullOrEmpty(stored));
        Assert.DoesNotContain(ClientSeed.ServiceSecret, stored);
    }

    // ---- CORS do /oauth/token ----

    private Task<HttpResponseMessage> PreflightAsync(string origin)
    {
        var request = new HttpRequestMessage(HttpMethod.Options, "/oauth/token");
        request.Headers.Add("Origin", origin);
        request.Headers.Add("Access-Control-Request-Method", "POST");
        request.Headers.Add("Access-Control-Request-Headers", "content-type");
        return _http.SendAsync(request);
    }

    private static string? AllowedOrigin(HttpResponseMessage response) =>
        response.Headers.TryGetValues("Access-Control-Allow-Origin", out var values) ? values.Single() : null;

    [Fact]
    public async Task Cors_AcceptsTheOriginOfAnActiveClientRedirect()
    {
        var response = await PreflightAsync(ClientSeed.SpaOrigin);

        Assert.Equal(ClientSeed.SpaOrigin, AllowedOrigin(response));
    }

    [Theory]
    [InlineData("http://evil.test")]
    [InlineData("http://localhost:5174")]
    [InlineData("https://localhost:5173")]
    public async Task Cors_RejectsAnyOtherOrigin(string origin) =>
        Assert.Null(AllowedOrigin(await PreflightAsync(origin)));

    [Fact]
    public async Task Cors_IsAppliedToTheActualTokenRequestToo()
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "/oauth/token")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["grant_type"] = "refresh_token" }),
        };
        request.Headers.Add("Origin", ClientSeed.SpaOrigin);

        var response = await _http.SendAsync(request);

        Assert.Equal(ClientSeed.SpaOrigin, AllowedOrigin(response));
    }
}
