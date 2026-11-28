using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Lrf.Auth.Application.Users;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Lrf.Auth.IntegrationTests;

/// <summary>
/// Um navegador (cookies, sem seguir redirects) que faz o Authorization Code + PKCE de ponta a ponta pela tela de
/// login real, e ajuda a validar tokens como as APIs validam (JWKS, issuer, audiencia).
/// </summary>
internal sealed partial class OAuthBrowser(AuthApiFactory factory)
{
    public const string Email = "ana@example.test";
    public const string Password = "Correct-horse-1";

    public HttpClient Http { get; } = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

    public string Verifier { get; } = Base64Url(RandomNumberGenerator.GetBytes(32));

    public string Challenge => Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(Verifier)));

    public static async Task<Guid> RegisterUserAsync(AuthApiFactory factory, string email = Email)
    {
        using var scope = factory.Services.CreateScope();
        var result = await scope.ServiceProvider.GetRequiredService<RegisterUserHandler>()
            .HandleAsync(new RegisterUserCommand(email, Password, "Ana"), default);
        return result.Value.UserId;
    }

    public string AuthorizeUrl(string scope, string clientId = ClientSeed.SpaClientId, string redirect = ClientSeed.SpaRedirect, string? extra = null) =>
        "/oauth/authorize?response_type=code&state=xyz&nonce=n-0S6"
        + $"&client_id={Uri.EscapeDataString(clientId)}"
        + $"&redirect_uri={Uri.EscapeDataString(redirect)}"
        + $"&scope={Uri.EscapeDataString(scope)}"
        + $"&code_challenge={Challenge}&code_challenge_method=S256"
        + extra;

    /// <summary>Segue o fluxo do navegador ate o redirect final para o app e devolve os parametros dele.</summary>
    public async Task<Dictionary<string, string>> AuthorizeAsync(string authorizeUrl, bool loginIfAsked = true, string email = Email)
    {
        var response = await Http.GetAsync(authorizeUrl);
        if (response.StatusCode == HttpStatusCode.Redirect && IsLoginPage(response.Headers.Location!))
        {
            Assert.True(loginIfAsked, "O provedor pediu login quando nao devia.");
            var returnUrl = QueryHelpers.ParseQuery(PathAndQuery(response.Headers.Location!).Split('?', 2)[1])["returnUrl"].ToString();
            var login = await LoginAsync(email, returnUrl);
            Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
            response = await Http.GetAsync(login.Headers.Location);
        }

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = response.Headers.Location!;
        Assert.StartsWith(ClientSeed.SpaRedirect, location.GetLeftPart(UriPartial.Path));
        return QueryHelpers.ParseQuery(location.Query).ToDictionary(p => p.Key, p => p.Value.ToString());
    }

    public async Task<HttpResponseMessage> LoginAsync(string email, string returnUrl)
    {
        var html = await Http.GetStringAsync("/account/login?returnUrl=" + Uri.EscapeDataString(returnUrl));
        var token = TokenRegex().Match(html).Groups[1].Value;
        return await Http.PostAsync("/account/login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["email"] = email,
            ["password"] = Password,
            ["returnUrl"] = returnUrl,
            ["__RequestVerificationToken"] = token,
        }));
    }

    public Task<HttpResponseMessage> ExchangeCodeAsync(string code, string clientId = ClientSeed.SpaClientId, string? verifier = null) =>
        Http.PostAsync("/oauth/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = ClientSeed.SpaRedirect,
            ["client_id"] = clientId,
            ["code_verifier"] = verifier ?? Verifier,
        }));

    public Task<HttpResponseMessage> RefreshAsync(string refreshToken) =>
        Http.PostAsync("/oauth/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refreshToken,
            ["client_id"] = ClientSeed.SpaClientId,
        }));

    /// <summary>Codigo -> tokens, pelo fluxo completo com login.</summary>
    public async Task<JsonElement> SignInAndGetTokensAsync(string scope)
    {
        var callback = await AuthorizeAsync(AuthorizeUrl(scope));
        var response = await ExchangeCodeAsync(callback["code"]);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    /// <summary>Valida como o JwtBearer das APIs do expense.tracking: assinatura pelo JWKS, issuer, audiencia e validade.</summary>
    public async Task<JsonWebToken> ValidateAccessTokenAsync(string token, string audience)
    {
        var discovery = await Http.GetFromJsonAsync<JsonElement>("/.well-known/openid-configuration");
        var jwks = new JsonWebKeySet(await Http.GetStringAsync("/.well-known/jwks"));

        var result = await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = discovery.GetProperty("issuer").GetString(),
            ValidAudience = audience,
            IssuerSigningKeys = jwks.GetSigningKeys(),
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
        });

        Assert.True(result.IsValid, result.Exception?.Message);
        return (JsonWebToken)result.SecurityToken;
    }

    public static JsonWebToken Read(string token) => new(token);

    /// <summary>O cookie handler manda para o login com URL absoluta do provedor; o que importa e o caminho.</summary>
    public static string PathAndQuery(Uri location) => location.IsAbsoluteUri ? location.PathAndQuery : location.OriginalString;

    public static bool IsLoginPage(Uri location) =>
        PathAndQuery(location).StartsWith("/account/login", StringComparison.Ordinal);

    private static string Base64Url(byte[] bytes) => Base64UrlEncoder.Encode(bytes);

    [GeneratedRegex("name=\"__RequestVerificationToken\" value=\"([^\"]+)\"")]
    private static partial Regex TokenRegex();
}
