using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Web;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Lrf.Auth.ContractTests;

/// <summary>O que o bootstrap de <c>tests/smoke/docker-compose.yml</c> declara.</summary>
internal static class Smoke
{
    public const string BaseUrlVariable = "LRF_AUTH_CONTRACT_BASE_URL";

    public const string Spa = "smoke-spa";
    public const string SpaRedirect = "http://localhost:5199/callback";
    public const string SpaPostLogout = "http://localhost:5199/";
    public const string SpaApi = "smoke-api";
    public const string OtherSpa = "other-spa";
    public const string OtherRedirect = "http://localhost:5199/other-callback";
    public const string OtherApi = "other-api";
    public const string Service = "smoke-service";
    public const string ServiceSecret = "smoke-service-secret-with-32-chars!!";
    public const string Email = "demo@smoke.test";
    public const string Password = "Smoke-password-1";

    public static string? BaseUrl => Environment.GetEnvironmentVariable(BaseUrlVariable)?.TrimEnd('/');
}

/// <summary>Teste de contrato: pulado quando o provedor nao foi indicado.</summary>
public sealed class ContractFactAttribute : FactAttribute
{
    public ContractFactAttribute()
    {
        if (Smoke.BaseUrl is null)
        {
            Skip = $"Defina {Smoke.BaseUrlVariable} com a URL do provedor (compose de tests/smoke).";
        }
    }
}

/// <summary>Um app falando com o provedor so por HTTP: navegador com cookies, PKCE e validacao de token pelo JWKS.</summary>
internal sealed partial class ContractClient : IDisposable
{
    private readonly HttpClientHandler _handler = new() { AllowAutoRedirect = false, CookieContainer = new CookieContainer() };

    public ContractClient()
    {
        Http = new HttpClient(_handler) { BaseAddress = new Uri(Smoke.BaseUrl! + "/") };
    }

    public HttpClient Http { get; }

    public string Verifier { get; } = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));

    public string Challenge => Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(Verifier)));

    public void Dispose()
    {
        Http.Dispose();
        _handler.Dispose();
    }

    public async Task<JsonElement> DiscoveryAsync() =>
        await Http.GetFromJsonAsync<JsonElement>(".well-known/openid-configuration");

    public string AuthorizeUrl(string clientId, string redirect, string scope, string? extra = null) =>
        "oauth/authorize?response_type=code&state=st&nonce=nn"
        + $"&client_id={Uri.EscapeDataString(clientId)}&redirect_uri={Uri.EscapeDataString(redirect)}"
        + $"&scope={Uri.EscapeDataString(scope)}&code_challenge={Challenge}&code_challenge_method=S256{extra}";

    /// <summary>Segue o navegador ate o redirect final para o app (fazendo login se for pedido).</summary>
    public async Task<Uri> AuthorizeAsync(string authorizeUrl)
    {
        var response = await Http.GetAsync(authorizeUrl);
        if (response.StatusCode == HttpStatusCode.Redirect && response.Headers.Location!.AbsolutePath == "/account/login")
        {
            var form = await Http.GetStringAsync(response.Headers.Location);
            var returnUrl = WebUtility.HtmlDecode(Field(form, "returnUrl"));
            var login = await Http.PostAsync("account/login", new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["email"] = Smoke.Email,
                ["password"] = Smoke.Password,
                ["returnUrl"] = returnUrl,
                ["__RequestVerificationToken"] = Field(form, "__RequestVerificationToken"),
            }));
            Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
            response = await Http.GetAsync(login.Headers.Location);
        }

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        return response.Headers.Location!;
    }

    public static string? Query(Uri uri, string name) => HttpUtility.ParseQueryString(uri.Query)[name];

    public Task<HttpResponseMessage> TokenAsync(Dictionary<string, string> form) =>
        Http.PostAsync("oauth/token", new FormUrlEncodedContent(form));

    public async Task<JsonElement> CodeFlowAsync(string clientId, string redirect, string scope)
    {
        var callback = await AuthorizeAsync(AuthorizeUrl(clientId, redirect, scope));
        var code = Query(callback, "code");
        Assert.False(string.IsNullOrEmpty(code), $"sem codigo: {callback}");

        var response = await TokenAsync(new()
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code!,
            ["redirect_uri"] = redirect,
            ["client_id"] = clientId,
            ["code_verifier"] = Verifier,
        });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    /// <summary>Valida como um JwtBearer: assinatura pelo JWKS, issuer do discovery, audiencia e algoritmo.</summary>
    public async Task<JsonWebToken> ValidateAsync(string token, string audience)
    {
        var issuer = (await DiscoveryAsync()).GetProperty("issuer").GetString();
        var keys = new JsonWebKeySet(await Http.GetStringAsync(".well-known/jwks")).GetSigningKeys();
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = issuer,
            ValidAudience = audience,
            IssuerSigningKeys = keys,
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
        });
        Assert.True(result.IsValid, result.Exception?.Message);
        return (JsonWebToken)result.SecurityToken;
    }

    private static string Field(string html, string name) =>
        Regex.Match(html, $"name=\"{Regex.Escape(name)}\" value=\"([^\"]*)\"").Groups[1].Value;
}
