using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;

namespace Lrf.Auth.IntegrationTests;

/// <summary>O servidor sobe configurado pela ADR-0015: rotas de hoje, fluxos do MVP, PKCE S256 e chave RS256.</summary>
public sealed class DiscoveryTests(AuthApiFactory factory) : IClassFixture<AuthApiFactory>
{
    private async Task<JsonElement> GetJsonAsync(string path)
    {
        var response = await factory.CreateClient().GetAsync(path);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    private static string[] Strings(JsonElement element, string property) =>
        element.GetProperty(property).EnumerateArray().Select(e => e.GetString()!).ToArray();

    [Fact]
    public async Task Discovery_KeepsTheOAuthRoutesOfTheExpenseIdentity()
    {
        var discovery = await GetJsonAsync("/.well-known/openid-configuration");

        Assert.StartsWith(AuthApiFactory.Issuer, discovery.GetProperty("issuer").GetString());
        // O OpenIddict monta a URL dos endpoints a partir do host da requisicao; o que e contrato e o caminho.
        Assert.Equal("/oauth/authorize", new Uri(discovery.GetProperty("authorization_endpoint").GetString()!).AbsolutePath);
        Assert.Equal("/oauth/token", new Uri(discovery.GetProperty("token_endpoint").GetString()!).AbsolutePath);
    }

    [Fact]
    public async Task Discovery_AnnouncesTheMvpFlows_AndOnlyS256Pkce()
    {
        var discovery = await GetJsonAsync("/.well-known/openid-configuration");

        Assert.Equal(
            ["authorization_code", "client_credentials", "refresh_token"],
            Strings(discovery, "grant_types_supported").Order());
        Assert.Equal(["S256"], Strings(discovery, "code_challenge_methods_supported"));
    }

    [Fact]
    public async Task Jwks_PublishesAnRs256SigningKeyWithKid()
    {
        var discovery = await GetJsonAsync("/.well-known/openid-configuration");
        var jwksPath = new Uri(discovery.GetProperty("jwks_uri").GetString()!).AbsolutePath;

        var key = Assert.Single((await GetJsonAsync(jwksPath)).GetProperty("keys").EnumerateArray());

        Assert.Equal("RSA", key.GetProperty("kty").GetString());
        Assert.Equal("RS256", key.GetProperty("alg").GetString());
        Assert.Equal("sig", key.GetProperty("use").GetString());
        Assert.False(string.IsNullOrEmpty(key.GetProperty("kid").GetString()));
    }
}

/// <summary>ADR-0015, decisao 6: fora de desenvolvimento as chaves vem da configuracao, ou o provedor nao sobe.</summary>
public sealed class KeyConfigurationTests
{
    [Fact]
    public void InProduction_WithoutKeys_TheProviderDoesNotStart()
    {
        using var factory = new AuthApiFactory("Production", []);

        var ex = Assert.Throws<InvalidOperationException>(() => factory.CreateClient());

        Assert.Contains("Keys:SigningKeyPem", ex.Message);
    }

    [Fact]
    public async Task InProduction_WithKeys_TheJwksPublishesTheConfiguredKey()
    {
        using var rsa = RSA.Create(2048);
        using var factory = new AuthApiFactory("Production", new()
        {
            ["Keys:SigningKeyPem"] = rsa.ExportRSAPrivateKeyPem(),
            ["Keys:SigningKeyId"] = "test-key",
            ["Keys:EncryptionKey"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
        });

        var jwks = await factory.CreateClient().GetFromJsonAsync<JsonElement>("/.well-known/jwks");

        var key = Assert.Single(jwks.GetProperty("keys").EnumerateArray());
        Assert.Equal("test-key", key.GetProperty("kid").GetString());
        Assert.Equal(
            Convert.ToBase64String(rsa.ExportParameters(false).Modulus!).TrimEnd('=').Replace('+', '-').Replace('/', '_'),
            key.GetProperty("n").GetString());
    }
}
