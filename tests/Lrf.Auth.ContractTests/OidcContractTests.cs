using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace Lrf.Auth.ContractTests;

/// <summary>
/// IDP-10: o contrato OIDC que os apps usam, provado de fora contra o container real. Mudar qualquer coisa que
/// quebre estes testes e versao major (ADR-0015, decisao 8).
/// </summary>
public sealed class OidcContractTests
{
    // ---- Discovery e JWKS ----

    [ContractFact]
    public async Task Discovery_PublishesTheEndpointsAndCapabilitiesTheAppsUse()
    {
        using var app = new ContractClient();
        var discovery = await app.DiscoveryAsync();

        var issuer = discovery.GetProperty("issuer").GetString()!;
        Assert.StartsWith(Smoke.BaseUrl!, issuer);
        foreach (var (endpoint, path) in new[]
                 {
                     ("authorization_endpoint", "/oauth/authorize"),
                     ("token_endpoint", "/oauth/token"),
                     ("userinfo_endpoint", "/oauth/userinfo"),
                     ("revocation_endpoint", "/oauth/revoke"),
                     ("end_session_endpoint", "/oauth/logout"),
                     ("jwks_uri", "/.well-known/jwks"),
                 })
        {
            Assert.Equal(path, new Uri(discovery.GetProperty(endpoint).GetString()!).AbsolutePath);
        }

        Assert.Equal(["S256"], discovery.GetProperty("code_challenge_methods_supported").EnumerateArray().Select(e => e.GetString()));
        Assert.Contains("RS256", discovery.GetProperty("id_token_signing_alg_values_supported").EnumerateArray().Select(e => e.GetString()));
    }

    [ContractFact]
    public async Task Jwks_PublishesRs256KeysWithKid()
    {
        using var app = new ContractClient();
        var jwks = await app.Http.GetFromJsonAsync<JsonElement>(".well-known/jwks");

        var keys = jwks.GetProperty("keys").EnumerateArray().ToList();
        Assert.NotEmpty(keys);
        Assert.All(keys, k =>
        {
            Assert.Equal("RSA", k.GetProperty("kty").GetString());
            Assert.Equal("RS256", k.GetProperty("alg").GetString());
            Assert.False(string.IsNullOrEmpty(k.GetProperty("kid").GetString()));
        });
    }

    // ---- Authorization Code + PKCE e as claims ----

    [ContractFact]
    public async Task CodeFlow_GivesTokensWithTheClaimsTheApisRead()
    {
        using var app = new ContractClient();
        var tokens = await app.CodeFlowAsync(Smoke.Spa, Smoke.SpaRedirect, "openid offline_access smoke.read");

        var access = await app.ValidateAsync(tokens.GetProperty("access_token").GetString()!, Smoke.SpaApi);

        Assert.Equal("at+jwt", access.Typ);
        Assert.True(Guid.TryParse(access.Subject, out _), "sub precisa ser o GUID da conta");
        Assert.Equal(Smoke.Spa, access.GetClaim("client_id").Value);
        Assert.Equal([Smoke.SpaApi], access.Audiences);
        // A claim scope e uma string unica separada por espaco (os servicos do expense.tracking leem assim).
        var scope = Assert.Single(access.Claims, c => c.Type == "scope").Value;
        Assert.Equal(["offline_access", "openid", "smoke.read"], scope.Split(' ').Order());

        var idToken = new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(tokens.GetProperty("id_token").GetString()!);
        Assert.Equal([Smoke.Spa], idToken.Audiences);
        Assert.Equal("nn", idToken.GetClaim("nonce").Value);
        Assert.Equal(access.Subject, idToken.Subject);

        // MFA-5 (ADR-0022 do expense.tracking): como a pessoa entrou (RFC 8176); o usuario do smoke so tem senha.
        Assert.Equal(["pwd"], access.Claims.Where(c => c.Type == "amr").Select(c => c.Value));
        Assert.Equal(["pwd"], idToken.Claims.Where(c => c.Type == "amr").Select(c => c.Value));
    }

    [ContractFact]
    public async Task Issuer_IsTheOneInDiscovery_InEveryToken()
    {
        using var app = new ContractClient();
        var issuer = (await app.DiscoveryAsync()).GetProperty("issuer").GetString();
        var tokens = await app.CodeFlowAsync(Smoke.Spa, Smoke.SpaRedirect, "openid smoke.read");

        Assert.Equal(issuer, new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(tokens.GetProperty("access_token").GetString()!).Issuer);
        Assert.Equal(issuer, new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(tokens.GetProperty("id_token").GetString()!).Issuer);
    }

    // ---- Refresh com rotacao, revogacao ----

    [ContractFact]
    public async Task RefreshToken_RotatesAndCanBeRevoked()
    {
        using var app = new ContractClient();
        var tokens = await app.CodeFlowAsync(Smoke.Spa, Smoke.SpaRedirect, "openid offline_access smoke.read");
        var first = tokens.GetProperty("refresh_token").GetString()!;

        Task<HttpResponseMessage> Refresh(string token) => app.TokenAsync(new()
        {
            ["grant_type"] = "refresh_token", ["refresh_token"] = token, ["client_id"] = Smoke.Spa,
        });

        var refreshed = await Refresh(first);
        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
        var second = (await refreshed.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("refresh_token").GetString()!;
        Assert.Equal(HttpStatusCode.BadRequest, (await Refresh(first)).StatusCode);

        var revoked = await app.Http.PostAsync("oauth/revoke", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = second, ["token_type_hint"] = "refresh_token", ["client_id"] = Smoke.Spa,
        }));
        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await Refresh(second)).StatusCode);
    }

    [ContractFact]
    public async Task ReusingAnOldRefreshToken_RevokesTheWholeChain()
    {
        using var app = new ContractClient();
        var tokens = await app.CodeFlowAsync(Smoke.Spa, Smoke.SpaRedirect, "openid offline_access smoke.read");
        var first = tokens.GetProperty("refresh_token").GetString()!;

        Task<HttpResponseMessage> Refresh(string token) => app.TokenAsync(new()
        {
            ["grant_type"] = "refresh_token", ["refresh_token"] = token, ["client_id"] = Smoke.Spa,
        });

        var second = (await (await Refresh(first)).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("refresh_token").GetString()!;
        Assert.Equal(HttpStatusCode.BadRequest, (await Refresh(first)).StatusCode);

        // O token novo tambem caiu: reuso de um refresh token antigo e tratado como roubo.
        Assert.Equal(HttpStatusCode.BadRequest, (await Refresh(second)).StatusCode);
    }

    // ---- Client credentials ----

    [ContractFact]
    public async Task ClientCredentials_GivesAServiceTokenForItsApi()
    {
        using var app = new ContractClient();
        var response = await app.TokenAsync(new()
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = Smoke.Service,
            ["client_secret"] = Smoke.ServiceSecret,
            ["scope"] = "smoke.read",
        });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var token = await app.ValidateAsync((await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("access_token").GetString()!, Smoke.SpaApi);

        Assert.Equal(Smoke.Service, token.Subject);
        Assert.Equal("smoke.read", token.GetClaim("scope").Value);
    }

    // ---- userinfo e end_session ----

    [ContractFact]
    public async Task UserInfo_AnswersForTheAccessToken()
    {
        using var app = new ContractClient();
        var tokens = await app.CodeFlowAsync(Smoke.Spa, Smoke.SpaRedirect, "openid smoke.read");
        var request = new HttpRequestMessage(HttpMethod.Get, "oauth/userinfo");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokens.GetProperty("access_token").GetString());

        var response = await app.Http.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(Guid.TryParse((await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("sub").GetString(), out _));
    }

    [ContractFact]
    public async Task EndSession_ClosesTheSessionAndReturnsToTheApp()
    {
        using var app = new ContractClient();
        var tokens = await app.CodeFlowAsync(Smoke.Spa, Smoke.SpaRedirect, "openid smoke.read");

        var response = await app.Http.GetAsync(
            $"oauth/logout?client_id={Smoke.Spa}&id_token_hint={tokens.GetProperty("id_token").GetString()}"
            + $"&post_logout_redirect_uri={Uri.EscapeDataString(Smoke.SpaPostLogout)}&state=bye");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(Smoke.SpaPostLogout + "?state=bye", response.Headers.Location!.OriginalString);
        var again = await app.Http.GetAsync(app.AuthorizeUrl(Smoke.Spa, Smoke.SpaRedirect, "openid"));
        Assert.Equal("/account/login", again.Headers.Location!.AbsolutePath);
    }

    // ---- Dois apps: um nunca recebe a audiencia do outro ----

    [ContractFact]
    public async Task TwoApps_EachGetsOnlyItsOwnAudience()
    {
        using var app = new ContractClient();
        var spa = await app.CodeFlowAsync(Smoke.Spa, Smoke.SpaRedirect, "openid smoke.read");
        var other = await app.CodeFlowAsync(Smoke.OtherSpa, Smoke.OtherRedirect, "openid other.read");

        var spaToken = await app.ValidateAsync(spa.GetProperty("access_token").GetString()!, Smoke.SpaApi);
        var otherToken = await app.ValidateAsync(other.GetProperty("access_token").GetString()!, Smoke.OtherApi);

        Assert.Equal([Smoke.SpaApi], spaToken.Audiences);
        Assert.Equal([Smoke.OtherApi], otherToken.Audiences);
        Assert.Equal(spaToken.Subject, otherToken.Subject); // a mesma conta nos dois apps (login unico)
    }

    [ContractFact]
    public async Task AnApp_CannotAskForTheOtherAppsScope()
    {
        using var app = new ContractClient();

        var response = await app.Http.GetAsync(app.AuthorizeUrl(Smoke.Spa, Smoke.SpaRedirect, "openid other.read"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }
}
