using Lrf.Auth.Domain.Clients;

namespace Lrf.Auth.UnitTests.Domain;

public sealed class ClientTests
{
    private const string Secret = "a-confidential-secret-of-32-chars!!";

    private static Lrf.Auth.Domain.Common.Result<Client> Spa(
        string[]? redirects = null, string[]? grants = null, string? secret = null, string[]? postLogout = null) =>
        Client.Create(
            "expense-tracking-spa", ClientType.Public, null,
            redirects ?? ["http://localhost:5173/callback"],
            postLogout ?? [],
            grants ?? [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken],
            ["openid", "expenses.read"],
            secret);

    private static Lrf.Auth.Domain.Common.Result<Client> Service(string? secret = Secret, string[]? grants = null, string[]? redirects = null) =>
        Client.Create(
            "expense-tracking-service", ClientType.Confidential, null,
            redirects ?? [], [], grants ?? [GrantTypes.ClientCredentials], ["events.read"], secret);

    [Fact]
    public void PublicSpa_IsCreated_WithItsRedirectOrigin()
    {
        var client = Spa().Value;

        Assert.Equal("expense-tracking-spa", client.DisplayName);
        Assert.True(client.IsActive);
        Assert.Equal(["http://localhost:5173"], client.RedirectOrigins);
    }

    [Fact]
    public void ConfidentialService_IsCreated() => Assert.True(Service().IsSuccess);

    [Theory]
    [InlineData("https://app.example.test/callback")]
    [InlineData("http://localhost:5173/callback")]
    [InlineData("http://127.0.0.1:8080/cb")]
    [InlineData("http://[::1]:8080/cb")]
    public void Redirect_AcceptsHttps_AndHttpOnlyForLoopback(string redirect) =>
        Assert.True(Spa(redirects: [redirect]).IsSuccess);

    [Theory]
    [InlineData("http://app.example.test/callback", "client.insecure_redirect")]
    [InlineData("https://app.example.test/callback#frag", "client.invalid_redirect")]
    [InlineData("/callback", "client.invalid_redirect")]
    [InlineData("https://user:pass@app.example.test/cb", "client.invalid_redirect")]
    [InlineData("file:///etc/passwd", "client.invalid_redirect")]
    [InlineData("javascript:alert(1)", "client.invalid_redirect")]
    public void Redirect_RejectsInsecureOrInvalidUris(string redirect, string code) =>
        Assert.Equal(code, Spa(redirects: [redirect]).Error.Code);

    [Fact]
    public void PostLogoutRedirect_FollowsTheSameRules() =>
        Assert.Equal("client.insecure_post_logout_redirect", Spa(postLogout: ["http://app.example.test/bye"]).Error.Code);

    [Fact]
    public void AuthorizationCode_NeedsARedirect() =>
        Assert.Equal("client.no_redirect", Spa(redirects: []).Error.Code);

    [Fact]
    public void PublicClient_CannotUseClientCredentials() =>
        Assert.Equal("client.public_client_credentials", Spa(grants: [GrantTypes.ClientCredentials]).Error.Code);

    [Fact]
    public void PublicClient_CannotHaveASecret() =>
        Assert.Equal("client.public_with_secret", Spa(secret: Secret).Error.Code);

    [Theory]
    [InlineData(null)]
    [InlineData("short-secret")]
    public void ConfidentialClient_NeedsAStrongSecret(string? secret) =>
        Assert.Equal("client.weak_secret", Service(secret).Error.Code);

    [Fact]
    public void RefreshToken_NeedsAuthorizationCode() =>
        Assert.Equal("client.refresh_without_code", Service(grants: [GrantTypes.ClientCredentials, GrantTypes.RefreshToken]).Error.Code);

    [Fact]
    public void Redirects_OnlyMakeSenseWithAuthorizationCode() =>
        Assert.Equal("client.redirect_without_code", Service(redirects: ["https://svc.example.test/cb"]).Error.Code);

    [Theory]
    [InlineData("implicit", "client.unsupported_grant")]
    [InlineData("password", "client.unsupported_grant")]
    public void UnsupportedGrants_AreRejected(string grant, string code) =>
        Assert.Equal(code, Spa(grants: [grant]).Error.Code);

    [Fact]
    public void AtLeastOneGrant_IsRequired() => Assert.Equal("client.no_grant", Spa(grants: []).Error.Code);

    [Theory]
    [InlineData("")]
    [InlineData("Expense SPA")]
    public void ClientId_MustBeAnIdentifier(string clientId) =>
        Assert.Equal("client.invalid_id",
            Client.Create(clientId, ClientType.Public, null, ["http://localhost/cb"], [], [GrantTypes.AuthorizationCode], [], null).Error.Code);
}
