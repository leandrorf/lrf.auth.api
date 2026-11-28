using Lrf.Auth.Domain.Clients;

namespace Lrf.Auth.UnitTests.Domain;

public sealed class ClientBrandingTests
{
    [Fact]
    public void BothAreOptional() => Assert.Equal(ClientBranding.None, ClientBranding.Create(null, " ").Value);

    [Fact]
    public void Color_IsNormalizedToLowercase() => Assert.Equal("#10b981", ClientBranding.Create(null, "#10B981").Value.Color);

    [Theory]
    [InlineData("https://cdn.example.test/logo.png")]
    [InlineData("http://localhost:5173/logo.svg")]
    public void Logo_AcceptsHttps_AndHttpOnlyForLoopback(string logo) =>
        Assert.Equal(logo, ClientBranding.Create(logo, null).Value.LogoUri!.OriginalString);

    [Theory]
    [InlineData("http://cdn.example.test/logo.png")]
    [InlineData("javascript:alert(1)")]
    [InlineData("data:image/png;base64,AAAA")]
    [InlineData("/logo.png")]
    [InlineData("https://user:pass@cdn.example.test/logo.png")]
    public void Logo_RejectsAnythingElse(string logo) =>
        Assert.Equal("client.invalid_logo", ClientBranding.Create(logo, null).Error.Code);

    [Theory]
    [InlineData("red")]
    [InlineData("#fff")]
    [InlineData("#12345g")]
    [InlineData("#10b981; } body { display: none")]
    public void Color_MustBeHexRrggbb(string color) =>
        Assert.Equal("client.invalid_color", ClientBranding.Create(null, color).Error.Code);

    [Fact]
    public void BrandingSurvivesUpdateAndActivation()
    {
        var client = Client.Create("app", ClientType.Public, "App", ["https://app.example.test/cb"], [],
            [GrantTypes.AuthorizationCode], ["openid"], null).Value
            .WithBranding(ClientBranding.Create("https://cdn.example.test/l.png", "#123456").Value);

        var updated = client.Update("App 2", ["https://app.example.test/cb"], [], [GrantTypes.AuthorizationCode], ["openid"], null).Value
            .WithActive(false);

        Assert.Equal("#123456", updated.Branding.Color);
        Assert.False(updated.IsActive);
    }
}
