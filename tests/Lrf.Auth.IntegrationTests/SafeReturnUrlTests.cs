using System.Net;
using Lrf.Auth.Api.Endpoints;
using Microsoft.AspNetCore.Mvc.Testing;

namespace Lrf.Auth.IntegrationTests;

/// <summary>O <c>returnUrl</c> so volta para caminhos do proprio provedor (sem open redirect).</summary>
public sealed class SafeReturnUrlTests
{
    [Theory]
    [InlineData("/")]
    [InlineData("/account/me")]
    [InlineData("/oauth/authorize?client_id=app&redirect_uri=http%3A%2F%2Flocalhost%3A5173%2Fcallback")]
    public void LocalPaths_AreKept(string url) => Assert.Equal(url, AccountPages.SafeReturnUrl(url));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("account/me")]
    [InlineData("https://evil.example/")]
    [InlineData("//evil.example/")]
    [InlineData("/\\evil.example/")]
    [InlineData("/\t/evil.example/")]
    [InlineData("/\n/evil.example/")]
    [InlineData("/\r\n/evil.example/")]
    [InlineData("/\u0000/evil.example/")]
    [InlineData("/ok\\..\\evil")]
    [InlineData(" /account/me")]
    [InlineData("javascript:alert(1)")]
    public void AnythingElse_BecomesTheRoot(string? url) => Assert.Equal("/", AccountPages.SafeReturnUrl(url));

    [Theory]
    [InlineData("%2F%09%2Fevil.example")]
    [InlineData("%2F%0A%2Fevil.example")]
    public async Task WithASession_ControlCharactersNeverReachTheLocationHeader(string encoded)
    {
        using var factory = new AuthApiFactory();
        var http = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        await OAuthBrowser.RegisterUserAsync(factory);
        await http.PostAsync("/account/login", System.Net.Http.Json.JsonContent.Create(new { email = OAuthBrowser.Email, password = OAuthBrowser.Password }));

        var response = await http.GetAsync("/account/login?returnUrl=" + encoded);

        // Ja conectado e sem destino valido: mostra "Conectado", sem redirecionar (antes: 302 para /<TAB>/evil, ou 500).
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Null(response.Headers.Location);
    }
}
