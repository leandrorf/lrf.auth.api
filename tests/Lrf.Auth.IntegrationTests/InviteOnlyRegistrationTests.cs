using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Hosting;

namespace Lrf.Auth.IntegrationTests;

/// <summary>BETA-2 (expense.tracking): com <c>Registration:AllowedEmails</c>, so os convidados criam a conta.</summary>
public sealed partial class InviteOnlyRegistrationTests : IDisposable
{
    private const string Password = "Correct-horse-1";

    // Como num .env: um texto so, separado por virgula. O usuario demo do bootstrap fica fora da lista.
    private readonly AuthApiFactory _factory = new(Environments.Development, new()
    {
        ["Registration:AllowedEmails"] = "dani@example.test, Bia@Example.test",
        ["Bootstrap:Users:demo:Email"] = OAuthBrowser.Email,
        ["Bootstrap:Users:demo:Password"] = OAuthBrowser.Password,
        ["Bootstrap:Users:demo:DisplayName"] = "Demo",
    });

    public void Dispose() => _factory.Dispose();

    private HttpClient NewBrowser() => _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

    private static async Task<HttpResponseMessage> RegisterFormAsync(HttpClient browser, string email)
    {
        var html = await browser.GetStringAsync("/account/register");
        return await browser.PostAsync("/account/register", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = TokenRegex().Match(html).Groups[1].Value,
            ["email"] = email,
            ["password"] = Password,
            ["displayName"] = "Ana",
            ["returnUrl"] = "/",
        }));
    }

    [Fact]
    public async Task Form_AnInvitedEmail_CreatesTheAccount()
    {
        var response = await RegisterFormAsync(NewBrowser(), "bia@example.test");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
    }

    [Fact]
    public async Task Form_AnEmailOutsideTheList_IsRefused_WithoutRevealingTheList()
    {
        var response = await RegisterFormAsync(NewBrowser(), "carla@example.test");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        var html = await response.Content.ReadAsStringAsync();
        Assert.Contains("aberto so para convidados", html);
        Assert.DoesNotContain("dani@example.test", html);
        Assert.DoesNotContain("bia@example.test", html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Json_AnEmailOutsideTheList_Returns403WithTheCode_AndTheInvitedOneGets201()
    {
        var http = _factory.CreateClient();

        var refused = await http.PostAsJsonAsync("/account/register", new { email = "carla@example.test", password = Password });
        var created = await http.PostAsJsonAsync("/account/register", new { email = "dani@example.test", password = Password });

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        var problem = await refused.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("registration.not_invited", problem.GetProperty("code").GetString());
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
    }

    [Fact]
    public async Task RegisterPage_SaysItIsInviteOnly()
    {
        var html = await NewBrowser().GetStringAsync("/account/register");

        Assert.Contains("data-invite-only", html);
    }

    [Fact]
    public async Task TheBootstrapUser_IsCreatedEvenOutsideTheList()
    {
        var login = await _factory.CreateClient().PostAsJsonAsync(
            "/account/login", new { email = OAuthBrowser.Email, password = OAuthBrowser.Password });

        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
    }

    [Fact]
    public async Task WithoutTheList_TheRegisterPageHasNoInviteNote()
    {
        using var open = new AuthApiFactory();

        var html = await open.CreateClient().GetStringAsync("/account/register");

        Assert.DoesNotContain("data-invite-only", html);
    }

    [GeneratedRegex("name=\"__RequestVerificationToken\" value=\"([^\"]+)\"")]
    private static partial Regex TokenRegex();
}
