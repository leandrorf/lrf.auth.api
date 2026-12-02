using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using Lrf.Auth.Application.Abstractions;
using Lrf.Auth.Application.Authentication;
using Lrf.Auth.Application.Bootstrap;
using Lrf.Auth.Application.Clients;
using Lrf.Auth.Domain.Users;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Lrf.Auth.IntegrationTests;

/// <summary>
/// MFA-6 (a administracao zera o segundo fator de quem perdeu tudo) e MFA-8 (app que exige o segundo fator), do ADR-0022
/// do expense.tracking. Os apps e o usuario vem do bootstrap declarado na configuracao.
/// </summary>
public sealed partial class MfaAdminTests : IDisposable
{
    private const string AdminClientId = "admin-cli";
    private const string AdminSecret = "admin-secret-with-at-least-32-characters";
    private const string StrictClientId = "strict-app";

    private static Dictionary<string, string?> Declaration() => new()
    {
        ["Bootstrap:Resources:expense-tracking-api:DisplayName"] = "Expense Tracking",
        ["Bootstrap:Resources:expense-tracking-api:Scopes:0"] = "expenses.read",
        [$"Bootstrap:Clients:{StrictClientId}:Type"] = "Public",
        [$"Bootstrap:Clients:{StrictClientId}:DisplayName"] = "App Rigoroso",
        [$"Bootstrap:Clients:{StrictClientId}:RedirectUris:0"] = ClientSeed.SpaRedirect,
        [$"Bootstrap:Clients:{StrictClientId}:GrantTypes:0"] = "authorization_code",
        [$"Bootstrap:Clients:{StrictClientId}:Scopes:0"] = "openid",
        [$"Bootstrap:Clients:{StrictClientId}:Scopes:1"] = "expenses.read",
        [$"Bootstrap:Clients:{StrictClientId}:RequireMfa"] = "true",
        [$"Bootstrap:Clients:{AdminClientId}:Type"] = "Confidential",
        [$"Bootstrap:Clients:{AdminClientId}:GrantTypes:0"] = "client_credentials",
        [$"Bootstrap:Clients:{AdminClientId}:Scopes:0"] = AdminApi.Scope,
        [$"Bootstrap:Clients:{AdminClientId}:Secret"] = AdminSecret,
        ["Bootstrap:Users:demo:Email"] = OAuthBrowser.Email,
        ["Bootstrap:Users:demo:Password"] = OAuthBrowser.Password,
        ["Bootstrap:Users:demo:DisplayName"] = "Demo",
    };

    private readonly AuthApiFactory _factory = new(Environments.Development, Declaration());

    public void Dispose() => _factory.Dispose();

    [GeneratedRegex("name=\"mfaToken\" value=\"([^\"]+)\"")]
    private static partial Regex MfaTokenRegex();

    [GeneratedRegex("name=\"__RequestVerificationToken\" value=\"([^\"]+)\"")]
    private static partial Regex TokenRegex();

    private async Task<(Guid UserId, byte[] Secret)> EnableMfaAsync()
    {
        using var scope = _factory.Services.CreateScope();
        var user = await scope.ServiceProvider.GetRequiredService<IUserRepository>()
            .GetByEmailAsync(Email.Create(OAuthBrowser.Email).Value, default);
        var settings = scope.ServiceProvider.GetRequiredService<MfaSettingsHandler>();
        var setup = await settings.BeginAsync(user!.Id, default);
        var secret = Totp.FromBase32(setup.Value.SecretBase32);
        var enabled = await settings.ConfirmAsync(user.Id, Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow)), default);
        Assert.True(enabled.IsSuccess);
        return (user.Id, secret);
    }

    private async Task<HttpClient> AdminClientAsync()
    {
        var http = _factory.CreateClient();
        var response = await http.PostAsync("/oauth/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = AdminClientId,
            ["client_secret"] = AdminSecret,
            ["scope"] = AdminApi.Scope,
        }));
        var token = (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("access_token").GetString();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return http;
    }

    [Fact]
    public async Task Admin_ResetsTheMfaOfAUser_OnlyWithTheAdminScope()
    {
        var (userId, _) = await EnableMfaAsync();
        var admin = await AdminClientAsync();

        Assert.Equal(HttpStatusCode.Unauthorized, (await _factory.CreateClient().DeleteAsync($"/admin/users/{userId}/mfa")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync($"/admin/users/{userId}/mfa")).StatusCode);
        var again = await admin.DeleteAsync($"/admin/users/{userId}/mfa");
        Assert.Equal((HttpStatusCode.Conflict, "mfa.not_enabled"),
            (again.StatusCode, (await again.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("code").GetString()));
        Assert.Equal(HttpStatusCode.NotFound, (await admin.DeleteAsync($"/admin/users/{Guid.NewGuid()}/mfa")).StatusCode);

        // Sem o segundo fator, a senha basta de novo.
        var login = await _factory.CreateClient().PostAsJsonAsync("/account/login", new { email = OAuthBrowser.Email, password = OAuthBrowser.Password });
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
    }

    [Fact]
    public async Task AppThatRequiresMfa_TurnsAwayPasswordOnlyAccounts_AndLetsInWhoUsedTheCode()
    {
        var browser = new OAuthBrowser(_factory);
        var authorizeUrl = browser.AuthorizeUrl("openid expenses.read", clientId: StrictClientId);

        // Sem MFA ligado: a tela explica e manda ligar.
        var first = await browser.Http.GetAsync(authorizeUrl);
        var returnUrl = QueryHelpers.ParseQuery(OAuthBrowser.PathAndQuery(first.Headers.Location!).Split('?', 2)[1])["returnUrl"].ToString();
        var password = await browser.LoginAsync(OAuthBrowser.Email, returnUrl);
        var refused = await browser.Http.GetAsync(password.Headers.Location);
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        var page = await refused.Content.ReadAsStringAsync();
        Assert.Contains("App Rigoroso", page);
        Assert.Contains("href=\"/account/security\"", page);

        // Com MFA ligado: a sessao antiga caiu (carimbo novo); senha + codigo e o app recebe o codigo de autorizacao.
        var (_, secret) = await EnableMfaAsync();
        var again = await browser.Http.GetAsync(authorizeUrl);
        Assert.True(OAuthBrowser.IsLoginPage(again.Headers.Location!));
        var challenge = await (await browser.LoginAsync(OAuthBrowser.Email, returnUrl)).Content.ReadAsStringAsync();
        var code = await browser.Http.PostAsync("/account/login/mfa", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = TokenRegex().Match(challenge).Groups[1].Value,
            ["mfaToken"] = MfaTokenRegex().Match(challenge).Groups[1].Value,
            ["code"] = Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow) + 1),
            ["returnUrl"] = returnUrl,
        }));
        var callback = await browser.Http.GetAsync(code.Headers.Location);
        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        Assert.StartsWith(ClientSeed.SpaRedirect, callback.Headers.Location!.GetLeftPart(UriPartial.Path));
        Assert.True(QueryHelpers.ParseQuery(callback.Headers.Location.Query).ContainsKey("code"));
    }
}
