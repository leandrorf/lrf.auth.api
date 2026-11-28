using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Hosting;

namespace Lrf.Auth.IntegrationTests;

/// <summary>
/// IDP-13: rotacao das chaves. Dois provedores sobre o mesmo banco: "antes" (chave A) e "depois" (chave B, com A como
/// anterior). Tokens novos saem com o kid de B, o JWKS publica as duas e o que foi emitido com A continua valendo.
/// </summary>
public sealed class KeyRotationTests : IDisposable
{
    private readonly string _database = $"rotation-{Guid.NewGuid():N}";
    private readonly RSA _keyA = RSA.Create(2048);
    private readonly RSA _keyB = RSA.Create(2048);
    private readonly string _encryptionA = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
    private readonly string _encryptionB = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    public void Dispose()
    {
        _keyA.Dispose();
        _keyB.Dispose();
    }

    private AuthApiFactory Provider(bool rotated, bool keepPrevious = true)
    {
        var settings = new Dictionary<string, string?>
        {
            ["Keys:SigningKeyPem"] = (rotated ? _keyB : _keyA).ExportRSAPrivateKeyPem(),
            ["Keys:SigningKeyId"] = rotated ? "key-b" : "key-a",
            ["Keys:EncryptionKey"] = rotated ? _encryptionB : _encryptionA,
        };

        if (rotated && keepPrevious)
        {
            settings["Keys:PreviousSigningKeyPem"] = _keyA.ExportRSAPrivateKeyPem();
            settings["Keys:PreviousSigningKeyId"] = "key-a";
            settings["Keys:PreviousEncryptionKey"] = _encryptionA;
        }

        return new AuthApiFactory(Environments.Production, settings, databaseName: _database);
    }

    /// <summary>Antes da rotacao: login pela tela, tokens emitidos com a chave A.</summary>
    private async Task<JsonElement> TokensBeforeRotationAsync()
    {
        using var before = Provider(rotated: false);
        await before.SeedExpenseTrackingAsync();
        await OAuthBrowser.RegisterUserAsync(before);
        var tokens = await new OAuthBrowser(before).SignInAndGetTokensAsync("openid offline_access expenses.read");
        Assert.Equal("key-a", OAuthBrowser.Read(tokens.GetProperty("access_token").GetString()!).Kid);
        return tokens;
    }

    [Fact]
    public async Task AfterRotation_NewTokensUseTheNewKey_AndTheJwksPublishesBoth()
    {
        await TokensBeforeRotationAsync();
        using var after = Provider(rotated: true);
        var browser = new OAuthBrowser(after);

        var jwks = await browser.Http.GetFromJsonAsync<JsonElement>("/.well-known/jwks");
        var kids = jwks.GetProperty("keys").EnumerateArray().Select(k => k.GetProperty("kid").GetString()).Order();
        Assert.Equal(["key-a", "key-b"], kids);

        var tokens = await browser.SignInAndGetTokensAsync("openid expenses.read");
        Assert.Equal("key-b", OAuthBrowser.Read(tokens.GetProperty("access_token").GetString()!).Kid);
        Assert.Equal("key-b", OAuthBrowser.Read(tokens.GetProperty("id_token").GetString()!).Kid);
    }

    [Fact]
    public async Task AfterRotation_AnAccessTokenIssuedBefore_StillValidates()
    {
        var before = await TokensBeforeRotationAsync();
        using var after = Provider(rotated: true);

        await new OAuthBrowser(after).ValidateAccessTokenAsync(before.GetProperty("access_token").GetString()!, "expense-tracking-api");
    }

    [Fact]
    public async Task AfterRotation_ARefreshTokenIssuedBefore_StillWorks_AndComesBackWithTheNewKey()
    {
        var before = await TokensBeforeRotationAsync();
        using var after = Provider(rotated: true);
        var browser = new OAuthBrowser(after);

        var response = await browser.RefreshAsync(before.GetProperty("refresh_token").GetString()!);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var tokens = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("key-b", OAuthBrowser.Read(tokens.GetProperty("access_token").GetString()!).Kid);
    }

    [Fact]
    public async Task WithoutThePreviousKeys_WhatWasIssuedBeforeStopsWorking()
    {
        // Mostra por que as chaves anteriores existem: sem elas, a troca derruba quem ja estava conectado.
        var before = await TokensBeforeRotationAsync();
        using var after = Provider(rotated: true, keepPrevious: false);
        var browser = new OAuthBrowser(after);

        var jwks = await browser.Http.GetFromJsonAsync<JsonElement>("/.well-known/jwks");
        Assert.Equal(["key-b"], jwks.GetProperty("keys").EnumerateArray().Select(k => k.GetProperty("kid").GetString()));
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.RefreshAsync(before.GetProperty("refresh_token").GetString()!)).StatusCode);
    }
}
