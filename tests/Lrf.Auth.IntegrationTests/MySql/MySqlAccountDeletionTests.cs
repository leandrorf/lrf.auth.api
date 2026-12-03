using System.Net;
using Lrf.Auth.Api.Setup;
using Lrf.Auth.Application.Abstractions;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;

namespace Lrf.Auth.IntegrationTests.MySql;

/// <summary>
/// BETA-6 com o MySQL real: a exclusao apaga os tokens e as autorizacoes do OpenIddict, as passkeys e o usuario pelo
/// provider da Oracle (sem as operacoes em lote, que o MySQL nao aceita com JOIN).
/// </summary>
[Trait("Category", "MySql")]
[Collection(MySqlCollection.Name)]
public sealed class MySqlAccountDeletionTests(MySqlDatabase database) : IClassFixture<MySqlDatabase>
{
    [MySqlFact]
    public async Task Erase_RemovesTheAccountAndItsTokens_OnMySql()
    {
        using var factory = AuthApiFactory.ForMySql(database.ConnectionString);
        await factory.SeedExpenseTrackingAsync();
        var userId = await OAuthBrowser.RegisterUserAsync(factory);
        var browser = new OAuthBrowser(factory);
        var tokens = await browser.SignInAndGetTokensAsync("openid profile offline_access expenses.read");

        Assert.Equal(0, await EraseCommand.RunAsync(factory.Services, userId.ToString(), TextWriter.Null));

        using (var scope = factory.Services.CreateScope())
        {
            Assert.Null(await scope.ServiceProvider.GetRequiredService<IUserRepository>().GetByIdAsync(userId, default));
            await foreach (var _ in scope.ServiceProvider.GetRequiredService<IOpenIddictTokenManager>().FindBySubjectAsync(userId.ToString()))
            {
                Assert.Fail("Sobrou token da conta excluida.");
            }
        }

        Assert.Equal(HttpStatusCode.BadRequest, (await browser.RefreshAsync(tokens.GetProperty("refresh_token").GetString()!)).StatusCode);
    }
}
