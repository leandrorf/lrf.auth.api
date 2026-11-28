using Lrf.Auth.Application.Bootstrap;
using OpenIddict.Abstractions;
using OpenIddict.Validation.AspNetCore;

namespace Lrf.Auth.Api.Setup;

/// <summary>
/// Protecao da API de administracao (IDP-8). O provedor valida os proprios tokens (OpenIddict Validation com o
/// servidor local): so passa access token com a audiencia <see cref="AdminApi.ResourceName"/> e o escopo
/// <see cref="AdminApi.Scope"/>, que um app confidencial obtem por client credentials.
/// </summary>
public static class AdminSetup
{
    public const string Policy = "admin";

    public static OpenIddictBuilder AddAdminValidation(this OpenIddictBuilder builder) =>
        builder.AddValidation(options =>
        {
            options.UseLocalServer();
            options.UseAspNetCore();
            options.AddAudiences(AdminApi.ResourceName);
        });

    public static IServiceCollection AddAdminAuthorization(this IServiceCollection services) =>
        services.AddAuthorizationBuilder()
            .AddPolicy(Policy, policy => policy
                .AddAuthenticationSchemes(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme)
                .RequireAuthenticatedUser()
                .RequireAssertion(context => context.User.HasScope(AdminApi.Scope)))
            .Services;

    /// <summary>
    /// Roda o bootstrap declarativo (secao <c>Bootstrap</c>) na subida. Erro de configuracao para a subida com a
    /// lista do que esta errado, em vez de subir um provedor pela metade.
    /// </summary>
    public static async Task RunBootstrapAsync(this WebApplication app)
    {
        var declaration = app.Configuration.GetSection(BootstrapDeclaration.SectionName).Get<BootstrapDeclaration>()
            ?? new BootstrapDeclaration();

        using var scope = app.Services.CreateScope();
        var report = await scope.ServiceProvider.GetRequiredService<ReconcileBootstrapHandler>()
            .HandleAsync(declaration, app.Lifetime.ApplicationStopping);

        if (!report.IsSuccess)
        {
            throw new InvalidOperationException(
                "Bootstrap com erro na configuracao:" + Environment.NewLine + string.Join(Environment.NewLine, report.Errors.Select(e => " - " + e)));
        }

        app.Logger.LogInformation(
            "Bootstrap aplicado: {Created} criados, {Updated} reconciliados.", report.Created, report.Updated);
    }
}
