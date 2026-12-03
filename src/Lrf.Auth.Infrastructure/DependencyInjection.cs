using Lrf.Auth.Application.Abstractions;
using Lrf.Auth.Application.Authentication;
using Lrf.Auth.Application.Clients;
using Lrf.Auth.Infrastructure.Clients;
using Lrf.Auth.Application.Resources;
using Lrf.Auth.Application.Users;
using Lrf.Auth.Infrastructure.Persistence;
using Lrf.Auth.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Lrf.Auth.Infrastructure;

public static class DependencyInjection
{
    public const string ConnectionStringName = "AuthDb";

    /// <summary>Registra o banco, os adaptadores, os casos de uso e o nucleo do OpenIddict com os stores de EF Core.</summary>
    public static OpenIddictBuilder AddAuthInfrastructure(this IServiceCollection services, IConfiguration configuration)
    {
        var connectionString = configuration.GetConnectionString(ConnectionStringName)
            ?? throw new InvalidOperationException($"Connection string '{ConnectionStringName}' nao configurada.");

        services.AddDbContext<AuthDbContext>(options => options.UseMySQL(connectionString));

        if (!services.Any(d => d.ServiceType == typeof(TimeProvider)))
        {
            services.AddSingleton(TimeProvider.System);
        }

        services.AddScoped<IUserRepository, UserRepository>();
        services.AddScoped<IUnitOfWork, UnitOfWork>();
        services.AddSingleton<IPasswordHasher, AspNetPasswordHasher>();

        services.AddScoped<RegisterUserHandler>();
        // BETA-2 (expense.tracking): cadastro so por convite quando Registration:AllowedEmails tem e-mails.
        var registration = configuration.GetSection(RegistrationPolicy.SectionName).GetSection("AllowedEmails");
        services.AddSingleton(RegistrationPolicy.FromEntries(registration.Value, registration.GetChildren().Select(c => c.Value)));
        services.AddScoped<SignUpHandler>();
        services.AddScoped<AuthenticateUserHandler>();
        // MFA (ADR-0022 do expense.tracking): segundo fator por TOTP.
        services.AddScoped<Application.Authentication.ISecretProtector, DataProtectionSecretProtector>();
        services.AddScoped<Application.Authentication.IMfaChallenges, DataProtectionMfaChallenges>();
        services.AddScoped<Application.Authentication.VerifyMfaHandler>();
        services.AddScoped<Application.Authentication.MfaSettingsHandler>();
        // PKY (ADR-0026 do expense.tracking): passkeys (WebAuthn) com o Fido2NetLib.
        services.AddSingleton<Fido2NetLib.IFido2>(_ => new Fido2NetLib.Fido2(PasskeySettings.Resolve(configuration), metadataService: null));
        services.AddScoped<IPasskeyRepository, PasskeyRepository>();
        services.AddScoped<IPasskeyCeremonies, Fido2PasskeyCeremonies>();
        services.AddScoped<IPasskeyStates, DataProtectionPasskeyStates>();
        services.AddScoped<PasskeySettingsHandler>();
        services.AddScoped<PasskeyLoginHandler>();

        // IDP-14: recuperacao de senha por e-mail.
        var smtp = configuration.GetSection(Mail.SmtpOptions.SectionName).Get<Mail.SmtpOptions>() ?? new Mail.SmtpOptions();
        if (string.IsNullOrWhiteSpace(smtp.Host))
        {
            services.AddSingleton<IEmailSender, Mail.DisabledEmailSender>();
        }
        else
        {
            services.AddSingleton(smtp);
            services.AddSingleton<IEmailSender, Mail.SmtpEmailSender>();
        }

        // BETA-6 (ADR-0031 do budgetplus.api): excluir a propria conta, com o registro das exclusoes para a restauracao.
        services.AddSingleton(configuration.GetSection(Erasure.ErasureOptions.SectionName).Get<Erasure.ErasureOptions>() ?? new Erasure.ErasureOptions());
        services.AddSingleton<IErasureLog, Erasure.FileErasureLog>();
        services.AddScoped<IUserErasure, UserErasure>();
        services.AddScoped<DeleteAccountHandler>();

        services.AddScoped<IPasswordResetTokens, DataProtectionPasswordResetTokens>();
        services.AddScoped<RequestPasswordResetHandler>();
        services.AddScoped<ResetPasswordHandler>();

        services.AddScoped<IResourceRepository, ResourceRepository>();
        services.AddScoped<CreateResourceHandler>();
        services.AddScoped<AddScopeHandler>();
        services.AddScoped<ScopeResolver>();

        services.AddScoped<IClientRegistry, OpenIddictClientRegistry>();
        services.AddScoped<RegisterClientHandler>();
        services.AddScoped<UpdateClientHandler>();
        services.AddScoped<SetClientActiveHandler>();
        services.AddScoped<UpdateResourceHandler>();
        services.AddScoped<RemoveScopeHandler>();
        services.AddScoped<Lrf.Auth.Application.Bootstrap.ReconcileBootstrapHandler>();

        return services.AddOpenIddict()
            .AddCore(options => options
                .UseEntityFrameworkCore()
                .UseDbContext<AuthDbContext>()
                .ReplaceDefaultEntities<Guid>()
                // Sem ExecuteUpdate/ExecuteDelete: as revogacoes em lote do OpenIddict passam pela navegacao
                // (token.Authorization.Id), que vira JOIN, e o provider MySQL da Oracle gera UPDATE ... FROM, que o
                // MySQL nao aceita. Com isso a deteccao de reuso do refresh token nao revogava a cadeia. Carregando e
                // salvando as entidades, funciona no MySQL (e no EF InMemory dos testes).
                .DisableBulkOperations());
    }
}
