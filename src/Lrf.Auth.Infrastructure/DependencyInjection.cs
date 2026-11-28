using Lrf.Auth.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Lrf.Auth.Infrastructure;

public static class DependencyInjection
{
    public const string ConnectionStringName = "AuthDb";

    /// <summary>Registra o banco e o nucleo do OpenIddict com os stores de EF Core.</summary>
    public static OpenIddictBuilder AddAuthInfrastructure(this IServiceCollection services, IConfiguration configuration)
    {
        var connectionString = configuration.GetConnectionString(ConnectionStringName)
            ?? throw new InvalidOperationException($"Connection string '{ConnectionStringName}' nao configurada.");

        services.AddDbContext<AuthDbContext>(options => options.UseMySQL(connectionString));

        if (!services.Any(d => d.ServiceType == typeof(TimeProvider)))
        {
            services.AddSingleton(TimeProvider.System);
        }

        return services.AddOpenIddict()
            .AddCore(options => options
                .UseEntityFrameworkCore()
                .UseDbContext<AuthDbContext>()
                .ReplaceDefaultEntities<Guid>());
    }
}
