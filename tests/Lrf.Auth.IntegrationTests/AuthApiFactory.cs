using Lrf.Auth.Infrastructure.Persistence;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Lrf.Auth.IntegrationTests;

/// <summary>
/// Sobe a API em memoria. Por padrao troca o MySQL por EF InMemory e roda em Development (chaves efemeras);
/// <see cref="Settings"/> e <see cref="Environment"/> permitem simular a producao, e
/// <see cref="ForMySql"/> usa um MySQL real (com as migrations), para provar os stores no provider da Oracle.
/// </summary>
public sealed class AuthApiFactory : WebApplicationFactory<Program>
{
    public const string Issuer = "http://localhost:5080";

    // Raiz unica dos bancos InMemory: dois factories com o mesmo nome de banco enxergam os mesmos dados
    // (simula reiniciar o provedor sobre o mesmo banco, por exemplo com outras chaves).
    private static readonly Microsoft.EntityFrameworkCore.Storage.InMemoryDatabaseRoot DatabaseRoot = new();

    private readonly string? _mySqlConnectionString;
    private readonly string _databaseName;

    public AuthApiFactory()
        : this(Environments.Development, [])
    {
    }

    internal AuthApiFactory(
        string environment,
        Dictionary<string, string?> settings,
        string? mySqlConnectionString = null,
        string? databaseName = null)
    {
        Environment = environment;
        Settings = settings;
        _mySqlConnectionString = mySqlConnectionString;
        _databaseName = databaseName ?? $"auth-tests-{Guid.NewGuid():N}";
    }

    public static AuthApiFactory ForMySql(string connectionString) =>
        new(Environments.Development, [], connectionString);

    public string Environment { get; }

    public Dictionary<string, string?> Settings { get; }

    /// <summary>Troca servicos depois do registro do app (relogio, e-mail). Precisa ser definido antes do primeiro uso.</summary>
    public Action<IServiceCollection>? TestServices { get; init; }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment(Environment);

        // UseSetting (e nao ConfigureAppConfiguration): o servidor le issuer e chaves ainda no builder.
        builder.UseSetting(
            "ConnectionStrings:AuthDb",
            _mySqlConnectionString ?? "server=localhost;database=ignored;user=root;password=root;");
        builder.UseSetting("Server:Issuer", Issuer);
        builder.UseSetting("Server:RequireHttps", "false");
        foreach (var (key, value) in Settings)
        {
            builder.UseSetting(key, value);
        }

        if (TestServices is not null)
        {
            builder.ConfigureTestServices(TestServices);
        }

        if (_mySqlConnectionString is not null)
        {
            return;
        }

        var databaseName = _databaseName;
        builder.ConfigureServices(services =>
        {
            var descriptorsToRemove = services
                .Where(d =>
                    d.ServiceType == typeof(DbContextOptions<AuthDbContext>) ||
                    d.ServiceType == typeof(DbContextOptions) ||
                    // EF Core 9+/10 aplica TODAS as IDbContextOptionsConfiguration<T> registradas;
                    // removemos a do MySQL para que so o InMemory valha.
                    (d.ServiceType.FullName?.Contains("IDbContextOptionsConfiguration", StringComparison.Ordinal) == true
                        && d.ServiceType.GenericTypeArguments.Contains(typeof(AuthDbContext))))
                .ToList();

            foreach (var descriptor in descriptorsToRemove)
            {
                services.Remove(descriptor);
            }

            services.AddDbContext<AuthDbContext>(options => options.UseInMemoryDatabase(databaseName, DatabaseRoot));
        });
    }
}
