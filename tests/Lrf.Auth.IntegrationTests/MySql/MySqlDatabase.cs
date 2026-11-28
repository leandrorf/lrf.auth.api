using Lrf.Auth.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Lrf.Auth.IntegrationTests.MySql;

/// <summary>
/// Banco MySQL real e descartavel, com as migrations aplicadas. O EF InMemory nao traduz consultas para SQL nem
/// respeita indice unico; estes testes provam os repositorios no provider da Oracle. So rodam quando
/// <see cref="EnvironmentVariable"/> tem a conexao do servidor (sem <c>database</c>), por exemplo
/// <c>server=localhost;port=3317;user=root;password=smoke;</c> com o compose de <c>tests/smoke</c>.
/// </summary>
public sealed class MySqlDatabase : IAsyncLifetime
{
    public const string EnvironmentVariable = "LRF_AUTH_TEST_MYSQL";

    private readonly string _database = $"lrf_auth_test_{Guid.NewGuid():N}"[..40];

    public static string? ServerConnection => Environment.GetEnvironmentVariable(EnvironmentVariable);

    public string ConnectionString => $"{ServerConnection!.TrimEnd(';')};database={_database};";

    public AuthDbContext NewContext() => new(new DbContextOptionsBuilder<AuthDbContext>()
        .UseMySQL(ConnectionString)
        .Options);

    public async Task InitializeAsync()
    {
        if (ServerConnection is null)
        {
            return;
        }

        await using var db = NewContext();
        await db.Database.MigrateAsync();
    }

    public async Task DisposeAsync()
    {
        if (ServerConnection is null)
        {
            return;
        }

        await using var db = NewContext();
        await db.Database.EnsureDeletedAsync();
    }
}

/// <summary>
/// As classes que usam MySQL rodam uma de cada vez: o conector da Oracle tem uma condicao de corrida ao abrir
/// conexoes em paralelo (dicionario estatico no SSL), que derrubava um teste ao acaso no CI.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class MySqlCollection
{
    public const string Name = "MySql";
}

/// <summary>Teste que precisa de MySQL real: pulado quando <see cref="MySqlDatabase.EnvironmentVariable"/> nao esta definida.</summary>
public sealed class MySqlFactAttribute : FactAttribute
{
    public MySqlFactAttribute()
    {
        if (MySqlDatabase.ServerConnection is null)
        {
            Skip = $"Defina {MySqlDatabase.EnvironmentVariable} para rodar contra MySQL real.";
        }
    }
}
