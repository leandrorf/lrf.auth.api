using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace Lrf.Auth.Infrastructure.Persistence;

/// <summary>
/// Factory usada pelas ferramentas do EF Core (dotnet ef) em tempo de design.
/// Nao conecta ao banco ao gerar migrations; a connection string e apenas para parsing.
/// </summary>
public sealed class AuthDbContextFactory : IDesignTimeDbContextFactory<AuthDbContext>
{
    public AuthDbContext CreateDbContext(string[] args)
    {
        var connectionString = Environment.GetEnvironmentVariable("AUTH_DB_CONNECTION")
            ?? "server=localhost;port=3306;database=lrf_auth;user=root;password=root;";

        var options = new DbContextOptionsBuilder<AuthDbContext>()
            .UseMySQL(connectionString)
            .Options;

        return new AuthDbContext(options);
    }
}
