using Microsoft.EntityFrameworkCore;
using OpenIddict.EntityFrameworkCore.Models;

namespace Lrf.Auth.Infrastructure.Persistence;

/// <summary>
/// Banco do provedor. Guarda as tabelas do OpenIddict (aplicacoes, escopos, autorizacoes e tokens) e,
/// a partir da IDP-3, as tabelas do nosso dominio (usuarios, recursos, marca dos clientes).
/// </summary>
/// <remarks>
/// As chaves do OpenIddict sao <see cref="Guid"/> (<c>char(36)</c>), nao <c>string</c>: com o provider da
/// Oracle, chave <c>string</c> vira <c>varchar(255)</c> e o indice composto de <c>openiddict_tokens</c>
/// (aplicacao, status, subject, tipo) passa do limite de 3072 bytes do InnoDB em utf8mb4.
/// </remarks>
public sealed class AuthDbContext(DbContextOptions<AuthDbContext> options) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.UseOpenIddict<Guid>();

        // Nomes em snake_case, como as tabelas dos outros servicos.
        modelBuilder.Entity<OpenIddictEntityFrameworkCoreApplication<Guid>>().ToTable("openiddict_applications");
        modelBuilder.Entity<OpenIddictEntityFrameworkCoreAuthorization<Guid>>().ToTable("openiddict_authorizations");
        modelBuilder.Entity<OpenIddictEntityFrameworkCoreScope<Guid>>().ToTable("openiddict_scopes");
        modelBuilder.Entity<OpenIddictEntityFrameworkCoreToken<Guid>>().ToTable("openiddict_tokens");

        modelBuilder.ApplyConfigurationsFromAssembly(typeof(AuthDbContext).Assembly);
    }
}
