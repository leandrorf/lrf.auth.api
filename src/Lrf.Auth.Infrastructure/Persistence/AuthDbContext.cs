using Lrf.Auth.Domain.Resources;
using Lrf.Auth.Domain.Users;
using Microsoft.AspNetCore.DataProtection.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using OpenIddict.EntityFrameworkCore.Models;

namespace Lrf.Auth.Infrastructure.Persistence;

/// <summary>
/// Banco do provedor: tabelas do OpenIddict (aplicacoes, escopos, autorizacoes e tokens), usuarios e as
/// chaves do Data Protection (que cifram o cookie de sessao e o antiforgery e precisam sobreviver a um
/// restart do container).
/// </summary>
/// <remarks>
/// As chaves do OpenIddict sao <see cref="Guid"/> (<c>char(36)</c>), nao <c>string</c>: com o provider da
/// Oracle, chave <c>string</c> vira <c>varchar(255)</c> e o indice composto de <c>openiddict_tokens</c>
/// (aplicacao, status, subject, tipo) passa do limite de 3072 bytes do InnoDB em utf8mb4.
/// </remarks>
public sealed class AuthDbContext(DbContextOptions<AuthDbContext> options) : DbContext(options), IDataProtectionKeyContext
{
    public DbSet<User> Users => Set<User>();

    public DbSet<Passkey> Passkeys => Set<Passkey>();

    public DbSet<ApiResource> ApiResources => Set<ApiResource>();

    public DbSet<ApiScope> ApiScopes => Set<ApiScope>();

    public DbSet<DataProtectionKey> DataProtectionKeys => Set<DataProtectionKey>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.UseOpenIddict<Guid>();

        // Nomes em snake_case, como as tabelas dos outros servicos.
        modelBuilder.Entity<OpenIddictEntityFrameworkCoreApplication<Guid>>().ToTable("openiddict_applications");
        modelBuilder.Entity<OpenIddictEntityFrameworkCoreAuthorization<Guid>>().ToTable("openiddict_authorizations");
        modelBuilder.Entity<OpenIddictEntityFrameworkCoreScope<Guid>>().ToTable("openiddict_scopes");
        modelBuilder.Entity<OpenIddictEntityFrameworkCoreToken<Guid>>().ToTable("openiddict_tokens");
        modelBuilder.Entity<DataProtectionKey>().ToTable("data_protection_keys");

        modelBuilder.ApplyConfigurationsFromAssembly(typeof(AuthDbContext).Assembly);
    }
}
