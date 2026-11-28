using Lrf.Auth.Domain.Resources;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Lrf.Auth.Infrastructure.Persistence.Configurations;

internal sealed class ApiResourceConfiguration : IEntityTypeConfiguration<ApiResource>
{
    public void Configure(EntityTypeBuilder<ApiResource> builder)
    {
        var utc = new UtcDateTimeOffsetConverter();

        builder.ToTable("api_resources");

        builder.HasKey(r => r.Id);
        builder.Property(r => r.Id).HasColumnName("id").ValueGeneratedNever();
        builder.Property(r => r.Name).HasColumnName("name").HasMaxLength(ApiResource.NameMaxLength).IsRequired();
        builder.HasIndex(r => r.Name).IsUnique();
        builder.Property(r => r.Audience).HasColumnName("audience").HasMaxLength(ApiResource.AudienceMaxLength).IsRequired();
        builder.HasIndex(r => r.Audience).IsUnique();
        builder.Property(r => r.DisplayName).HasColumnName("display_name").HasMaxLength(ApiResource.DisplayNameMaxLength).IsRequired();
        builder.Property(r => r.Description).HasColumnName("description").HasMaxLength(ApiResource.DescriptionMaxLength);
        builder.Property(r => r.CreatedAtUtc).HasColumnName("created_at_utc").HasConversion(utc).IsRequired();
        builder.Property(r => r.UpdatedAtUtc).HasColumnName("updated_at_utc").HasConversion(utc).IsRequired();

        builder.HasMany(r => r.Scopes)
            .WithOne()
            .HasForeignKey(s => s.ResourceId)
            .OnDelete(DeleteBehavior.Cascade);
        builder.Navigation(r => r.Scopes).UsePropertyAccessMode(PropertyAccessMode.Field).AutoInclude();
    }
}

internal sealed class ApiScopeConfiguration : IEntityTypeConfiguration<ApiScope>
{
    public void Configure(EntityTypeBuilder<ApiScope> builder)
    {
        builder.ToTable("api_scopes");

        builder.HasKey(s => s.Id);
        builder.Property(s => s.Id).HasColumnName("id").ValueGeneratedNever();
        builder.Property(s => s.ResourceId).HasColumnName("resource_id").IsRequired();
        // Um escopo pertence a um recurso so (ADR-0015, decisao 3): nome unico na tabela inteira.
        builder.Property(s => s.Name).HasColumnName("name").HasMaxLength(ApiScope.NameMaxLength).IsRequired();
        builder.HasIndex(s => s.Name).IsUnique();
        builder.Property(s => s.DisplayName).HasColumnName("display_name").HasMaxLength(ApiResource.DisplayNameMaxLength).IsRequired();
        builder.Property(s => s.Description).HasColumnName("description").HasMaxLength(ApiResource.DescriptionMaxLength);
    }
}
