using Lrf.Auth.Domain.Users;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Lrf.Auth.Infrastructure.Persistence.Configurations;

/// <summary>PKY-2: tabela <c>user_passkeys</c>; o id da credencial e unico no provedor inteiro.</summary>
internal sealed class PasskeyConfiguration : IEntityTypeConfiguration<Passkey>
{
    public void Configure(EntityTypeBuilder<Passkey> builder)
    {
        var utc = new UtcDateTimeOffsetConverter();

        builder.ToTable("user_passkeys");
        builder.HasKey(p => p.Id);
        builder.Property(p => p.Id).HasColumnName("id").ValueGeneratedNever();
        builder.Property(p => p.UserId).HasColumnName("user_id").IsRequired();
        builder.Property(p => p.CredentialId).HasColumnName("credential_id").HasMaxLength(Passkey.CredentialIdMaxLength).IsRequired();
        builder.Property(p => p.PublicKey).HasColumnName("public_key").HasMaxLength(Passkey.PublicKeyMaxLength).IsRequired();
        builder.Property(p => p.SignCount).HasColumnName("sign_count").IsRequired();
        builder.Property(p => p.Name).HasColumnName("name").HasMaxLength(Passkey.NameMaxLength).IsRequired();
        builder.Property(p => p.BackupEligible).HasColumnName("backup_eligible").IsRequired();
        builder.Property(p => p.BackedUp).HasColumnName("backed_up").IsRequired();
        builder.Property(p => p.CreatedAtUtc).HasColumnName("created_at_utc").HasConversion(utc).IsRequired();
        builder.Property(p => p.LastUsedAtUtc)
            .HasColumnName("last_used_at_utc")
            .HasConversion(
                v => v.HasValue ? v.Value.UtcDateTime : (DateTime?)null,
                v => v.HasValue ? new DateTimeOffset(DateTime.SpecifyKind(v.Value, DateTimeKind.Utc)) : null);

        builder.HasIndex(p => p.CredentialId).IsUnique();
        builder.HasIndex(p => p.UserId);
        builder.HasOne<User>().WithMany().HasForeignKey(p => p.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}
