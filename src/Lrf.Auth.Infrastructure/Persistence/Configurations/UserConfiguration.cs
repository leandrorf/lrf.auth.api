using Lrf.Auth.Domain.Users;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Lrf.Auth.Infrastructure.Persistence.Configurations;

internal sealed class UserConfiguration : IEntityTypeConfiguration<User>
{
    public void Configure(EntityTypeBuilder<User> builder)
    {
        var utc = new UtcDateTimeOffsetConverter();

        builder.ToTable("users");

        builder.HasKey(u => u.Id);
        builder.Property(u => u.Id).HasColumnName("id").ValueGeneratedNever();

        builder.Property(u => u.Email)
            .HasColumnName("email")
            .HasMaxLength(Email.MaxLength)
            .HasConversion(e => e.Value, v => Email.FromTrusted(v))
            .IsRequired();
        builder.HasIndex(u => u.Email).IsUnique();

        builder.Property(u => u.PasswordHash)
            .HasColumnName("password_hash")
            .HasMaxLength(512)
            .HasConversion(p => p.Value, v => PasswordHash.FromTrusted(v))
            .IsRequired();

        builder.Property(u => u.DisplayName)
            .HasColumnName("display_name")
            .HasMaxLength(User.DisplayNameMaxLength)
            .IsRequired();

        builder.Property(u => u.FailedLoginCount).HasColumnName("failed_login_count").IsRequired();
        builder.Property(u => u.LockoutEndUtc)
            .HasColumnName("lockout_end_utc")
            .HasConversion(
                v => v.HasValue ? v.Value.UtcDateTime : (DateTime?)null,
                v => v.HasValue ? new DateTimeOffset(DateTime.SpecifyKind(v.Value, DateTimeKind.Utc)) : null);

        builder.Property(u => u.SecurityStamp)
            .HasColumnName("security_stamp")
            .HasMaxLength(User.SecurityStampLength)
            .IsRequired();

        // MFA-2 (ADR-0022 do expense.tracking): segredo TOTP cifrado pelo Data Protection e hashes dos codigos de recuperacao.
        builder.Property(u => u.MfaSecretProtected).HasColumnName("mfa_secret").HasMaxLength(1024);
        builder.Property(u => u.PendingMfaSecretProtected).HasColumnName("mfa_pending_secret").HasMaxLength(1024);
        builder.Property(u => u.MfaEnabledAtUtc)
            .HasColumnName("mfa_enabled_at_utc")
            .HasConversion(
                v => v.HasValue ? v.Value.UtcDateTime : (DateTime?)null,
                v => v.HasValue ? new DateTimeOffset(DateTime.SpecifyKind(v.Value, DateTimeKind.Utc)) : null);
        builder.Property(u => u.MfaLastUsedStep).HasColumnName("mfa_last_used_step");
        builder.Property(u => u.RecoveryCodeHashes).HasColumnName("mfa_recovery_codes").HasMaxLength(1024);
        builder.Ignore(u => u.IsMfaEnabled);
        builder.Ignore(u => u.RecoveryCodesLeft);

        builder.Property(u => u.CreatedAtUtc).HasColumnName("created_at_utc").HasConversion(utc).IsRequired();
        builder.Property(u => u.UpdatedAtUtc).HasColumnName("updated_at_utc").HasConversion(utc).IsRequired();
    }
}
