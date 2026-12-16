using Lrf.Auth.Application.Abstractions;
using Lrf.Auth.Application.Users;
using Lrf.Auth.Domain.Common;
using Lrf.Auth.Domain.Users;

namespace Lrf.Auth.Application.Authentication;

/// <summary>MFA-2: cifra o segredo TOTP antes de ir para o banco (adaptador: Data Protection, chaves no banco).</summary>
public interface ISecretProtector
{
    string Protect(string plainText);

    /// <summary>O texto, ou <c>null</c> se o valor nao foi cifrado por este provedor.</summary>
    string? Unprotect(string protectedText);
}

/// <summary>O primeiro passo do login (senha certa) esperando o codigo: vale poucos minutos e so para este carimbo.</summary>
public sealed record MfaChallenge(Guid UserId, string SecurityStamp, DateTimeOffset ExpiresAtUtc);

/// <summary>MFA-4: o token de continuacao entre a senha e o codigo (adaptador: Data Protection, cifrado e assinado).</summary>
public interface IMfaChallenges
{
    string Issue(MfaChallenge challenge);

    /// <summary>O desafio, ou <c>null</c> se o token foi adulterado ou nao e deste provedor (a validade e conferida por quem chama).</summary>
    MfaChallenge? Read(string? token);
}

/// <summary>Metodos de autenticacao (claim <c>amr</c>, RFC 8176).</summary>
public static class AuthMethods
{
    public const string Password = "pwd";
    public const string Mfa = "mfa";
    public const string Otp = "otp";

    public static readonly IReadOnlyList<string> PasswordOnly = [Password];
    public static readonly IReadOnlyList<string> PasswordAndTotp = [Password, Mfa, Otp];
    public static readonly IReadOnlyList<string> PasswordAndRecoveryCode = [Password, Mfa];

    /// <summary>PKY-4: chave guardada no aparelho (passkey que nao sincroniza).</summary>
    public const string HardwareKey = "hwk";

    /// <summary>PKY-4: chave em software (passkey sincronizada por um gerenciador de senhas).</summary>
    public const string SoftwareKey = "swk";

    /// <summary>PKY-4: a passkey pede a biometria ou o PIN do aparelho: posse + verificacao = os dois fatores.</summary>
    public static readonly IReadOnlyList<string> DevicePasskey = [HardwareKey, Mfa];

    public static readonly IReadOnlyList<string> SyncedPasskey = [SoftwareKey, Mfa];
}

public static class MfaErrors
{
    public static readonly Error ChallengeExpired = Error.Unauthorized(
        "auth.mfa_expired", "O tempo para digitar o codigo acabou. Entre com a senha de novo.");

    public static readonly Error InvalidCode = Error.Unauthorized("auth.mfa_invalid", "Codigo invalido.");

    public static readonly Error AlreadyEnabled = Error.Conflict("mfa.already_enabled", "A verificacao em duas etapas ja esta ligada.");

    public static readonly Error NotEnabled = Error.Conflict("mfa.not_enabled", "A verificacao em duas etapas nao esta ligada.");

    public static readonly Error NoPendingSetup = Error.Validation("mfa.no_pending_setup", "Comece a ativacao de novo.");

    public static readonly Error SetupCodeInvalid = Error.Validation(
        "mfa.invalid_code", "O codigo nao confere. Confira a hora do celular e digite o codigo atual do app.");

    public static readonly Error UserNotFound = Error.NotFound("user.not_found", "Conta nao encontrada.");
}

public sealed record VerifyMfaCommand(string? ChallengeToken, string? Code);

/// <summary>
/// MFA-4 (ADR-0022, decisoes 4 e 5): o segundo passo do login. Aceita o codigo do app (o passo atual ou um vizinho, nunca
/// um ja usado) ou um codigo de recuperacao (uma vez so). Codigo errado conta para o mesmo bloqueio da senha (5 seguidas,
/// 15 minutos); o contador so zera aqui, com o codigo certo. Usar um codigo de recuperacao avisa por e-mail.
/// </summary>
public sealed class VerifyMfaHandler(
    IUserRepository users,
    ISecretProtector secrets,
    IMfaChallenges challenges,
    IEmailSender email,
    IUnitOfWork unitOfWork,
    TimeProvider timeProvider)
{
    public static readonly TimeSpan ChallengeLifetime = TimeSpan.FromMinutes(5);

    public async Task<Result<AuthenticatedUser>> HandleAsync(VerifyMfaCommand command, CancellationToken cancellationToken)
    {
        var now = timeProvider.GetUtcNow();
        var challenge = challenges.Read(command.ChallengeToken);
        if (challenge is null || challenge.ExpiresAtUtc < now)
        {
            return Result.Failure<AuthenticatedUser>(MfaErrors.ChallengeExpired);
        }

        var user = await users.GetByIdAsync(challenge.UserId, cancellationToken);
        if (user is null || !user.IsMfaEnabled || !user.MatchesSecurityStamp(challenge.SecurityStamp))
        {
            return Result.Failure<AuthenticatedUser>(MfaErrors.ChallengeExpired);
        }

        if (user.IsLockedOut(now))
        {
            return Result.Failure<AuthenticatedUser>(AuthenticateUserHandler.LockedOut(user.LockoutEndUtc!.Value, now));
        }

        var code = command.Code ?? string.Empty;
        IReadOnlyList<string>? methods = null;
        if (MfaCodes.LooksLikeRecoveryCode(code))
        {
            if (user.UseRecoveryCode(RecoveryCodes.Hash(code), now))
            {
                methods = AuthMethods.PasswordAndRecoveryCode;
                await email.TrySendAsync(
                    user.Email.Value,
                    "Codigo de recuperacao usado",
                    $"""
                    Ola, {user.DisplayName}.

                    Um codigo de recuperacao foi usado para entrar na sua conta. Restam {user.RecoveryCodesLeft}.
                    Se nao foi voce, troque a senha e desligue e ligue de novo a verificacao em duas etapas.
                    """,
                    cancellationToken);
            }
        }
        else if (MfaCodes.Secret(secrets, user.MfaSecretProtected) is { } secret
                 && Totp.Verify(secret, code, now, user.MfaLastUsedStep) is { } step)
        {
            user.RecordMfaStep(step, now);
            methods = AuthMethods.PasswordAndTotp;
        }

        if (methods is null)
        {
            var lockedNow = user.RecordFailedLogin(now);
            await unitOfWork.SaveChangesAsync(cancellationToken);
            return Result.Failure<AuthenticatedUser>(lockedNow
                ? AuthenticateUserHandler.LockedOut(user.LockoutEndUtc!.Value, now)
                : MfaErrors.InvalidCode);
        }

        await unitOfWork.SaveChangesAsync(cancellationToken);
        return new AuthenticatedUser(user.Id, user.Email.Value, user.DisplayName, user.SecurityStamp, Methods: methods);
    }
}

/// <summary>MFA-3: o que a tela de seguranca mostra.</summary>
public sealed record MfaStatus(bool Enabled, int RecoveryCodesLeft, DateTimeOffset? EnabledAtUtc);

/// <summary>MFA-3: o segredo novo, para o QR code e para digitar a mao.</summary>
public sealed record MfaSetup(string SecretBase32, string ProvisioningUri);

/// <summary>MFA-3: a ativacao confirmada: os codigos de recuperacao (mostrados so agora) e a conta com o carimbo novo.</summary>
public sealed record MfaEnabled(IReadOnlyList<string> RecoveryCodes, AuthenticatedUser User);

/// <summary>
/// MFA-3 (ADR-0022, decisao 3): ligar e desligar o segundo fator pela tela de seguranca (com a sessao aberta), e MFA-6 a
/// administracao zerar o de quem perdeu tudo. Ligar ou desligar troca o carimbo (as outras sessoes e os refresh tokens
/// caem) e avisa por e-mail.
/// </summary>
public sealed class MfaSettingsHandler(
    IUserRepository users,
    IPasswordHasher passwordHasher,
    ISecretProtector secrets,
    IEmailSender email,
    IUnitOfWork unitOfWork,
    TimeProvider timeProvider)
{
    /// <summary>Nome do emissor no app autenticador.</summary>
    public const string Issuer = "lrf.auth";

    public async Task<Result<MfaStatus>> StatusAsync(Guid userId, CancellationToken cancellationToken)
    {
        var user = await users.GetByIdAsync(userId, cancellationToken);
        return user is null
            ? Result.Failure<MfaStatus>(MfaErrors.UserNotFound)
            : new MfaStatus(user.IsMfaEnabled, user.RecoveryCodesLeft, user.MfaEnabledAtUtc);
    }

    public async Task<Result<MfaSetup>> BeginAsync(Guid userId, CancellationToken cancellationToken)
    {
        var user = await users.GetByIdAsync(userId, cancellationToken);
        if (user is null)
        {
            return Result.Failure<MfaSetup>(MfaErrors.UserNotFound);
        }

        if (user.IsMfaEnabled)
        {
            return Result.Failure<MfaSetup>(MfaErrors.AlreadyEnabled);
        }

        var secret = Totp.NewSecret();
        var base32 = Totp.ToBase32(secret);
        user.StartMfaEnrollment(secrets.Protect(base32), timeProvider.GetUtcNow());
        await unitOfWork.SaveChangesAsync(cancellationToken);
        return new MfaSetup(base32, Totp.ProvisioningUri(Issuer, user.Email.Value, secret));
    }

    /// <summary>A ativacao pendente (para mostrar o mesmo QR de novo quando o codigo nao confere); nula sem ativacao pendente.</summary>
    public async Task<MfaSetup?> PendingSetupAsync(Guid userId, CancellationToken cancellationToken)
    {
        var user = await users.GetByIdAsync(userId, cancellationToken);
        if (user is null || MfaCodes.Secret(secrets, user.PendingMfaSecretProtected) is not { } secret)
        {
            return null;
        }

        return new MfaSetup(Totp.ToBase32(secret), Totp.ProvisioningUri(Issuer, user.Email.Value, secret));
    }

    public async Task<Result<MfaEnabled>> ConfirmAsync(Guid userId, string? code, CancellationToken cancellationToken)
    {
        var user = await users.GetByIdAsync(userId, cancellationToken);
        if (user is null)
        {
            return Result.Failure<MfaEnabled>(MfaErrors.UserNotFound);
        }

        if (user.IsMfaEnabled)
        {
            return Result.Failure<MfaEnabled>(MfaErrors.AlreadyEnabled);
        }

        if (MfaCodes.Secret(secrets, user.PendingMfaSecretProtected) is not { } secret)
        {
            return Result.Failure<MfaEnabled>(MfaErrors.NoPendingSetup);
        }

        var now = timeProvider.GetUtcNow();
        if (Totp.Verify(secret, code, now, lastUsedStep: null) is not { } step)
        {
            return Result.Failure<MfaEnabled>(MfaErrors.SetupCodeInvalid);
        }

        var codes = RecoveryCodes.Generate();
        user.EnableMfa(step, codes.Select(RecoveryCodes.Hash), now);
        await unitOfWork.SaveChangesAsync(cancellationToken);
        await email.TrySendAsync(
            user.Email.Value,
            "Verificacao em duas etapas ligada",
            $"""
            Ola, {user.DisplayName}.

            A verificacao em duas etapas foi ligada na sua conta. A partir de agora, depois da senha, o login pede o codigo
            do app autenticador. Guarde os codigos de recuperacao em lugar seguro.
            Se nao foi voce, troque a senha agora.
            """,
            cancellationToken);
        return new MfaEnabled(
            codes,
            new AuthenticatedUser(user.Id, user.Email.Value, user.DisplayName, user.SecurityStamp, Methods: AuthMethods.PasswordAndTotp));
    }

    /// <summary>Desligar pede a senha e um codigo (do app ou de recuperacao): a sessao aberta sozinha nao basta.</summary>
    public async Task<Result<AuthenticatedUser>> DisableAsync(Guid userId, string? password, string? code, CancellationToken cancellationToken)
    {
        var user = await users.GetByIdAsync(userId, cancellationToken);
        if (user is null)
        {
            return Result.Failure<AuthenticatedUser>(MfaErrors.UserNotFound);
        }

        if (!user.IsMfaEnabled)
        {
            return Result.Failure<AuthenticatedUser>(MfaErrors.NotEnabled);
        }

        if (passwordHasher.Verify(user.PasswordHash.Value, password ?? string.Empty) == PasswordVerification.Failed)
        {
            return Result.Failure<AuthenticatedUser>(AuthenticateUserHandler.InvalidCredentials);
        }

        var now = timeProvider.GetUtcNow();
        var codeOk = MfaCodes.LooksLikeRecoveryCode(code ?? string.Empty)
            ? user.UseRecoveryCode(RecoveryCodes.Hash(code!), now)
            : MfaCodes.Secret(secrets, user.MfaSecretProtected) is { } secret && Totp.Verify(secret, code, now, user.MfaLastUsedStep) is not null;
        if (!codeOk)
        {
            return Result.Failure<AuthenticatedUser>(MfaErrors.SetupCodeInvalid);
        }

        user.DisableMfa(now);
        await unitOfWork.SaveChangesAsync(cancellationToken);
        await NotifyDisabledAsync(user, "por voce, na tela de seguranca", cancellationToken);
        return new AuthenticatedUser(user.Id, user.Email.Value, user.DisplayName, user.SecurityStamp, Methods: AuthMethods.PasswordOnly);
    }

    /// <summary>MFA-6: a administracao desliga o segundo fator de quem perdeu o celular e os codigos de recuperacao.</summary>
    public async Task<Result> AdminResetAsync(Guid userId, CancellationToken cancellationToken)
    {
        var user = await users.GetByIdAsync(userId, cancellationToken);
        if (user is null)
        {
            return Result.Failure(MfaErrors.UserNotFound);
        }

        if (!user.IsMfaEnabled)
        {
            return Result.Failure(MfaErrors.NotEnabled);
        }

        user.DisableMfa(timeProvider.GetUtcNow());
        await unitOfWork.SaveChangesAsync(cancellationToken);
        await NotifyDisabledAsync(user, "pela administracao do provedor", cancellationToken);
        return Result.Success();
    }

    private Task<bool> NotifyDisabledAsync(User user, string by, CancellationToken cancellationToken) =>
        email.TrySendAsync(
            user.Email.Value,
            "Verificacao em duas etapas desligada",
            $"""
            Ola, {user.DisplayName}.

            A verificacao em duas etapas da sua conta foi desligada {by}. O login volta a pedir so a senha.
            Se nao foi voce, troque a senha agora e ligue a verificacao de novo.
            """,
            cancellationToken);
}

internal static class MfaCodes
{
    /// <summary>Codigo de recuperacao tem letras e 10 caracteres (com ou sem hifen); o do app tem 6 digitos.</summary>
    public static bool LooksLikeRecoveryCode(string code) => RecoveryCodes.Normalize(code) is { Length: 10 } n && n.Any(char.IsAsciiLetter);

    public static byte[]? Secret(ISecretProtector secrets, string? protectedSecret)
    {
        if (protectedSecret is null || secrets.Unprotect(protectedSecret) is not { } base32)
        {
            return null;
        }

        try
        {
            return Totp.FromBase32(base32);
        }
        catch (FormatException)
        {
            return null;
        }
    }
}
