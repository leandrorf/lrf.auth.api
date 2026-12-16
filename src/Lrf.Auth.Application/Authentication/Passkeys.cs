using Lrf.Auth.Application.Abstractions;
using Lrf.Auth.Application.Users;
using Lrf.Auth.Domain.Common;
using Lrf.Auth.Domain.Users;

namespace Lrf.Auth.Application.Authentication;

/// <summary>
/// PKY-2: o pedido feito ao navegador (as opcoes WebAuthn, com o desafio), guardado do lado do cliente entre os dois
/// passos da cerimonia. <paramref name="Purpose"/> separa cadastro de login; no cadastro, a conta e o carimbo.
/// </summary>
public sealed record PasskeyCeremonyState(
    string Purpose, Guid? UserId, string? SecurityStamp, string OptionsJson, DateTimeOffset ExpiresAtUtc)
{
    public const string Register = "register";
    public const string Login = "login";
}

/// <summary>PKY-2: o estado da cerimonia, cifrado e assinado (adaptador: Data Protection). Nao precisa de tabela.</summary>
public interface IPasskeyStates
{
    string Issue(PasskeyCeremonyState state);

    /// <summary>O estado, ou <c>null</c> se o token foi adulterado ou nao e deste provedor (a validade e de quem chama).</summary>
    PasskeyCeremonyState? Read(string? token);
}

public sealed record VerifiedNewPasskey(byte[] CredentialId, byte[] PublicKey, uint SignCount, bool BackupEligible, bool BackedUp);

public sealed record PasskeyAssertionInfo(byte[] CredentialId);

public sealed record VerifiedPasskeyAssertion(uint SignCount, bool BackedUp);

/// <summary>
/// PKY-2: as cerimonias WebAuthn (adaptador: Fido2NetLib). Tudo exige verificacao do usuario (biometria ou PIN do
/// aparelho) e credencial detectavel, para o login sem digitar o e-mail.
/// </summary>
public interface IPasskeyCeremonies
{
    /// <summary>As opcoes de <c>navigator.credentials.create</c>, em JSON.</summary>
    string RegistrationOptions(Guid userId, string email, string displayName, IReadOnlyList<byte[]> existingCredentialIds);

    /// <summary>A credencial nova, ou <c>null</c> se a resposta nao confere com as opcoes (desafio, origem, assinatura...).</summary>
    Task<VerifiedNewPasskey?> VerifyRegistrationAsync(string optionsJson, string responseJson, CancellationToken cancellationToken);

    /// <summary>As opcoes de <c>navigator.credentials.get</c>, em JSON (sem lista de credenciais: o aparelho oferece as suas).</summary>
    string AssertionOptions();

    /// <summary>O id da credencial usada, para achar a passkey; <c>null</c> se a resposta esta malformada.</summary>
    PasskeyAssertionInfo? ReadAssertion(string responseJson);

    /// <summary>
    /// Confere a assinatura com a chave publica guardada, o contador e se a credencial e mesmo desta conta
    /// (<paramref name="userHandle"/>); <c>null</c> se algo nao confere.
    /// </summary>
    Task<VerifiedPasskeyAssertion?> VerifyAssertionAsync(
        string optionsJson, string responseJson, byte[] publicKey, uint storedSignCount, byte[] userHandle, CancellationToken cancellationToken);
}

public sealed record PasskeyInfo(Guid Id, string Name, DateTimeOffset CreatedAtUtc, DateTimeOffset? LastUsedAtUtc, bool Synced)
{
    public static PasskeyInfo From(Passkey passkey) =>
        new(passkey.Id, passkey.Name, passkey.CreatedAtUtc, passkey.LastUsedAtUtc, passkey.BackupEligible);
}

/// <summary>As opcoes para o navegador e o estado que volta no segundo passo.</summary>
public sealed record PasskeyCeremony(string OptionsJson, string State);

public static class PasskeyErrors
{
    public static readonly Error Invalid = Error.Unauthorized(
        "auth.passkey_invalid", "Passkey nao reconhecida. Tente de novo ou entre com a senha.");

    public static readonly Error Expired = Error.Unauthorized("auth.passkey_expired", "O tempo para usar a passkey acabou. Tente de novo.");

    public static readonly Error RegistrationFailed = Error.Validation(
        "passkey.registration_failed", "Nao foi possivel cadastrar a passkey. Tente de novo.");

    public static readonly Error AlreadyRegistered = Error.Conflict("passkey.already_registered", "Esta passkey ja esta cadastrada.");

    public static readonly Error LimitReached = Error.Conflict(
        "passkey.limit_reached", $"Limite de {Passkey.MaxPerUser} passkeys por conta. Remova uma para cadastrar outra.");

    public static readonly Error NotFound = Error.NotFound("passkey.not_found", "Passkey nao encontrada.");
}

internal static class PasskeyCeremonyLifetime
{
    /// <summary>O tempo entre pedir as opcoes e mandar a resposta do aparelho.</summary>
    public static readonly TimeSpan Value = TimeSpan.FromMinutes(5);
}

/// <summary>
/// PKY-2/PKY-3 (ADR-0026 do expense.tracking): cadastrar e remover passkeys pela tela de seguranca (com a sessao aberta).
/// Cadastrar pede a senha de novo (uma sessao roubada sozinha nao cria um acesso permanente); senha errada conta para o
/// bloqueio da conta. Cadastrar e remover avisam por e-mail; remover troca o carimbo (as outras sessoes caem).
/// </summary>
public sealed class PasskeySettingsHandler(
    IUserRepository users,
    IPasskeyRepository passkeys,
    IPasswordHasher passwordHasher,
    IPasskeyCeremonies ceremonies,
    IPasskeyStates states,
    IEmailSender email,
    IUnitOfWork unitOfWork,
    TimeProvider timeProvider)
{
    public async Task<IReadOnlyList<PasskeyInfo>> ListAsync(Guid userId, CancellationToken cancellationToken) =>
        (await passkeys.ListByUserAsync(userId, cancellationToken)).Select(PasskeyInfo.From).ToList();

    public async Task<Result<PasskeyCeremony>> BeginAsync(Guid userId, string? password, CancellationToken cancellationToken)
    {
        var user = await users.GetByIdAsync(userId, cancellationToken);
        if (user is null)
        {
            return Result.Failure<PasskeyCeremony>(MfaErrors.UserNotFound);
        }

        var now = timeProvider.GetUtcNow();
        if (user.IsLockedOut(now))
        {
            return Result.Failure<PasskeyCeremony>(AuthenticateUserHandler.LockedOut(user.LockoutEndUtc!.Value, now));
        }

        if (passwordHasher.Verify(user.PasswordHash.Value, password ?? string.Empty) == PasswordVerification.Failed)
        {
            var lockedNow = user.RecordFailedLogin(now);
            await unitOfWork.SaveChangesAsync(cancellationToken);
            return Result.Failure<PasskeyCeremony>(lockedNow
                ? AuthenticateUserHandler.LockedOut(user.LockoutEndUtc!.Value, now)
                : AuthenticateUserHandler.InvalidCredentials);
        }

        var existing = await passkeys.ListByUserAsync(userId, cancellationToken);
        if (existing.Count >= Passkey.MaxPerUser)
        {
            return Result.Failure<PasskeyCeremony>(PasskeyErrors.LimitReached);
        }

        var options = ceremonies.RegistrationOptions(user.Id, user.Email.Value, user.DisplayName, existing.Select(p => p.CredentialId).ToList());
        var state = states.Issue(new PasskeyCeremonyState(
            PasskeyCeremonyState.Register, user.Id, user.SecurityStamp, options, now + PasskeyCeremonyLifetime.Value));
        return new PasskeyCeremony(options, state);
    }

    public async Task<Result<PasskeyInfo>> FinishAsync(
        Guid userId, string? stateToken, string? responseJson, string? name, CancellationToken cancellationToken)
    {
        var now = timeProvider.GetUtcNow();
        var state = states.Read(stateToken);
        if (state is null || state.Purpose != PasskeyCeremonyState.Register || state.UserId != userId || state.ExpiresAtUtc < now)
        {
            return Result.Failure<PasskeyInfo>(PasskeyErrors.Expired);
        }

        var user = await users.GetByIdAsync(userId, cancellationToken);
        if (user is null || !user.MatchesSecurityStamp(state.SecurityStamp))
        {
            return Result.Failure<PasskeyInfo>(PasskeyErrors.Expired);
        }

        var verified = string.IsNullOrWhiteSpace(responseJson)
            ? null
            : await ceremonies.VerifyRegistrationAsync(state.OptionsJson, responseJson, cancellationToken);
        if (verified is null)
        {
            return Result.Failure<PasskeyInfo>(PasskeyErrors.RegistrationFailed);
        }

        if (await passkeys.GetByCredentialIdAsync(verified.CredentialId, cancellationToken) is not null)
        {
            return Result.Failure<PasskeyInfo>(PasskeyErrors.AlreadyRegistered);
        }

        if ((await passkeys.ListByUserAsync(userId, cancellationToken)).Count >= Passkey.MaxPerUser)
        {
            return Result.Failure<PasskeyInfo>(PasskeyErrors.LimitReached);
        }

        var passkey = Passkey.Create(
            user.Id, verified.CredentialId, verified.PublicKey, verified.SignCount, name, verified.BackupEligible, verified.BackedUp, now);
        if (passkey.IsFailure)
        {
            return Result.Failure<PasskeyInfo>(passkey.Error);
        }

        await passkeys.AddAsync(passkey.Value, cancellationToken);
        await unitOfWork.SaveChangesAsync(cancellationToken);
        await email.TrySendAsync(
            user.Email.Value,
            "Passkey cadastrada",
            $"""
            Ola, {user.DisplayName}.

            A passkey "{passkey.Value.Name}" foi cadastrada na sua conta. Com ela, voce entra sem senha.
            Se nao foi voce, troque a senha e remova a passkey na tela de seguranca.
            """,
            cancellationToken);
        return PasskeyInfo.From(passkey.Value);
    }

    /// <summary>Remove a passkey; a conta volta com o carimbo novo, para a sessao atual continuar (as outras caem).</summary>
    public async Task<Result<AuthenticatedUser>> RemoveAsync(Guid userId, Guid passkeyId, CancellationToken cancellationToken)
    {
        var user = await users.GetByIdAsync(userId, cancellationToken);
        var passkey = (await passkeys.ListByUserAsync(userId, cancellationToken)).FirstOrDefault(p => p.Id == passkeyId);
        if (user is null || passkey is null)
        {
            return Result.Failure<AuthenticatedUser>(PasskeyErrors.NotFound);
        }

        passkeys.Remove(passkey);
        user.RevokeSessions(timeProvider.GetUtcNow());
        await unitOfWork.SaveChangesAsync(cancellationToken);
        await email.TrySendAsync(
            user.Email.Value,
            "Passkey removida",
            $"""
            Ola, {user.DisplayName}.

            A passkey "{passkey.Name}" foi removida da sua conta, e as outras sessoes foram encerradas.
            Se nao foi voce, troque a senha agora.
            """,
            cancellationToken);
        return new AuthenticatedUser(user.Id, user.Email.Value, user.DisplayName, user.SecurityStamp);
    }
}

/// <summary>
/// PKY-4 (ADR-0026 do expense.tracking): o login com passkey, sem e-mail nem senha. A passkey exige a verificacao do
/// usuario no aparelho, entao vale como os dois fatores: o <c>amr</c> leva <c>mfa</c> (e <c>hwk</c>, ou <c>swk</c> para a
/// sincronizada), e o codigo do app nao e pedido. Conta bloqueada nao entra; o login certo zera o contador.
/// </summary>
public sealed class PasskeyLoginHandler(
    IUserRepository users,
    IPasskeyRepository passkeys,
    IPasskeyCeremonies ceremonies,
    IPasskeyStates states,
    IUnitOfWork unitOfWork,
    TimeProvider timeProvider)
{
    public PasskeyCeremony Begin()
    {
        var options = ceremonies.AssertionOptions();
        return new PasskeyCeremony(options, states.Issue(new PasskeyCeremonyState(
            PasskeyCeremonyState.Login, null, null, options, timeProvider.GetUtcNow() + PasskeyCeremonyLifetime.Value)));
    }

    public async Task<Result<AuthenticatedUser>> FinishAsync(string? stateToken, string? responseJson, CancellationToken cancellationToken)
    {
        var now = timeProvider.GetUtcNow();
        var state = states.Read(stateToken);
        if (state is null || state.Purpose != PasskeyCeremonyState.Login || state.ExpiresAtUtc < now)
        {
            return Result.Failure<AuthenticatedUser>(PasskeyErrors.Expired);
        }

        if (string.IsNullOrWhiteSpace(responseJson) || ceremonies.ReadAssertion(responseJson) is not { } assertion)
        {
            return Result.Failure<AuthenticatedUser>(PasskeyErrors.Invalid);
        }

        var passkey = await passkeys.GetByCredentialIdAsync(assertion.CredentialId, cancellationToken);
        var user = passkey is null ? null : await users.GetByIdAsync(passkey.UserId, cancellationToken);
        if (passkey is null || user is null)
        {
            return Result.Failure<AuthenticatedUser>(PasskeyErrors.Invalid);
        }

        if (user.IsLockedOut(now))
        {
            return Result.Failure<AuthenticatedUser>(AuthenticateUserHandler.LockedOut(user.LockoutEndUtc!.Value, now));
        }

        var verified = await ceremonies.VerifyAssertionAsync(
            state.OptionsJson, responseJson, passkey.PublicKey, passkey.SignCount, user.Id.ToByteArray(), cancellationToken);
        if (verified is null)
        {
            return Result.Failure<AuthenticatedUser>(PasskeyErrors.Invalid);
        }

        passkey.RecordUse(verified.SignCount, verified.BackedUp, now);
        user.RecordSuccessfulLogin(now);
        await unitOfWork.SaveChangesAsync(cancellationToken);
        return new AuthenticatedUser(
            user.Id, user.Email.Value, user.DisplayName, user.SecurityStamp,
            Methods: passkey.BackupEligible ? AuthMethods.SyncedPasskey : AuthMethods.DevicePasskey);
    }
}
