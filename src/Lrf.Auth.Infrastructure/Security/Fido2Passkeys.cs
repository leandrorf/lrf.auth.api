using System.Security.Cryptography;
using System.Text.Json;
using Fido2NetLib;
using Fido2NetLib.Objects;
using Lrf.Auth.Application.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.IdentityModel.Tokens;

namespace Lrf.Auth.Infrastructure.Security;

/// <summary>
/// PKY-2: configuracao das passkeys (secao <c>Passkeys</c>). Sem ela, vale o issuer: o RP ID e o host dele e a origem
/// aceita e a dele. Com o provedor atras de outro nome, informe os dois.
/// </summary>
public sealed class PasskeySettings
{
    public const string SectionName = "Passkeys";

    /// <summary>O dominio das passkeys (RP ID), como <c>auth.exemplo.com</c>. Trocar invalida as passkeys ja cadastradas.</summary>
    public string? RpId { get; set; }

    /// <summary>O nome mostrado pelo aparelho ao criar a passkey.</summary>
    public string RpName { get; set; } = "lrf.auth";

    /// <summary>As origens aceitas, como <c>https://auth.exemplo.com</c>.</summary>
    public string[] Origins { get; set; } = [];

    public static Fido2Configuration Resolve(IConfiguration configuration)
    {
        var settings = configuration.GetSection(SectionName).Get<PasskeySettings>() ?? new PasskeySettings();
        Uri.TryCreate(configuration["Server:Issuer"], UriKind.Absolute, out var issuer);
        var rpId = string.IsNullOrWhiteSpace(settings.RpId) ? issuer?.Host ?? "localhost" : settings.RpId;
        var origins = settings.Origins.Length > 0
            ? settings.Origins
            : issuer is null ? [] : [issuer.GetLeftPart(UriPartial.Authority)];
        return new Fido2Configuration
        {
            RPID = rpId,
            RPName = settings.RpName,
            Origins = new HashSet<string>(origins, StringComparer.OrdinalIgnoreCase),
        };
    }
}

/// <summary>
/// PKY-2 (ADR-0026 do expense.tracking, decisao 1): as cerimonias WebAuthn com o Fido2NetLib (MIT). Atestacao
/// <c>none</c> (nao importa o fabricante do aparelho), credencial detectavel e verificacao do usuario obrigatorias.
/// </summary>
internal sealed class Fido2PasskeyCeremonies(IFido2 fido2) : IPasskeyCeremonies
{
    private static readonly AuthenticatorSelection Selection = new()
    {
        ResidentKey = ResidentKeyRequirement.Required,
        UserVerification = UserVerificationRequirement.Required,
    };

    public string RegistrationOptions(Guid userId, string email, string displayName, IReadOnlyList<byte[]> existingCredentialIds) =>
        fido2.RequestNewCredential(new RequestNewCredentialParams
        {
            User = new Fido2User { Id = userId.ToByteArray(), Name = email, DisplayName = displayName },
            ExcludeCredentials = existingCredentialIds.Select(id => new PublicKeyCredentialDescriptor(id)).ToList(),
            AuthenticatorSelection = Selection,
            AttestationPreference = AttestationConveyancePreference.None,
        }).ToJson();

    public async Task<VerifiedNewPasskey?> VerifyRegistrationAsync(string optionsJson, string responseJson, CancellationToken cancellationToken)
    {
        try
        {
            var response = JsonSerializer.Deserialize<AuthenticatorAttestationRawResponse>(responseJson);
            if (response?.Response is null)
            {
                return null;
            }

            var credential = await fido2.MakeNewCredentialAsync(
                new MakeNewCredentialParams
                {
                    AttestationResponse = response,
                    OriginalOptions = CredentialCreateOptions.FromJson(optionsJson),
                    // A unicidade e conferida pelo caso de uso, no repositorio.
                    IsCredentialIdUniqueToUserCallback = (_, _) => Task.FromResult(true),
                },
                cancellationToken);
            return new VerifiedNewPasskey(credential.Id, credential.PublicKey, credential.SignCount, credential.IsBackupEligible, credential.IsBackedUp);
        }
        catch (Exception ex) when (IsBadResponse(ex))
        {
            return null;
        }
    }

    public string AssertionOptions() =>
        fido2.GetAssertionOptions(new GetAssertionOptionsParams
        {
            AllowedCredentials = [],
            UserVerification = UserVerificationRequirement.Required,
        }).ToJson();

    public PasskeyAssertionInfo? ReadAssertion(string responseJson)
    {
        try
        {
            var response = JsonSerializer.Deserialize<AuthenticatorAssertionRawResponse>(responseJson);
            return response?.RawId is { Length: > 0 } id ? new PasskeyAssertionInfo(id) : null;
        }
        catch (Exception ex) when (IsBadResponse(ex))
        {
            return null;
        }
    }

    public async Task<VerifiedPasskeyAssertion?> VerifyAssertionAsync(
        string optionsJson, string responseJson, byte[] publicKey, uint storedSignCount, byte[] userHandle, CancellationToken cancellationToken)
    {
        try
        {
            var response = JsonSerializer.Deserialize<AuthenticatorAssertionRawResponse>(responseJson);
            // Login sem e-mail: a credencial detectavel sempre diz de quem e, e tem de ser a dona desta passkey.
            if (response?.Response?.UserHandle is not { } handle || !CryptographicOperations.FixedTimeEquals(handle, userHandle))
            {
                return null;
            }

            var result = await fido2.MakeAssertionAsync(
                new MakeAssertionParams
                {
                    AssertionResponse = response,
                    OriginalOptions = Fido2NetLib.AssertionOptions.FromJson(optionsJson),
                    StoredPublicKey = publicKey,
                    StoredSignatureCounter = storedSignCount,
                    IsUserHandleOwnerOfCredentialIdCallback = (p, _) =>
                        Task.FromResult(p.UserHandle is not null && CryptographicOperations.FixedTimeEquals(p.UserHandle, userHandle)),
                },
                cancellationToken);
            return new VerifiedPasskeyAssertion(result.SignCount, result.IsBackedUp);
        }
        catch (Exception ex) when (IsBadResponse(ex))
        {
            return null;
        }
    }

    private static bool IsBadResponse(Exception ex) =>
        ex is Fido2VerificationException or JsonException or FormatException or ArgumentException or InvalidOperationException
            or CryptographicException or NotSupportedException;
}

/// <summary>
/// PKY-2: o estado entre os dois passos da cerimonia (as opcoes com o desafio), cifrado e assinado pelo Data Protection,
/// como o desafio do MFA: quem mexe no token perde o desafio, e ele vence em poucos minutos.
/// </summary>
internal sealed class DataProtectionPasskeyStates(IDataProtectionProvider dataProtection) : IPasskeyStates
{
    private readonly IDataProtector _protector = dataProtection.CreateProtector("Lrf.Auth.PasskeyCeremony.v1");

    public string Issue(PasskeyCeremonyState state) =>
        Base64UrlEncoder.Encode(_protector.Protect(JsonSerializer.SerializeToUtf8Bytes(new Payload(
            state.Purpose, state.UserId, state.SecurityStamp, state.OptionsJson, state.ExpiresAtUtc.ToUnixTimeSeconds()))));

    public PasskeyCeremonyState? Read(string? token)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            return null;
        }

        try
        {
            var payload = JsonSerializer.Deserialize<Payload>(_protector.Unprotect(Base64UrlEncoder.DecodeBytes(token)));
            return payload is null
                ? null
                : new PasskeyCeremonyState(
                    payload.Purpose, payload.UserId, payload.SecurityStamp, payload.OptionsJson, DateTimeOffset.FromUnixTimeSeconds(payload.ExpiresAt));
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException or JsonException or ArgumentException)
        {
            return null;
        }
    }

    private sealed record Payload(string Purpose, Guid? UserId, string? SecurityStamp, string OptionsJson, long ExpiresAt);
}
