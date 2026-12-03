using Lrf.Auth.Application.Authentication;
using QRCoder;
using static Lrf.Auth.Api.Endpoints.AccountPages;

namespace Lrf.Auth.Api.Endpoints;

/// <summary>
/// Telas do segundo fator (ADR-0022 do expense.tracking): o codigo depois da senha (MFA-4) e a tela de seguranca da conta,
/// com a ativacao por QR code, os codigos de recuperacao e o desligamento (MFA-3).
/// </summary>
public static class MfaPages
{
    public const string SecurityPath = "/account/security";

    /// <summary>MFA-4: o segundo passo do login. O campo <c>code</c> aceita o codigo do app ou um de recuperacao.</summary>
    public static string Challenge(string returnUrl, string mfaToken, string antiforgeryField, string antiforgeryToken, string? error = null, AppBranding? app = null) =>
        Layout("Verificação em duas etapas", app, $"""
            <h1>Verificação em duas etapas</h1>
            {ErrorBlock(error)}
            <p>Digite o código de 6 dígitos do seu app autenticador.</p>
            <form method="post" action="/account/login/mfa">
              {Hidden(antiforgeryField, antiforgeryToken)}
              {Hidden("returnUrl", returnUrl)}
              {Hidden("mfaToken", mfaToken)}
              <label for="code">Código</label>
              <input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="11" required autofocus />
              <button type="submit">Confirmar</button>
            </form>
            <p class="alt">Sem o celular? Digite um dos seus códigos de recuperação no mesmo campo.</p>
            """);

    /// <summary>MFA-3: a situacao do segundo fator, com o botao de ligar ou o formulario de desligar.</summary>
    public static string Security(
        string displayName, bool enabled, int recoveryCodesLeft, string antiforgeryField, string antiforgeryToken, string? message = null, string? error = null,
        IReadOnlyList<PasskeyInfo>? passkeys = null) =>
        Layout("Segurança da conta", null, $"""
            <h1>Segurança da conta</h1>
            <p>Conectado como <strong>{Encode(displayName)}</strong>.</p>
            {(message is null ? string.Empty : $"""<p class="ok" role="status">{Encode(message)}</p>""")}
            {ErrorBlock(error)}
            {(enabled ? Disable(recoveryCodesLeft, antiforgeryField, antiforgeryToken) : Enable(antiforgeryField, antiforgeryToken))}
            {PasskeyPages.SecuritySection(passkeys ?? [], antiforgeryField, antiforgeryToken)}
            {AccountDeletionPages.SecuritySection()}
            """);

    private static string Enable(string antiforgeryField, string antiforgeryToken) => $"""
        <p id="mfa-status" data-enabled="false">A verificação em duas etapas está <strong>desligada</strong>: o login pede só a senha.</p>
        <p>Com ela ligada, depois da senha o login pede o código de um app autenticador (Google Authenticator, Authy, 1Password...).</p>
        <form method="post" action="/account/security/mfa/setup">
          {Hidden(antiforgeryField, antiforgeryToken)}
          <button type="submit" id="mfa-start">Ligar a verificação em duas etapas</button>
        </form>
        """;

    private static string Disable(int recoveryCodesLeft, string antiforgeryField, string antiforgeryToken) => $"""
        <p id="mfa-status" data-enabled="true">A verificação em duas etapas está <strong>ligada</strong>. Códigos de recuperação restantes: {recoveryCodesLeft}.</p>
        <form method="post" action="/account/security/mfa/disable">
          {Hidden(antiforgeryField, antiforgeryToken)}
          <label for="password">Senha</label>
          <input id="password" name="password" type="password" autocomplete="current-password" required />
          <label for="code">Código do app (ou de recuperação)</label>
          <input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="11" required />
          <button type="submit" id="mfa-disable" class="secondary">Desligar</button>
        </form>
        """;

    /// <summary>MFA-3: o QR code (e o segredo para digitar) e o campo para confirmar com o primeiro codigo.</summary>
    public static string Setup(string provisioningUri, string secretBase32, string antiforgeryField, string antiforgeryToken, string? error = null) =>
        Layout("Ligar a verificação em duas etapas", null, $"""
            <h1>Ligar a verificação em duas etapas</h1>
            {ErrorBlock(error)}
            <p>1. No app autenticador, leia o QR code:</p>
            <div class="qr">{QrSvg(provisioningUri)}</div>
            <p>Ou digite a chave: <code id="mfa-secret">{Encode(Grouped(secretBase32))}</code></p>
            <p>2. Digite o código de 6 dígitos que o app mostra:</p>
            <form method="post" action="/account/security/mfa/confirm">
              {Hidden(antiforgeryField, antiforgeryToken)}
              <label for="code">Código</label>
              <input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="6" required autofocus />
              <button type="submit" id="mfa-confirm">Confirmar e ligar</button>
            </form>
            <p class="alt"><a href="{SecurityPath}">Cancelar</a></p>
            """);

    /// <summary>MFA-3: os codigos de recuperacao, mostrados uma vez so.</summary>
    public static string RecoveryCodes(IReadOnlyList<string> codes) =>
        Layout("Códigos de recuperação", null, $"""
            <h1>Verificação em duas etapas ligada</h1>
            <p role="status">Guarde estes códigos de recuperação num lugar seguro. Cada um entra uma vez, se você perder o celular. Eles não aparecem de novo.</p>
            <ul id="recovery-codes" class="codes">
            {string.Join(Environment.NewLine, codes.Select(c => $"<li><code>{Encode(c)}</code></li>"))}
            </ul>
            <p class="alt"><a href="{SecurityPath}">Concluir</a></p>
            """);

    /// <summary>MFA-8: o app exige o segundo fator e a conta ainda nao o tem ligado.</summary>
    public static string Required(string appName) =>
        Layout("Verificação em duas etapas obrigatória", null, $"""
            <h1>Verificação em duas etapas obrigatória</h1>
            <p role="alert">O app <strong>{Encode(appName)}</strong> só aceita quem entra com a verificação em duas etapas.</p>
            <p>Ligue a verificação em duas etapas ou cadastre uma passkey na sua conta e volte ao app para entrar de novo.</p>
            <p class="alt"><a id="mfa-required-setup" href="{SecurityPath}">Ligar a verificação em duas etapas</a></p>
            """);

    /// <summary>O SVG do QR code, gerado no servidor (nenhum servico de fora ve o segredo).</summary>
    private static string QrSvg(string content)
    {
        using var generator = new QRCodeGenerator();
        using var data = generator.CreateQrCode(content, QRCodeGenerator.ECCLevel.M);
        return new SvgQRCode(data).GetGraphic(4, "#000000", "#ffffff", drawQuietZones: true);
    }

    private static string Grouped(string secret) =>
        string.Join(' ', Enumerable.Range(0, (secret.Length + 3) / 4).Select(i => secret.Substring(i * 4, Math.Min(4, secret.Length - i * 4))));
}
