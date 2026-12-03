using static Lrf.Auth.Api.Endpoints.AccountPages;

namespace Lrf.Auth.Api.Endpoints;

/// <summary>
/// Telas da exclusao da conta (BETA-6, ADR-0031 do budgetplus.api): entrar de novo quando o login nao e recente, a
/// confirmacao final e a de conta excluida.
/// </summary>
public static class AccountDeletionPages
{
    /// <summary>O login tem mais de 10 minutos: a pessoa entra de novo antes de excluir.</summary>
    public static string Reauthenticate(string? clientId, string? postLogoutRedirectUri, string antiforgeryField, string antiforgeryToken) =>
        Layout("Excluir minha conta", null, $"""
            <h1>Excluir minha conta</h1>
            <p id="delete-reauthenticate">Para excluir a conta, confirme que é você: entre de novo com a senha ou a passkey.</p>
            <form method="post" action="{AccountDeletionEndpoints.ReauthenticatePath}">
              {Hidden(antiforgeryField, antiforgeryToken)}
              {ReturnFields(clientId, postLogoutRedirectUri)}
              <button type="submit" id="delete-login-again">Entrar de novo</button>
            </form>
            <p class="alt"><a href="{MfaPages.SecurityPath}">Voltar sem excluir</a></p>
            """);

    /// <summary>A confirmacao final, com o que some e o aviso dos dados guardados nos apps.</summary>
    public static string Confirm(
        string displayName, string email, string? clientId, string? postLogoutRedirectUri, string antiforgeryField, string antiforgeryToken,
        string? error = null) =>
        Layout("Excluir minha conta", null, $"""
            <h1>Excluir minha conta</h1>
            {ErrorBlock(error)}
            <p>Conta de <strong>{Encode(displayName)}</strong> ({Encode(email)}).</p>
            <p>A exclusão é imediata e não tem volta. Somem o login, as passkeys, a verificação em duas etapas e todas as
            sessões abertas, e nenhum app consegue mais entrar com esta conta. Um e-mail confirma a exclusão.</p>
            <p class="warn">Os dados que você guardou em cada app não são apagados aqui. Se ainda não excluiu a conta pelo
            app, faça isso antes.</p>
            <form method="post" action="{AccountDeletionEndpoints.DeletePath}">
              {Hidden(antiforgeryField, antiforgeryToken)}
              {ReturnFields(clientId, postLogoutRedirectUri)}
              <label class="check"><input type="checkbox" name="confirm" id="delete-confirm" required />
                Entendo que a exclusão é imediata e não tem volta.</label>
              <button type="submit" id="delete-account" class="danger">Excluir minha conta</button>
            </form>
            <p class="alt"><a href="{MfaPages.SecurityPath}">Voltar sem excluir</a></p>
            """);

    /// <summary>Sem um app para voltar: a conta foi excluida e a sessao acabou.</summary>
    public static string Deleted() =>
        Layout("Conta excluída", null, """
            <h1>Conta excluída</h1>
            <p id="account-deleted">Sua conta foi excluída e a sessão foi encerrada. Um e-mail confirma a exclusão.</p>
            """);

    /// <summary>O trecho da tela de seguranca que leva a exclusao.</summary>
    public static string SecuritySection() => $"""
        <h2>Excluir conta</h2>
        <p>Apaga o login, as passkeys e as sessões. Os dados guardados em cada app se apagam pelo próprio app.</p>
        <p><a href="{AccountDeletionEndpoints.DeletePath}" id="account-delete-link">Excluir minha conta</a></p>
        """;

    private static string ReturnFields(string? clientId, string? postLogoutRedirectUri) =>
        clientId is null || postLogoutRedirectUri is null
            ? string.Empty
            : Hidden("client_id", clientId) + Hidden("post_logout_redirect_uri", postLogoutRedirectUri);
}
