using System.Net;

namespace Lrf.Auth.Api.Endpoints;

/// <summary>
/// Telas de login e de cadastro hospedadas pelo provedor. Os ids dos campos (<c>email</c>, <c>password</c>)
/// e o botao <c>type=submit</c> sao os mesmos do expense-identity, que o Cypress do expense.tracking usa.
/// Quando o pedido vem de um app (IDP-9), as telas mostram "Entrar em" seguido do nome dele, com a logo e a cor.
/// </summary>
public static class AccountPages
{
    public const string ContentType = "text/html; charset=utf-8";

    /// <summary>Aceita so caminho local (sem esquema nem host), para nao virar open redirect.</summary>
    public static string SafeReturnUrl(string? returnUrl) => IsLocalPath(returnUrl) ? returnUrl! : "/";

    /// <summary>
    /// Caminho local de verdade, com as regras do <c>Url.IsLocalUrl</c> do ASP.NET Core e um pouco mais: comeca com
    /// uma <c>/</c> so, sem barra invertida (o navegador le <c>\</c> como <c>/</c>) e sem caractere de controle em
    /// lugar nenhum. O navegador apaga tab e quebra de linha da URL, entao <c>/&lt;TAB&gt;/evil.com</c> viraria
    /// <c>//evil.com</c>: outro site.
    /// </summary>
    private static bool IsLocalPath(string? url) =>
        !string.IsNullOrEmpty(url)
        && url[0] == '/'
        && (url.Length == 1 || url[1] != '/')
        && !url.Contains('\\')
        && !url.Any(char.IsControl);

    public static string Login(string returnUrl, string antiforgeryField, string antiforgeryToken, string? error = null, string? email = null, AppBranding? app = null) =>
        Layout(Heading("Entrar", app), app, $"""
            {Header("Entrar", app)}
            {ErrorBlock(error)}
            <form method="post" action="/account/login">
              {Hidden(antiforgeryField, antiforgeryToken)}
              {Hidden("returnUrl", returnUrl)}
              <label for="email">E-mail</label>
              <input id="email" name="email" type="email" autocomplete="username" value="{Encode(email)}" required autofocus />
              <label for="password">Senha</label>
              <input id="password" name="password" type="password" autocomplete="current-password" required />
              <button type="submit">Entrar</button>
            </form>
            {PasskeyPages.LoginButton(returnUrl)}
            <p class="alt"><a href="/account/forgot-password">Esqueci a senha</a></p>
            <p class="alt">Não tem conta? <a href="/account/register?returnUrl={Uri.EscapeDataString(returnUrl)}">Criar conta</a></p>
            """);

    /// <summary>
    /// Consentimento (IDP-15): o que o app de terceiros vai acessar. O formulario volta ao <c>/oauth/authorize</c> com
    /// os mesmos parametros do pedido, o antiforgery e a decisao.
    /// </summary>
    public static string Consent(
        AppBranding app,
        string userName,
        IReadOnlyList<(string Title, string? Detail)> items,
        IEnumerable<KeyValuePair<string, string>> requestFields,
        string antiforgeryField,
        string antiforgeryToken)
    {
        var list = string.Join(Environment.NewLine, items.Select(i =>
            i.Detail is null
                ? $"<li>{Encode(i.Title)}</li>"
                : $"<li>{Encode(i.Title)}<br /><small>{Encode(i.Detail)}</small></li>"));
        var hidden = string.Join(Environment.NewLine, requestFields.Select(f => Hidden(f.Key, f.Value)));

        return Layout($"Autorizar {app.Name}", app, $"""
            {Header("Autorizar", app)}
            <p>Olá, {Encode(userName)}. O app <strong>{Encode(app.Name)}</strong> quer:</p>
            <ul class="scopes">
            {list}
            </ul>
            <form method="post" action="/oauth/authorize">
              {Hidden(antiforgeryField, antiforgeryToken)}
              {hidden}
              <button type="submit" name="consent" value="accept">Permitir</button>
              <button type="submit" name="consent" value="deny" class="secondary">Recusar</button>
            </form>
            <p class="alt">Você pode revogar este acesso quando quiser.</p>
            """);
    }

    public static string ForgotPassword(string antiforgeryField, string antiforgeryToken) =>
        Layout("Esqueci a senha", null, $"""
            <h1>Esqueci a senha</h1>
            <p>Informe o e-mail da sua conta. Se ele estiver cadastrado, enviamos um link para você escolher uma senha nova.</p>
            <form method="post" action="/account/forgot-password">
              {Hidden(antiforgeryField, antiforgeryToken)}
              <label for="email">E-mail</label>
              <input id="email" name="email" type="email" autocomplete="username" required autofocus />
              <button type="submit">Enviar link</button>
            </form>
            <p class="alt"><a href="/account/login">Voltar para o login</a></p>
            """);

    public static string ForgotPasswordSent() =>
        Layout("Verifique seu e-mail", null, """
            <h1>Verifique seu e-mail</h1>
            <p role="status">Se existir uma conta com esse e-mail, enviamos um link para redefinir a senha. Ele vale por 30 minutos e funciona uma vez.</p>
            <p class="alt"><a href="/account/login">Voltar para o login</a></p>
            """);

    public static string ResetPassword(string token, string antiforgeryField, string antiforgeryToken, string? error = null) =>
        Layout("Nova senha", null, $"""
            <h1>Escolha uma senha nova</h1>
            {ErrorBlock(error)}
            <form method="post" action="/account/reset-password">
              {Hidden(antiforgeryField, antiforgeryToken)}
              {Hidden("token", token)}
              <label for="password">Senha nova</label>
              <input id="password" name="password" type="password" autocomplete="new-password" minlength="8" maxlength="128" required autofocus />
              <button type="submit">Salvar senha</button>
            </form>
            """);

    public static string ResetPasswordDone() =>
        Layout("Senha alterada", null, """
            <h1>Senha alterada</h1>
            <p role="status">Sua senha foi alterada. Entre com a senha nova.</p>
            <p class="alt"><a href="/account/login">Entrar</a></p>
            """);

    public static string ResetLinkInvalid(string message) =>
        Layout("Link inválido", null, $"""
            <h1>Link inválido</h1>
            {ErrorBlock(message)}
            <p class="alt"><a href="/account/forgot-password">Pedir um link novo</a></p>
            """);

    public static string Register(string returnUrl, string antiforgeryField, string antiforgeryToken, string? error = null, string? email = null, string? displayName = null, AppBranding? app = null, bool inviteOnly = false) =>
        Layout(Heading("Criar conta", app), app, $"""
            {Header("Criar conta", app)}
            {(inviteOnly ? "<p class=\"alt\" data-invite-only>Cadastro só para convidados: use o e-mail em que recebeu o convite.</p>" : string.Empty)}
            {ErrorBlock(error)}
            <form method="post" action="/account/register">
              {Hidden(antiforgeryField, antiforgeryToken)}
              {Hidden("returnUrl", returnUrl)}
              <label for="displayName">Nome</label>
              <input id="displayName" name="displayName" type="text" autocomplete="name" value="{Encode(displayName)}" maxlength="200" />
              <label for="email">E-mail</label>
              <input id="email" name="email" type="email" autocomplete="username" value="{Encode(email)}" required autofocus />
              <label for="password">Senha</label>
              <input id="password" name="password" type="password" autocomplete="new-password" minlength="8" maxlength="128" required />
              <button type="submit">Criar conta</button>
            </form>
            <p class="alt">Já tem conta? <a href="/account/login?returnUrl={Uri.EscapeDataString(returnUrl)}">Entrar</a></p>
            """);

    public static string SignedIn(string displayName, string email) =>
        Layout("Conectado", null, $"""
            <h1>Conectado</h1>
            <p>Você está conectado como <strong>{Encode(displayName)}</strong> ({Encode(email)}).</p>
            """);

    private static string Heading(string action, AppBranding? app) => app is null ? action : $"{action} em {app.Name}";

    private static string Header(string action, AppBranding? app)
    {
        if (app is null)
        {
            return $"<h1>{Encode(action)}</h1>";
        }

        // alt vazio: a logo e decorativa, o nome do app ja esta no titulo.
        var logo = app.LogoUri is null
            ? string.Empty
            : $"""<img class="logo" src="{Encode(app.LogoUri.AbsoluteUri)}" alt="" width="48" height="48" />""";
        return $"""{logo}<h1>{Encode(action)} em <span class="app">{Encode(app.Name)}</span></h1>""";
    }

    /// <summary>Texto do botao na cor do app: escuro ou branco, o que tiver mais contraste (WCAG).</summary>
    public static string ContrastText(string hexColor)
    {
        static double Channel(int value)
        {
            var c = value / 255.0;
            return c <= 0.03928 ? c / 12.92 : Math.Pow((c + 0.055) / 1.055, 2.4);
        }

        var r = Convert.ToInt32(hexColor.Substring(1, 2), 16);
        var g = Convert.ToInt32(hexColor.Substring(3, 2), 16);
        var b = Convert.ToInt32(hexColor.Substring(5, 2), 16);
        var luminance = 0.2126 * Channel(r) + 0.7152 * Channel(g) + 0.0722 * Channel(b);
        const double darkLuminance = 0.0080; // #0f172a
        var contrastWithDark = (luminance + 0.05) / (darkLuminance + 0.05);
        var contrastWithWhite = 1.05 / (luminance + 0.05);
        return contrastWithDark >= contrastWithWhite ? "#0f172a" : "#ffffff";
    }

    internal static string Hidden(string name, string value) =>
        $"""<input type="hidden" name="{Encode(name)}" value="{Encode(value)}" />""";

    internal static string ErrorBlock(string? error) =>
        error is null ? string.Empty : $"""<p class="error" role="alert">{Encode(error)}</p>""";

    internal static string Encode(string? value) => WebUtility.HtmlEncode(value ?? string.Empty);

    // A cor ja foi validada como #rrggbb no cadastro, entao entra no CSS sem risco de injecao.
    private static string AppStyle(AppBranding? app) =>
        app?.Color is { } color
            ? $"    button, button:hover {{ background: {color}; color: {ContrastText(color)}; }}"
            : string.Empty;

    internal static string Layout(string title, AppBranding? app, string body) => $$"""
        <!doctype html>
        <html lang="pt-br">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width, initial-scale=1" />
          <title>{{Encode(title)}}</title>
          <style>
            :root { color-scheme: light dark; }
            * { box-sizing: border-box; }
            body { font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; margin: 0;
                   min-height: 100vh; display: grid; place-items: center; background: #0f172a; color: #e2e8f0; }
            main { width: 100%; max-width: 360px; background: #1e293b; padding: 2rem; border-radius: 14px;
                   box-shadow: 0 10px 40px rgba(0,0,0,.4); }
            h1 { font-size: 1.25rem; margin: 0 0 1.25rem; }
            label { display: block; font-size: .8rem; margin: .75rem 0 .25rem; color: #94a3b8; }
            input { width: 100%; padding: .6rem .7rem; border-radius: 8px; border: 1px solid #334155;
                    background: #0f172a; color: #e2e8f0; font-size: .95rem; }
            input:focus-visible, button:focus-visible, a:focus-visible { outline: 2px solid #818cf8; outline-offset: 2px; }
            button { width: 100%; margin-top: 1.25rem; padding: .7rem; border: 0; border-radius: 8px;
                     background: #818cf8; color: #0f172a; font-weight: 600; font-size: .95rem; cursor: pointer; }
            button:hover { background: #a5b4fc; }
            .error { background: #7f1d1d; color: #fecaca; padding: .6rem .7rem; border-radius: 8px; font-size: .85rem; }
            .alt { margin: 1.25rem 0 0; font-size: .85rem; color: #94a3b8; text-align: center; }
            a { color: #a5b4fc; }
            .logo { display: block; width: 48px; height: 48px; object-fit: contain; margin: 0 0 .75rem; border-radius: 10px; }
            .app { color: #ffffff; }
            .scopes { padding-left: 1.1rem; margin: .5rem 0 0; }
            .scopes li { margin: .4rem 0; }
            .scopes small { color: #94a3b8; }
            button.secondary, button.secondary:hover { background: transparent; color: #e2e8f0; border: 1px solid #334155; margin-top: .5rem; }
            .ok { background: #14532d; color: #bbf7d0; padding: .6rem .7rem; border-radius: 8px; font-size: .85rem; }
            .qr { background: #ffffff; padding: .5rem; border-radius: 8px; width: 220px; margin: .5rem auto; }
            .qr svg { display: block; width: 100%; height: auto; }
            code { font-family: ui-monospace, Consolas, monospace; letter-spacing: .05em; }
            .codes { columns: 2; padding-left: 1.1rem; }
            h2 { font-size: 1rem; margin: 1.75rem 0 .5rem; }
            .warn { background: #78350f; color: #fde68a; padding: .6rem .7rem; border-radius: 8px; font-size: .85rem; }
            label.check { display: flex; gap: .5rem; align-items: flex-start; font-size: .85rem; color: #e2e8f0; }
            label.check input { width: auto; margin: .15rem 0 0; }
            button.danger, button.danger:hover { background: #dc2626; color: #ffffff; }
        {{AppStyle(app)}}
          </style>
        </head>
        <body>
          <main>
        {{body}}
          </main>
        </body>
        </html>
        """;
}
