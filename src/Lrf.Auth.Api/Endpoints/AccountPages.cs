using System.Net;

namespace Lrf.Auth.Api.Endpoints;

/// <summary>
/// Telas de login e de cadastro hospedadas pelo provedor. Os ids dos campos (<c>email</c>, <c>password</c>)
/// e o botao <c>type=submit</c> sao os mesmos do expense-identity, que o Cypress do expense.tracking usa.
/// A marca do app que pediu o acesso entra na IDP-9.
/// </summary>
public static class AccountPages
{
    public const string ContentType = "text/html; charset=utf-8";

    /// <summary>Aceita so caminho local (sem esquema nem host), para nao virar open redirect.</summary>
    public static string SafeReturnUrl(string? returnUrl) =>
        !string.IsNullOrEmpty(returnUrl)
        && returnUrl.StartsWith('/')
        && !returnUrl.StartsWith("//", StringComparison.Ordinal)
        && !returnUrl.StartsWith("/\\", StringComparison.Ordinal)
            ? returnUrl
            : "/";

    public static string Login(string returnUrl, string antiforgeryField, string antiforgeryToken, string? error = null, string? email = null) =>
        Layout("Entrar", $"""
            <h1>Entrar</h1>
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
            <p class="alt">Não tem conta? <a href="/account/register?returnUrl={Uri.EscapeDataString(returnUrl)}">Criar conta</a></p>
            """);

    public static string Register(string returnUrl, string antiforgeryField, string antiforgeryToken, string? error = null, string? email = null, string? displayName = null) =>
        Layout("Criar conta", $"""
            <h1>Criar conta</h1>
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
        Layout("Conectado", $"""
            <h1>Conectado</h1>
            <p>Você está conectado como <strong>{Encode(displayName)}</strong> ({Encode(email)}).</p>
            """);

    private static string Hidden(string name, string value) =>
        $"""<input type="hidden" name="{Encode(name)}" value="{Encode(value)}" />""";

    private static string ErrorBlock(string? error) =>
        error is null ? string.Empty : $"""<p class="error" role="alert">{Encode(error)}</p>""";

    private static string Encode(string? value) => WebUtility.HtmlEncode(value ?? string.Empty);

    private static string Layout(string title, string body) => $$"""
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
