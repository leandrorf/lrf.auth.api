using Lrf.Auth.Application.Authentication;
using Lrf.Auth.Domain.Users;
using static Lrf.Auth.Api.Endpoints.AccountPages;

namespace Lrf.Auth.Api.Endpoints;

/// <summary>
/// PKY-3/PKY-4 (ADR-0026 do expense.tracking): o botao "Entrar com passkey" do login e a parte de passkeys da tela de
/// seguranca. O navegador faz a cerimonia (<c>navigator.credentials</c>); o script so converte os bytes (base64url) e
/// manda o JSON com o antiforgery no cabecalho. Sem suporte a WebAuthn no navegador, nada aparece.
/// </summary>
public static class PasskeyPages
{
    // Sem interpolacao: as chaves do JavaScript ficam como estao.
    private const string Common = """
        <script>
        const lrfPasskey = {
          dec: (s) => { s = s.replace(/-/g, '+').replace(/_/g, '/'); s += '='.repeat((4 - s.length % 4) % 4);
                        return Uint8Array.from(atob(s), (c) => c.charCodeAt(0)).buffer; },
          enc: (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''),
          post: async (url, body) => {
            const token = document.querySelector('input[name="__RequestVerificationToken"]').value;
            const res = await fetch(url, { method: 'POST', credentials: 'same-origin',
              headers: { 'Content-Type': 'application/json', 'RequestVerificationToken': token }, body: JSON.stringify(body) });
            const data = await res.json().catch(() => ({}));
            if (!res.ok) { throw new Error(data.title || 'Não foi possível usar a passkey.'); }
            return data;
          },
          fail: (e) => {
            const p = document.getElementById('passkey-error');
            p.textContent = e && e.name === 'NotAllowedError' ? 'A passkey não foi usada (cancelada ou sem resposta).'
              : (e && e.message) || 'Não foi possível usar a passkey.';
            p.hidden = false;
          },
        };
        </script>
        """;

    private const string LoginScript = """
        <script>
        (() => {
          const box = document.getElementById('passkey-login');
          if (!window.PublicKeyCredential) { return; }
          box.hidden = false;
          const button = document.getElementById('passkey-login-button');
          button.addEventListener('click', async () => {
            button.disabled = true;
            try {
              const { options, state } = await lrfPasskey.post('/account/login/passkey/options', {});
              options.challenge = lrfPasskey.dec(options.challenge);
              options.allowCredentials = (options.allowCredentials || []).map((c) => ({ ...c, id: lrfPasskey.dec(c.id) }));
              const credential = await navigator.credentials.get({ publicKey: options });
              const r = credential.response;
              const done = await lrfPasskey.post('/account/login/passkey', {
                state,
                returnUrl: button.dataset.returnUrl,
                credential: {
                  id: credential.id, rawId: lrfPasskey.enc(credential.rawId), type: credential.type,
                  response: {
                    authenticatorData: lrfPasskey.enc(r.authenticatorData), clientDataJSON: lrfPasskey.enc(r.clientDataJSON),
                    signature: lrfPasskey.enc(r.signature), userHandle: r.userHandle ? lrfPasskey.enc(r.userHandle) : null,
                  },
                  clientExtensionResults: credential.getClientExtensionResults(),
                },
              });
              location.assign(done.redirect);
            } catch (e) {
              lrfPasskey.fail(e);
              button.disabled = false;
            }
          });
        })();
        </script>
        """;

    private const string RegisterScript = """
        <script>
        (() => {
          const form = document.getElementById('passkey-add');
          if (!window.PublicKeyCredential) { return; }
          form.hidden = false;
          form.addEventListener('submit', async (event) => {
            event.preventDefault();
            const button = document.getElementById('passkey-add-button');
            button.disabled = true;
            try {
              const { options, state } = await lrfPasskey.post('/account/security/passkeys/options', {
                password: document.getElementById('passkey-password').value,
              });
              options.challenge = lrfPasskey.dec(options.challenge);
              options.user.id = lrfPasskey.dec(options.user.id);
              options.excludeCredentials = (options.excludeCredentials || []).map((c) => ({ ...c, id: lrfPasskey.dec(c.id) }));
              const credential = await navigator.credentials.create({ publicKey: options });
              const r = credential.response;
              await lrfPasskey.post('/account/security/passkeys', {
                state,
                name: document.getElementById('passkey-name').value,
                credential: {
                  id: credential.id, rawId: lrfPasskey.enc(credential.rawId), type: credential.type,
                  response: { attestationObject: lrfPasskey.enc(r.attestationObject), clientDataJSON: lrfPasskey.enc(r.clientDataJSON) },
                  clientExtensionResults: credential.getClientExtensionResults(),
                },
              });
              location.assign('/account/security?passkey=added');
            } catch (e) {
              lrfPasskey.fail(e);
              button.disabled = false;
            }
          });
        })();
        </script>
        """;

    /// <summary>PKY-4: o botao do login (fica escondido sem WebAuthn no navegador).</summary>
    public static string LoginButton(string returnUrl) => $"""
        <div id="passkey-login" hidden>
          <button type="button" class="secondary" id="passkey-login-button" data-return-url="{Encode(returnUrl)}">Entrar com passkey</button>
          <p id="passkey-error" class="error" role="alert" hidden></p>
        </div>
        {Common}
        {LoginScript}
        """;

    /// <summary>PKY-3: as passkeys da conta, com remover, e o formulario para cadastrar outra (pede a senha).</summary>
    public static string SecuritySection(IReadOnlyList<PasskeyInfo> passkeys, string antiforgeryField, string antiforgeryToken)
    {
        var items = passkeys.Count == 0
            ? """<li id="passkeys-empty">Nenhuma passkey cadastrada.</li>"""
            : string.Join(Environment.NewLine, passkeys.Select(p => $"""
                <li data-passkey-id="{p.Id}">
                  <strong>{Encode(p.Name)}</strong>{(p.Synced ? " <small>(sincronizada)</small>" : string.Empty)}<br />
                  <small>Criada em {p.CreatedAtUtc:dd/MM/yyyy}{(p.LastUsedAtUtc is { } used ? $"; último uso em {used:dd/MM/yyyy}" : "; ainda não usada")}</small>
                  <form method="post" action="/account/security/passkeys/{p.Id}/remove">
                    {Hidden(antiforgeryField, antiforgeryToken)}
                    <button type="submit" class="secondary" data-passkey-remove="{p.Id}">Remover</button>
                  </form>
                </li>
                """));

        var add = passkeys.Count >= Passkey.MaxPerUser
            ? $"""<p class="alt">Limite de {Passkey.MaxPerUser} passkeys: remova uma para cadastrar outra.</p>"""
            : $"""
                <form id="passkey-add" hidden>
                  {Hidden(antiforgeryField, antiforgeryToken)}
                  <label for="passkey-name">Nome (opcional)</label>
                  <input id="passkey-name" maxlength="{Passkey.NameMaxLength}" placeholder="Ex.: Celular" />
                  <label for="passkey-password">Senha</label>
                  <input id="passkey-password" type="password" autocomplete="current-password" required />
                  <button type="submit" id="passkey-add-button">Adicionar passkey</button>
                  <p id="passkey-error" class="error" role="alert" hidden></p>
                </form>
                {Common}
                {RegisterScript}
                """;
        return $"""
            <h2>Passkeys</h2>
            <p>Entre sem senha, com a digital, o rosto ou o PIN do aparelho. A passkey já vale como verificação em duas etapas.</p>
            <ul id="passkeys" class="scopes">
            {items}
            </ul>
            {add}
            """;
    }
}
