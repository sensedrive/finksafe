// HTML, script and style of the approval pages. Values are escaped; the script is static (CSP script-src 'self').
import Foundation

enum ApprovalPages {
    static func escape(_ text: String) -> String {
        var result = ""
        for character in text {
            switch character {
            case "&": result += "&amp;"
            case "<": result += "&lt;"
            case ">": result += "&gt;"
            case "\"": result += "&quot;"
            case "'": result += "&#39;"
            default: result.append(character)
            }
        }
        return result
    }

    private static func page(_ title: String, body: String, attributes: String = "") -> String {
        """
        <!doctype html>
        <html lang="de">
        <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
        <meta name="color-scheme" content="light dark">
        <title>\(escape(title))</title>
        <link rel="stylesheet" href="/static/app.css">
        <script src="/static/app.js" defer></script>
        </head>
        <body\(attributes)>
        <main>
        <p class="brand">Finksafe</p>
        \(body)
        </main>
        </body>
        </html>
        """
    }

    static func message(_ text: String, tone: String = "info") -> String {
        page("Finksafe", body: #"<h1 class="\#(escape(tone))">\#(escape(text))</h1>"#)
    }

    static func request(id: String, agent: String, verified: Bool, client: String?, reason: String,
                        entries: [(name: String, plugin: String)], minutes: Int, expiresIn: Int) -> String {
        let badge = verified ? #" <span class="badge">bestätigt</span>"# : ""
        let clientLine = client.map { #"<p class="muted">\#(escape($0))</p>"# } ?? ""
        let reasonLine = reason.isEmpty ? "" : #"<blockquote>„\#(escape(reason))“</blockquote>"#
        let list = entries.map { #"<li><strong>\#(escape($0.name))</strong><span>\#(escape($0.plugin))</span></li>"# }.joined()
        return page("Freigabe angefragt", body: """
        <h1>Freigabe angefragt</h1>
        <p class="agent"><strong>\(escape(agent))</strong>\(badge)</p>
        \(clientLine)
        \(reasonLine)
        <ul class="entries">\(list)</ul>
        <p class="meta">für \(minutes) Minuten · Anfrage läuft ab in <span id="countdown">\(expiresIn / 60):\(String(format: "%02d", expiresIn % 60))</span></p>
        <p class="hint">Gib nur frei, wenn du das gerade selbst angestoßen hast.</p>
        <div class="actions">
        <button id="approve" class="primary" type="button">Mit Face ID freigeben</button>
        <button id="deny" type="button">Ablehnen</button>
        </div>
        <p id="result" role="status"></p>
        """, attributes: #" data-page="approve" data-id="\#(escape(id))" data-expires="\#(expiresIn)""#)
    }

    static func command(id: String, agent: String, verified: Bool, client: String?, reason: String, entry: String, argv: [String],
                        envKeys: [String], stdin: Bool, files: [String], cwd: String?, risks: [String], persists: String?,
                        expiresIn: Int) -> String {
        let badge = verified ? #" <span class="badge">bestätigt</span>"# : ""
        let clientLine = client.map { #"<p class="muted">\#(escape($0))</p>"# } ?? ""
        let reasonLine = reason.isEmpty ? "" : #"<blockquote>„\#(escape(reason))“</blockquote>"#
        // Each argument in its own box: spaces inside an argument stay distinguishable from separators.
        let command = argv.map { #"<span class="arg">\#(escape($0))</span>"# }.joined(separator: " ")
        var targets = envKeys.map { "Umgebungsvariable \($0)" }
        if stdin { targets.append("Standardeingabe") }
        targets += files.map { "Datei „\($0)“ (nur für diesen Lauf)" }
        let targetList = targets.isEmpty ? "<li>nirgends – der Befehl bekommt kein Geheimnis</li>"
            : targets.map { "<li>\(escape($0))</li>" }.joined()
        let riskList = risks.map { #"<li class="risk">\#(escape($0))</li>"# }.joined()
        let persistLine = persists.map { #"<p class="risk">Speichert die Anmeldung in \#(escape($0)) – dort kann ein Agent sie lesen.</p>"# } ?? ""
        return page("Befehl angefragt", body: """
        <h1>Befehl angefragt</h1>
        <p class="agent"><strong>\(escape(agent))</strong>\(badge)</p>
        \(clientLine)
        \(reasonLine)
        <p class="meta">Eintrag <strong>\(escape(entry))</strong>\(cwd.map { " · im Ordner <code>\(escape($0))</code>" } ?? "")</p>
        <pre class="command">\(command)</pre>
        <p class="meta">Das Geheimnis geht an:</p>
        <ul class="targets">\(targetList)</ul>
        \(riskList.isEmpty ? "" : #"<ul class="risks">\#(riskList)</ul>"#)
        \(persistLine)
        <p class="meta">Anfrage läuft ab in <span id="countdown">\(expiresIn / 60):\(String(format: "%02d", expiresIn % 60))</span></p>
        <p class="hint">Bestätige nur, wenn du den Befehl verstehst und er das Geheimnis weder ausgibt noch weiterschickt.</p>
        <div class="actions">
        <button id="approve" class="primary" type="button">Einmal ausführen</button>
        <button id="remember" type="button">Ausführen und merken</button>
        <button id="deny" type="button">Ablehnen</button>
        </div>
        <p id="result" role="status"></p>
        """, attributes: #" data-page="command" data-id="\#(escape(id))" data-expires="\#(expiresIn)""#)
    }

    static func enroll(token: String) -> String {
        page("Passkey einrichten", body: """
        <h1>Passkey für Fernfreigaben</h1>
        <p>Dieses Gerät bestätigt künftig Freigaben für Finksafe – mit Face ID oder Touch ID.</p>
        <label for="name">Name des Geräts</label>
        <input id="name" type="text" value="iPhone" maxlength="40" autocomplete="off">
        <div class="actions">
        <button id="enroll" class="primary" type="button">Passkey anlegen</button>
        </div>
        <p id="result" role="status"></p>
        """, attributes: #" data-page="enroll" data-token="\#(escape(token))""#)
    }

    static let script = #"""
    "use strict";
    const b64 = {
      toBuf(text) {
        const base = text.replace(/-/g, "+").replace(/_/g, "/");
        const raw = atob(base + "===".slice((base.length + 3) % 4));
        return Uint8Array.from(raw, c => c.charCodeAt(0)).buffer;
      },
      fromBuf(buffer) {
        let raw = "";
        for (const byte of new Uint8Array(buffer)) raw += String.fromCharCode(byte);
        return btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
      },
    };
    const messages = {
      not_pending: "Die Anfrage ist nicht mehr offen.",
      not_found: "Der Link ist abgelaufen.",
      unknown_credential: "Dieser Passkey ist nicht eingerichtet.",
      unknown_entry: "Die Einträge gibt es nicht mehr.",
      user_not_verified: "Face ID / Touch ID wurde nicht bestätigt.",
    };
    const result = document.getElementById("result");
    function show(text, tone) { result.textContent = text; result.className = tone || ""; }
    async function post(path, body) {
      const response = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });
      const json = await response.json().catch(() => ({ status: "error", error: "HTTP " + response.status }));
      if (json.status === "error") throw new Error(messages[json.error] || "Fehler: " + json.error);
      return json;
    }
    function busy(on) { document.querySelectorAll("button, input").forEach(el => { el.disabled = on; }); }
    function done(text, tone) { busy(true); show(text, tone); document.querySelector(".actions")?.remove(); }

    async function approve(id, remember) {
      busy(true);
      show("Warte auf Face ID …");
      try {
        const { publicKey } = await post(`/r/${id}/options`);
        publicKey.challenge = b64.toBuf(publicKey.challenge);
        publicKey.allowCredentials = publicKey.allowCredentials.map(c => ({ ...c, id: b64.toBuf(c.id) }));
        const credential = await navigator.credentials.get({ publicKey });
        const r = credential.response;
        const answer = await post(`/r/${id}/approve`, {
          id: credential.id, rawId: b64.fromBuf(credential.rawId), type: credential.type,
          response: {
            clientDataJSON: b64.fromBuf(r.clientDataJSON), authenticatorData: b64.fromBuf(r.authenticatorData),
            signature: b64.fromBuf(r.signature), userHandle: r.userHandle ? b64.fromBuf(r.userHandle) : null,
          },
          remember: remember === true,
        });
        done(data.page === "command"
          ? (remember ? "Bestätigt und gemerkt – der Befehl läuft." : "Bestätigt – der Befehl läuft einmal.")
          : `Freigegeben für ${answer.minutes} Minuten.`, "ok");
      } catch (error) {
        busy(false);
        show(error.name === "NotAllowedError" ? "Abgebrochen." : error.message, "denied");
      }
    }

    async function deny(id) {
      busy(true);
      try {
        await post(`/r/${id}/deny`);
        done("Abgelehnt.", "denied");
      } catch (error) {
        busy(false);
        show(error.message, "denied");
      }
    }

    async function enroll(token) {
      busy(true);
      show("Warte auf Face ID …");
      try {
        const { publicKey } = await post(`/enroll/${token}/options`);
        publicKey.challenge = b64.toBuf(publicKey.challenge);
        publicKey.user.id = b64.toBuf(publicKey.user.id);
        publicKey.excludeCredentials = publicKey.excludeCredentials.map(c => ({ ...c, id: b64.toBuf(c.id) }));
        const credential = await navigator.credentials.create({ publicKey });
        const r = credential.response;
        await post(`/enroll/${token}/finish`, {
          name: document.getElementById("name").value,
          credential: {
            id: credential.id, rawId: b64.fromBuf(credential.rawId), type: credential.type,
            response: { clientDataJSON: b64.fromBuf(r.clientDataJSON), attestationObject: b64.fromBuf(r.attestationObject) },
          },
        });
        done("Passkey angelegt. Du kannst diese Seite schließen.", "ok");
      } catch (error) {
        busy(false);
        show(error.name === "NotAllowedError" ? "Abgebrochen." : error.name === "InvalidStateError" ? "Dieses Gerät ist schon eingerichtet." : error.message, "denied");
      }
    }

    function countdown(seconds) {
      const label = document.getElementById("countdown");
      const end = Date.now() + seconds * 1000;
      const timer = setInterval(() => {
        const left = Math.max(0, Math.round((end - Date.now()) / 1000));
        label.textContent = `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
        if (left === 0) { clearInterval(timer); done("Abgelaufen – der Agent muss neu anfragen.", "denied"); }
      }, 1000);
    }

    const data = document.body.dataset;
    if (data.page === "approve" || data.page === "command") {
      document.getElementById("approve").addEventListener("click", () => approve(data.id, false));
      document.getElementById("remember")?.addEventListener("click", () => approve(data.id, true));
      document.getElementById("deny").addEventListener("click", () => deny(data.id));
      countdown(Number(data.expires));
    } else if (data.page === "enroll") {
      document.getElementById("enroll").addEventListener("click", () => enroll(data.token));
    }
    """#

    static let style = """
    :root { --fg: #1c1c1e; --muted: #6e6e73; --bg: #f5f5f7; --card: #fff; --accent: #0a84ff; --ok: #248a3d; --bad: #c4302b; --line: #d2d2d7; }
    @media (prefers-color-scheme: dark) { :root { --fg: #f5f5f7; --muted: #a1a1a6; --bg: #000; --card: #1c1c1e; --accent: #0a84ff; --ok: #30d158; --bad: #ff453a; --line: #38383a; } }
    * { box-sizing: border-box; }
    body { margin: 0; font: 17px/1.45 -apple-system, BlinkMacSystemFont, "Helvetica Neue", sans-serif; color: var(--fg); background: var(--bg); }
    main { max-width: 520px; margin: 0 auto; padding: max(24px, env(safe-area-inset-top)) 20px 40px; }
    .brand { margin: 0 0 8px; font-size: 13px; font-weight: 600; letter-spacing: .06em; text-transform: uppercase; color: var(--muted); }
    h1 { margin: 0 0 16px; font-size: 26px; line-height: 1.2; }
    h1.ok { color: var(--ok); } h1.denied { color: var(--bad); }
    .agent { margin: 0; font-size: 20px; }
    .badge { display: inline-block; margin-left: 6px; padding: 1px 8px; border-radius: 10px; font-size: 12px; font-weight: 600; color: #fff; background: var(--ok); vertical-align: middle; }
    .muted { margin: 2px 0 0; color: var(--muted); font-size: 14px; }
    blockquote { margin: 14px 0 0; padding: 10px 14px; border-left: 3px solid var(--line); background: var(--card); border-radius: 8px; }
    .entries { list-style: none; margin: 18px 0 0; padding: 0; background: var(--card); border-radius: 12px; overflow: hidden; }
    .entries li { display: flex; flex-direction: column; padding: 12px 16px; border-top: 1px solid var(--line); }
    .entries li:first-child { border-top: 0; }
    .entries span { color: var(--muted); font-size: 14px; }
    .meta { margin: 14px 0 0; color: var(--muted); }
    .hint { margin: 18px 0 0; font-size: 15px; }
    .command { margin: 14px 0 0; padding: 12px 14px; font: 14px/1.6 ui-monospace, Menlo, monospace; white-space: pre-wrap; word-break: break-all; background: var(--card); border: 1px solid var(--line); border-radius: 10px; }
    .command .arg { padding: 1px 3px; border-radius: 4px; background: var(--bg); }
    .targets, .risks { margin: 6px 0 0; padding-left: 20px; }
    .risk { color: var(--bad); font-weight: 600; }
    label { display: block; margin: 18px 0 6px; font-weight: 600; }
    input { width: 100%; padding: 12px 14px; font: inherit; color: inherit; background: var(--card); border: 1px solid var(--line); border-radius: 10px; }
    .actions { display: flex; flex-direction: column; gap: 10px; margin-top: 22px; }
    button { padding: 14px; font: inherit; font-weight: 600; color: var(--accent); background: var(--card); border: 1px solid var(--line); border-radius: 12px; }
    button.primary { color: #fff; background: var(--accent); border-color: var(--accent); }
    button:disabled { opacity: .5; }
    #result { min-height: 1.5em; margin-top: 16px; font-weight: 600; }
    #result.ok { color: var(--ok); } #result.denied { color: var(--bad); }
    """
}
