#!/usr/bin/env node
// finksafe-mcp: stdio MCP server in front of the Finksafe broker. It never sees a stored secret.
//   list_entries  entries the agent can address (names, plugin, base URL, granted?)
//   check_login   does the login of an entry work?  (fixed statuses)
//   request       HTTP request through Finksafe, logged in as the entry (path must be allowed by its plugin)
//   unlock        grant access with the agent key configured for this server (FINKSAFE_AGENT_KEY)
//   lock          end all grants
//   (Not-Aus: unlock, request_access, request, check_login and finksafe_exec answer emergency_stop with a sentence, as an error;
//    list_entries keeps answering with emergency_stop: true)
//   request_access ask the human for entries: Apple push to the Finksafe app, approval with Face ID on the iPhone or Touch ID at the Mac
//   finksafe_toolbox  command-line tools Finksafe can run with an entry (installed?, fitting entries, examples)
//   finksafe_exec     run a command with an entry's secret injected (env/stdin/temp file, never argv); every new
//                     command is confirmed by the human; exit code + scrubbed output come back
//
// Configuration (environment only):
//   FINKSAFE_BROKER      host:port of the broker (default 127.0.0.1:47123; agent sandbox: gateway:47123)
//   FINKSAFE_AGENT_KEY   optional agent key (fsk_…) created in the Finksafe app; enables `unlock` and
//                        makes this agent's name in the Finksafe audit log verified
//   FINKSAFE_AGENT_NAME  optional display name for the audit log (unverified without a key)
//   FINKSAFE_TIMEOUT_MS  max wait for a broker answer (default 90000, 1000-180000; request_access waits
//                        at least wait_seconds + 15 s, finksafe_exec wait_seconds + timeout_seconds + 25 s)
import net from 'node:net';
import readline from 'node:readline';

const EMERGENCY_STOP = 'emergency_stop';
const EMERGENCY_MESSAGE = 'Not-Aus aktiv: Finksafe ist auf allen Instanzen gesperrt, bis ein Mensch ihn aufhebt.';
const CHECK_STATUSES = ['success', 'invalid_credentials', 'locked', 'expired', 'unavailable', 'invalid_request', EMERGENCY_STOP];
const REQUEST_STATUSES = ['ok', 'locked', 'expired', 'not_configured', 'invalid_request', 'unavailable', 'login_failed', EMERGENCY_STOP];
const ACCESS_STATUSES = [
  'approved', 'pending', 'denied', 'expired', 'not_configured', 'invalid_request', 'too_many_requests', 'unavailable', EMERGENCY_STOP,
];
const EMERGENCY_HINT = ' emergency_stop: Not-Aus aktiv, nichts lässt sich freigeben, bis ein Mensch ihn aufhebt (message erklärt es).';
const EXEC_STATUSES = [
  'ok', 'approval_required', 'denied', 'expired', 'locked', 'not_granted', 'tool_missing', 'secret_in_arguments',
  'unknown_field', 'invalid_request', 'cwd_missing', 'spawn_failed', 'too_many_requests', 'already_used', 'unavailable',
  EMERGENCY_STOP,
];
const DEFAULT_WAIT_SECONDS = 60;
/** Broker defaults when the agent leaves them out (exec): the longest it may wait, its run timeout. */
const EXEC_MAX_WAIT_SECONDS = 120;
const EXEC_DEFAULT_TIMEOUT_SECONDS = 120;
const PROTOCOL_VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const SERVER_INFO = { name: 'finksafe', title: 'Finksafe', version: '2.0.0' };
const MAX_REPLY_BYTES = 16 * 1024 * 1024;

const broker = parseBroker(process.env.FINKSAFE_BROKER || '127.0.0.1:47123');
const agentKey = (process.env.FINKSAFE_AGENT_KEY || '').trim();
const agentName = (process.env.FINKSAFE_AGENT_NAME || '').trim().slice(0, 60) || null;
/** MCP client from the handshake ("name version"), for the audit log. */
let clientInfo = null;
const timeoutMs = Math.min(Math.max(Number(process.env.FINKSAFE_TIMEOUT_MS) || 90000, 1000), 180000);

const ENTRY = { type: 'string', description: 'Eintrag: id oder Name aus list_entries.' };
const TOOLS = [
  {
    name: 'list_entries',
    title: 'Finksafe-Einträge auflisten',
    description:
      'Listet die Zugänge in Finksafe: id, name, plugin, base (Basis-URL), allow (erlaubte Pfade), granted (freigegeben?), remaining (Sekunden). ' +
      'Enthält nie Passwörter oder Tokens. emergency_stop: true heißt Not-Aus aktiv – dann gibt es keinen Zugang, bis ein Mensch ihn aufhebt.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'check_login',
    title: 'Login prüfen',
    description:
      'Prüft, ob die Anmeldung für einen Eintrag funktioniert. Antwort nur: success, invalid_credentials, ' +
      'locked (nicht freigegeben), expired (Freigabe abgelaufen), unavailable oder invalid_request.' + EMERGENCY_HINT,
    inputSchema: { type: 'object', properties: { entry: ENTRY }, required: ['entry'], additionalProperties: false },
    outputSchema: {
      type: 'object',
      properties: { status: { type: 'string', enum: CHECK_STATUSES }, message: { type: 'string' } },
      required: ['status'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: 'request',
    title: 'Anfrage über Finksafe',
    description:
      'Schickt eine HTTP-Anfrage an die Seite/API eines Eintrags. Finksafe meldet sich dabei selbst an ' +
      '(Passwort, 2FA, Passkey, Token) und hängt die Anmeldung an; du siehst sie nie und setzt keinen Authorization-Header. ' +
      'path ist relativ zur Basis-URL des Eintrags und muss zu seinen allow-Mustern passen ' +
      '(z. B. Payload "/api/pages", Directus "/items/articles", Hetzner "/servers", DigitalOcean "/droplets"). ' +
      'Antwort: status "ok" mit http_status, content_type und body (Antwort der Seite). Zugangsdaten in der Antwort ' +
      '(Passwörter, Tokens, Verbindungs-URIs mit Passwort, private Schlüssel, Registry-Auths) ersetzt Finksafe immer durch [redacted]; ' +
      'redacted nennt ihre Anzahl. Nicht prüfbare Binärdaten (Archive, PDFs) gibt es nicht, dann steht withheld da. ' +
      'Versuche nicht, geschwärzte Werte auf anderem Weg zu beschaffen. ' +
      'Andere status: locked/expired (Mensch muss freigeben oder unlock), not_configured, invalid_request, login_failed, unavailable. ' +
      'http_status 401/403 heißt: der Zugang darf das nicht.' + EMERGENCY_HINT,
    inputSchema: {
      type: 'object',
      properties: {
        entry: ENTRY,
        method: { type: 'string', enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] },
        path: { type: 'string', description: 'Pfad unterhalb der Basis-URL, beginnt mit "/". Query nicht hier, sondern in query.' },
        query: {
          type: 'object',
          description: 'Query-Parameter, z. B. {"limit": 10} oder {"where[slug][equals]": "home"}.',
          additionalProperties: {
            anyOf: [{ type: ['string', 'number', 'boolean'] }, { type: 'array', items: { type: ['string', 'number', 'boolean'] } }],
          },
        },
        body: { description: 'JSON-Body (wird als application/json gesendet).' },
        raw: {
          type: 'object',
          description: 'Statt body: beliebiger Body, z. B. multipart für Datei-Uploads.',
          properties: { content_type: { type: 'string' }, base64: { type: 'string' } },
          required: ['content_type', 'base64'],
          additionalProperties: false,
        },
      },
      required: ['entry', 'method', 'path'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
  },
  {
    name: 'unlock',
    title: 'Freigabe mit Agentenschlüssel',
    description:
      'Gibt die Einträge, für die der hinterlegte Agentenschlüssel gilt, für 60 Minuten frei. Keine Parameter: ' +
      'der Schlüssel steht in der Konfiguration dieses MCP-Servers. Antwort: unlocked (mit Einträgen), denied oder not_configured.' +
      EMERGENCY_HINT,
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'lock',
    title: 'Sperren',
    description: 'Beendet sofort alle Freigaben in Finksafe.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'request_access',
    title: 'Freigabe beim Menschen anfragen',
    description:
      'Bittet den Menschen, Einträge freizugeben (wenn request locked oder expired meldet). Er bekommt eine Push-Nachricht ' +
      'und gibt auf dem iPhone mit Face ID frei oder am Mac mit Touch ID. entries: ids oder Namen aus list_entries; ' +
      'minutes: Dauer der Freigabe (1–60, Standard 60); reason: kurz, wofür (wird dem Menschen gezeigt). ' +
      'Der Aufruf wartet bis zu wait_seconds (0–120, Standard 60) auf die Entscheidung. Antwort status: ' +
      'approved (freigegeben, jetzt request benutzen), pending (noch offen: erneut mit request_id aufrufen, nicht neu anfragen), ' +
      'denied (abgelehnt), expired (nach 5 Minuten ohne Entscheidung), not_configured (Fernfreigabe in der App nicht eingerichtet), ' +
      'invalid_request (unknown_entries nennt unbekannte Einträge), too_many_requests (schon drei offene Anfragen).' + EMERGENCY_HINT,
    inputSchema: {
      type: 'object',
      properties: {
        entries: {
          type: 'array',
          items: { type: 'string' },
          minItems: 1,
          maxItems: 20,
          description: 'Einträge (id oder Name aus list_entries). Nicht zusammen mit request_id.',
        },
        minutes: { type: 'integer', minimum: 1, maximum: 60, description: 'Dauer der Freigabe in Minuten (Standard 60).' },
        reason: { type: 'string', maxLength: 200, description: 'Wofür du den Zugang brauchst, in einem Satz.' },
        request_id: { type: 'string', description: 'Statt entries: weiter auf eine offene Anfrage (status pending) warten.' },
        wait_seconds: { type: 'integer', minimum: 0, maximum: 120, description: 'Wie lange auf die Entscheidung gewartet wird (Standard 60).' },
      },
      additionalProperties: false,
    },
    outputSchema: {
      type: 'object',
      properties: {
        status: { type: 'string', enum: ACCESS_STATUSES },
        request_id: { type: 'string' },
        entries: { type: 'array', items: { type: 'string' } },
        minutes: { type: 'integer' },
        expires_in: { type: 'number' },
        remaining: { type: 'number' },
        unknown_entries: { type: 'array', items: { type: 'string' } },
        message: { type: 'string' },
      },
      required: ['status'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: 'finksafe_toolbox',
    title: 'Werkzeugkasten',
    description:
      'Zeigt den Werkzeugkasten: Kommandozeilenwerkzeuge, die Finksafe für dich mit einem Eintrag ausführen kann ' +
      '(psql, mysql, redis-cli, docker, kubectl, gh, doctl, hcloud, aws, ssh, git, curl …). Je Werkzeug: id, name, binaries, ' +
      'installed (auf dem Rechner von Finksafe vorhanden) und path, entries (ids der Einträge, die passen), examples ' +
      '(fertige argv als Vorlage), help (wie die Anmeldung übergeben wird), persists (wo das Werkzeug die Anmeldung ' +
      'speichert) und install (Paket für brew bzw. apt). Rufe das vor finksafe_exec auf: Mit einem Werkzeug aus dem ' +
      'Werkzeugkasten übergibt Finksafe die Anmeldung selbst richtig, und der Mensch bestätigt ein bekanntes Werkzeug ' +
      'statt „Unbekanntes Werkzeug“. Enthält nie Passwörter oder Tokens.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'finksafe_exec',
    title: 'Befehl über Finksafe ausführen',
    description:
      'Führt ein Kommandozeilenwerkzeug angemeldet mit einem Eintrag aus (z. B. psql, mysqldump, docker login, kubectl, ' +
      'doctl), ohne dass du das Geheimnis siehst. Zuerst finksafe_toolbox: Werkzeug und passenden Eintrag wählen, ' +
      'examples als Vorlage nehmen. ' +
      'argv ist eine Argumentliste, die ohne Shell läuft (keine Pipes, Umleitungen, ~ oder $VAR): ["psql", "-c", "select 1"]. ' +
      'Vorlagen: {{feld}} setzt den Wert eines Feldes des Eintrags ein (z. B. {{host}}, {{user}}, {{database}}); ' +
      '{{files.NAME}} den Pfad einer kurzlebigen Datei, die Finksafe aus files.NAME schreibt (nur für Finksafe lesbar, ' +
      'nach dem Lauf gelöscht). Geheime Felder ({{password}}, {{token}}, {{private_key}} …) gehören nur in env, stdin oder ' +
      'files – nie in argv oder cwd (sonst secret_in_arguments). Schreib nie ein Geheimnis selbst in den Befehl. Bei einem ' +
      'Werkzeug aus dem Werkzeugkasten setzt Finksafe env/stdin/files schon selbst; gib sie nur an, wenn du davon ' +
      'abweichen musst (der Mensch sieht das als Risiko). input: nicht geheime Daten für stdin (z. B. SQL). ' +
      'Freigabe: Jeden neuen Befehl bestätigt der Mensch genau so, wie er laufen wird – einmal oder gemerkt für den ' +
      'Eintrag. Der Aufruf wartet bis zu wait_seconds (0–120, Standard 60) auf die Entscheidung und führt dann aus. ' +
      'status approval_required mit request_id: Sag dem Menschen, dass in Finksafe (Mac, iPhone oder Freigabeseite) eine ' +
      'Bestätigung wartet, und ruf finksafe_exec mit denselben Feldern plus request_id und wait_seconds erneut auf – ' +
      'nicht neu anfragen, den Befehl nicht ändern (ein geänderter Befehl braucht eine neue Bestätigung). ' +
      'Gemerkte Befehle laufen ohne Rückfrage, aber nur solange der Eintrag freigegeben ist: locked/expired heißt dann ' +
      'unlock oder request_access, danach erneut. ' +
      'status ok: exit_code (null bei timed_out), stdout, stderr, truncated (Ausgabe über 1 MiB je Strom gekürzt), ' +
      'redacted (Anzahl geschwärzter Stellen), timed_out, duration_ms. Die Ausgabe ist bereinigt: Geheimnisse des Eintrags ' +
      'und erkennbare Zugangsdaten stehen dort als [redacted]. Versuche nicht, sie anders zu beschaffen (cat, base64, ' +
      'echo, sh -c …) – die Bestätigung zeigt das dem Menschen als Risiko. ' +
      'Andere status: denied (abgelehnt), expired (Bestätigung verfallen), locked, tool_missing ' +
      '(Werkzeug fehlt auf dem Rechner von Finksafe – install aus finksafe_toolbox dem Menschen nennen), ' +
      'secret_in_arguments, unknown_field (Feld gibt es beim Eintrag nicht – fields des Plugins prüfen), invalid_request, ' +
      'cwd_missing, spawn_failed, too_many_requests (schon drei offene Anfragen), already_used (bestätigter Befehl lief ' +
      'schon), unavailable. hint erklärt manche status in einem Satz. emergency_stop: Not-Aus aktiv – kein Befehl startet ' +
      'oder lässt sich bestätigen, ein laufender wurde beendet (keine Ausgabe); dem Menschen Bescheid sagen (message erklärt es).',
    inputSchema: {
      type: 'object',
      properties: {
        entry: { type: 'string', description: 'Eintrag: id oder Name aus list_entries bzw. entries aus finksafe_toolbox.' },
        tool: { type: 'string', description: 'id des Werkzeugs aus finksafe_toolbox; ohne: nach dem Programmnamen in argv[0].' },
        argv: {
          type: 'array',
          items: { type: 'string' },
          minItems: 1,
          maxItems: 200,
          description: 'Programm und Argumente, ohne Shell. {{feld}} nur für nicht geheime Felder, {{files.NAME}} für Dateipfade.',
        },
        env: {
          type: 'object',
          additionalProperties: { type: 'string' },
          maxProperties: 50,
          description: 'Zusätzliche Umgebungsvariablen (Vorlagen), z. B. {"PGPASSWORD": "{{password}}"}.',
        },
        stdin: { type: 'string', description: 'stdin als Vorlage, z. B. "{{password}}" für --password-stdin.' },
        files: {
          type: 'object',
          additionalProperties: { type: 'string' },
          maxProperties: 20,
          description: 'Kurzlebige Dateien NAME → Inhalt (Vorlage); in argv/env als {{files.NAME}}.',
        },
        cwd: { type: 'string', description: 'Arbeitsverzeichnis (absoluter Pfad auf dem Rechner von Finksafe).' },
        input: { type: 'string', maxLength: 1048576, description: 'Nicht geheime Daten für stdin (nicht zusammen mit einer geheimen stdin-Vorlage).' },
        timeout_seconds: { type: 'integer', minimum: 1, maximum: 600, description: 'Höchstlaufzeit in Sekunden (Standard 120).' },
        reason: { type: 'string', maxLength: 200, description: 'Wofür, in einem Satz – sieht der Mensch in der Bestätigung.' },
        wait_seconds: { type: 'integer', minimum: 0, maximum: 120, description: 'Wie lange auf die Bestätigung gewartet wird, bevor approval_required zurückkommt (Standard 60).' },
        request_id: { type: 'string', description: 'Nach approval_required: dieselbe Anfrage weiter abwarten (alle anderen Felder unverändert).' },
      },
      required: ['entry', 'argv'],
      additionalProperties: false,
    },
    outputSchema: {
      type: 'object',
      properties: {
        status: { type: 'string', enum: EXEC_STATUSES },
        exit_code: { type: ['integer', 'null'] },
        stdout: { type: 'string' },
        stderr: { type: 'string' },
        truncated: { type: 'boolean' },
        redacted: { type: 'number' },
        timed_out: { type: 'boolean' },
        duration_ms: { type: 'number' },
        withheld: { type: 'boolean' },
        request_id: { type: 'string' },
        expires_in: { type: 'number' },
        risks: {
          type: 'array',
          items: {
            type: 'object',
            properties: { code: { type: 'string' }, text: { type: 'string' } },
            required: ['code', 'text'],
            additionalProperties: false,
          },
        },
        hint: { type: 'string' },
      },
      required: ['status'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
  },
];

function parseBroker(value) {
  const index = value.lastIndexOf(':');
  const host = value.slice(0, index).replace(/^\[|\]$/g, '');
  const port = Number(value.slice(index + 1));
  if (index <= 0 || !Number.isInteger(port) || port < 1 || port > 65535) {
    process.stderr.write('finksafe-mcp: FINKSAFE_BROKER must be host:port\n');
    process.exit(64);
  }
  return { host, port };
}

/** Sends one JSON request line to the broker; resolves its JSON reply or null (also after `waitMs` without one). */
function askBroker(request, waitMs = timeoutMs) {
  return new Promise((resolve) => {
    let settled = false;
    const chunks = [];
    let size = 0;
    const socket = net.connect(broker);
    const finish = (reply) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(reply);
    };
    socket.setTimeout(waitMs, () => finish(null));
    // Audit identity: who runs this MCP server. Only a valid agent key makes the name verified.
    const agent = { client: clientInfo, name: agentName, pid: process.ppid, key: agentKey || null };
    socket.on('connect', () => socket.write(JSON.stringify({ ...request, agent }) + '\n'));
    socket.on('data', (chunk) => {
      chunks.push(chunk);
      size += chunk.length;
      if (size > MAX_REPLY_BYTES) return finish(null);
      if (!chunk.includes(0x0a)) return;
      const text = Buffer.concat(chunks).toString('utf8');
      try {
        finish(JSON.parse(text.slice(0, text.indexOf('\n'))));
      } catch {
        finish(null);
      }
    });
    socket.on('error', () => finish(null));
    socket.on('close', () => finish(null));
  });
}

/** Not-Aus: the broker's status and sentence, passed through (an error, not `unavailable`); null for any other reply. */
function emergencyStop(reply) {
  if (reply?.status !== EMERGENCY_STOP) return null;
  return { status: EMERGENCY_STOP, message: typeof reply.message === 'string' ? reply.message.slice(0, 300) : EMERGENCY_MESSAGE };
}

async function callTool(name, args = {}) {
  switch (name) {
    case 'list_entries': {
      const reply = await askBroker({ op: 'list_entries' });
      if (reply?.status !== 'ok') return { status: 'unavailable' };
      const result = { status: 'ok', entries: reply.entries ?? [] };
      if (reply.emergency_stop === true) result.emergency_stop = true;
      return result;
    }
    case 'check_login': {
      const reply = await askBroker({ op: 'check_login', entry: args.entry });
      const stopped = emergencyStop(reply);
      if (stopped) return stopped;
      return { status: CHECK_STATUSES.includes(reply?.status) ? reply.status : 'unavailable' };
    }
    case 'request': {
      const reply = await askBroker({
        op: 'request',
        entry: args.entry,
        method: args.method,
        path: args.path,
        query: args.query ?? null,
        body: args.body ?? null,
        raw: args.raw ?? null,
      });
      const stopped = emergencyStop(reply);
      if (stopped) return stopped;
      if (!reply || !REQUEST_STATUSES.includes(reply.status)) return { status: 'unavailable' };
      if (reply.status !== 'ok') return { status: reply.status };
      const result = { status: 'ok', http_status: reply.http_status, content_type: reply.content_type ?? null, body: reply.body ?? null };
      if (reply.body_base64) result.body_base64 = reply.body_base64;
      if (typeof reply.redacted === 'number') result.redacted = reply.redacted;
      if (typeof reply.withheld === 'string') result.withheld = reply.withheld;
      return result;
    }
    case 'unlock': {
      if (!agentKey) return { status: 'not_configured' };
      const reply = await askBroker({ op: 'unlock', agent_key: agentKey });
      const stopped = emergencyStop(reply);
      if (stopped) return stopped;
      if (reply?.status === 'unlocked') return { status: 'unlocked', entries: reply.entries ?? [], remaining: reply.remaining };
      return { status: ['denied', 'not_configured'].includes(reply?.status) ? reply.status : 'unavailable' };
    }
    case 'lock': {
      const reply = await askBroker({ op: 'lock' });
      return { status: reply?.status === 'locked' ? 'locked' : 'unavailable' };
    }
    case 'request_access': {
      const wait = Number.isInteger(args.wait_seconds) ? Math.min(Math.max(args.wait_seconds, 0), 120) : DEFAULT_WAIT_SECONDS;
      const request =
        args.request_id !== undefined
          ? { op: 'request_access', request_id: args.request_id, wait_seconds: args.wait_seconds }
          : { op: 'request_access', entries: args.entries, minutes: args.minutes, reason: args.reason, wait_seconds: args.wait_seconds };
      const reply = await askBroker(request, Math.max(timeoutMs, wait * 1000 + 15000));
      const stopped = emergencyStop(reply);
      if (stopped) return stopped;
      if (!reply || !ACCESS_STATUSES.includes(reply.status)) return { status: 'unavailable' };
      const result = { status: reply.status };
      if (typeof reply.request_id === 'string') result.request_id = reply.request_id;
      for (const key of ['entries', 'unknown_entries']) {
        if (Array.isArray(reply[key])) result[key] = reply[key].filter((name) => typeof name === 'string');
      }
      if (Number.isInteger(reply.minutes)) result.minutes = reply.minutes;
      for (const key of ['expires_in', 'remaining']) {
        if (Number.isFinite(reply[key])) result[key] = reply[key];
      }
      return result;
    }
    case 'finksafe_toolbox': {
      const reply = await askBroker({ op: 'toolbox' });
      return reply?.status === 'ok' && Array.isArray(reply.tools) ? { status: 'ok', tools: reply.tools } : { status: 'unavailable' };
    }
    case 'finksafe_exec': {
      const clamp = (value, min, max, fallback) => (Number.isInteger(value) ? Math.min(Math.max(value, min), max) : fallback);
      const wait = clamp(args.wait_seconds, 0, 120, EXEC_MAX_WAIT_SECONDS);
      const run = clamp(args.timeout_seconds, 1, 600, EXEC_DEFAULT_TIMEOUT_SECONDS);
      const { entry, tool, argv, env, stdin, files, cwd, input, timeout_seconds, reason, wait_seconds, request_id } = args;
      const reply = await askBroker(
        { op: 'exec', entry, tool, argv, env, stdin, files, cwd, input, timeout_seconds, reason, wait_seconds, request_id },
        Math.max(timeoutMs, (wait + run) * 1000 + 25000),
      );
      const stopped = emergencyStop(reply);
      if (stopped) return stopped;
      if (!reply || !EXEC_STATUSES.includes(reply.status)) return { status: 'unavailable' };
      const result = { status: reply.status };
      if (reply.status === 'ok') {
        result.exit_code = Number.isInteger(reply.exit_code) ? reply.exit_code : null;
        result.stdout = typeof reply.stdout === 'string' ? reply.stdout : '';
        result.stderr = typeof reply.stderr === 'string' ? reply.stderr : '';
        result.truncated = reply.truncated === true;
        result.redacted = Number.isFinite(reply.redacted) ? reply.redacted : 0;
        result.timed_out = reply.timed_out === true;
        if (Number.isFinite(reply.duration_ms)) result.duration_ms = reply.duration_ms;
        if (reply.withheld === true) result.withheld = true;
        return result;
      }
      for (const key of ['request_id', 'hint']) {
        if (typeof reply[key] === 'string') result[key] = reply[key];
      }
      if (Number.isFinite(reply.expires_in)) result.expires_in = reply.expires_in;
      if (Array.isArray(reply.risks)) {
        result.risks = reply.risks
          .filter((risk) => typeof risk?.code === 'string' && typeof risk?.text === 'string')
          .map(({ code, text }) => ({ code, text }));
      }
      return result;
    }
    default:
      return null;
  }
}

const OK_STATUSES = new Set(['ok', 'success', 'unlocked', 'locked', 'approved', 'pending', 'approval_required']);

function send(message) {
  process.stdout.write(JSON.stringify(message) + '\n');
}

function error(id, code, message) {
  send({ jsonrpc: '2.0', id, error: { code, message } });
}

async function handle(message) {
  const { id, method, params } = message;
  const isRequest = id !== undefined && id !== null;
  switch (method) {
    case 'initialize': {
      const requested = params?.protocolVersion;
      const info = params?.clientInfo;
      if (info?.name) clientInfo = `${String(info.name).slice(0, 60)} ${String(info.version ?? '').slice(0, 30)}`.trim();
      send({
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: PROTOCOL_VERSIONS.includes(requested) ? requested : PROTOCOL_VERSIONS[0],
          capabilities: { tools: { listChanged: false } },
          serverInfo: SERVER_INFO,
          instructions:
            'Finksafe hält Zugänge (Webseiten-Logins, API-Tokens, Datenbanken, Server) für dich. Erst list_entries, dann request oder check_login mit dem Eintrag. ' +
            'Bei locked: unlock (falls ein Agentenschlüssel konfiguriert ist) oder request_access (der Mensch gibt per Face ID oder Touch ID frei). ' +
            'Bei emergency_stop (Not-Aus): nicht unlock oder request_access versuchen, sondern dem Menschen Bescheid sagen. ' +
            'Für Kommandozeilenwerkzeuge (psql, docker, kubectl, doctl, ssh …): erst finksafe_toolbox, dann finksafe_exec – das Geheimnis kommt nie in argv, ' +
            'und jeden neuen Befehl bestätigt der Mensch (approval_required: Bescheid sagen, mit request_id weiter warten).',
        },
      });
      return;
    }
    case 'ping':
      if (isRequest) send({ jsonrpc: '2.0', id, result: {} });
      return;
    case 'tools/list':
      send({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
      return;
    case 'tools/call': {
      const result = await callTool(params?.name, params?.arguments ?? {});
      if (!result) return error(id, -32602, 'Unknown tool');
      const text = params.name === 'check_login' && !result.message ? result.status : JSON.stringify(result);
      const failed = !OK_STATUSES.has(result.status) || (result.http_status ?? 0) >= 400 ||
        (params.name === 'lock' && result.status !== 'locked') || (params.name === 'check_login' && result.status !== 'success' && result.status !== 'invalid_credentials' && result.status !== 'locked') ||
        (params.name === 'finksafe_exec' && result.status === 'ok' && result.exit_code !== 0);
      send({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text }], structuredContent: result, isError: failed } });
      return;
    }
    default:
      if (isRequest) error(id, -32601, 'Method not found');
  }
}

const lines = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
const inFlight = new Set();
lines.on('line', (line) => {
  if (!line.trim()) return;
  let message;
  try {
    message = JSON.parse(line);
  } catch {
    return error(null, -32700, 'Parse error');
  }
  if (Array.isArray(message) || typeof message !== 'object' || message === null) {
    return error(null, -32600, 'Invalid Request');
  }
  const pending = handle(message).catch(() => error(message.id ?? null, -32603, 'Internal error'));
  inFlight.add(pending);
  pending.finally(() => inFlight.delete(pending));
});
// Answer everything already received before exiting when the client closes stdin.
lines.on('close', () => Promise.allSettled([...inFlight]).then(() => process.exit(0)));
