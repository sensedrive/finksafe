#!/usr/bin/env node
// finksafe-mcp: stdio MCP server in front of the Finksafe broker. It never sees a stored secret.
//   list_entries  entries the agent can address (names, plugin, base URL, granted?)
//   check_login   does the login of an entry work?  (fixed statuses)
//   request       HTTP request through Finksafe, logged in as the entry (path must be allowed by its plugin)
//   unlock        grant access with the agent key configured for this server (FINKSAFE_AGENT_KEY)
//   lock          end all grants
//
// Configuration (environment only):
//   FINKSAFE_BROKER      host:port of the broker (default 127.0.0.1:47123; agent sandbox: gateway:47123)
//   FINKSAFE_AGENT_KEY   optional agent key (fsk_…) created in the Finksafe app; enables `unlock` and
//                        makes this agent's name in the Finksafe audit log verified
//   FINKSAFE_AGENT_NAME  optional display name for the audit log (unverified without a key)
//   FINKSAFE_TIMEOUT_MS  max wait for a broker answer (default 90000, 1000-180000)
import net from 'node:net';
import readline from 'node:readline';

const CHECK_STATUSES = ['success', 'invalid_credentials', 'locked', 'expired', 'unavailable', 'invalid_request'];
const REQUEST_STATUSES = ['ok', 'locked', 'expired', 'not_configured', 'invalid_request', 'unavailable', 'login_failed'];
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
      'Enthält nie Passwörter oder Tokens.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'check_login',
    title: 'Login prüfen',
    description:
      'Prüft, ob die Anmeldung für einen Eintrag funktioniert. Antwort nur: success, invalid_credentials, ' +
      'locked (nicht freigegeben), expired (Freigabe abgelaufen), unavailable oder invalid_request.',
    inputSchema: { type: 'object', properties: { entry: ENTRY }, required: ['entry'], additionalProperties: false },
    outputSchema: {
      type: 'object',
      properties: { status: { type: 'string', enum: CHECK_STATUSES } },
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
      'Antwort: status "ok" mit http_status, content_type und body (Antwort der Seite; Geheimnisse als [redacted]). ' +
      'Andere status: locked/expired (Mensch muss freigeben oder unlock), not_configured, invalid_request, login_failed, unavailable. ' +
      'http_status 401/403 heißt: der Zugang darf das nicht.',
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
      'der Schlüssel steht in der Konfiguration dieses MCP-Servers. Antwort: unlocked (mit Einträgen), denied oder not_configured.',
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

/** Sends one JSON request line to the broker; resolves its JSON reply or null. */
function askBroker(request) {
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
    socket.setTimeout(timeoutMs, () => finish(null));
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

async function callTool(name, args = {}) {
  switch (name) {
    case 'list_entries': {
      const reply = await askBroker({ op: 'list_entries' });
      return reply?.status === 'ok' ? { status: 'ok', entries: reply.entries ?? [] } : { status: 'unavailable' };
    }
    case 'check_login': {
      const status = (await askBroker({ op: 'check_login', entry: args.entry }))?.status;
      return { status: CHECK_STATUSES.includes(status) ? status : 'unavailable' };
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
      if (!reply || !REQUEST_STATUSES.includes(reply.status)) return { status: 'unavailable' };
      if (reply.status !== 'ok') return { status: reply.status };
      const result = { status: 'ok', http_status: reply.http_status, content_type: reply.content_type ?? null, body: reply.body ?? null };
      if (reply.body_base64) result.body_base64 = reply.body_base64;
      return result;
    }
    case 'unlock': {
      if (!agentKey) return { status: 'not_configured' };
      const reply = await askBroker({ op: 'unlock', agent_key: agentKey });
      if (reply?.status === 'unlocked') return { status: 'unlocked', entries: reply.entries ?? [], remaining: reply.remaining };
      return { status: ['denied', 'not_configured'].includes(reply?.status) ? reply.status : 'unavailable' };
    }
    case 'lock': {
      const reply = await askBroker({ op: 'lock' });
      return { status: reply?.status === 'locked' ? 'locked' : 'unavailable' };
    }
    default:
      return null;
  }
}

const OK_STATUSES = new Set(['ok', 'success', 'unlocked', 'locked']);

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
            'Finksafe hält Zugänge (Webseiten-Logins, API-Tokens) für dich. Erst list_entries, dann request oder check_login mit dem Eintrag. ' +
            'Bei locked: unlock (falls ein Agentenschlüssel konfiguriert ist) oder den Menschen bitten, in der Finksafe-App freizugeben.',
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
      const text = params.name === 'check_login' ? result.status : JSON.stringify(result);
      const failed = !OK_STATUSES.has(result.status) || (result.http_status ?? 0) >= 400 ||
        (params.name === 'lock' && result.status !== 'locked') || (params.name === 'check_login' && result.status !== 'success' && result.status !== 'invalid_credentials' && result.status !== 'locked');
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
