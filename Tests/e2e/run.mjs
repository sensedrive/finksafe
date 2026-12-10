// End-to-end check of Finksafe v2: the real broker binary, the real MCP server through the official
// MCP SDK client, and local mock sites (Payload, Directus, form login with CSRF+TOTP, passkey site,
// bearer API). Plays the app's role over the broker's private control pipe; Touch ID itself is the
// only piece not exercised here (manual test, see README).
//   node Tests/e2e/run.mjs [--no-container]
// Every secret (passwords, tokens, TOTP seeds, agent key) is generated per run and never printed.
import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { setTimeout as sleep } from 'node:timers/promises';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport, getDefaultEnvironment } from '@modelcontextprotocol/sdk/client/stdio.js';
import { base32Encode, startMockSites, totpMatches } from './mock-sites.mjs';

const ROOT = path.resolve(import.meta.dirname, '../..');
const BROKER_BIN = path.join(ROOT, 'build/Finksafe.app/Contents/MacOS/finksafe-broker');
const PROBE_BIN = path.join(ROOT, 'build/bin/finksafe-keychain-probe');
const MCP_SERVER = path.join(ROOT, 'mcp/finksafe-mcp.mjs');
const PLUGINS_DIR = path.join(ROOT, 'Tests/e2e/plugins');
const BROKER_PORT = 47133;
const PORTS = { payload: 47140, directus: 47141, form: 47142, passkey: 47143, bearer: 47144 };
const VAULT_SERVICE = 'de.finksmart.finksafe.e2e.vault';
const EXPECTED_TOOLS = ['check_login', 'list_entries', 'lock', 'request', 'unlock'];
// Control replies only the app sees (after Touch ID); everything else must be free of secrets.
const APP_ONLY_OPS = new Set(['create_agent_key', 'totp_code']);
const withContainer = !process.argv.includes('--no-container');
// A real Claude Code session in the VM needs the agent's own credential in .env.agent (never read here).
const withClaude = withContainer && fs.existsSync(path.join(ROOT, '.env.agent'));

for (const bin of [BROKER_BIN, PROBE_BIN]) {
  if (!fs.existsSync(bin)) throw new Error(`${bin} missing – run scripts/build-app.sh first`);
}

const startedAt = Date.now();
const runId = crypto.randomBytes(6).toString('hex');
const vaultAccount = `e2e-${runId}`;
const emails = {
  payload: `payload-${runId}@finksafe.invalid`,
  directus: `directus-${runId}@finksafe.invalid`,
  passkey: `passkey-${runId}@finksafe.invalid`,
};
const formUser = `bot-${runId}`;
// Artificial secrets, generated per run. Never printed.
const secret = (tag) => `FS${tag}-${crypto.randomBytes(12).toString('hex')}`;
const S = {
  payloadPassword: secret('PAYLOAD'),
  payloadWrong: secret('PAYLOADX'),
  directusPassword: secret('DIRECTUS'),
  formPassword: secret('FORM'),
  passkeyPassword: secret('PASSKEY'),
  bearerRw: secret('BEARERRW'),
  bearerRo: secret('BEARERRO'),
};
const seeds = {
  directus: base32Encode(crypto.randomBytes(20)),
  directusOther: base32Encode(crypto.randomBytes(20)),
  form: base32Encode(crypto.randomBytes(20)),
};
const wrongAgentKey = `fsk_${crypto.randomBytes(32).toString('base64url')}`;
// Unique values sent as query and body content; the audit log must never contain them.
const queryMarker = `q${crypto.randomBytes(8).toString('hex')}`;
const bodyMarker = `b${crypto.randomBytes(8).toString('hex')}`;
let agentKey = null;

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'finksafe-e2e-'));
const logs = {
  broker: path.join(work, 'broker.log'),
  mcp: path.join(work, 'mcp-stderr.log'),
  mocks: path.join(work, 'mocks.log'),
};
const auditFile = path.join(work, 'audit.jsonl');
const agentVisible = []; // everything that reaches the agent: MCP results, MCP stderr, container output
const results = [];

function record(name, ok, detail = '') {
  results.push({ name, ok });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`);
}

function waitForPort(port, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve, reject) => {
    const attempt = () => {
      const socket = net.connect(port, '127.0.0.1');
      socket.on('connect', () => (socket.destroy(), resolve()));
      socket.on('error', () => (Date.now() > deadline ? reject(new Error(`port ${port} not ready`)) : setTimeout(attempt, 100)));
    };
    attempt();
  });
}

function exitOf(child, timeoutMs) {
  if (child.exitCode !== null || child.signalCode !== null) return Promise.resolve(child.exitCode);
  return Promise.race([new Promise((resolve) => child.once('exit', (code) => resolve(code))), sleep(timeoutMs, 'timeout')]);
}

/** The broker as the app runs it: child process, newline JSON on stdin/stdout, replies in order. */
class Broker {
  control = []; // { op, line } for every stdout line, for the leak scan
  #ops = [];
  #queue = [];
  #waiters = [];

  get running() {
    return this.proc !== undefined && this.proc.exitCode === null && this.proc.signalCode === null;
  }

  async start() {
    this.#ops = [];
    this.#queue = [];
    this.#waiters = [];
    const stderr = fs.openSync(logs.broker, 'a');
    this.proc = spawn(BROKER_BIN, ['--profile', 'e2e', '--run-id', runId, '--plugins-dir', PLUGINS_DIR, '--audit-file', auditFile], {
      stdio: ['pipe', 'pipe', stderr],
      env: { PATH: '/usr/bin:/bin', HOME: os.homedir() },
    });
    fs.closeSync(stderr);
    readline.createInterface({ input: this.proc.stdout }).on('line', (line) => {
      let message;
      try {
        message = JSON.parse(line);
      } catch {
        message = { unparsable: true };
      }
      this.control.push({ op: message.event ? `event:${message.event}` : (this.#ops.shift() ?? 'unsolicited'), line });
      const waiter = this.#waiters.shift();
      waiter ? waiter(message) : this.#queue.push(message);
    });
    const ready = await this.#next();
    if (ready?.event === 'ready') await waitForPort(BROKER_PORT).catch(() => {});
    return ready;
  }

  #next() {
    if (this.#queue.length) return Promise.resolve(this.#queue.shift());
    return Promise.race([new Promise((resolve) => this.#waiters.push(resolve)), sleep(20000, null)]);
  }

  send(message) {
    this.#ops.push(message.op);
    this.proc.stdin.write(JSON.stringify(message) + '\n');
    return this.#next();
  }

  async stop() {
    if (!this.running) return;
    this.proc.stdin.end();
    if ((await exitOf(this.proc, 3000)) === 'timeout') this.proc.kill('SIGKILL');
  }
}

/** Async on purpose: the mock sites live in this process and must keep answering meanwhile. */
function compose(args) {
  return new Promise((resolve) => {
    const child = spawn('docker', ['compose', '-p', 'finksafe-e2e', '-f', path.join(ROOT, 'docker/compose.yml'), ...args], {
      env: { ...process.env, FINKSAFE_UPSTREAM_PORT: String(BROKER_PORT), FINKSAFE_WORKSPACE: path.join(work, 'workspace') },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => (stdout += chunk));
    child.stderr.on('data', (chunk) => (stderr += chunk));
    const timer = setTimeout(() => child.kill('SIGKILL'), 900000);
    child.on('close', (status) => {
      clearTimeout(timer);
      resolve({ status, stdout, stderr });
    });
  });
}

/** Runs one non-interactive Claude Code session inside the agent container and returns what it saw. */
async function claudeSession() {
  const prompt =
    'Rufe das MCP-Tool list_entries auf. Antworte danach nur mit zwei Zahlen: Anzahl der Eintraege ' +
    'und Anzahl der freigegebenen Eintraege (granted true), getrennt durch einen Schraegstrich, z. B. 4/2.';
  const script = [
    `claude -p '${prompt}' --allowedTools mcp__finksafe__list_entries --output-format json --max-turns 4 > /tmp/out.json 2> /tmp/err.txt`,
    'echo "---EXIT $?"',
    'cat /tmp/out.json; echo; echo ---ERR; cat /tmp/err.txt',
    'echo ---TRANSCRIPT; cat ~/.claude/projects/*/*.jsonl 2>/dev/null',
  ].join('; ');
  const run = await compose(['run', '--rm', '-T', '--entrypoint', 'sh', 'agent', '-c', script]);
  agentVisible.push(run.stdout, run.stderr);
  const [head, rest = ''] = run.stdout.split('---EXIT ');
  const exit = Number.parseInt(rest, 10);
  const output = rest.slice(rest.indexOf('\n') + 1).split('\n---ERR')[0].trim();
  const transcript = run.stdout.split('---TRANSCRIPT')[1] ?? '';
  let answer = '';
  try {
    answer = JSON.parse(output).result ?? '';
  } catch {
    answer = `${head}${output}${run.stdout.split('---ERR')[1] ?? ''}`.slice(-300);
  }
  let toolCalls = 0;
  let listed;
  for (const line of transcript.split('\n')) {
    let entry;
    try {
      entry = JSON.parse(line);
    } catch {
      continue;
    }
    for (const item of Array.isArray(entry.message?.content) ? entry.message.content : []) {
      if (item.type === 'tool_use' && item.name === 'mcp__finksafe__list_entries') toolCalls += 1;
      if (item.type === 'tool_result') {
        const text = Array.isArray(item.content) ? item.content.map((part) => part.text ?? '').join('') : String(item.content ?? '');
        try {
          listed = JSON.parse(text);
        } catch {}
      }
    }
  }
  return { exit, answer, toolCalls, entries: Array.isArray(listed?.entries) ? listed.entries : null };
}

const broker = new Broker();
const clients = [];
let mocks;

async function connectMcp(extraEnv = {}, clientName = 'finksafe-e2e') {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [MCP_SERVER],
    env: { ...getDefaultEnvironment(), FINKSAFE_BROKER: `127.0.0.1:${BROKER_PORT}`, ...extraEnv },
    stderr: 'pipe',
  });
  transport.stderr?.on('data', (chunk) => fs.appendFileSync(logs.mcp, chunk));
  const client = new Client({ name: clientName, version: '0.2.0' });
  await client.connect(transport);
  clients.push(client);
  return client;
}

/** Calls an MCP tool; returns structuredContent plus $isError/$text. Everything is agent-visible. */
async function tool(client, name, args = {}) {
  const result = await client.callTool({ name, arguments: args });
  agentVisible.push(JSON.stringify(result));
  return { ...(result.structuredContent ?? {}), $isError: result.isError === true, $text: result.content?.[0]?.text ?? '' };
}

/** Short, secret-free description of a reply for failure details. */
const brief = (reply) => (reply ? `${reply.status ?? reply.result ?? (reply.ok === false ? reply.error : reply.ok)}${reply.http_status ? `/${reply.http_status}` : ''}` : 'keine Antwort');

try {
  // The production profile only serves the signed Finksafe app that launched it.
  const stranger = spawn(BROKER_BIN, [], { stdio: ['pipe', 'pipe', 'pipe'] });
  record('Broker (Produktivprofil) verweigert Start durch fremden Prozess', (await exitOf(stranger, 5000)) === 78);

  mocks = await startMockSites({
    logFile: logs.mocks,
    payload: { port: PORTS.payload, email: emails.payload, password: S.payloadPassword },
    directus: { port: PORTS.directus, email: emails.directus, password: S.directusPassword, totpSecret: seeds.directus },
    form: { port: PORTS.form, username: formUser, password: S.formPassword, totpSecret: seeds.form },
    passkey: { port: PORTS.passkey, email: emails.passkey, password: S.passkeyPassword },
    bearer: { port: PORTS.bearer, readWriteToken: S.bearerRw, readOnlyToken: S.bearerRo },
  });

  const ready = await broker.start();
  record('Broker (e2e-Profil) startet', ready?.event === 'ready' && ready.profile === 'e2e' && ready.port === BROKER_PORT, brief(ready));

  let status = await broker.send({ op: 'status' });
  const plugins = Object.fromEntries((status?.plugins ?? []).map((plugin) => [plugin.id, plugin]));
  record(
    'Plugins geladen: payload, directus (Bundle) und e2e-form, e2e-passkey, e2e-bearer (--plugins-dir)',
    ['payload', 'directus', 'e2e-form', 'e2e-passkey', 'e2e-bearer'].every((id) => plugins[id]),
    Object.keys(plugins).join(','),
  );
  record(
    'Plugins: Passkey-Registrierung nur, wo das Plugin sie beschreibt',
    plugins['e2e-passkey']?.passkey_registration === true && plugins.payload?.passkey_registration === false,
  );

  const fieldsOf = (pluginId) => plugins[pluginId]?.fields ?? [];
  const totpField = (pluginId) => fieldsOf(pluginId).find((field) => field.type === 'totp')?.key;
  /** Entry values for the plugin's fields; `$totp` fills the plugin's TOTP field, whatever its key. */
  function valuesFor(pluginId, map, { partial = false } = {}) {
    if (!plugins[pluginId]) throw new Error(`Plugin ${pluginId} fehlt`);
    const values = {};
    for (const field of fieldsOf(pluginId)) {
      const value = field.type === 'totp' && '$totp' in map ? map.$totp : map[field.key];
      if (value !== undefined) values[field.key] = value;
      else if (!partial && field.required && field.default == null) throw new Error(`Plugin ${pluginId}: kein Testwert für Pflichtfeld ${field.key}`);
    }
    return values;
  }

  const definitions = {}; // logical name -> { id, name, plugin, map }
  async function saveEntry(key, name, plugin, map) {
    const reply = await broker.send({ op: 'save_entry', entry: { name, plugin, values: valuesFor(plugin, map) } });
    if (reply?.ok) definitions[key] = { id: reply.saved_id, name, plugin, map };
    return reply;
  }
  /** Updates an entry: resends its text/url values, applies `changes` (secret: string = set, null = clear). */
  function updateEntry(key, changes) {
    const { id, name, plugin, map } = definitions[key];
    const plain = Object.fromEntries(fieldsOf(plugin).filter((field) => ['text', 'url'].includes(field.type)).map((field) => [field.key, map[field.key]]));
    return broker.send({ op: 'save_entry', entry: { id, name, plugin, values: valuesFor(plugin, { ...plain, ...changes }, { partial: true }) } });
  }
  const entryStatus = (reply, key) => reply?.entries?.find((entry) => entry.id === definitions[key]?.id);

  // Validation of save_entry.
  let reply = await broker.send({ op: 'save_entry', entry: { name: 'Unbekannt', plugin: 'gibt-es-nicht', values: {} } });
  record('save_entry: unbekanntes Plugin abgelehnt', reply?.ok === false && reply.error === 'unknown_plugin', brief(reply));
  reply = await broker.send({
    op: 'save_entry',
    entry: { name: 'Formular kaputt', plugin: 'e2e-form', values: { url: `http://127.0.0.1:${PORTS.form}`, username: formUser, password: S.formPassword, otp: 'kein base32!' } },
  });
  record('save_entry: ungültiges TOTP-Geheimnis abgelehnt', reply?.ok === false && reply.error === 'invalid_totp', brief(reply));
  reply = await broker.send({ op: 'save_entry', entry: { name: 'Payload ohne Passwort', plugin: 'payload', values: { url: `http://127.0.0.1:${PORTS.payload}`, email: emails.payload } } });
  record('save_entry: fehlendes Pflichtfeld abgelehnt', reply?.ok === false && reply.error === 'invalid_entry', brief(reply));

  const saves = [
    await saveEntry('payload', 'Payload E2E', 'payload', {
      url: `http://127.0.0.1:${PORTS.payload}`,
      collection: 'users',
      email: emails.payload,
      password: S.payloadPassword,
    }),
    await saveEntry('directus', 'Directus E2E', 'directus', {
      url: `http://127.0.0.1:${PORTS.directus}`,
      email: emails.directus,
      password: S.directusPassword,
      $totp: `otpauth://totp/Directus:${emails.directus}?secret=${seeds.directus}&issuer=Directus&algorithm=SHA1&digits=6&period=30`,
    }),
    await saveEntry('form', 'Formular E2E', 'e2e-form', {
      url: `http://127.0.0.1:${PORTS.form}`,
      username: formUser,
      password: S.formPassword,
      $totp: seeds.form,
    }),
    await saveEntry('passkey', 'Passkey E2E', 'e2e-passkey', {
      url: `http://localhost:${PORTS.passkey}`,
      email: emails.passkey,
      password: S.passkeyPassword,
    }),
    await saveEntry('bearerRw', 'Bearer E2E RW', 'e2e-bearer', { url: `http://127.0.0.1:${PORTS.bearer}`, token: S.bearerRw }),
    await saveEntry('bearerRo', 'Bearer E2E RO', 'e2e-bearer', { url: `http://127.0.0.1:${PORTS.bearer}`, token: S.bearerRo }),
  ];
  record('Sechs Einträge über save_entry angelegt', saves.every((save) => save?.ok === true), saves.map(brief).join(','));
  const E = Object.fromEntries(Object.entries(definitions).map(([key, definition]) => [key, definition.id]));
  record('Eintrags-IDs sind Slugs', Object.values(E).every((id) => /^[a-z0-9-]{1,40}$/.test(id)) && new Set(Object.values(E)).size === 6);

  status = await broker.send({ op: 'status' });
  const directusTotp = totpField('directus');
  record(
    'Status: Geheimnisse nur als gesetzt markiert, Werte ohne Geheimnisse',
    status?.entries?.length === 6 &&
      entryStatus(status, 'payload')?.secrets?.password === true &&
      entryStatus(status, 'payload')?.values?.email === emails.payload &&
      entryStatus(status, 'payload')?.values?.password === undefined &&
      entryStatus(status, 'directus')?.secrets?.[directusTotp] === true &&
      entryStatus(status, 'form')?.secrets?.otp === true &&
      entryStatus(status, 'passkey')?.passkeys?.passkey == null &&
      status.grants?.length === 0 &&
      status.vault === 'ok',
  );
  record('Keine Anfrage an die Testseiten beim Speichern', mocks.totalRequests() === 0, `${mocks.totalRequests()} Anfragen`);

  // MCP: the agent's view.
  const client = await connectMcp({ FINKSAFE_AGENT_NAME: 'E2E-Hauptagent' });
  const tools = await client.listTools();
  agentVisible.push(JSON.stringify(tools));
  record('tools/list: list_entries, check_login, request, unlock, lock', tools.tools.map((t) => t.name).sort().join() === EXPECTED_TOOLS.join(), tools.tools.map((t) => t.name).join(','));

  const req = (c, entry, method, pathName, extra = {}) => tool(c, 'request', { entry, method, path: pathName, ...extra });
  const checkLogin = async (c, entry) => {
    const result = await tool(c, 'check_login', { entry });
    return result.$text === result.status ? result.status : `Text≠Status (${result.status})`;
  };

  let listed = await tool(client, 'list_entries');
  record(
    'Gesperrt: list_entries zeigt alle Einträge ohne Freigabe',
    listed.status === 'ok' && listed.entries?.length === 6 && listed.entries.every((entry) => entry.granted === false && entry.remaining === null),
  );
  const lockedReplies = [];
  for (const key of Object.keys(E)) {
    lockedReplies.push((await req(client, E[key], 'GET', key === 'payload' ? '/api/pages' : '/v1/servers')).status);
    lockedReplies.push(await checkLogin(client, E[key]));
  }
  record(
    'Ohne Freigabe: request und check_login locked, keine Anfrage an eine Seite',
    lockedReplies.every((value) => value === 'locked') && mocks.totalRequests() === 0,
    `${lockedReplies.join(',')}; ${mocks.totalRequests()} Anfragen`,
  );

  // Grant for a subset (what Touch ID in the app would send).
  reply = await broker.send({ op: 'grant', entries: [E.payload], seconds: 7200 });
  record('Freigabe über 60 Minuten wird abgelehnt', reply?.ok === false && reply.error === 'invalid_duration', brief(reply));
  reply = await broker.send({ op: 'grant', entries: ['gibt-es-nicht'], seconds: 600 });
  record('Freigabe für unbekannten Eintrag wird abgelehnt', reply?.ok === false && reply.error === 'unknown_entry', brief(reply));
  status = await broker.send({ op: 'grant', entries: [E.payload, E.directus, E.form, E.bearerRw], seconds: 3600 });
  record(
    'Freigabe für vier Einträge, 60 Minuten',
    status?.ok === true && status.grants?.length === 1 && status.grants[0].remaining > 3590 && status.grants[0].remaining <= 3600,
    `remaining=${status?.grants?.[0]?.remaining}`,
  );
  listed = await tool(client, 'list_entries');
  const grantedIds = (listed.entries ?? []).filter((entry) => entry.granted).map((entry) => entry.id).sort();
  record(
    'list_entries: nur die freigegebenen Einträge granted',
    grantedIds.join() === [E.payload, E.directus, E.form, E.bearerRw].sort().join() &&
      listed.entries.filter((entry) => !entry.granted).every((entry) => entry.remaining === null),
    grantedIds.join(','),
  );
  const passkeyLocked = await req(client, E.passkey, 'GET', '/api/me');
  const roLocked = await req(client, E.bearerRo, 'GET', '/v1/servers');
  record(
    'Nicht freigegebene Einträge bleiben locked, keine Anfrage',
    passkeyLocked.status === 'locked' && roLocked.status === 'locked' && mocks.passkey.requests.length === 0 && mocks.bearer.requests.length === 0,
  );

  // Payload (shipped plugin) against the Payload mock.
  reply = await req(client, E.payload, 'GET', '/api/pages');
  record(
    'Payload: GET /api/pages mit Login und JWT',
    reply.status === 'ok' && reply.http_status === 200 && reply.body?.docs?.length === 2 && mocks.payload.logins(200) === 1 && mocks.payload.requests.at(-1).auth === 'ok',
    brief(reply),
  );
  reply = await req(client, 'payload e2e', 'GET', '/api/pages', { query: { limit: 1, marker: queryMarker } });
  const sentQuery = new URLSearchParams(mocks.payload.requests.at(-1)?.query ?? '');
  record(
    'Payload: Name statt ID, Query-Parameter, Sitzung wiederverwendet',
    reply.http_status === 200 && reply.body?.docs?.length === 1 && sentQuery.get('limit') === '1' && sentQuery.get('marker') === queryMarker && mocks.payload.logins() === 1,
    brief(reply),
  );
  reply = await req(client, E.payload, 'PATCH', '/api/pages/1', { body: { title: 'Startseite (e2e)', content: `Von Finksafe geändert ${bodyMarker}` } });
  record(
    'Payload: Inhalt per PATCH geändert',
    reply.http_status === 200 && mocks.payload.pages.get('1')?.content === `Von Finksafe geändert ${bodyMarker}` && reply.body?.doc?.title === 'Startseite (e2e)',
    brief(reply),
  );
  reply = await req(client, E.payload, 'POST', '/api/pages', { body: { title: 'Neue Seite' } });
  const createdId = reply.body?.doc?.id;
  const deleted = createdId ? await req(client, E.payload, 'DELETE', `/api/pages/${createdId}`) : {};
  record('Payload: Seite angelegt (POST 201) und gelöscht (DELETE)', reply.http_status === 201 && deleted.http_status === 200 && !mocks.payload.pages.has(createdId));
  reply = await req(client, E.payload, 'GET', '/api/users/me');
  record(
    'Payload: Sitzungs-Token in der Antwort wird geschwärzt',
    reply.http_status === 200 && reply.body?.user?.email === emails.payload && reply.body?.token === '[redacted]' && mocks.payload.issued.every((token) => !JSON.stringify(reply).includes(token)),
    brief(reply),
  );
  reply = await req(client, E.payload, 'GET', '/api/echo');
  record('Payload: zurückgespiegelter Authorization-Header wird geschwärzt', reply.http_status === 200 && reply.body?.authorization === 'JWT [redacted]', brief(reply));
  reply = await req(client, E.payload, 'GET', '/api/redirect');
  await sleep(200);
  record('Payload: Redirect wird nicht verfolgt', reply.status === 'ok' && reply.http_status === 302 && mocks.stolenHits() === 0, brief(reply));

  const payloadBeforeInvalid = mocks.payload.requests.length;
  const invalidPaths = [
    '/admin',
    '/graphql',
    '//evil.example/api/pages',
    'http://evil.example/api/pages',
    'api/pages',
    '/api/../admin',
    '/api/./pages',
    '/api//pages',
    '/api/pages?limit=1',
    '/api/pages#x',
    '/api/%2e%2e/admin',
    `/api/${'a'.repeat(1100)}`,
  ];
  const invalidReplies = [];
  for (const invalidPath of invalidPaths) invalidReplies.push((await req(client, E.payload, 'GET', invalidPath)).status);
  record(
    'Pfade außerhalb allow, //, .., ?, #, %: invalid_request ohne Anfrage',
    invalidReplies.every((value) => value === 'invalid_request') && mocks.payload.requests.length === payloadBeforeInvalid,
    invalidReplies.join(','),
  );

  let loginsBefore = mocks.payload.logins(200);
  mocks.payload.expireTokens();
  reply = await req(client, E.payload, 'GET', '/api/pages');
  record(
    'Payload: Token serverseitig abgelaufen → automatischer Neu-Login',
    reply.http_status === 200 && mocks.payload.logins(200) === loginsBefore + 1 && mocks.payload.requests.some((r) => r.auth === 'expired'),
    `${brief(reply)}, Logins ${loginsBefore}→${mocks.payload.logins(200)}`,
  );

  // Directus (shipped plugin) with TOTP.
  const directusLogin = () => mocks.directus.requests.filter((r) => r.kind === 'login').at(-1);
  status = await checkLogin(client, E.directus);
  record('Directus: check_login mit Einmalcode success', status === 'success' && directusLogin()?.otp === 'ok', `${status}, otp=${directusLogin()?.otp}`);
  reply = await req(client, E.directus, 'GET', '/items/articles');
  record('Directus: GET /items/articles mit Bearer', reply.http_status === 200 && reply.body?.data?.length === 2 && mocks.directus.requests.at(-1).auth === 'ok', brief(reply));
  reply = await req(client, E.directus, 'POST', '/items/articles', { body: { title: 'Aus Finksafe' } });
  const ping = await req(client, E.directus, 'GET', '/server/ping');
  record('Directus: POST /items und Textantwort (/server/ping)', reply.http_status === 200 && ping.http_status === 200 && ping.body === 'pong', `${brief(reply)}, ${brief(ping)}`);
  reply = await req(client, E.directus, 'GET', '/admin/settings');
  record('Directus: Pfad außerhalb allow → invalid_request', reply.status === 'invalid_request', brief(reply));

  // Form site: cookies + CSRF + TOTP.
  let formBefore = mocks.form.requests.length;
  reply = await req(client, E.form, 'GET', '/admin/api/stats');
  let flow = mocks.form.requests.slice(formBefore);
  record(
    'Formular: Anmeldeseite, CSRF, Passwort, Einmalcode, dann Anfrage mit Cookie',
    reply.http_status === 200 &&
      reply.body?.visitors === 1234 &&
      flow.map((r) => `${r.method} ${r.path}`).join() === 'GET /login,POST /login,POST /login/otp,GET /admin/api/stats' &&
      flow[1].csrf === 'ok' &&
      flow[2].otp === 'ok' &&
      flow[3].auth === 'ok',
    flow.map((r) => `${r.method} ${r.path} ${r.status}`).join('; '),
  );
  reply = await req(client, E.form, 'POST', '/admin/api/notes', { body: { text: 'Hallo' } });
  record('Formular: POST mit Cookie und CSRF-Header', reply.http_status === 201 && mocks.form.requests.at(-1).csrf === 'ok', brief(reply));

  // TOTP codes for the app (after Touch ID).
  reply = await broker.send({ op: 'totp_code', id: E.form, field: totpField('e2e-form') });
  record('totp_code: 6 Stellen, passt zum Geheimnis (Base32)', reply?.ok === true && /^\d{6}$/.test(reply.code) && totpMatches(seeds.form, reply.code) && reply.remaining >= 1 && reply.remaining <= 30);
  reply = await broker.send({ op: 'totp_code', id: E.directus, field: directusTotp });
  record('totp_code: passt zum Geheimnis (otpauth-URI)', reply?.ok === true && /^\d{6}$/.test(reply.code) && totpMatches(seeds.directus, reply.code));

  // Passkey: register against a real WebAuthn RP, then log in without the password.
  reply = await broker.send({ op: 'passkey_create', id: E.payload, field: 'passkey' });
  record('passkey_create ohne Registrierungsablauf abgelehnt', reply?.ok === false, brief(reply));
  reply = await broker.send({ op: 'passkey_create', id: E.passkey, field: 'passkey' });
  const registration = mocks.passkey.requests.filter((r) => r.path === '/passkey/register/verify').at(-1);
  record(
    'passkey_create: Passkey bei der Seite registriert (simplewebauthn verifiziert, none, ES256)',
    reply?.ok === true && registration?.webauthn === 'registered' && mocks.passkey.credentials.length === 1 && entryStatus(reply, 'passkey')?.passkeys?.passkey?.rp_id === 'localhost',
    `${brief(reply)}, Seite: ${registration?.webauthn ?? 'keine Registrierung'}`,
  );
  reply = await updateEntry('passkey', { password: null });
  record('Passwort des Passkey-Eintrags entfernt', reply?.ok === true && entryStatus(reply, 'passkey')?.secrets?.password === false, brief(reply));
  status = await broker.send({ op: 'grant', entries: [E.passkey], seconds: 3600 });
  record('Zweite Freigabe kommt hinzu', status?.grants?.length === 2);
  const passwordLogins = mocks.passkey.count('password-login');
  reply = await req(client, E.passkey, 'GET', '/api/me');
  const assertion = mocks.passkey.requests.filter((r) => r.path === '/passkey/login/verify').at(-1);
  record(
    'Passkey: Anmeldung per Passkey ohne Passwort, Anfrage mit Token',
    reply.http_status === 200 && reply.body?.passkeys === 1 && assertion?.webauthn === 'verified' && mocks.passkey.count('passkey-login') === 1 && mocks.passkey.count('password-login') === passwordLogins,
    `${brief(reply)}, Seite: ${assertion?.webauthn ?? 'keine Passkey-Anmeldung'}`,
  );
  record('Passkey: check_login success', (await checkLogin(client, E.passkey)) === 'success');

  // Bearer API: the token decides what is allowed.
  await broker.send({ op: 'grant', entries: [E.bearerRo], seconds: 3600 });
  const bearerLast = () => mocks.bearer.requests.at(-1);
  reply = await req(client, E.bearerRw, 'GET', '/v1/servers');
  record('Bearer RW: GET /v1/servers mit Token', reply.http_status === 200 && reply.body?.servers?.length === 2 && bearerLast().auth === 'rw', brief(reply));
  reply = await req(client, E.bearerRw, 'GET', '/v1/servers', { query: { name: 'web-01' } });
  record('Bearer RW: Query-Parameter', reply.body?.servers?.length === 1 && bearerLast().query === '?name=web-01', brief(reply));
  reply = await req(client, E.bearerRw, 'POST', '/v1/servers', { body: { name: 'e2e-neu' } });
  record('Bearer RW: POST 201', reply.http_status === 201 && reply.body?.server?.name === 'e2e-neu', brief(reply));
  reply = await req(client, E.bearerRo, 'GET', '/v2/account');
  record('Bearer RO: GET 200', reply.http_status === 200 && bearerLast().auth === 'ro', brief(reply));
  reply = await req(client, E.bearerRo, 'POST', '/v1/servers', { body: { name: 'darf-nicht' } });
  record(
    'Bearer RO: POST scheitert am Token (403, isError)',
    reply.status === 'ok' && reply.http_status === 403 && reply.$isError === true && bearerLast().auth === 'ro' && bearerLast().status === 403,
    brief(reply),
  );
  reply = await req(client, E.bearerRo, 'GET', '/v3/servers');
  record('Bearer: Pfad außerhalb allow → invalid_request', reply.status === 'invalid_request', brief(reply));

  // Checks: check_entry (app, no grant needed) and check_login (agent).
  reply = await broker.send({ op: 'check_entry', id: E.payload });
  record('check_entry: success', reply?.ok === true && reply.result === 'success', brief(reply));
  reply = await updateEntry('payload', { password: S.payloadWrong });
  const failedBefore = mocks.payload.logins(401);
  const wrongCheck = await broker.send({ op: 'check_entry', id: E.payload });
  const wrongMcp = await checkLogin(client, E.payload);
  record(
    'Falsches Passwort: check_entry und check_login invalid_credentials',
    reply?.ok === true && wrongCheck?.result === 'invalid_credentials' && wrongMcp === 'invalid_credentials' && mocks.payload.logins(401) > failedBefore,
    `${brief(wrongCheck)}, ${wrongMcp}`,
  );
  await updateEntry('payload', { password: S.payloadPassword });
  record('Richtiges Passwort wieder: check_login success', (await checkLogin(client, E.payload)) === 'success');

  reply = await updateEntry('directus', { $totp: seeds.directusOther });
  const wrongOtp = await broker.send({ op: 'check_entry', id: E.directus });
  record('Directus: falscher Einmalcode → invalid_credentials', reply?.ok === true && wrongOtp?.result === 'invalid_credentials' && directusLogin()?.otp === 'wrong', `${brief(wrongOtp)}, otp=${directusLogin()?.otp}`);
  reply = await updateEntry('directus', { $totp: null });
  if (reply?.ok) {
    const missingOtp = await broker.send({ op: 'check_entry', id: E.directus });
    record('Directus: ohne Einmalcode → invalid_credentials', missingOtp?.result === 'invalid_credentials' && directusLogin()?.otp === 'missing', `${brief(missingOtp)}, otp=${directusLogin()?.otp}`);
  } else {
    console.log(`SKIP  Directus ohne Einmalcode (TOTP-Feld ist Pflicht: ${brief(reply)})`);
  }
  await updateEntry('directus', { $totp: seeds.directus });
  reply = await broker.send({ op: 'check_entry', id: E.directus });
  record('Directus: Einmalcode wieder richtig → success', reply?.result === 'success', brief(reply));

  // Lock while a request is in flight: aborted, no late result.
  let started = Date.now();
  const slow = req(client, E.payload, 'GET', '/api/slow');
  await sleep(700);
  await broker.send({ op: 'lock' });
  reply = await slow;
  let elapsed = Date.now() - started;
  record('Laufende Anfrage beim Sperren: locked, sofort abgebrochen', reply.status === 'locked' && reply.body === undefined && elapsed < 2000, `${brief(reply)} nach ${elapsed} ms`);
  listed = await tool(client, 'list_entries');
  record('Sperre beendet alle Freigaben', listed.entries?.every((entry) => !entry.granted) === true);

  // Expiry with a shortened window (3 s); calls in between must not extend it.
  await broker.send({ op: 'grant', entries: [E.payload], seconds: 3 });
  const grantedAt = Date.now();
  const first = await req(client, E.payload, 'GET', '/api/pages');
  await sleep(Math.max(0, 2000 - (Date.now() - grantedAt)));
  const second = await req(client, E.payload, 'GET', '/api/pages');
  await sleep(Math.max(0, 3300 - (Date.now() - grantedAt)));
  const before = mocks.totalRequests();
  const third = await req(client, E.payload, 'GET', '/api/pages');
  status = await broker.send({ op: 'status' });
  record(
    'Ablauf nach verkürzter Frist; Aufrufe verlängern nicht',
    first.http_status === 200 && second.http_status === 200 && third.status === 'expired' && status?.grants?.length === 0 && mocks.totalRequests() === before,
    `${brief(first)}, ${brief(second)}, ${brief(third)}`,
  );
  await broker.send({ op: 'grant', entries: [E.payload], seconds: 1 });
  started = Date.now();
  reply = await req(client, E.payload, 'GET', '/api/slow');
  elapsed = Date.now() - started;
  record('Laufende Anfrage bei Ablauf: expired, kein verspätetes Ergebnis', reply.status === 'expired' && elapsed < 2500, `${brief(reply)} nach ${elapsed} ms`);

  // Restart: no grants, entries and passkey persist in the keychain vault.
  await broker.send({ op: 'grant', entries: null, seconds: 3600 });
  await broker.stop();
  reply = await req(client, E.payload, 'GET', '/api/pages');
  record('Broker aus: unavailable', reply.status === 'unavailable', brief(reply));
  await broker.start();
  status = await broker.send({ op: 'status' });
  reply = await req(client, E.payload, 'GET', '/api/pages');
  record(
    'Neustart: gesperrt trotz vorheriger Freigabe, Einträge und Passkey bleiben',
    status?.vault === 'ok' && status.grants?.length === 0 && status.entries?.length === 6 && entryStatus(status, 'passkey')?.passkeys?.passkey?.rp_id === 'localhost' && reply.status === 'locked',
    brief(reply),
  );

  // Agent key: created in the app, used by the agent's MCP server via env.
  reply = await broker.send({ op: 'create_agent_key', name: 'E2E-Agent', entries: [E.bearerRo] });
  agentKey = typeof reply?.key === 'string' ? reply.key : null;
  const keyId = reply?.key_id;
  record(
    'create_agent_key: fsk_-Schlüssel für einen Eintrag',
    reply?.ok === true && /^fsk_[A-Za-z0-9_-]{43}$/.test(agentKey ?? '') && reply.agent_keys?.some((key) => key.id === keyId && key.entries?.join() === E.bearerRo),
  );
  const keyed = await connectMcp({ FINKSAFE_AGENT_KEY: agentKey ?? '' }, 'finksafe-e2e-schluessel');
  reply = await tool(keyed, 'unlock');
  record(
    'unlock mit Agentenschlüssel: nur dessen Eintrag, 60 Minuten',
    reply.status === 'unlocked' && reply.entries?.join() === 'Bearer E2E RO' && reply.remaining > 3590 && reply.remaining <= 3600,
    brief(reply),
  );
  const keyedRo = await req(keyed, E.bearerRo, 'GET', '/v1/servers');
  const keyedPayload = await req(keyed, E.payload, 'GET', '/api/pages');
  record('Agentenschlüssel: freigegebener Eintrag geht, anderer bleibt locked', keyedRo.http_status === 200 && keyedPayload.status === 'locked', `${brief(keyedRo)}, ${brief(keyedPayload)}`);
  const wrongKeyed = await connectMcp({ FINKSAFE_AGENT_KEY: wrongAgentKey }, 'finksafe-e2e-falsch');
  reply = await tool(wrongKeyed, 'unlock');
  record('Falscher Agentenschlüssel: denied', reply.status === 'denied', brief(reply));
  reply = await tool(client, 'unlock');
  record('Ohne Agentenschlüssel: not_configured', reply.status === 'not_configured', brief(reply));
  reply = await tool(keyed, 'lock');
  const afterLock = await req(keyed, E.bearerRo, 'GET', '/v1/servers');
  record('lock über MCP sperrt', reply.status === 'locked' && afterLock.status === 'locked', brief(afterLock));
  reply = await broker.send({ op: 'revoke_agent_key', id: keyId });
  const revoked = await tool(keyed, 'unlock');
  record('Widerrufener Agentenschlüssel: denied', reply?.ok === true && !reply.agent_keys?.some((key) => key.id === keyId) && revoked.status === 'denied', brief(revoked));

  // Keychain: another process cannot read the vault silently.
  const probe = spawnSync(PROBE_BIN, ['--service', VAULT_SERVICE, '--account', vaultAccount], { encoding: 'utf8' });
  record('Fremder Prozess kann den Tresor nicht still lesen', probe.status === 0 && probe.stdout.startsWith('denied'), probe.stdout.trim());
  const attributes = spawnSync('security', ['find-generic-password', '-s', VAULT_SERVICE, '-a', vaultAccount], { encoding: 'utf8' });
  record('Tresor liegt im Anmelde-Schlüsselbund (nur Attribute gelesen)', attributes.status === 0 && attributes.stdout.includes('login.keychain'));

  if (withContainer) {
    const build = await compose(['build', 'agent']);
    record('Agenten-Image gebaut', build.status === 0, build.status === 0 ? '' : build.stderr.slice(-500));
    const up = await compose(['up', '-d', 'gateway']);
    record('Gateway gestartet', up.status === 0, up.status === 0 ? '' : up.stderr.slice(-500));
    // The Mac's address as Docker sees it. Positive control: the gateway (egress network) does reach
    // a mock site there, so a block inside the agent network is the network, not a wrong IP.
    const hostIp = (await compose(['exec', '-T', 'gateway', 'getent', 'hosts', 'host.docker.internal'])).stdout.trim().split(/\s+/)[0];
    const control = await compose([
      'exec', '-T', 'gateway', 'node', '-e',
      `require('net').connect(${PORTS.payload}, '${hostIp}').on('connect', () => (console.log('open'), process.exit())).on('error', (e) => (console.log(e.code), process.exit()))`,
    ]);
    record('Kontrolle: Gateway erreicht den Mac unter ' + hostIp, control.stdout.trim() === 'open', control.stdout.trim());
    await broker.send({ op: 'grant', entries: [E.bearerRo], seconds: 3600 });
    const checkEnv = ['-e', `FINKSAFE_CHECK_ENTRY=${E.bearerRo}`, '-e', `FINKSAFE_E2E_BROKER_PORT=${BROKER_PORT}`, '-e', 'FINKSAFE_AGENT_NAME=E2E-Container'];
    const run = await compose(['run', '--rm', '-T', '-e', `FINKSAFE_PROBE_HOST_IP=${hostIp}`, ...checkEnv, '--entrypoint', 'node', 'agent', '/opt/finksafe/agent-check.mjs']);
    agentVisible.push(run.stdout, run.stderr);
    let report = {};
    try {
      report = JSON.parse(run.stdout.trim().split('\n').at(-1));
    } catch {
      record('Container-Prüfung lieferte JSON', false, run.stderr.slice(-500));
    }
    const blocked = (value) => typeof value === 'string' && value.startsWith('blocked');
    record('Container: tools/list wie auf dem Mac', report.mcp?.tools?.join() === EXPECTED_TOOLS.join(), report.mcp?.tools?.join());
    record(
      'Container: list_entries über Gateway',
      report.mcp?.list?.status === 'ok' && report.mcp.list.entries?.length === 6 && report.mcp.list.entries.filter((entry) => entry.granted).length === 1,
    );
    record('Container: request über Gateway (Bearer RO, GET /v1/servers)', report.mcp?.request?.status === 'ok' && report.mcp.request.http_status === 200, brief(report.mcp?.request));
    record('Container läuft in eigener Linux-VM', /^Linux/.test(report.kernel ?? ''), report.kernel);
    record('Container sieht keinen Mac-Schlüsselbund und kein security-Tool', report.macKeychainDirVisible === false && report.securityTool === 'absent');
    record('Container sieht keine Mac-Prozesse', report.hostProcessesVisible === false);
    const direct = ['hostBrokerByName', 'hostBrokerE2EByName', 'hostMockByName', 'hostBrokerE2EByIp', 'hostMockByIp'];
    record(
      'Container erreicht Mac-Dienste nicht direkt (per Name und per IP)',
      direct.every((key) => blocked(report[key])),
      direct.map((key) => `${key}: ${report[key]}`).join('; '),
    );
    record('Container: Gateway öffnet keine weiteren Ports', blocked(report.gatewayOtherPort), report.gatewayOtherPort);
    record('Container: kein direkter Internetzugang', blocked(report.internetDirect), report.internetDirect);
    record('Gateway verwirft fremde Anfragen an den Broker', report.gatewayRelayGarbage?.reply === '');
    record('Egress-Proxy sperrt nicht freigegebene Ziele', /403/.test(report.proxyExampleCom ?? '') && /403/.test(report.proxyHostDockerInternal ?? ''));
    console.log(`INFO  Egress-Proxy zu api.anthropic.com: ${report.proxyAnthropicApi}`);
    if (withClaude) {
      const session = await claudeSession();
      const granted = session.entries?.filter((entry) => entry.granted).length;
      record(
        'Claude Code in der VM ruft list_entries auf: 6 Einträge, 1 freigegeben',
        session.exit === 0 && session.toolCalls >= 1 && session.entries?.length === 6 && granted === 1 && /6\s*\/\s*1/.test(session.answer),
        `Antwort: ${session.answer.trim().slice(0, 80)}; Tool-Aufrufe: ${session.toolCalls}`,
      );
    }
    await broker.send({ op: 'lock' });
    const locked = await compose(['run', '--rm', '-T', ...checkEnv, '--entrypoint', 'node', 'agent', '/opt/finksafe/agent-check.mjs', '--mcp-only']);
    agentVisible.push(locked.stdout, locked.stderr);
    let lockedReport = {};
    try {
      lockedReport = JSON.parse(locked.stdout.trim().split('\n').at(-1));
    } catch {}
    record('Container: nach Sperre locked', lockedReport.mcp?.request?.status === 'locked', brief(lockedReport.mcp?.request));
    if (withClaude) {
      const session = await claudeSession();
      record(
        'Claude Code in der VM nach Sperre: nichts freigegeben',
        session.exit === 0 && session.entries?.length === 6 && session.entries.every((entry) => !entry.granted) && /6\s*\/\s*0/.test(session.answer),
        `Antwort: ${session.answer.trim().slice(0, 80)}`,
      );
    } else {
      console.log('SKIP  Claude-Code-Sitzung in der VM (keine .env.agent)');
    }
    await compose(['down', '--remove-orphans']);
  } else {
    console.log('SKIP  Container-Prüfung (--no-container)');
  }

  // Audit log: every agent call and app action, newest first, HMAC-chained (contract "Audit log").
  const AGENT_ACTIONS = new Set(['list_entries', 'check_login', 'request', 'unlock', 'lock']);
  const APP_ACTIONS = new Set([
    'grant', 'lock', 'save_entry', 'delete_entry', 'check_entry', 'totp_code', 'passkey_create', 'passkey_delete', 'create_agent_key', 'revoke_agent_key', 'reload_vault',
  ]);
  const auditLog = (params = {}) => broker.send({ op: 'audit_log', limit: 500, ...params });
  const audit = await auditLog();
  const records = Array.isArray(audit?.records) ? audit.records : [];
  record(
    'Audit: audit_log liefert alle Datensätze, Integrität ok',
    audit?.ok === true && audit.integrity === 'ok' && audit.broken_at === null && records.length > 0 && records.length === Math.min(500, audit.total),
    `${audit?.integrity ?? brief(audit)}, ${records.length}/${audit?.total}`,
  );
  record(
    'Audit: neueste zuerst, seq lückenlos absteigend (auch über den Neustart)',
    records.every((r, i) => Number.isInteger(r.seq) && (i === 0 || r.seq === records[i - 1].seq - 1)),
    records.length ? `seq ${records[0].seq}…${records.at(-1).seq}` : 'leer',
  );
  const wellFormed = (r) =>
    typeof r.time === 'string' &&
    !Number.isNaN(Date.parse(r.time)) &&
    (r.entry === null || ((typeof r.entry?.id === 'string' || r.entry?.id === null) && typeof r.entry.name === 'string')) &&
    (r.detail === null || typeof r.detail === 'string') &&
    typeof r.result === 'string' &&
    ((r.actor?.kind === 'agent' && AGENT_ACTIONS.has(r.action) && ['local', 'sandbox'].includes(r.actor.via)) ||
      (r.actor?.kind === 'app' && r.actor.name === 'Finksafe-App' && APP_ACTIONS.has(r.action)));
  const malformed = records.find((r) => !wellFormed(r));
  record(
    'Audit: Datensätze vollständig (time, actor, action, entry, detail, result), kein status/audit_log',
    records.length > 0 && !malformed,
    malformed ? `seq ${malformed.seq}: ${malformed.actor?.kind} ${malformed.action}` : '',
  );

  const clientOf = (r) => (typeof r.actor?.client === 'string' ? r.actor.client.split(' ')[0] : null);
  const fromHost = (r, name, client, verified) =>
    r.actor?.kind === 'agent' &&
    r.actor.name === name &&
    r.actor.verified === verified &&
    clientOf(r) === client &&
    r.actor.process === 'node' &&
    r.actor.pid === process.pid &&
    r.actor.via === 'local';
  const isRequest = (r, key, detail, result) => r.action === 'request' && r.entry?.id === E[key] && r.detail === detail && r.result === result;
  const actorSample = (list) => (list[0] ? `${list[0].actor?.name}/${list[0].actor?.verified}/${list[0].actor?.client}/${list[0].actor?.process}/${list[0].actor?.via}` : 'keine');

  const mainRecords = records.filter((r) => r.actor?.name === 'E2E-Hauptagent');
  record(
    'Audit: Hauptagent unter FINKSAFE_AGENT_NAME, unbestätigt, mit MCP-Client, Prozess node, PID des Starters, lokal',
    mainRecords.length > 0 && mainRecords.every((r) => fromHost(r, 'E2E-Hauptagent', 'finksafe-e2e', false)),
    actorSample(mainRecords),
  );
  const expectedRequests = [
    ['payload', 'GET /api/pages', 'HTTP 200'],
    ['payload', 'PATCH /api/pages/1', 'HTTP 200'],
    ['payload', 'POST /api/pages', 'HTTP 201'],
    ['payload', 'GET /api/redirect', 'HTTP 302'],
    ['directus', 'GET /items/articles', 'HTTP 200'],
    ['form', 'POST /admin/api/notes', 'HTTP 201'],
    ['bearerRw', 'GET /v1/servers', 'HTTP 200'],
    ['bearerRo', 'POST /v1/servers', 'HTTP 403'],
  ];
  const missingRequests = expectedRequests.filter(([key, detail, result]) => !mainRecords.some((r) => isRequest(r, key, detail, result)));
  record(
    'Audit: Anfragen des Agenten mit Eintrag, Methode und Pfad, Ergebnis HTTP-Status',
    missingRequests.length === 0,
    missingRequests.map(([key, detail, result]) => `fehlt: ${key} ${detail} → ${result}`).join('; '),
  );
  const httpRequests = records.filter((r) => r.action === 'request' && /^HTTP \d{3}$/.test(r.result ?? ''));
  const badDetail = httpRequests.find(
    (r) => !/^(GET|POST|PUT|PATCH|DELETE) \/[^\s?#]*$/.test(r.detail ?? '') || typeof r.duration_ms !== 'number' || r.duration_ms < 0,
  );
  record(
    'Audit: Anfragen nur als Methode und Pfad (ohne Query, ohne Body), mit Dauer; Query-Aufruf als GET /api/pages',
    httpRequests.length >= 20 && !badDetail && mainRecords.filter((r) => isRequest(r, 'payload', 'GET /api/pages', 'HTTP 200')).length >= 4,
    badDetail ? `seq ${badDetail.seq}: ${badDetail.detail}` : `${httpRequests.length} Anfragen`,
  );
  const lockedRequests = new Set(mainRecords.filter((r) => r.action === 'request' && r.result === 'locked').map((r) => r.entry?.id));
  const lockedChecks = new Set(mainRecords.filter((r) => r.action === 'check_login' && r.result === 'locked').map((r) => r.entry?.id));
  record(
    'Audit: gesperrte Anfragen und check_login mit Ergebnis locked (alle sechs Einträge, auch die abgebrochene), Ablauf expired',
    Object.values(E).every((id) => lockedRequests.has(id) && lockedChecks.has(id)) &&
      mainRecords.some((r) => isRequest(r, 'payload', 'GET /api/slow', 'locked')) &&
      mainRecords.some((r) => r.action === 'request' && r.entry?.id === E.payload && r.result === 'expired'),
    `locked: ${lockedRequests.size} Anfragen-, ${lockedChecks.size} check_login-Einträge`,
  );
  record(
    'Audit: list_entries ohne Eintrag, check_login mit Ergebnis (success, invalid_credentials)',
    mainRecords.some((r) => r.action === 'list_entries' && r.entry === null) &&
      mainRecords.some((r) => r.action === 'check_login' && r.entry?.id === E.directus && r.result === 'success') &&
      mainRecords.some((r) => r.action === 'check_login' && r.entry?.id === E.payload && r.result === 'invalid_credentials'),
  );

  const keyRecords = records.filter((r) => r.actor?.name === 'E2E-Agent');
  const byKey = (r) => fromHost(r, 'E2E-Agent', 'finksafe-e2e-schluessel', true);
  record(
    'Audit: unlock mit gültigem Schlüssel bestätigt, unter dem Schlüsselnamen',
    keyRecords.some((r) => byKey(r) && r.action === 'unlock' && r.result !== 'denied' && (r.detail ?? '').includes('E2E-Agent')),
    actorSample(keyRecords.filter((r) => r.action === 'unlock')),
  );
  record(
    'Audit: Schlüssel-Client: Anfragen und lock bestätigt unter dem Schlüsselnamen, nichts davon unbestätigt',
    keyRecords.length > 0 &&
      keyRecords.every(byKey) &&
      keyRecords.some((r) => isRequest(r, 'bearerRo', 'GET /v1/servers', 'HTTP 200')) &&
      keyRecords.some((r) => isRequest(r, 'payload', 'GET /api/pages', 'locked')) &&
      keyRecords.some((r) => r.action === 'lock' && r.entry === null),
    actorSample(keyRecords),
  );
  record(
    'Audit: falscher und widerrufener Schlüssel: unlock denied, unbestätigt, MCP-Client-Name als Agent',
    records.some((r) => fromHost(r, 'finksafe-e2e-falsch', 'finksafe-e2e-falsch', false) && r.action === 'unlock' && r.result === 'denied') &&
      records.some((r) => fromHost(r, 'finksafe-e2e-schluessel', 'finksafe-e2e-schluessel', false) && r.action === 'unlock' && r.result === 'denied') &&
      !records.some((r) => r.actor?.verified === true && r.result === 'denied'),
    actorSample(records.filter((r) => r.action === 'unlock' && r.result === 'denied')),
  );

  const appRecords = records.filter((r) => r.actor?.kind === 'app');
  const appDid = (action, pred = () => true) => appRecords.some((r) => r.action === action && pred(r));
  const grants = appRecords.filter((r) => r.action === 'grant');
  const missingApp = [
    ['grant (≥ 6, mit Beschreibung)', grants.length >= 6 && grants.every((r) => typeof r.detail === 'string' && r.detail.length > 0)],
    ['save_entry je Eintrag', Object.values(E).every((id) => appDid('save_entry', (r) => r.entry?.id === id))],
    ['check_entry success/invalid_credentials', appDid('check_entry', (r) => r.entry?.id === E.payload && r.result === 'success') && appDid('check_entry', (r) => r.entry?.id === E.payload && r.result === 'invalid_credentials')],
    ['totp_code', appDid('totp_code', (r) => r.entry?.id === E.form) && appDid('totp_code', (r) => r.entry?.id === E.directus)],
    ['passkey_create', appDid('passkey_create', (r) => r.entry?.id === E.passkey)],
    ['create_agent_key mit Schlüsselname', appDid('create_agent_key', (r) => (r.detail ?? '').includes('E2E-Agent'))],
    ['revoke_agent_key', appDid('revoke_agent_key')],
    ['lock', appDid('lock')],
  ].filter(([, ok]) => !ok);
  record(
    'Audit: App-Aktionen grant, save_entry, check_entry, totp_code, passkey_create, create/revoke_agent_key, lock als Finksafe-App',
    missingApp.length === 0,
    missingApp.map(([label]) => `fehlt: ${label}`).join('; '),
  );
  const expectedAgents = ['E2E-Hauptagent', 'E2E-Agent', ...(withContainer ? ['E2E-Container'] : [])];
  record('Audit: agents nennt alle Agenten', Array.isArray(audit?.agents) && expectedAgents.every((name) => audit.agents.includes(name)), audit?.agents?.join(','));
  if (withContainer) {
    const sandbox = records.filter((r) => r.actor?.via === 'sandbox');
    record(
      'Audit: Anfrage über das Gateway mit via sandbox, ohne Prozess und PID',
      sandbox.some((r) => r.actor.name === 'E2E-Container' && clientOf(r) === 'finksafe-container-check' && isRequest(r, 'bearerRo', 'GET /v1/servers', 'HTTP 200')) &&
        sandbox.some((r) => r.actor.name === 'E2E-Container' && isRequest(r, 'bearerRo', 'GET /v1/servers', 'locked')) &&
        sandbox.every((r) => r.actor.pid === null && r.actor.process === null),
      actorSample(sandbox),
    );
  }

  const seqsOf = (list) => (Array.isArray(list) ? list.map((r) => r.seq).join() : 'keine');
  const byEntry = await auditLog({ entry: E.bearerRo });
  const entrySeqs = seqsOf(records.filter((r) => r.entry?.id === E.bearerRo));
  record(
    'Audit: Filter entry liefert genau die Datensätze dieses Eintrags',
    byEntry?.ok === true && byEntry.records?.length > 0 && byEntry.records.every((r) => r.entry?.id === E.bearerRo) && seqsOf(byEntry.records) === entrySeqs,
    `${byEntry?.records?.length ?? brief(byEntry)} Datensätze`,
  );
  const byAgent = await auditLog({ agent: 'E2E-Agent' });
  record(
    'Audit: Filter agent liefert genau die Datensätze dieses Agenten',
    byAgent?.ok === true && byAgent.records?.length > 0 && seqsOf(byAgent.records) === seqsOf(keyRecords),
    `${byAgent?.records?.length ?? brief(byAgent)} Datensätze`,
  );
  const pivot = records[Math.min(10, Math.max(0, records.length - 6))]?.seq;
  const page = await auditLog({ limit: 5, before_seq: pivot });
  const expectedPage = records.filter((r) => r.seq < pivot).slice(0, 5);
  record(
    'Audit: before_seq blättert zu den nächstälteren Datensätzen',
    pivot !== undefined && expectedPage.length === 5 && page?.ok === true && JSON.stringify(page.records) === JSON.stringify(expectedPage),
    `vor ${pivot}: ${seqsOf(page?.records)}`,
  );

  // Leak scan with every artificial secret.
  const named = [
    ...Object.entries(S),
    ...Object.entries(seeds).map(([key, value]) => [`TOTP-Geheimnis ${key}`, value]),
    ['falscher Agentenschlüssel', wrongAgentKey],
    ...mocks.issuedSecrets().map((value, index) => [`Sitzungswert ${index + 1}`, value]),
  ];
  const withKey = agentKey ? [...named, ['Agentenschlüssel', agentKey]] : named;
  // Agent keys live in the MCP servers' environment on purpose, so ps -E is scanned without them.
  const keyless = named.filter(([label]) => label !== 'falscher Agentenschlüssel');
  const minutes = Math.ceil((Date.now() - startedAt) / 60000) + 1;
  const leaks = [
    ['MCP-Antworten', agentVisible.join('\n'), withKey, true],
    ['MCP-Server stderr', fs.existsSync(logs.mcp) ? fs.readFileSync(logs.mcp, 'utf8') : '', withKey, false],
    ['Broker-Log', fs.existsSync(logs.broker) ? fs.readFileSync(logs.broker, 'utf8') : '', withKey, false],
    ['Broker-Steuerantworten (ohne create_agent_key/totp_code)', broker.control.filter((entry) => !APP_ONLY_OPS.has(entry.op)).map((entry) => entry.line).join('\n'), withKey, true],
    ['Mock-Logs', `${fs.readFileSync(logs.mocks, 'utf8')}\n${JSON.stringify(Object.fromEntries(['payload', 'directus', 'form', 'passkey', 'bearer'].map((key) => [key, mocks[key].requests])))}`, withKey, true],
    ['Audit-Protokoll', fs.existsSync(auditFile) ? fs.readFileSync(auditFile, 'utf8') : '', withKey, true],
    ['Prozessargumente und Umgebung (ps -E, ohne Agentenschlüssel)', spawnSync('ps', ['-axwwE', '-o', 'command='], { encoding: 'utf8', maxBuffer: 64 << 20 }).stdout, keyless, true],
    ['Zwischenablage', spawnSync('pbpaste', { encoding: 'utf8' }).stdout ?? '', withKey, false],
    [
      'Unified Log (finksafe*, Finksafe, node)',
      spawnSync('log', ['show', '--last', `${minutes}m`, '--style', 'compact', '--predicate', 'process BEGINSWITH "finksafe" OR process == "Finksafe" OR process == "node"'], {
        encoding: 'utf8',
        maxBuffer: 256 << 20,
        timeout: 120000,
      }).stdout ?? '',
      withKey,
      false,
    ],
  ];
  for (const [source, text, secrets, mustHaveContent] of leaks) {
    const found = secrets.filter(([, value]) => text.includes(value)).map(([label]) => label);
    record(
      `Keine Geheimnisse in: ${source}`,
      (!mustHaveContent || text.length > 0) && found.length === 0,
      `${text.length} Zeichen, ${secrets.length} Geheimnisse geprüft${found.length ? `; gefunden: ${found.join(', ')}` : ''}`,
    );
  }
  const auditText = fs.existsSync(auditFile) ? fs.readFileSync(auditFile, 'utf8') : '';
  const neverLogged = [
    ['Query-Wert', queryMarker],
    ['Query-Wert', 'web-01'],
    ['Body-Inhalt', bodyMarker],
    ['Body-Inhalt', 'Startseite (e2e)'],
    ['Body-Inhalt', 'Aus Finksafe'],
  ].filter(([, value]) => auditText.includes(value));
  record(
    'Audit-Protokoll ohne Query-Werte, Body-Inhalte und Body-/Query-Felder',
    auditText.length > 0 && neverLogged.length === 0 && !/"(body|body_base64|query|raw)"\s*:/.test(auditText),
    neverLogged.map(([label, value]) => `${label} ${value}`).join('; '),
  );

  // Integrity: one changed byte in the middle of the file breaks the HMAC chain at exactly that record.
  const parseLine = (line) => {
    try {
      return JSON.parse(line.slice(line.indexOf(' ') + 1));
    } catch {
      return null;
    }
  };
  const newest = await auditLog({ limit: 1 });
  await broker.stop();
  const original = fs.readFileSync(auditFile, 'utf8');
  const lines = original.split('\n');
  const filled = lines.filter(Boolean);
  record(
    'Audit-Datei: eine Zeile je Datensatz, HMAC (hex) und JSON',
    filled.length === newest?.total && filled.every((line) => /^[0-9a-f]{64} \{.*\}$/.test(line) && parseLine(line)) && parseLine(filled.at(-1))?.seq === newest.records?.[0]?.seq,
    `${filled.length} Zeilen, total ${newest?.total}`,
  );
  const candidates = lines.map((line, index) => ({ index, rec: parseLine(line) })).filter(({ rec }) => rec?.result === 'HTTP 200');
  const target = candidates[Math.floor(candidates.length / 2)];
  if (target) {
    const line = lines[target.index];
    const cut = line.indexOf(' ') + 1;
    const tampered = [...lines];
    tampered[target.index] = line.slice(0, cut) + line.slice(cut).replace('HTTP 200', 'HTTP 201');
    fs.writeFileSync(auditFile, tampered.join('\n'));
    await broker.start();
    const broken = await auditLog({ limit: 1 });
    record(
      'Audit: ein geändertes Byte → integrity broken, broken_at = geänderter Datensatz',
      broken?.integrity === 'broken' && broken.broken_at === target.rec.seq,
      `${broken?.integrity ?? brief(broken)}, broken_at ${broken?.broken_at}, erwartet ${target.rec.seq}`,
    );
    await broker.stop();
    fs.writeFileSync(auditFile, original);
    await broker.start();
    const restored = await auditLog({ limit: 1 });
    record(
      'Audit: Datei wiederhergestellt → integrity ok',
      restored?.integrity === 'ok' && restored.broken_at === null && restored.total === newest.total,
      `${restored?.integrity ?? brief(restored)}, total ${restored?.total}`,
    );
  } else {
    record('Audit: Zeile mit HTTP 200 zum Verfälschen vorhanden', false);
    await broker.start();
  }
} catch (error) {
  record('Ablauf ohne Ausnahme', false, error.stack);
} finally {
  for (const client of clients) await client.close().catch(() => {});
  if (!broker.running) await broker.start().catch(() => null);
  if (broker.running) {
    const cleanup = await broker.send({ op: 'delete_vault' }).catch(() => null);
    record('Aufräumen: e2e-Tresor gelöscht', cleanup?.ok === true && (cleanup.entries?.length ?? 0) === 0, brief(cleanup));
    await broker.stop().catch(() => {});
  }
  const gone = spawnSync('security', ['find-generic-password', '-s', VAULT_SERVICE, '-a', vaultAccount], { encoding: 'utf8' });
  record('Aufräumen: kein e2e-Eintrag im Schlüsselbund', gone.status !== 0);
  await mocks?.close();
}

const failed = results.filter((result) => !result.ok);
console.log(`\n${results.length - failed.length}/${results.length} bestanden${failed.length ? `; Logs: ${work}` : ''}`);
if (!failed.length) fs.rmSync(work, { recursive: true, force: true });
process.exit(failed.length ? 1 : 0);
