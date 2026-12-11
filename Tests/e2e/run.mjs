// End-to-end check of Finksafe v2: the real broker binary, the real MCP server through the official
// MCP SDK client, and local mock sites (Payload, Directus, form login with CSRF+TOTP, passkey site,
// bearer API, ntfy, APNs). Plays the app's role over the broker's private control pipe, the iPhone's role
// on the approval page (Fernfreigabe) with a software passkey and as the paired iPhone app with two software P-256
// keys, and the terminal user's role with the real finksafe-cli (Fernfreigabe per Terminal); Touch ID and Face ID
// themselves are the only pieces not exercised here (manual test, see README).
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
import { startApnsMock } from './apns-mock.mjs';
import { startNtfyMock } from './ntfy-mock.mjs';
import { decodeTerminalQR } from './terminal-qr.mjs';

const ROOT = path.resolve(import.meta.dirname, '../..');
const BROKER_BIN = path.join(ROOT, 'build/Finksafe.app/Contents/MacOS/finksafe-broker');
const CLI_BIN = path.join(ROOT, 'build/Finksafe.app/Contents/MacOS/finksafe-cli');
const PROBE_BIN = path.join(ROOT, 'build/bin/finksafe-keychain-probe');
const MCP_SERVER = path.join(ROOT, 'mcp/finksafe-mcp.mjs');
const PLUGINS_DIR = path.join(ROOT, 'Tests/e2e/plugins');
// Tool profiles for Befehle (fs-e2e-tool, fs-e2e-missing) and the stand-in tool itself, on the broker's PATH.
const TOOLBOX_DIR = path.join(ROOT, 'Tests/e2e/toolbox');
const TOOL_BIN = path.join(ROOT, 'Tests/e2e/bin');
const BROKER_PORT = 47133;
const PORTS = { payload: 47140, directus: 47141, form: 47142, passkey: 47143, bearer: 47144 };
const NTFY_PORT = 47145;
const NTFY_TOPIC = 'finksafe-e2etopic01';
const APNS_PORT = 47146;
// The e2e broker's approval server (HTTP on 127.0.0.1); the page's WebAuthn origin as tailscale serve would expose it.
const APPROVAL_PORT = 47134;
const APPROVAL_ORIGIN = `https://localhost:${APPROVAL_PORT}`;
const VAULT_SERVICE = 'de.finksmart.finksafe.e2e.vault';
const EXPECTED_TOOLS = ['check_login', 'finksafe_exec', 'finksafe_toolbox', 'list_entries', 'lock', 'request', 'request_access', 'unlock'];
// Control replies only the app sees (after Touch ID); everything else must be free of secrets.
const APP_ONLY_OPS = new Set(['create_agent_key', 'totp_code', 'remote_enroll', 'remote_pair', 'copy_secret']);
const withContainer = !process.argv.includes('--no-container');
// A real Claude Code session in the VM needs the agent's own credential in .env.agent (never read here).
const withClaude = withContainer && fs.existsSync(path.join(ROOT, '.env.agent'));

for (const bin of [BROKER_BIN, CLI_BIN, PROBE_BIN]) {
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
  ntfyToken: secret('NTFY'),
  cliNtfyToken: secret('NTFYCLI'),
  // The e2e broker's stand-in for the macOS login password (remote_admin); on its command line by design.
  adminPassword: secret('ADMIN'),
  adminWrong: secret('ADMINX'),
  // A credential of another system that an API hands out (like DigitalOcean's doadmin password).
  dbPassword: `AVNS_${crypto.randomBytes(12).toString('base64url')}`,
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
let execAgentKey = null; // agent key of the finksafe-cli run checks
const remoteSecrets = []; // [label, value]: enrollment tokens and WebAuthn challenges, for the leak scan
const cliOutput = []; // stdout and stderr of every finksafe-cli run, for the leak scan
// The test .p8 (Apple's AuthKey_<id>.p8 is a PKCS#8 PEM of a P-256 key); the APNs mock verifies JWTs with its public key.
const apnsKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const apnsP8 = apnsKeys.privateKey.export({ type: 'pkcs8', format: 'pem' });
const apnsKeyParts = [...apnsP8.split('\n').filter((line) => line && !line.startsWith('-----')), apnsKeys.privateKey.export({ format: 'jwk' }).d];
const phonePrivateKeys = []; // private scalars of every software iPhone key, for the leak scan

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
    const args = ['--profile', 'e2e', '--run-id', runId, '--plugins-dir', PLUGINS_DIR, '--toolbox-dir', TOOLBOX_DIR, '--audit-file', auditFile, '--admin-password', S.adminPassword];
    this.proc = spawn(BROKER_BIN, [...args, '--apns-endpoint', `http://127.0.0.1:${APNS_PORT}`], {
      stdio: ['pipe', 'pipe', stderr],
      env: { PATH: `${TOOL_BIN}:/usr/bin:/bin`, HOME: os.homedir() },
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

/**
 * Runs the real finksafe-cli against the e2e broker; `input` goes to stdin (for --password-stdin). Detached = its own
 * session without a controlling terminal, so a password prompt can never reach the terminal running this test.
 * Async on purpose: the ntfy mock lives in this process and must answer test pushes meanwhile.
 */
function cli(args, input = '', extraEnv = {}) {
  return new Promise((resolve) => {
    const child = spawn(CLI_BIN, args, {
      env: { PATH: '/usr/bin:/bin', HOME: os.homedir(), FINKSAFE_BROKER: `127.0.0.1:${BROKER_PORT}`, ...extraEnv },
      stdio: ['pipe', 'pipe', 'pipe'],
      detached: true,
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => (stdout += chunk));
    child.stderr.on('data', (chunk) => (stderr += chunk));
    child.stdin.on('error', () => {});
    child.stdin.end(input);
    const timer = setTimeout(() => child.kill('SIGKILL'), 60000);
    child.on('close', (code) => {
      clearTimeout(timer);
      cliOutput.push(stdout, stderr);
      resolve({ code, stdout, stderr });
    });
  });
}

/** Exit code and stderr of a CLI run for failure details (stdout may hold an enrollment link). */
const cliBrief = (run) => `Exit ${run.code}${run.stderr.trim() ? `: ${run.stderr.trim().slice(0, 160)}` : ''}`;

const broker = new Broker();
const clients = [];
let mocks;
let ntfy;
let apns;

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
const outcome = (reply) => (reply ? [reply.status, reply.error, reply.detail].filter(Boolean).join('/') || 'leer' : 'keine Antwort');

/** One request to the broker's approval server; never throws (status 0 = not reachable). */
async function approval(method, pathName, { json, body, contentType, headers = {} } = {}) {
  const init = { method, headers: { ...headers }, redirect: 'manual' };
  if (json !== undefined) {
    init.body = JSON.stringify(json);
    init.headers['Content-Type'] = 'application/json';
  } else if (body !== undefined) {
    init.body = body;
    init.headers['Content-Type'] = contentType;
  }
  try {
    const res = await fetch(`http://127.0.0.1:${APPROVAL_PORT}${pathName}`, init);
    const text = await res.text();
    let parsed = null;
    try {
      parsed = JSON.parse(text);
    } catch {}
    return { status: res.status, type: res.headers.get('content-type') ?? '', text, json: parsed };
  } catch (error) {
    return { status: 0, type: '', text: String(error.cause?.code ?? error.message), json: null };
  }
}

/** Pushes the ntfy mock received (inspection endpoint); waits up to 5 s for at least `atLeast`. */
async function ntfyPushes(atLeast = 0) {
  const deadline = Date.now() + 5000;
  for (;;) {
    const list = await (await fetch(`http://127.0.0.1:${NTFY_PORT}/_e2e/pushes`)).json();
    if (list.length >= atLeast || Date.now() > deadline) return list;
    await sleep(100);
  }
}

/** Pushes the APNs mock received (inspection endpoint); waits up to 5 s for at least `atLeast`. */
async function apnsPushes(atLeast = 0) {
  const deadline = Date.now() + 5000;
  for (;;) {
    const list = await (await fetch(`http://127.0.0.1:${APNS_PORT}/_e2e/pushes`)).json();
    if (list.length >= atLeast || Date.now() > deadline) return list;
    await sleep(100);
  }
}

/** JSON with sorted keys, to compare payloads exactly. */
const canonical = (value) =>
  Array.isArray(value)
    ? `[${value.map(canonical).join()}]`
    : value && typeof value === 'object'
      ? `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join()}}`
      : JSON.stringify(value);

/**
 * Software iPhone for the app API (/api/*): a device key and an approval key (P-256, Secure Enclave on the real phone),
 * public keys as raw x||y or X9.63 (0x04||x||y) base64, signatures DER base64url. `id` is set once paired.
 */
function softPhone() {
  const keys = { device: crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }), approval: crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }) };
  for (const pair of Object.values(keys)) phonePrivateKeys.push(pair.privateKey.export({ format: 'jwk' }).d);
  const raw = (which) => {
    const jwk = keys[which].publicKey.export({ format: 'jwk' });
    return Buffer.concat([Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]);
  };
  return {
    id: null,
    rawKey: (which) => raw(which).toString('base64'),
    x963Key: (which) => Buffer.concat([Buffer.from([0x04]), raw(which)]).toString('base64'),
    sign: (which, message) => crypto.sign('sha256', Buffer.from(message, 'utf8'), keys[which].privateKey).toString('base64url'),
  };
}

/** POST /api/pair; both signatures over "finksafe-pair-v1\n" + token + "\n" + device_key + "\n" + approval_key as sent. */
async function pairPhone(phone, token, { name, apnsToken = null, environment = 'sandbox', deviceKey = phone.rawKey('device'), approvalKey = phone.rawKey('approval'), signers = ['device', 'approval'], override = {} } = {}) {
  const message = `finksafe-pair-v1\n${token}\n${deviceKey}\n${approvalKey}`;
  const json = {
    token,
    name,
    device_key: deviceKey,
    approval_key: approvalKey,
    apns_token: apnsToken,
    apns_environment: environment,
    device_signature: phone.sign(signers[0], message),
    approval_signature: phone.sign(signers[1], message),
    ...override,
  };
  const response = await approval('POST', '/api/pair', { json });
  if (response.json?.status === 'paired') phone.id = response.json.device;
  return response;
}

/** POST /api/challenge; the challenge goes into the leak scan. */
async function phoneChallenge(device) {
  const challenge = (await approval('POST', '/api/challenge', { json: { device } })).json?.challenge;
  if (typeof challenge === 'string') remoteSecrets.push(['Geräte-Challenge', challenge]);
  return challenge ?? null;
}

/**
 * POST /api/call signed over "finksafe-device-v1\n" + the exact body. Options: key (default: approval for approve/grant,
 * else device), signer (another phone's keys), challenge (default: a fresh one), device (id in the body),
 * tamper (flip a signature bit), unsigned (no signature header).
 */
async function phoneCall(phone, action, params = {}, options = {}) {
  const { key = ['approve', 'grant'].includes(action) ? 'approval' : 'device', signer = phone, device = phone.id, tamper = false, unsigned = false } = options;
  const challenge = 'challenge' in options ? options.challenge : await phoneChallenge(device);
  const body = JSON.stringify({ device, challenge, action, params });
  const signature = Buffer.from(signer.sign(key, `finksafe-device-v1\n${body}`), 'base64url');
  if (tamper) signature[signature.length - 1] ^= 0x01;
  const headers = unsigned ? {} : { 'X-Finksafe-Signature': signature.toString('base64url') };
  return approval('POST', '/api/call', { body, contentType: 'application/json', headers });
}

/** Minimal CBOR encoder (definite lengths): integers, byte strings, text, arrays, Maps. */
function cbor(value) {
  const head = (major, length) => {
    if (length < 24) return Buffer.from([(major << 5) | length]);
    if (length < 0x100) return Buffer.from([(major << 5) | 24, length]);
    if (length < 0x10000) return Buffer.from([(major << 5) | 25, length >> 8, length & 0xff]);
    const out = Buffer.alloc(5);
    out[0] = (major << 5) | 26;
    out.writeUInt32BE(length, 1);
    return out;
  };
  if (Number.isInteger(value)) return value >= 0 ? head(0, value) : head(1, -1 - value);
  if (Buffer.isBuffer(value)) return Buffer.concat([head(2, value.length), value]);
  if (typeof value === 'string') {
    const bytes = Buffer.from(value, 'utf8');
    return Buffer.concat([head(3, bytes.length), bytes]);
  }
  if (Array.isArray(value)) return Buffer.concat([head(4, value.length), ...value.map(cbor)]);
  if (value instanceof Map) return Buffer.concat([head(5, value.size), ...[...value].flatMap(([key, item]) => [cbor(key), cbor(item)])]);
  throw new TypeError(`cbor: ${typeof value} not supported`);
}

/**
 * Software passkey standing in for the iPhone: P-256 (ES256), attestation none, flags UP+UV, sign counter
 * counting up per assertion. get() overrides: origin, challenge, counter (fixed), flags, tamper (flip a signature bit).
 */
function softAuthenticator(rpID) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const credentialId = crypto.randomBytes(16);
  const id = credentialId.toString('base64url');
  const sha256 = (data) => crypto.createHash('sha256').update(data).digest();
  const rpIdHash = sha256(rpID);
  const uint32 = (value) => {
    const out = Buffer.alloc(4);
    out.writeUInt32BE(value);
    return out;
  };
  const clientData = (type, challenge, origin) => Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
  let counter = 0;
  let userHandle;
  return {
    id,
    get counter() {
      return counter;
    },
    create(options, { origin = APPROVAL_ORIGIN } = {}) {
      userHandle = typeof options?.user?.id === 'string' ? options.user.id : undefined;
      const cose = cbor(new Map([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x, 'base64url')], [-3, Buffer.from(jwk.y, 'base64url')]]));
      const idLength = Buffer.alloc(2);
      idLength.writeUInt16BE(credentialId.length);
      const authData = Buffer.concat([rpIdHash, Buffer.from([0x45]), uint32(0), Buffer.alloc(16), idLength, credentialId, cose]);
      const attestationObject = cbor(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]]));
      return {
        id,
        rawId: id,
        type: 'public-key',
        response: {
          clientDataJSON: clientData('webauthn.create', options?.challenge, origin).toString('base64url'),
          attestationObject: attestationObject.toString('base64url'),
          transports: ['internal'],
        },
        clientExtensionResults: {},
        authenticatorAttachment: 'platform',
      };
    },
    get(options, { origin = APPROVAL_ORIGIN, challenge = options?.challenge, counter: fixed, flags = 0x05, tamper = false } = {}) {
      const count = fixed ?? ++counter;
      const authData = Buffer.concat([rpIdHash, Buffer.from([flags]), uint32(count)]);
      const clientDataJSON = clientData('webauthn.get', challenge, origin);
      const signature = crypto.sign('sha256', Buffer.concat([authData, sha256(clientDataJSON)]), privateKey);
      if (tamper) signature[signature.length - 1] ^= 0x01;
      const response = {
        authenticatorData: authData.toString('base64url'),
        clientDataJSON: clientDataJSON.toString('base64url'),
        signature: signature.toString('base64url'),
      };
      if (userHandle) response.userHandle = userHandle;
      return { id, rawId: id, type: 'public-key', response, clientExtensionResults: {}, authenticatorAttachment: 'platform' };
    },
  };
}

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
    bearer: { port: PORTS.bearer, readWriteToken: S.bearerRw, readOnlyToken: S.bearerRo, dbPassword: S.dbPassword },
  });
  ntfy = await startNtfyMock({ port: NTFY_PORT, logFile: logs.mocks });
  apns = await startApnsMock({ port: APNS_PORT, logFile: logs.mocks, publicKey: apnsKeys.publicKey });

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
  record('tools/list: list_entries, check_login, request, unlock, lock, request_access, finksafe_toolbox, finksafe_exec', tools.tools.map((t) => t.name).sort().join() === EXPECTED_TOOLS.join(), tools.tools.map((t) => t.name).join(','));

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
  record('Payload: zurückgespiegelter Authorization-Header wird geschwärzt', reply.http_status === 200 && reply.body?.authorization === '[redacted]', brief(reply));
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

  // Copy a password (the app asks for Touch ID first and clears the clipboard after 60 s).
  reply = await broker.send({ op: 'copy_secret', id: E.payload, field: 'password' });
  record('copy_secret: liefert das Passwort an die App', reply?.ok === true && reply.value === S.payloadPassword);
  reply = await broker.send({ op: 'copy_secret', id: E.payload, field: 'email' });
  record('copy_secret: Textfeld → abgelehnt', reply?.ok === false && reply.error === 'unknown_entry', brief(reply));
  reply = await broker.send({ op: 'copy_secret', id: E.form, field: totpField('e2e-form') });
  record('copy_secret: OTP-Geheimnis → abgelehnt (nur der Code über totp_code)', reply?.ok === false, brief(reply));
  reply = await broker.send({ op: 'copy_secret', id: E.passkey, field: 'passkey' });
  record('copy_secret: Passkey → abgelehnt', reply?.ok === false, brief(reply));
  reply = await broker.send({ op: 'copy_secret', id: 'gibt-es-nicht', field: 'password' });
  record('copy_secret: unbekannter Eintrag → abgelehnt', reply?.ok === false && reply.error === 'unknown_entry', brief(reply));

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

  // Credentials of other systems in API answers never reach the agent (docs/adr/0001).
  reply = await req(client, E.bearerRo, 'GET', '/v1/databases/prod');
  const connection = reply.body?.database?.connection;
  record(
    'Antwort mit DB-Zugangsdaten: Passwort, URI-Passwort und Nutzerpasswort geschwärzt, Verbindungsdaten lesbar',
    reply.http_status === 200 && !JSON.stringify(reply).includes(S.dbPassword) && connection?.password === '[redacted]' &&
      connection?.host === 'db.e2e.invalid' && connection?.user === 'doadmin' && connection?.port === 25060 &&
      connection?.uri === 'postgresql://doadmin:[redacted]@db.e2e.invalid:25060/defaultdb?sslmode=require' &&
      reply.body?.database?.users?.[0]?.password === '[redacted]' && reply.redacted >= 5,
    `redacted=${reply.redacted}`,
  );
  reply = await req(client, E.bearerRo, 'GET', '/v1/registry/docker-credentials');
  record(
    'Registry-Zugangsdaten: auth geschwärzt',
    reply.http_status === 200 && reply.body?.auths?.['registry.e2e.invalid']?.auth === '[redacted]' && !JSON.stringify(reply).includes(Buffer.from(`${S.bearerRo}:`).toString('base64').slice(0, 20)),
    brief(reply),
  );
  reply = await req(client, E.bearerRo, 'GET', '/v1/backup');
  record(
    'Nicht prüfbare Binärdaten (zip) werden zurückgehalten',
    reply.http_status === 200 && reply.body === null && reply.body_base64 === undefined && typeof reply.withheld === 'string',
    brief(reply),
  );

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

  // Fernfreigabe: the agent asks via MCP, ntfy gets a push, the "iPhone" (software passkey) approves on the
  // broker's approval page; the app approves or denies over the control pipe (after Touch ID).
  const access = (args) => tool(client, 'request_access', args);
  const remote = { host: 'localhost', port: APPROVAL_PORT, ntfy_server: `http://127.0.0.1:${NTFY_PORT}`, ntfy_topic: NTFY_TOPIC };
  const pendingIds = async () => ((await broker.send({ op: 'status' }))?.pending_requests ?? []).map((pending) => pending.id);
  const stillPending = async (id) => (await pendingIds()).includes(id);
  /** POST <base>/options → the inner publicKey options; the challenge goes into the leak scan. */
  const optionsAt = async (base) => {
    const publicKey = (await approval('POST', `${base}/options`, { json: {} })).json?.publicKey;
    if (typeof publicKey?.challenge === 'string') remoteSecrets.push(['WebAuthn-Challenge', publicKey.challenge]);
    return publicKey;
  };
  const approve = async (id, assertion) => (await approval('POST', `/r/${id}/approve`, { json: assertion })).json;
  async function enrollToken() {
    const enrolled = await broker.send({ op: 'remote_enroll' });
    const prefix = `${APPROVAL_ORIGIN}/enroll/`;
    const token = typeof enrolled?.enroll_url === 'string' && enrolled.enroll_url.startsWith(prefix) ? enrolled.enroll_url.slice(prefix.length) : null;
    if (token) remoteSecrets.push(['Einrichtungs-Token', token]);
    return { reply: enrolled, token };
  }
  const finishEnrollment = async (token, credential, name) => (await approval('POST', `/enroll/${token}/finish`, { json: { credential, name } })).json;
  async function enrollDevice(device, name) {
    const { token } = await enrollToken();
    return finishEnrollment(token, device.create(await optionsAt(`/enroll/${token}`)), name);
  }

  reply = await access({ entries: [E.bearerRw], minutes: 5, reason: 'Vor der Einrichtung', wait_seconds: 0 });
  record('request_access vor der Einrichtung: not_configured (isError)', reply.status === 'not_configured' && reply.$isError, brief(reply));
  reply = await broker.send({ op: 'remote_enroll' });
  record('remote_enroll vor der Einrichtung: not_configured', reply?.ok === false && reply.error === 'not_configured', outcome(reply));
  status = await broker.send({ op: 'status' });
  record(
    'Status: remote null, keine offenen Anfragen',
    status?.ok === true && status.remote === null && Array.isArray(status.pending_requests) && status.pending_requests.length === 0,
  );
  const invalidSettings = [
    ['invalid_host', { host: 'Kein Host!' }],
    ['invalid_port', { port: 0 }],
    ['invalid_ntfy_server', { ntfy_server: 'http://ntfy.example' }],
    ['invalid_ntfy_topic', { ntfy_topic: 'kurz' }],
  ];
  const invalidSaves = [];
  for (const [, change] of invalidSettings) invalidSaves.push((await broker.send({ op: 'remote_save', ...remote, ntfy_token: S.ntfyToken, ...change }))?.error);
  record(
    'remote_save: ungültiger Host, Port, ntfy-Server (http nur lokal) und Thema abgelehnt',
    invalidSaves.join() === invalidSettings.map(([code]) => code).join(),
    invalidSaves.join(','),
  );
  status = await broker.send({ op: 'remote_save', ...remote, ntfy_token: S.ntfyToken });
  record(
    'remote_save: Host, Port, Origin, ntfy im Status, Token nur als gesetzt, Freigabeport 47134',
    status?.ok === true &&
      status.remote?.host === 'localhost' &&
      status.remote.port === APPROVAL_PORT &&
      status.remote.origin === APPROVAL_ORIGIN &&
      status.remote.ntfy_server === remote.ntfy_server &&
      status.remote.ntfy_topic === NTFY_TOPIC &&
      status.remote.ntfy_token_set === true &&
      status.remote.approval_port === APPROVAL_PORT &&
      status.remote.credentials?.length === 0 &&
      !('ntfy_token' in status.remote),
    outcome(status),
  );
  reply = await access({ entries: [E.bearerRw], minutes: 5, wait_seconds: 0 });
  record('request_access ohne registrierten Passkey: not_configured', reply.status === 'not_configured', brief(reply));

  ntfy.failWith(403);
  reply = await broker.send({ op: 'remote_test_push' });
  ntfy.failWith(0);
  record('Testnachricht: ntfy lehnt ab → push_failed mit HTTP 403', reply?.ok === false && reply.error === 'push_failed' && reply.detail === 'ntfy: HTTP 403', outcome(reply));
  reply = await broker.send({ op: 'remote_test_push' });
  let pushes = await ntfyPushes(2);
  record(
    'Testnachricht: an das Thema gesendet, mit Bearer-Token',
    reply?.ok === true &&
      reply.push === 'sent' &&
      pushes.at(-1)?.status === 200 &&
      pushes.at(-1).body?.topic === NTFY_TOPIC &&
      pushes.at(-1).body.title === 'Finksafe: Testnachricht' &&
      pushes.at(-1).authorization === `Bearer ${S.ntfyToken}`,
    `${outcome(reply)}, ${pushes.length} Pushes`,
  );

  // Enrollment of the "iPhone".
  const phone = softAuthenticator('localhost');
  let enrollment = await enrollToken();
  record(
    'remote_enroll: Einrichtungslink auf dem Freigabe-Origin, 10 Minuten gültig',
    enrollment.reply?.ok === true && /^[A-Za-z0-9_-]{16,}$/.test(enrollment.token ?? '') && enrollment.reply.expires_in === 600,
    outcome(enrollment.reply),
  );
  let view = await approval('GET', `/enroll/${enrollment.token}`);
  record('GET /enroll/<token>: Einrichtungsseite (HTML)', view.status === 200 && view.type.startsWith('text/html'), `HTTP ${view.status}`);
  let creation = await optionsAt(`/enroll/${enrollment.token}`);
  record(
    'Registrierungsoptionen: Challenge, rp localhost, ES256',
    typeof creation?.challenge === 'string' && creation.rp?.id === 'localhost' && creation.pubKeyCredParams?.some((param) => param.alg === -7) === true,
  );
  reply = await finishEnrollment(enrollment.token, phone.create(creation, { origin: 'https://evil.example' }), 'iPhone');
  record('Registrierung von fremdem Origin abgelehnt (wrong_origin)', reply?.status === 'error' && reply.error === 'wrong_origin', outcome(reply));
  enrollment = await enrollToken();
  creation = await optionsAt(`/enroll/${enrollment.token}`);
  reply = await finishEnrollment(enrollment.token, phone.create(creation), 'iPhone');
  status = await broker.send({ op: 'status' });
  const enrolledCredential = status?.remote?.credentials?.[0];
  record(
    'Passkey „iPhone“ registriert: Status nennt ID, Namen und Datum',
    reply?.status === 'enrolled' &&
      status.remote.credentials.length === 1 &&
      enrolledCredential.id === phone.id &&
      enrolledCredential.name === 'iPhone' &&
      !Number.isNaN(Date.parse(enrolledCredential.created)),
    outcome(reply),
  );
  reply = await finishEnrollment(enrollment.token, phone.create(creation), 'iPhone');
  record('Einrichtungslink gilt nur einmal', reply?.status === 'error' && reply.error === 'not_found', outcome(reply));

  // Agent asks; the push links to the approval page and names no entries.
  const reasonMarker = `Grund-${crypto.randomBytes(6).toString('hex')}`;
  let pushCount = (await ntfyPushes()).length;
  reply = await access({ entries: ['Bearer E2E RW', E.payload], minutes: 5, reason: `Server prüfen ${reasonMarker}`, wait_seconds: 0 });
  const r1 = reply.request_id;
  record(
    'request_access: pending mit request_id, Eintragsnamen, 5 Minuten, Restzeit ≤ 300 s',
    reply.status === 'pending' &&
      !reply.$isError &&
      typeof r1 === 'string' &&
      [...(reply.entries ?? [])].sort().join() === 'Bearer E2E RW,Payload E2E' &&
      reply.minutes === 5 &&
      reply.expires_in > 290 &&
      reply.expires_in <= 300,
    `${brief(reply)}, expires_in ${reply.expires_in}`,
  );
  pushes = await ntfyPushes(pushCount + 1);
  const push = pushes.length > pushCount ? pushes.at(-1) : null;
  const pushText = JSON.stringify(push?.body ?? null);
  record(
    'Push: Thema, Titel, Agent, Link und Aktion auf /r/<id>, Bearer-Token',
    push?.body?.topic === NTFY_TOPIC &&
      push.body.title === 'Finksafe: Freigabe angefragt' &&
      String(push.body.message).includes('E2E-Hauptagent') &&
      push.body.click === `${APPROVAL_ORIGIN}/r/${r1}` &&
      push.body.actions?.[0]?.action === 'view' &&
      push.body.actions[0].url === push.body.click &&
      push.authorization === `Bearer ${S.ntfyToken}`,
    pushText.slice(0, 300),
  );
  record(
    'Push ohne Eintragsnamen, Eintrags-IDs und Grund',
    push !== null && ['Bearer E2E RW', 'Payload E2E', E.bearerRw, E.payload, reasonMarker].every((value) => !pushText.includes(value)),
  );
  status = await broker.send({ op: 'status' });
  const open = status?.pending_requests?.find((pending) => pending.id === r1);
  record(
    'Status: offene Anfrage mit Agent (unbestätigt), Einträgen, Namen, Minuten, Grund, Restzeit',
    open?.agent?.name === 'E2E-Hauptagent' &&
      open.agent.verified === false &&
      [...(open.entries ?? [])].sort().join() === [E.bearerRw, E.payload].sort().join() &&
      [...(open.entry_names ?? [])].sort().join() === 'Bearer E2E RW,Payload E2E' &&
      open.minutes === 5 &&
      open.reason === `Server prüfen ${reasonMarker}` &&
      open.expires_in > 0,
    JSON.stringify(open ?? null).slice(0, 300),
  );
  view = await approval('GET', `/r/${r1}`);
  record(
    'GET /r/<id>: Freigabeseite (HTML) mit Agent, Einträgen und Grund',
    view.status === 200 && view.type.startsWith('text/html') && ['E2E-Hauptagent', 'Bearer E2E RW', 'Payload E2E', reasonMarker].every((text) => view.text.includes(text)),
    `HTTP ${view.status}`,
  );
  const routes = [
    await approval('GET', '/static/app.js'),
    await approval('GET', '/static/app.css'),
    await approval('GET', '/r/AAAAAAAAAAAAAAAAAAAAAA'),
    await approval('GET', '/gibt-es-nicht'),
    await approval('POST', '/r/AAAAAAAAAAAAAAAAAAAAAA/approve', { json: {} }),
  ];
  record(
    'Freigabeserver: app.js und app.css 200, unbekannte Anfrage und Pfad 404',
    routes.map((route) => route.status).join() === '200,200,404,404,404',
    routes.map((route) => route.status).join(','),
  );
  const plain = [
    await approval('POST', `/r/${r1}/deny`, { body: '{}', contentType: 'text/plain' }),
    await approval('POST', `/r/${r1}/approve`, { body: 'x=1', contentType: 'application/x-www-form-urlencoded' }),
    await approval('POST', `/r/${r1}/options`, { body: '', contentType: 'multipart/form-data; boundary=x' }),
  ];
  record(
    'POST ohne application/json abgelehnt (kein CSRF über einfache Formulare), Anfrage bleibt offen',
    plain.every((response) => response.status >= 400 && response.status < 500) && (await stillPending(r1)),
    plain.map((response) => response.status).join(','),
  );

  // Assertions that must fail; the request stays pending each time.
  let publicKey = await optionsAt(`/r/${r1}`);
  record(
    'Freigabe-Optionen: Challenge, rpId localhost, nur der registrierte Passkey, Nutzerprüfung verlangt',
    typeof publicKey?.challenge === 'string' &&
      publicKey.rpId === 'localhost' &&
      publicKey.allowCredentials?.length === 1 &&
      publicKey.allowCredentials[0].id === phone.id &&
      publicKey.allowCredentials[0].type === 'public-key' &&
      publicKey.userVerification === 'required',
  );
  reply = await approve(r1, phone.get(publicKey, { origin: 'https://evil.example' }));
  record('Freigabe von fremdem Origin: wrong_origin, bleibt offen', reply?.error === 'wrong_origin' && (await stillPending(r1)), outcome(reply));
  reply = await approve(r1, phone.get(publicKey));
  record('Verbrauchte Challenge erneut benutzt: abgelehnt, bleibt offen', reply?.status === 'error' && (await stillPending(r1)), outcome(reply));
  const stale = await optionsAt(`/r/${r1}`);
  publicKey = await optionsAt(`/r/${r1}`);
  reply = await approve(r1, phone.get(publicKey, { challenge: stale?.challenge }));
  record('Ersetzte ältere Challenge: wrong_challenge, bleibt offen', reply?.error === 'wrong_challenge' && (await stillPending(r1)), outcome(reply));
  publicKey = await optionsAt(`/r/${r1}`);
  reply = await approve(r1, phone.get(publicKey, { tamper: true }));
  record('Verfälschte Signatur: bad_signature, bleibt offen', reply?.error === 'bad_signature' && (await stillPending(r1)), outcome(reply));
  publicKey = await optionsAt(`/r/${r1}`);
  reply = await approve(r1, phone.get(publicKey, { flags: 0x01 }));
  record('Ohne Nutzerprüfung (kein Face ID): user_not_verified, bleibt offen', reply?.error === 'user_not_verified' && (await stillPending(r1)), outcome(reply));

  // The approval while the agent is waiting.
  const waiting = access({ request_id: r1, wait_seconds: 30 });
  await sleep(500);
  publicKey = await optionsAt(`/r/${r1}`);
  const approvedAt = Date.now();
  reply = await approve(r1, phone.get(publicKey));
  const acceptedCounter = phone.counter;
  record('Freigabe mit Passkey: approved, 5 Minuten', reply?.status === 'approved' && reply.minutes === 5, outcome(reply));
  const waited = await waiting;
  const waitedMs = Date.now() - approvedAt;
  record(
    'Wartender request_access-Aufruf meldet approved sofort',
    waited.status === 'approved' && !waited.$isError && waited.request_id === r1 && waited.minutes === 5 && waitedMs < 3000,
    `${brief(waited)} nach ${waitedMs} ms`,
  );
  reply = await req(client, E.bearerRw, 'GET', '/v1/servers');
  const notRequested = await req(client, E.directus, 'GET', '/items/articles');
  status = await broker.send({ op: 'status' });
  const remoteGrant = status?.grants?.find((grant) => grant.entries?.includes(E.bearerRw));
  record(
    'Nach der Fernfreigabe: request geht, nicht angefragter Eintrag bleibt locked, Freigabe genau 5 Minuten',
    reply.http_status === 200 &&
      mocks.bearer.requests.at(-1)?.auth === 'rw' &&
      notRequested.status === 'locked' &&
      [...(remoteGrant?.entries ?? [])].sort().join() === [E.bearerRw, E.payload].sort().join() &&
      remoteGrant.remaining > 290 &&
      remoteGrant.remaining <= 300,
    `${brief(reply)}, ${brief(notRequested)}, remaining ${remoteGrant?.remaining}`,
  );
  const late = [
    await approval('POST', `/r/${r1}/options`, { json: {} }),
    await approval('POST', `/r/${r1}/approve`, { json: phone.get(publicKey) }),
    await approval('POST', `/r/${r1}/deny`, { json: {} }),
  ];
  view = await approval('GET', `/r/${r1}`);
  record(
    'Erledigte Anfrage: options, approve, deny → not_pending; Seite zeigt den Stand',
    late.every((response) => response.json?.error === 'not_pending') && view.status === 200 && view.type.startsWith('text/html'),
    `${late.map((response) => outcome(response.json)).join(', ')}; Seite HTTP ${view.status}`,
  );
  reply = await access({ request_id: r1, wait_seconds: 0 });
  record('request_access mit request_id nach der Freigabe: approved', reply.status === 'approved' && reply.request_id === r1, brief(reply));
  pushCount = (await ntfyPushes()).length;
  reply = await access({ entries: [E.bearerRw], minutes: 5, reason: 'Noch einmal', wait_seconds: 0 });
  await sleep(300);
  record(
    'Schon freigegeben: approved mit Restzeit, ohne neue Anfrage und ohne Push',
    reply.status === 'approved' &&
      reply.request_id === undefined &&
      reply.entries?.join() === 'Bearer E2E RW' &&
      reply.remaining > 0 &&
      reply.remaining <= 300 &&
      (await ntfyPushes()).length === pushCount &&
      (await pendingIds()).length === 0,
    brief(reply),
  );
  const invalidAccess = [
    await access({ entries: ['gibt-es-nicht', E.directus], wait_seconds: 0 }),
    await access({ entries: [E.directus], minutes: 90, wait_seconds: 0 }),
    await access({ entries: [], wait_seconds: 0 }),
    await access({ request_id: 'AAAAAAAAAAAAAAAAAAAAAA', wait_seconds: 0 }),
  ];
  record(
    'Ungültig: unbekannter Eintrag (unknown_entries), 90 Minuten, leere Liste, unbekannte request_id → invalid_request',
    invalidAccess.every((result) => result.status === 'invalid_request' && result.$isError) &&
      invalidAccess[0].unknown_entries?.join() === 'gibt-es-nicht' &&
      (await pendingIds()).length === 0,
    invalidAccess.map(brief).join(','),
  );

  // Denial on the page while the agent waits; a repeated sign counter is refused first.
  pushCount = (await ntfyPushes()).length;
  const deniedCall = access({ entries: [E.directus], minutes: 10, reason: 'Artikel lesen', wait_seconds: 30 });
  pushes = await ntfyPushes(pushCount + 1);
  const r2 = pushes.length > pushCount ? String(pushes.at(-1).body?.click ?? '').split('/r/')[1] : undefined;
  publicKey = await optionsAt(`/r/${r2}`);
  reply = await approve(r2, phone.get(publicKey, { counter: acceptedCounter }));
  record('Signaturzähler nicht erhöht: replayed_counter, bleibt offen', reply?.error === 'replayed_counter' && (await stillPending(r2)), outcome(reply));
  reply = (await approval('POST', `/r/${r2}/deny`, { json: {} })).json;
  const denied = await deniedCall;
  const deniedLocked = await req(client, E.directus, 'GET', '/items/articles');
  record(
    'Ablehnen auf der Seite: denied; wartender Aufruf meldet denied (isError), Eintrag bleibt locked',
    reply?.status === 'denied' && denied.status === 'denied' && denied.$isError && denied.request_id === r2 && deniedLocked.status === 'locked',
    `${outcome(reply)}, ${brief(denied)}, ${brief(deniedLocked)}`,
  );

  // At most three pending requests; the app decides over the control pipe.
  const opened = [];
  for (const key of ['directus', 'form', 'passkey']) opened.push(await access({ entries: [E[key]], minutes: 10, reason: `Test ${key}`, wait_seconds: 0 }));
  const fourth = await access({ entries: [E.bearerRo], minutes: 10, wait_seconds: 0 });
  record(
    'Drei offene Anfragen: die vierte → too_many_requests (isError)',
    opened.every((result) => result.status === 'pending') && fourth.status === 'too_many_requests' && fourth.$isError && (await pendingIds()).length === 3,
    `${opened.map(brief).join(',')}, ${brief(fourth)}`,
  );
  const [rDirectus, rForm, rPasskey] = opened.map((result) => result.request_id);
  status = await broker.send({ op: 'approve_request', id: rDirectus });
  record(
    'App: approve_request (nach Touch ID) gibt frei',
    status?.ok === true && !status.pending_requests?.some((pending) => pending.id === rDirectus) && status.grants?.some((grant) => grant.entries?.includes(E.directus)) === true,
    outcome(status),
  );
  reply = await broker.send({ op: 'approve_request', id: rDirectus });
  record('App: approve_request auf erledigte Anfrage → not_pending', reply?.ok === false && reply.error === 'not_pending', outcome(reply));
  status = await broker.send({ op: 'deny_request', id: rForm });
  record('App: deny_request lehnt ab', status?.ok === true && !status.pending_requests?.some((pending) => pending.id === rForm), outcome(status));
  const decided = [await access({ request_id: rDirectus, wait_seconds: 0 }), await access({ request_id: rForm, wait_seconds: 0 })];
  reply = await req(client, E.directus, 'GET', '/items/articles');
  record(
    'request_access mit request_id: approved bzw. denied nach Entscheidung in der App; freigegebener Eintrag geht',
    decided[0].status === 'approved' && decided[1].status === 'denied' && reply.http_status === 200,
    `${decided.map(brief).join(',')}, ${brief(reply)}`,
  );
  status = await broker.send({ op: 'deny_request', id: rPasskey });
  record('Alle Anfragen entschieden: keine offenen mehr', status?.ok === true && status.pending_requests?.length === 0, outcome(status));

  // Passkey and settings management.
  status = await broker.send({ op: 'remote_credential_rename', id: phone.id, name: 'Mein iPhone' });
  record('remote_credential_rename: neuer Name', status?.remote?.credentials?.[0]?.name === 'Mein iPhone', outcome(status));
  status = await broker.send({ op: 'remote_save', ...remote });
  record(
    'remote_save ohne ntfy_token und mit gleichem Host: Token und Passkey bleiben',
    status?.ok === true && status.remote?.ntfy_token_set === true && status.remote.credentials?.length === 1,
    outcome(status),
  );
  status = await broker.send({ op: 'remote_credential_delete', id: phone.id });
  reply = await access({ entries: [E.form], minutes: 5, wait_seconds: 0 });
  record(
    'remote_credential_delete: kein Passkey mehr, request_access not_configured',
    status?.ok === true && status.remote?.credentials?.length === 0 && reply.status === 'not_configured',
    `${outcome(status)}, ${brief(reply)}`,
  );
  reply = await enrollDevice(softAuthenticator('localhost'), 'iPad');
  status = await broker.send({ op: 'remote_save', ...remote, host: 'mac.example.ts.net', ntfy_token: null });
  record(
    'Neuer Host: Passkeys verworfen (an die rpID gebunden), ntfy_token null löscht das Token',
    reply?.status === 'enrolled' &&
      status?.remote?.host === 'mac.example.ts.net' &&
      status.remote.origin === `https://mac.example.ts.net:${APPROVAL_PORT}` &&
      status.remote.credentials?.length === 0 &&
      status.remote.ntfy_token_set === false,
    `${outcome(reply)}, ${outcome(status)}`,
  );
  status = await broker.send({ op: 'remote_disable' });
  reply = await access({ entries: [E.form], minutes: 5, wait_seconds: 0 });
  record('remote_disable: Fernfreigabe aus, request_access not_configured', status?.ok === true && status.remote === null && reply.status === 'not_configured', outcome(status));
  await broker.send({ op: 'lock' });

  // Fernfreigabe per Terminal: the real finksafe-cli over the request channel (op remote_admin). Every change needs the
  // login password (here the e2e broker's --admin-password); three wrong ones block the path until the broker restarts.
  const CLI_TOPIC = 'finksafe-clitopic01';
  const cliSetup = ['remote', 'setup', '--host', 'localhost', '--port', String(APPROVAL_PORT), '--ntfy-server', remote.ntfy_server, '--ntfy-topic', CLI_TOPIC, '--no-serve'];
  const password = `${S.adminPassword}\n`;
  let term = await cli(['remote', 'status']);
  record('finksafe-cli remote status ohne Einrichtung: „nicht eingerichtet“, Exit 0, ohne Passwort', term.code === 0 && term.stdout.includes('nicht eingerichtet'), cliBrief(term));
  term = await cli(['--password-stdin', ...cliSetup], password);
  status = await broker.send({ op: 'status' });
  record(
    'finksafe-cli remote setup: Exit 0, Freigabeseite und Thema ausgegeben; Status: eingerichtet, ohne Token und Passkey',
    term.code === 0 &&
      term.stdout.includes(`Freigabeseite: ${APPROVAL_ORIGIN}`) &&
      term.stdout.includes(`Thema: ${CLI_TOPIC}`) &&
      status?.remote?.host === 'localhost' &&
      status.remote.origin === APPROVAL_ORIGIN &&
      status.remote.ntfy_server === remote.ntfy_server &&
      status.remote.ntfy_topic === CLI_TOPIC &&
      status.remote.ntfy_token_set === false &&
      status.remote.credentials?.length === 0,
    `${cliBrief(term)}, remote ${status?.remote ? 'gesetzt' : 'null'}`,
  );
  term = await cli(['--password-stdin', ...cliSetup, '--ntfy-token'], `${S.adminPassword}\n${S.cliNtfyToken}\n`);
  status = await broker.send({ op: 'status' });
  record(
    'finksafe-cli remote setup --ntfy-token: Token aus der zweiten stdin-Zeile gesetzt, nie ausgegeben',
    term.code === 0 && status?.remote?.ntfy_token_set === true && !`${term.stdout}${term.stderr}`.includes(S.cliNtfyToken),
    cliBrief(term),
  );
  term = await cli(['--password-stdin', 'remote', 'enroll'], password);
  const cliToken = term.stdout.split(`${APPROVAL_ORIGIN}/enroll/`)[1]?.match(/^[A-Za-z0-9_-]+/)?.[0] ?? null;
  if (cliToken) remoteSecrets.push(['Einrichtungs-Token (finksafe-cli)', cliToken]);
  record(`finksafe-cli remote enroll: Einrichtungslink ${APPROVAL_ORIGIN}/enroll/<token>`, term.code === 0 && /^[A-Za-z0-9_-]{16,}$/.test(cliToken ?? ''), cliBrief(term));
  const cliPhone = softAuthenticator('localhost');
  reply = cliToken ? await finishEnrollment(cliToken, cliPhone.create(await optionsAt(`/enroll/${cliToken}`)), 'Terminal-iPhone') : null;
  status = await broker.send({ op: 'status' });
  record(
    'Einrichtungslink aus finksafe-cli: Passkey auf der Einrichtungsseite registriert',
    reply?.status === 'enrolled' && status?.remote?.credentials?.some((credential) => credential.id === cliPhone.id && credential.name === 'Terminal-iPhone') === true,
    outcome(reply),
  );
  pushCount = (await ntfyPushes()).length;
  term = await cli(['--password-stdin', 'remote', 'test-push'], password);
  pushes = await ntfyPushes(pushCount + 1);
  record(
    'finksafe-cli remote test-push: Push an das Thema, mit dem Token aus dem Setup',
    term.code === 0 &&
      pushes.length === pushCount + 1 &&
      pushes.at(-1).body?.topic === CLI_TOPIC &&
      pushes.at(-1).body.title === 'Finksafe: Testnachricht' &&
      pushes.at(-1).authorization === `Bearer ${S.cliNtfyToken}`,
    `${cliBrief(term)}, ${pushes.length - pushCount} Push`,
  );
  term = await cli(['remote', 'status']);
  record(
    'finksafe-cli remote status: eingerichtet, Freigabeseite, Passkey mit Name und id, kein Thema',
    term.code === 0 &&
      term.stdout.includes('Fernfreigabe: eingerichtet') &&
      term.stdout.includes(`Freigabeseite: ${APPROVAL_ORIGIN}`) &&
      term.stdout.includes('Terminal-iPhone') &&
      term.stdout.includes(`id ${cliPhone.id}`) &&
      !term.stdout.includes(CLI_TOPIC),
    cliBrief(term),
  );
  term = await cli(['--password-stdin', 'remote', 'delete-passkey', cliPhone.id], password);
  status = await broker.send({ op: 'status' });
  record('finksafe-cli remote delete-passkey <id>: Passkey gelöscht', term.code === 0 && status?.remote?.credentials?.length === 0, cliBrief(term));
  term = await cli(['remote', 'test-push']);
  record('finksafe-cli ohne Terminal und ohne --password-stdin: Exit 64', term.code === 64 && term.stderr.includes('braucht ein Terminal'), cliBrief(term));
  pushCount = (await ntfyPushes()).length;
  const wrongRuns = [];
  for (let attempt = 0; attempt < 3; attempt += 1) wrongRuns.push(await cli(['--password-stdin', 'remote', 'test-push'], `${S.adminWrong}\n`));
  record('Falsches Passwort: Exit 1 „Passwort falsch (noch 2 Versuche)“', wrongRuns[0].code === 1 && wrongRuns[0].stderr.includes('Passwort falsch (noch 2 Versuche)'), cliBrief(wrongRuns[0]));
  record(
    'Zweites und drittes falsches Passwort: noch 1 Versuch, dann gesperrt; kein Push',
    wrongRuns[1].code === 1 && wrongRuns[1].stderr.includes('noch 1 Versuch') && wrongRuns[2].code === 1 && wrongRuns[2].stderr.includes('gesperrt') && (await ntfyPushes()).length === pushCount,
    wrongRuns.slice(1).map(cliBrief).join(' | '),
  );
  term = await cli(['--password-stdin', 'remote', 'disable'], password);
  const blockedStatus = await cli(['remote', 'status']);
  status = await broker.send({ op: 'status' });
  record(
    'Gesperrt: auch das richtige Passwort abgelehnt, Fernfreigabe bleibt; remote status geht und nennt die Sperre',
    term.code === 1 && term.stderr.includes('gesperrt') && status?.remote?.host === 'localhost' && blockedStatus.code === 0 && blockedStatus.stdout.includes('Terminal-Verwaltung gesperrt'),
    `${cliBrief(term)}; status ${cliBrief(blockedStatus)}`,
  );
  const mcpTools = (await client.listTools()).tools.map((item) => item.name);
  let mcpAdmin;
  try {
    mcpAdmin = await client.callTool({ name: 'remote_admin', arguments: { action: 'status' } });
    agentVisible.push(JSON.stringify(mcpAdmin));
  } catch (error) {
    mcpAdmin = { thrown: String(error.message) };
  }
  record(
    'MCP: kein Werkzeug für remote_admin (tools/list, Aufruf abgelehnt)',
    !mcpTools.some((name) => /remote|admin/.test(name)) && (mcpAdmin.thrown !== undefined || mcpAdmin.isError === true),
    mcpAdmin.thrown ?? 'Aufruf nicht abgelehnt',
  );

  // Restart after many answered page requests: the approval server binds again at once (no TIME_WAIT on its port).
  for (let index = 0; index < 8; index += 1) await approval('GET', '/static/app.css');
  await broker.stop();
  const restartedAt = Date.now();
  await broker.start();
  let pageAfterRestart = await approval('GET', '/static/app.css');
  while (pageAfterRestart.status !== 200 && Date.now() - restartedAt < 5000) {
    await sleep(100);
    pageAfterRestart = await approval('GET', '/static/app.css');
  }
  const restartMs = Date.now() - restartedAt;
  record('Neustart nach vielen Seitenaufrufen: Freigabeseite antwortet nach ≤ 5 s wieder', pageAfterRestart.status === 200 && restartMs <= 5000, `HTTP ${pageAfterRestart.status} nach ${restartMs} ms`);
  term = await cli(['--password-stdin', 'remote', 'disable'], password);
  status = await broker.send({ op: 'status' });
  record('Nach dem Neustart: Sperre aufgehoben, finksafe-cli remote disable schaltet aus', term.code === 0 && term.stdout.includes('ausgeschaltet') && status?.remote === null, cliBrief(term));

  // iPhone-App: the broker pushes straight to Apple (here the APNs mock, checking the JWT against the test .p8), and the
  // "iPhone" (software device, two P-256 keys) pairs with a one-time token, then signs every call over the exact body and
  // a single-use challenge; approve and grant need the approval key (Face ID on the real phone). The app sets it up over
  // the control pipe, the terminal user with finksafe-cli.
  const APNS_TEAM = 'ABCDE12345';
  const APNS_KEY = 'E2EKEY0001';
  const APNS_CLI_KEY = 'E2EKEY0002';
  const APNS_TOPIC = 'de.finksmart.finksafe.ios';
  const apnsSave = { team_id: APNS_TEAM, key_id: APNS_KEY, private_key: apnsP8 };
  const apiBrief = (response) => `HTTP ${response?.status}: ${outcome(response?.json)}`;
  const deviceStatus = async (id) => (await broker.send({ op: 'status' }))?.remote?.devices?.find((device) => device.id === id);
  reply = await broker.send({ op: 'remote_apns_save', ...apnsSave });
  const pairBefore = await broker.send({ op: 'remote_pair' });
  record(
    'remote_apns_save und remote_pair vor der Einrichtung: not_configured',
    reply?.error === 'not_configured' && pairBefore?.ok === false && pairBefore.error === 'not_configured',
    `${outcome(reply)}, ${outcome(pairBefore)}`,
  );
  let ntfyCount = (await ntfyPushes()).length;
  status = await broker.send({ op: 'remote_save', ...remote, ntfy_topic: '' });
  record(
    'remote_save mit leerem ntfy-Thema (ntfy aus): eingerichtet, apns null, keine iPhones',
    status?.ok === true && status.remote?.ntfy_topic === '' && status.remote.apns === null && status.remote.devices?.length === 0,
    outcome(status),
  );
  const invalidApns = [
    ['invalid_team_id', { team_id: 'kurz' }],
    ['invalid_key_id', { key_id: 'E2E-KEY' }],
    ['invalid_apns_key', { private_key: '-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----' }],
    ['invalid_topic', { topic: 'kein topic' }],
  ];
  const apnsErrors = [];
  for (const [, change] of invalidApns) apnsErrors.push((await broker.send({ op: 'remote_apns_save', ...apnsSave, ...change }))?.error);
  record(
    'remote_apns_save: ungültige Team-ID, Key-ID, .p8 und Topic abgelehnt',
    apnsErrors.join() === invalidApns.map(([code]) => code).join(),
    apnsErrors.join(','),
  );
  status = await broker.send({ op: 'remote_apns_save', ...apnsSave });
  record(
    'remote_apns_save: Status nennt Team-ID, Key-ID, Standard-Topic und key_set, nie den Schlüssel',
    status?.ok === true && canonical(status.remote?.apns) === canonical({ team_id: APNS_TEAM, key_id: APNS_KEY, topic: APNS_TOPIC, key_set: true }),
    JSON.stringify(status?.remote?.apns ?? null),
  );
  status = await broker.send({ op: 'remote_apns_save', team_id: APNS_TEAM.toLowerCase(), key_id: APNS_KEY, topic: APNS_TOPIC });
  record(
    'remote_apns_save ohne private_key: Schlüssel bleibt, Team-ID groß geschrieben',
    status?.ok === true && status.remote?.apns?.team_id === APNS_TEAM && status.remote.apns.key_set === true,
    outcome(status),
  );
  reply = await access({ entries: [E.bearerRw], minutes: 5, wait_seconds: 0 });
  record('request_access mit APNs, aber ohne Passkey und ohne iPhone: not_configured', reply.status === 'not_configured', brief(reply));

  // Pairing.
  async function pairToken() {
    const opened = await broker.send({ op: 'remote_pair' });
    let url = null;
    try {
      url = new URL(opened?.pair_url);
    } catch {}
    const token = url?.protocol === 'finksafe:' && url.host === 'pair' ? url.searchParams.get('t') : null;
    if (token) remoteSecrets.push(['Kopplungs-Token', token]);
    return { reply: opened, token, origin: url?.searchParams.get('o') ?? null };
  }
  const iphone = softPhone();
  const iphoneToken = crypto.randomBytes(32).toString('hex');
  let pairing = await pairToken();
  record(
    'remote_pair: finksafe://pair mit Origin der Freigabeseite (o) und Token (t), 10 Minuten gültig',
    pairing.reply?.ok === true &&
      pairing.reply.pair_url.startsWith('finksafe://pair?') &&
      pairing.origin === APPROVAL_ORIGIN &&
      /^[A-Za-z0-9_-]{16,}$/.test(pairing.token ?? '') &&
      pairing.reply.expires_in === 600,
    outcome(pairing.reply),
  );
  const replacedPairToken = pairing.token;
  pairing = await pairToken();
  let api = await pairPhone(iphone, replacedPairToken, { name: 'E2E-iPhone', apnsToken: iphoneToken });
  record('Ersetzter Kopplungs-Token (nur einer gilt): not_found', api.json?.error === 'not_found', apiBrief(api));
  api = await pairPhone(iphone, pairing.token, { name: 'E2E-iPhone', apnsToken: iphoneToken, signers: ['device', 'device'] });
  record('Kopplung, Freigabeschlüssel-Signatur mit dem Gerätschlüssel: bad_signature (403)', api.status === 403 && api.json?.error === 'bad_signature', apiBrief(api));
  const pairInvalid = [
    await pairPhone(iphone, pairing.token, { name: 'E2E-iPhone', approvalKey: iphone.rawKey('device'), signers: ['device', 'device'] }),
    await pairPhone(iphone, pairing.token, { name: 'E2E-iPhone', approvalKey: Buffer.alloc(64, 1).toString('base64') }),
    await pairPhone(iphone, pairing.token, { name: 'E2E-iPhone', override: { device_signature: undefined } }),
  ];
  record(
    'Kopplung mit zweimal demselben Schlüssel, Punkt nicht auf der Kurve, fehlender Signatur: invalid_request',
    pairInvalid.every((response) => response.status === 400 && response.json?.error === 'invalid_request'),
    pairInvalid.map(apiBrief).join(', '),
  );
  api = await pairPhone(iphone, pairing.token, { name: 'E2E-iPhone', apnsToken: iphoneToken, approvalKey: iphone.x963Key('approval') });
  record(
    'Kopplung danach mit demselben Token (Fehlversuche verbrauchen ihn nicht), Freigabeschlüssel als X9.63: paired, mac localhost',
    api.status === 200 && api.json?.status === 'paired' && /^[A-Za-z0-9_-]{16}$/.test(api.json.device ?? '') && api.json.mac === 'localhost',
    apiBrief(api),
  );
  api = await pairPhone(softPhone(), pairing.token, { name: 'Zweitgerät' });
  record('Kopplungs-Token gilt nur einmal: not_found (404)', api.status === 404 && api.json?.error === 'not_found', apiBrief(api));
  status = await broker.send({ op: 'status' });
  let iphoneEntry = status?.remote?.devices?.find((device) => device.id === iphone.id);
  const statusText = JSON.stringify(status ?? null);
  record(
    'Status: iPhone mit id, Name, Datum, zuletzt gesehen, Push an, sandbox – ohne Schlüssel und Push-Token',
    status?.remote?.devices?.length === 1 &&
      iphoneEntry?.name === 'E2E-iPhone' &&
      Object.keys(iphoneEntry).sort().join() === 'created,environment,id,last_seen,name,push' &&
      !Number.isNaN(Date.parse(iphoneEntry.created)) &&
      iphoneEntry.push === true &&
      iphoneEntry.environment === 'sandbox' &&
      ![iphoneToken, iphone.rawKey('device'), iphone.rawKey('approval')].some((value) => statusText.includes(value)),
    JSON.stringify(iphoneEntry ?? null),
  );
  const ipad = softPhone();
  pairing = await pairToken();
  api = await pairPhone(ipad, pairing.token, { name: 'E2E-iPad', deviceKey: ipad.x963Key('device') });
  const ipadEntry = await deviceStatus(ipad.id);
  record(
    'Zweites Gerät ohne Push-Token, Gerätschlüssel als X9.63: paired, Push aus',
    api.json?.status === 'paired' && ipadEntry?.name === 'E2E-iPad' && ipadEntry.push === false,
    `${apiBrief(api)}, ${JSON.stringify(ipadEntry ?? null)}`,
  );

  // Signed calls.
  api = await approval('POST', '/api/challenge', { json: { device: 'AAAAAAAAAAAAAAAA' } });
  record('Challenge für unbekanntes Gerät: unknown_device (404)', api.status === 404 && api.json?.status === 'error' && api.json.error === 'unknown_device', apiBrief(api));
  api = await phoneCall(iphone, 'status');
  const phoneView = api.json;
  const activity = Array.isArray(phoneView?.activity) ? phoneView.activity : [];
  record(
    'status vom iPhone: mac, Gerät, keine offenen Anfragen und Freigaben, alle Einträge',
    api.status === 200 &&
      phoneView?.status === 'ok' &&
      phoneView.mac === 'localhost' &&
      canonical(phoneView.device) === canonical({ id: iphone.id, name: 'E2E-iPhone' }) &&
      phoneView.pending?.length === 0 &&
      phoneView.grants?.length === 0 &&
      phoneView.entries?.length === 6 &&
      phoneView.entries.every((entry) => ['id', 'name', 'plugin', 'plugin_name'].every((key) => typeof entry[key] === 'string') && entry.granted === false && entry.remaining === null),
    apiBrief(api),
  );
  record(
    'status vom iPhone: Aktivität = letzte 20 Audit-Datensätze, neueste zuerst (Kopplung des iPads)',
    activity.length === 20 &&
      activity.every((item) => !Number.isNaN(Date.parse(item.at)) && typeof item.actor === 'string' && typeof item.action === 'string' && 'entry' in item && 'detail' in item && typeof item.result === 'string') &&
      activity.every((item, index) => index === 0 || Date.parse(item.at) <= Date.parse(activity[index - 1].at)) &&
      activity[0].actor === 'iPhone-Kopplung' &&
      activity[0].action === 'remote_pair' &&
      activity[0].detail === 'E2E-iPad',
    JSON.stringify(activity[0] ?? null),
  );
  const badSignatures = [
    await phoneCall(iphone, 'status', {}, { key: 'approval' }),
    await phoneCall(iphone, 'status', {}, { tamper: true }),
    await phoneCall(iphone, 'status', {}, { unsigned: true }),
    await phoneCall(iphone, 'status', {}, { signer: ipad }),
  ];
  record(
    'status mit Freigabeschlüssel, verfälschter, fehlender oder fremder Signatur: bad_signature (403)',
    badSignatures.every((response) => response.status === 403 && response.json?.error === 'bad_signature'),
    badSignatures.map(apiBrief).join(', '),
  );
  let challenge = await phoneChallenge(iphone.id);
  const wrongKeys = [
    await phoneCall(iphone, 'approve', { request: 'AAAAAAAAAAAAAAAAAAAAAA' }, { key: 'device', challenge }),
    await phoneCall(iphone, 'grant', { entries: [E.payload], minutes: 5 }, { key: 'device', challenge }),
  ];
  api = await phoneCall(iphone, 'status', {}, { challenge });
  record(
    'approve und grant mit dem Gerätschlüssel: wrong_key (403); die Challenge bleibt dabei gültig',
    wrongKeys.every((response) => response.status === 403 && response.json?.error === 'wrong_key') && api.json?.status === 'ok',
    `${wrongKeys.map(apiBrief).join(', ')}; danach ${apiBrief(api)}`,
  );
  const wrongChallenges = [
    await phoneCall(iphone, 'status', {}, { challenge }),
    await phoneCall(iphone, 'status', {}, { challenge: await phoneChallenge(ipad.id) }),
    await phoneCall(iphone, 'status', {}, { challenge: crypto.randomBytes(32).toString('base64url') }),
  ];
  record(
    'Verbrauchte, fremde (anderes Gerät) und erfundene Challenge: wrong_challenge (403)',
    wrongChallenges.every((response) => response.status === 403 && response.json?.error === 'wrong_challenge'),
    wrongChallenges.map(apiBrief).join(', '),
  );
  const challenges = [];
  for (let index = 0; index < 6; index += 1) challenges.push(await phoneChallenge(iphone.id));
  const oldestChallenge = await phoneCall(iphone, 'status', {}, { challenge: challenges[0] });
  const newestChallenge = await phoneCall(iphone, 'status', {}, { challenge: challenges[5] });
  record(
    'Höchstens fünf offene Challenges je Gerät: die älteste verfällt',
    oldestChallenge.json?.error === 'wrong_challenge' && newestChallenge.json?.status === 'ok',
    `${apiBrief(oldestChallenge)}, ${apiBrief(newestChallenge)}`,
  );
  const strangers = [
    await phoneCall(iphone, 'status', {}, { device: 'AAAAAAAAAAAAAAAA', challenge: 'AAAA' }),
    await phoneCall(iphone, 'reveal', {}),
  ];
  record(
    'Aufruf für unbekanntes Gerät: unknown_device (404); unbekannte Aktion: invalid_request',
    strangers[0].status === 404 && strangers[0].json?.error === 'unknown_device' && strangers[1].status === 400 && strangers[1].json?.error === 'invalid_request',
    strangers.map(apiBrief).join(', '),
  );

  // Agent asks: APNs push to the paired iPhone, approval with the approval key while the agent waits.
  let apnsCount = (await apnsPushes()).length;
  ntfyCount = (await ntfyPushes()).length;
  const phoneReason = `iPhone-Grund-${crypto.randomBytes(6).toString('hex')}`;
  reply = await access({ entries: ['Bearer E2E RW', E.payload], minutes: 5, reason: `Deploy ${phoneReason}`, wait_seconds: 0 });
  const p1 = reply.request_id;
  record('request_access nur mit gekoppeltem iPhone (kein Passkey): pending', reply.status === 'pending' && typeof p1 === 'string', brief(reply));
  await apnsPushes(apnsCount + 1);
  await sleep(300);
  const requestPushes = (await apnsPushes()).slice(apnsCount);
  const ap = requestPushes[0];
  const sentAt = Date.now() / 1000;
  record(
    'APNs: genau ein Push, an das Token des iPhones (nicht an das iPad ohne Token), Antwort 200',
    requestPushes.length === 1 && ap.token === iphoneToken && ap.status === 200,
    requestPushes.map((item) => `${item.token.slice(0, 6)}… ${item.status} ${item.reason ?? ''}`).join('; ') || 'kein Push',
  );
  const expectedPayload = {
    aps: {
      alert: { title: 'Finksafe: Freigabe angefragt', body: 'E2E-Hauptagent möchte 2 Einträge für 5 Minuten.' },
      sound: 'default',
      category: 'ACCESS_REQUEST',
      'interruption-level': 'time-sensitive',
      'thread-id': 'finksafe-requests',
    },
    request_id: p1,
  };
  record('APNs-Payload genau nach Vertrag (Titel, Text, Kategorie ACCESS_REQUEST, request_id)', canonical(ap?.body) === canonical(expectedPayload), JSON.stringify(ap?.body ?? null).slice(0, 300));
  const apText = JSON.stringify(ap?.body ?? null);
  record('APNs-Payload ohne Eintragsnamen, Eintrags-IDs und Grund', ap !== undefined && ['Bearer E2E RW', 'Payload E2E', E.bearerRw, E.payload, phoneReason].every((value) => !apText.includes(value)));
  record(
    'APNs-Header: apns-topic, apns-push-type alert, apns-priority 10, apns-expiration in ≤ 300 s, JSON',
    ap?.topic === APNS_TOPIC &&
      ap.push_type === 'alert' &&
      ap.priority === '10' &&
      Number(ap.expiration) >= sentAt + 290 &&
      Number(ap.expiration) <= sentAt + 301 &&
      String(ap.content_type).startsWith('application/json'),
    `${ap?.topic}, ${ap?.push_type}, ${ap?.priority}, +${Math.round(Number(ap?.expiration) - sentAt)} s`,
  );
  record(
    'APNs-JWT: „bearer“, ES256 mit dem Test-.p8 verifiziert, kid = Key-ID, iss = Team-ID, iat aktuell',
    String(ap?.authorization).startsWith('bearer ') && ap.jwt?.valid === true && ap.jwt.kid === APNS_KEY && ap.jwt.iss === APNS_TEAM && Math.abs(ap.jwt.iat - sentAt) < 120,
    JSON.stringify(ap?.jwt ?? null),
  );
  record('Leeres ntfy-Thema: kein ntfy-Push', (await ntfyPushes()).length === ntfyCount);
  api = await phoneCall(iphone, 'status');
  const seen = api.json?.pending?.find((pending) => pending.id === p1);
  record(
    'status vom iPhone: offene Anfrage mit Agent, Einträgen (id, Name, Plugin), Minuten, Grund, Restzeit',
    seen?.agent?.name === 'E2E-Hauptagent' &&
      seen.agent.verified === false &&
      typeof seen.agent.client === 'string' &&
      seen.entries?.map((entry) => entry.id).sort().join() === [E.bearerRw, E.payload].sort().join() &&
      seen.entries.map((entry) => entry.name).sort().join() === 'Bearer E2E RW,Payload E2E' &&
      seen.entries.every((entry) => typeof entry.plugin === 'string' && entry.plugin.length > 0) &&
      seen.minutes === 5 &&
      seen.reason === `Deploy ${phoneReason}` &&
      seen.expires_in > 290 &&
      seen.expires_in <= 300,
    JSON.stringify(seen ?? null).slice(0, 300),
  );
  const phoneWaiting = access({ request_id: p1, wait_seconds: 30 });
  await sleep(500);
  const phoneApprovedAt = Date.now();
  api = await phoneCall(iphone, 'approve', { request: p1 });
  record('approve vom iPhone (Freigabeschlüssel): approved, 5 Minuten', api.status === 200 && api.json?.status === 'approved' && api.json.minutes === 5, apiBrief(api));
  const phoneWaited = await phoneWaiting;
  const phoneWaitedMs = Date.now() - phoneApprovedAt;
  record(
    'Wartender request_access-Aufruf meldet approved sofort',
    phoneWaited.status === 'approved' && phoneWaited.request_id === p1 && phoneWaitedMs < 3000,
    `${brief(phoneWaited)} nach ${phoneWaitedMs} ms`,
  );
  reply = await req(client, E.bearerRw, 'GET', '/v1/servers');
  const otherLocked = await req(client, E.directus, 'GET', '/items/articles');
  api = await phoneCall(iphone, 'status');
  const phoneGrant = api.json?.grants?.find((grant) => grant.source === 'iPhone „E2E-iPhone“');
  record(
    'Nach der Freigabe vom iPhone: request geht, anderer Eintrag locked; status zeigt Freigabe (Quelle iPhone „E2E-iPhone“, ≤ 300 s)',
    reply.http_status === 200 &&
      otherLocked.status === 'locked' &&
      [...(phoneGrant?.entries ?? [])].sort().join() === 'Bearer E2E RW,Payload E2E' &&
      phoneGrant.remaining > 290 &&
      phoneGrant.remaining <= 300 &&
      typeof phoneGrant.id === 'string' &&
      api.json.pending.length === 0 &&
      api.json.entries.filter((entry) => entry.granted).map((entry) => entry.id).sort().join() === [E.bearerRw, E.payload].sort().join(),
    `${brief(reply)}, ${brief(otherLocked)}, ${JSON.stringify(api.json?.grants ?? null).slice(0, 200)}`,
  );
  api = await phoneCall(iphone, 'approve', { request: p1 });
  record('approve auf erledigte Anfrage: not_pending (409)', api.status === 409 && api.json?.error === 'not_pending', apiBrief(api));

  // Denial from the notification: the request id comes from the push.
  apnsCount = (await apnsPushes()).length;
  const phoneDenied = access({ entries: [E.directus], minutes: 10, reason: 'Artikel lesen', wait_seconds: 30 });
  const denyPushes = await apnsPushes(apnsCount + 1);
  const p2 = denyPushes.length > apnsCount ? denyPushes.at(-1).body?.request_id : undefined;
  api = await phoneCall(iphone, 'deny', { request: p2 });
  const phoneDeniedResult = await phoneDenied;
  const twice = await phoneCall(iphone, 'deny', { request: p2 });
  reply = await req(client, E.directus, 'GET', '/items/articles');
  record(
    'deny vom iPhone (Gerätschlüssel) mit der request_id aus dem Push: denied; wartender Aufruf denied, Eintrag locked; nochmal → not_pending',
    api.json?.status === 'denied' && phoneDeniedResult.status === 'denied' && phoneDeniedResult.request_id === p2 && reply.status === 'locked' && twice.json?.error === 'not_pending',
    `${apiBrief(api)}, ${brief(phoneDeniedResult)}, ${brief(reply)}, ${apiBrief(twice)}`,
  );
  api = await phoneCall(iphone, 'lock');
  listed = await tool(client, 'list_entries');
  status = await broker.send({ op: 'status' });
  record(
    'lock vom iPhone (Gerätschlüssel): locked, alle Freigaben beendet',
    api.json?.status === 'locked' && listed.entries?.every((entry) => !entry.granted) === true && status?.grants?.length === 0,
    apiBrief(api),
  );

  // Grant without an agent request.
  const grantIds = [E.form, E.bearerRo];
  api = await phoneCall(iphone, 'grant', { entries: grantIds, minutes: 5 }, { key: 'device' });
  record('grant mit dem Gerätschlüssel: wrong_key (403), nichts freigegeben', api.status === 403 && api.json?.error === 'wrong_key' && (await broker.send({ op: 'status' }))?.grants?.length === 0, apiBrief(api));
  const badGrants = [
    await phoneCall(iphone, 'grant', { entries: ['gibt-es-nicht'], minutes: 5 }),
    await phoneCall(iphone, 'grant', { entries: grantIds, minutes: 90 }),
    await phoneCall(iphone, 'grant', { entries: [], minutes: 5 }),
  ];
  record(
    'grant: unbekannter Eintrag → unknown_entry (409), 90 Minuten und leere Liste → invalid_request',
    badGrants[0].status === 409 && badGrants[0].json?.error === 'unknown_entry' && badGrants.slice(1).every((response) => response.status === 400 && response.json?.error === 'invalid_request'),
    badGrants.map(apiBrief).join(', '),
  );
  api = await phoneCall(iphone, 'grant', { entries: grantIds, minutes: 5 });
  listed = await tool(client, 'list_entries');
  const phoneGranted = (listed.entries ?? []).filter((entry) => entry.granted);
  reply = await req(client, E.bearerRo, 'GET', '/v1/servers');
  record(
    'grant vom iPhone (Freigabeschlüssel) für zwei Einträge, 5 Minuten: granted, 300 s; list_entries zeigt genau diese, request geht',
    api.json?.status === 'granted' &&
      api.json.remaining === 300 &&
      phoneGranted.map((entry) => entry.id).sort().join() === [...grantIds].sort().join() &&
      phoneGranted.every((entry) => entry.remaining > 290 && entry.remaining <= 300) &&
      reply.http_status === 200,
    `${apiBrief(api)}, granted ${phoneGranted.map((entry) => entry.id).join(',')}`,
  );

  // Not-Aus vom iPhone (ADR 0009/0010): `notaus` signs the device key, `notaus_lift` only the approval key (Face ID).
  // `status` carries the state with every instance and its approval page; this broker is in no Verbund here.
  api = await phoneCall(iphone, 'status');
  record(
    'status vom iPhone: Not-Aus nicht aktiv, mit Liste der Instanzen',
    api.status === 200 && api.json?.notaus?.active === false && Array.isArray(api.json.notaus.instances),
    apiBrief(api),
  );
  api = await phoneCall(iphone, 'notaus');
  status = await broker.send({ op: 'status' });
  listed = await tool(client, 'list_entries');
  reply = await tool(client, 'request_access', { entries: [E.form], minutes: 5, reason: 'E2E Not-Aus', wait_seconds: 0 });
  record(
    'notaus vom iPhone (Gerätschlüssel): ausgelöst über iPhone, Freigaben beendet, list_entries emergency_stop, request_access abgewiesen',
    api.json?.status === 'triggered' &&
      api.json.notaus?.active === true &&
      api.json.notaus.via === 'iphone' &&
      status?.notaus?.active === true &&
      status.grants?.length === 0 &&
      listed.emergency_stop === true &&
      reply.status === 'emergency_stop',
    `${apiBrief(api)}, ${brief(reply)}`,
  );
  const stopGrant = await phoneCall(iphone, 'grant', { entries: [E.form], minutes: 5 });
  api = await phoneCall(iphone, 'status');
  record(
    'Not-Aus aktiv: grant vom iPhone → emergency_stop (409); status nennt Zeit und Gerät',
    stopGrant.status === 409 && stopGrant.json?.error === 'emergency_stop' &&
      api.json?.notaus?.active === true && typeof api.json.notaus.time === 'string' && typeof api.json.notaus.device_name === 'string',
    `${apiBrief(stopGrant)}, ${apiBrief(api)}`,
  );
  api = await phoneCall(iphone, 'notaus_lift');
  status = await broker.send({ op: 'status' });
  record('notaus_lift mit dem Gerätschlüssel: wrong_key (403), Not-Aus bleibt', api.status === 403 && api.json?.error === 'wrong_key' && status?.notaus?.active === true, apiBrief(api));
  api = await phoneCall(iphone, 'notaus_lift', {}, { key: 'approval' });
  status = await broker.send({ op: 'status' });
  listed = await tool(client, 'list_entries');
  record(
    'notaus_lift mit dem Freigabeschlüssel: aufgehoben, öffnet nichts',
    api.json?.status === 'lifted' && api.json.notaus?.active === false && status?.notaus?.active === false && status.grants?.length === 0 &&
      listed.emergency_stop !== true && (listed.entries ?? []).every((entry) => !entry.granted),
    apiBrief(api),
  );

  // Befehle (docs/adr/0006): the agent names a command; the human confirms it exactly as it will run – once or
  // remembered on the entry – and the broker runs it with the secret injected and returns scrubbed output.
  // fs-e2e-tool (Tests/e2e/bin, on the broker's PATH) prints only length and SHA-256 of what it got; --leak prints the
  // raw token on purpose. The iPhone is still paired here: command requests reach it like access requests.
  const sha256 = (text) => crypto.createHash('sha256').update(text, 'utf8').digest('hex');
  const toolOut = (result) =>
    Object.fromEntries(
      String(result?.stdout ?? '')
        .split('\n')
        .filter((line) => line.includes('='))
        .map((line) => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)]),
    );
  /** Whether the tool reported exactly `value` (length and SHA-256) for env, stdin or file. */
  const sawSecret = (result, value, carrier = 'env') =>
    toolOut(result)[`${carrier}_len`] === String(Buffer.byteLength(value)) && toolOut(result)[`${carrier}_sha`] === sha256(value);
  const execRw = (args) => tool(client, 'finksafe_exec', { entry: E.bearerRw, ...args });
  const execBrief = (result) => `${brief(result)}${result?.exit_code !== undefined ? ` exit ${result.exit_code}` : ''}${result?.redacted ? ` redacted ${result.redacted}` : ''}`;
  const commandRequests = async () => ((await broker.send({ op: 'status' }))?.pending_requests ?? []).filter((pending) => pending.kind === 'command');
  /** Waits for an open command request whose displayed argv contains `marker`. */
  async function commandRequest(marker, timeoutMs = 10000) {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const found = (await commandRequests()).find((pending) => (pending.command?.argv_display ?? []).join(' ').includes(marker));
      if (found || Date.now() > deadline) return found ?? null;
      await sleep(100);
    }
  }
  const remembered = async () => entryStatus(await broker.send({ op: 'status' }), 'bearerRw')?.commands ?? [];

  const box = await tool(client, 'finksafe_toolbox');
  const e2eTool = box.tools?.find((item) => item.id === 'fs-e2e-tool');
  const missingTool = box.tools?.find((item) => item.id === 'fs-e2e-missing');
  record(
    'finksafe_toolbox: fs-e2e-tool installiert mit Pfad, passt zu beiden Bearer-Einträgen; fehlendes Werkzeug installed false mit Paket; mitgelieferte Profile',
    box.status === 'ok' &&
      e2eTool?.installed === true &&
      e2eTool.path === path.join(TOOL_BIN, 'fs-e2e-tool') &&
      [...(e2eTool.entries ?? [])].sort().join() === [E.bearerRo, E.bearerRw].sort().join() &&
      e2eTool.examples?.[0]?.[0] === 'fs-e2e-tool' &&
      missingTool?.installed === false &&
      missingTool.entries?.length === 2 &&
      missingTool.install?.brew === 'fs-e2e-fehlt' &&
      box.tools.some((item) => item.id === 'psql'),
    `${brief(box)}, ${box.tools?.length ?? 0} Werkzeuge`,
  );
  const refused = [
    await execRw({ argv: ['fs-e2e-tool', '--label', '{{token}}'], wait_seconds: 0 }),
    await execRw({ argv: ['fs-e2e-tool'], cwd: '/tmp/{{token}}', wait_seconds: 0 }),
    await execRw({ argv: ['fs-e2e-tool'], env: { EXTRA: '{{gibt_es_nicht}}' }, wait_seconds: 0 }),
    await execRw({ argv: ['{{url}}'], wait_seconds: 0 }),
  ];
  record(
    'finksafe_exec: Geheimnis in argv oder cwd → secret_in_arguments, unbekanntes Feld → unknown_field, Vorlage als Programm → invalid_request; isError, keine Anfrage',
    refused.map((result) => result.status).join() === 'secret_in_arguments,secret_in_arguments,unknown_field,invalid_request' &&
      refused.every((result) => result.$isError) &&
      (await commandRequests()).length === 0,
    refused.map(brief).join(','),
  );

  // Once: the agent asks, the app confirms "Einmal ausführen", the agent's follow-up with request_id runs it.
  const execReason = `Befehl-Grund-${crypto.randomBytes(6).toString('hex')}`;
  const onceArgs = {
    argv: ['fs-e2e-tool', '--stdin', '--file', '{{files.tok}}', '--label', 'einmal'],
    stdin: '{{token}}',
    files: { tok: '{{token}}' },
    reason: `Token prüfen ${execReason}`,
  };
  const onceDisplay = 'fs-e2e-tool --stdin --file ‹Datei tok› --label einmal';
  let apnsBefore = (await apnsPushes()).length;
  reply = await execRw({ ...onceArgs, wait_seconds: 0 });
  const c1 = reply.request_id;
  record(
    'Neuer Befehl: approval_required mit request_id, Restzeit ≤ 300 s, Risiko custom_injection (eigene stdin-/Datei-Vorlage)',
    reply.status === 'approval_required' &&
      typeof c1 === 'string' &&
      reply.expires_in > 290 &&
      reply.expires_in <= 300 &&
      reply.risks?.some((risk) => risk.code === 'custom_injection' && risk.text.length > 0) === true,
    `${brief(reply)}, Risiken ${reply.risks?.map((risk) => risk.code).join('+')}`,
  );
  const openCommand = (await commandRequests()).find((pending) => pending.id === c1);
  const command = openCommand?.command;
  record(
    'Status: Befehlsanfrage kind command – Agent, Grund, Eintrag, argv_display mit ‹Datei tok›, env_keys, stdin, files, Werkzeug, Risiken',
    openCommand?.agent?.name === 'E2E-Hauptagent' &&
      openCommand.reason === onceArgs.reason &&
      command?.entry === E.bearerRw &&
      command.entry_name === 'Bearer E2E RW' &&
      command.argv_display?.join(' ') === onceDisplay &&
      command.env_keys?.join() === 'FS_E2E_TOKEN,FS_E2E_URL' &&
      command.stdin === true &&
      command.files?.join() === 'tok' &&
      command.tool === 'E2E-Prüfwerkzeug (fs-e2e-tool)' &&
      command.risks?.some((risk) => risk.code === 'custom_injection') === true &&
      command.persists === null,
    JSON.stringify(openCommand ?? null).slice(0, 400),
  );
  const commandPush = (await apnsPushes(apnsBefore + 1)).slice(apnsBefore).find((item) => item.body?.request_id === c1);
  record(
    'APNs: Push für die Befehlsanfrage ans iPhone, Kategorie COMMAND_REQUEST, ohne Eintrag, Befehl und Grund',
    commandPush?.token === iphoneToken &&
      commandPush.status === 200 &&
      canonical(commandPush.body) ===
        canonical({
          aps: {
            alert: { title: 'Finksafe: Befehl angefragt', body: 'E2E-Hauptagent möchte einen Befehl ausführen.' },
            sound: 'default',
            category: 'COMMAND_REQUEST',
            'interruption-level': 'time-sensitive',
            'thread-id': 'finksafe-requests',
          },
          request_id: c1,
        }),
    JSON.stringify(commandPush?.body ?? null).slice(0, 300),
  );
  api = await phoneCall(iphone, 'status');
  const phoneCommand = api.json?.pending?.find((pending) => pending.id === c1);
  record(
    'status vom iPhone: Befehlsanfrage mit kind command und demselben Befehl wie in der App',
    phoneCommand?.kind === 'command' && command !== undefined && canonical(phoneCommand.command) === canonical(command),
    `${apiBrief(api)}, ${JSON.stringify(phoneCommand?.command ?? null).slice(0, 200)}`,
  );
  view = await approval('GET', `/r/${c1}`);
  record(
    'GET /r/<id> einer Befehlsanfrage: Befehlsseite mit argv, Eintrag, Grund, Ziel des Geheimnisses, Risiko, „Einmal ausführen“ und „Ausführen und merken“',
    view.status === 200 &&
      view.type.startsWith('text/html') &&
      view.text.includes('data-page="command"') &&
      ['fs-e2e-tool', '--stdin', '‹Datei tok›', '--label', 'Bearer E2E RW', execReason, 'Umgebungsvariable FS_E2E_TOKEN', 'Standardeingabe', 'Einmal ausführen', 'Ausführen und merken', 'Ablehnen'].every(
        (text) => view.text.includes(text),
      ) &&
      (command?.risks ?? []).every((risk) => view.text.includes(risk.text)) &&
      !view.text.includes(S.bearerRw),
    `HTTP ${view.status}`,
  );
  status = await broker.send({ op: 'command_approve', request: c1, remember: false });
  record(
    'App: command_approve (einmal) erledigt die Anfrage, merkt nichts',
    status?.ok === true && !status.pending_requests?.some((pending) => pending.id === c1) && (entryStatus(status, 'bearerRw')?.commands ?? []).length === 0,
    outcome(status),
  );
  reply = await execRw({ ...onceArgs, request_id: c1, wait_seconds: 0 });
  const tempFile = toolOut(reply).file_path;
  record(
    'Folgeaufruf mit request_id: läuft ohne Freigabe des Eintrags, exit 0; Kind bekam das Token über env, stdin und Datei (0600); Ausgabe ohne Token',
    reply.status === 'ok' &&
      reply.exit_code === 0 &&
      reply.timed_out === false &&
      !reply.$isError &&
      sawSecret(reply, S.bearerRw) &&
      sawSecret(reply, S.bearerRw, 'stdin') &&
      sawSecret(reply, S.bearerRw, 'file') &&
      toolOut(reply).file_mode === '600' &&
      toolOut(reply).url === `http://127.0.0.1:${PORTS.bearer}` &&
      !reply.$text.includes(S.bearerRw),
    execBrief(reply),
  );
  record(
    'Temporäre Datei und ihr privater Ordner sind nach dem Lauf gelöscht',
    typeof tempFile === 'string' && tempFile.startsWith('/') && !fs.existsSync(tempFile) && !fs.existsSync(path.dirname(tempFile)),
    tempFile ? '' : 'kein Pfad in der Ausgabe',
  );
  reply = await execRw({ ...onceArgs, request_id: c1, wait_seconds: 0 });
  record('Dieselbe request_id noch einmal: already_used (isError), läuft nicht zweimal', reply.status === 'already_used' && reply.$isError, brief(reply));

  // Remembered: "Ausführen und merken" on the iPhone while the agent waits; afterwards only while the entry is granted.
  const rememberArgs = { argv: ['fs-e2e-tool', '--label', 'gemerkt'], reason: 'Wiederkehrende Prüfung' };
  const rememberCall = execRw({ ...rememberArgs, wait_seconds: 30 });
  const c2 = (await commandRequest('--label gemerkt'))?.id;
  api = await phoneCall(iphone, 'approve', { request: c2, remember: true });
  reply = await rememberCall;
  let commands = await remembered();
  const fingerprint = commands[0]?.id;
  record(
    '„Ausführen und merken“ vom iPhone (Freigabeschlüssel), während der Agent wartet: läuft sofort; Befehl am Eintrag gemerkt (id, argv_display, Werkzeug, 0 Läufe)',
    api.json?.status === 'approved' &&
      reply.status === 'ok' &&
      reply.exit_code === 0 &&
      sawSecret(reply, S.bearerRw) &&
      commands.length === 1 &&
      /^[0-9a-f]{64}$/.test(fingerprint ?? '') &&
      commands[0].argv_display?.join(' ') === 'fs-e2e-tool --label gemerkt' &&
      commands[0].tool === 'fs-e2e-tool' &&
      commands[0].uses === 0 &&
      !Number.isNaN(Date.parse(commands[0].created)),
    `${apiBrief(api)}, ${execBrief(reply)}, ${commands.length} gemerkt`,
  );
  reply = await execRw({ ...rememberArgs, wait_seconds: 0 });
  record(
    'Gemerkter Befehl ohne Freigabe des Eintrags: locked mit Hinweis, keine neue Anfrage',
    reply.status === 'locked' && typeof reply.hint === 'string' && reply.hint.length > 0 && (await commandRequests()).length === 0,
    brief(reply),
  );
  await broker.send({ op: 'grant', entries: [E.bearerRw], seconds: 600 });
  const rememberedRuns = [await execRw({ ...rememberArgs, wait_seconds: 0 }), await execRw({ ...rememberArgs, wait_seconds: 0 })];
  commands = await remembered();
  record(
    'Mit Freigabe: gemerkter Befehl läuft ohne Rückfrage (zweimal); uses zählt 2, last_used gesetzt',
    rememberedRuns.every((result) => result.status === 'ok' && result.exit_code === 0 && sawSecret(result, S.bearerRw)) &&
      (await commandRequests()).length === 0 &&
      commands[0]?.uses === 2 &&
      !Number.isNaN(Date.parse(commands[0]?.last_used)),
    `${rememberedRuns.map(execBrief).join(', ')}; uses ${commands[0]?.uses}`,
  );

  // The tool prints the token: the broker scrubs stdout and stderr (raw and encoded); a non-zero exit is an error.
  const leakCall = execRw({ argv: ['fs-e2e-tool', '--leak', '--exit', '3'], wait_seconds: 30 });
  status = await broker.send({ op: 'command_approve', request: (await commandRequest('--leak'))?.id });
  reply = await leakCall;
  const leakText = JSON.stringify(reply);
  const tokenForms = [S.bearerRw, Buffer.from(S.bearerRw).toString('base64'), Buffer.from(S.bearerRw).toString('base64url'), encodeURIComponent(S.bearerRw)];
  record(
    '--leak: Token roh und base64 in stdout und stderr geschwärzt (redacted ≥ 3), exit 3 als isError',
    status?.ok === true &&
      reply.status === 'ok' &&
      reply.exit_code === 3 &&
      reply.$isError &&
      reply.redacted >= 3 &&
      reply.stdout?.includes('leak=') &&
      reply.stderr?.includes('leak_err=') &&
      tokenForms.every((form) => !leakText.includes(form)),
    execBrief(reply),
  );

  // timeout_seconds: a sleeping child is stopped (SIGTERM to its process group), no process stays behind.
  const sleepCall = execRw({ argv: ['fs-e2e-tool', '--sleep', '37'], timeout_seconds: 1, wait_seconds: 30 });
  const sleepRequest = await commandRequest('--sleep 37');
  const sleepApprovedAt = Date.now();
  await broker.send({ op: 'command_approve', request: sleepRequest?.id });
  reply = await sleepCall;
  const sleptMs = Date.now() - sleepApprovedAt;
  const leftOver = spawnSync('pgrep', ['-f', 'fs-e2e-tool --sleep 37']).status === 0 || spawnSync('pgrep', ['-x', '-f', 'sleep 37']).status === 0;
  record(
    'timeout_seconds 1: schlafendes Kind beendet – timed_out, exit_code null, nach < 6 s, kein Prozess übrig',
    reply.status === 'ok' && reply.timed_out === true && reply.exit_code === null && sleptMs < 6000 && !leftOver,
    `${execBrief(reply)} nach ${sleptMs} ms${leftOver ? ', Prozess läuft noch' : ''}`,
  );

  // Denial on the command page while the agent waits.
  const deniedArgs = { argv: ['fs-e2e-tool', '--label', 'abgelehnt'] };
  const denyCall = execRw({ ...deniedArgs, wait_seconds: 30 });
  const c5 = (await commandRequest('--label abgelehnt'))?.id;
  reply = (await approval('POST', `/r/${c5}/deny`, { json: {} })).json;
  const deniedExec = await denyCall;
  const deniedAgain = await execRw({ ...deniedArgs, request_id: c5, wait_seconds: 0 });
  record(
    'Ablehnen auf der Befehlsseite: wartender Aufruf denied (isError), request_id danach weiter denied, nichts gemerkt',
    reply?.status === 'denied' && deniedExec.status === 'denied' && deniedExec.$isError && deniedAgain.status === 'denied' && (await remembered()).length === 1,
    `${outcome(reply)}, ${brief(deniedExec)}, ${brief(deniedAgain)}`,
  );

  // Expiry: an open command request lives a fixed 300 s (not shortened for tests); the grant a remembered command
  // needs does expire quickly.
  await broker.send({ op: 'lock' });
  await broker.send({ op: 'grant', entries: [E.bearerRw], seconds: 2 });
  const grantedAt2 = Date.now();
  const beforeExpiry = await execRw({ ...rememberArgs, wait_seconds: 0 });
  await sleep(Math.max(0, 2300 - (Date.now() - grantedAt2)));
  reply = await execRw({ ...rememberArgs, wait_seconds: 0 });
  record(
    'Gemerkter Befehl: läuft während einer kurzen Freigabe, nach deren Ablauf expired mit Hinweis',
    beforeExpiry.status === 'ok' && reply.status === 'expired' && typeof reply.hint === 'string',
    `${execBrief(beforeExpiry)}, ${brief(reply)}`,
  );
  console.log('SKIP  Ablauf einer offenen Befehlsanfrage (Lebensdauer fest 300 s; Ablauf über die Freigabe des gemerkten Befehls geprüft)');

  // finksafe-cli run as an agent with FINKSAFE_AGENT_KEY: unlocks the entry with the key, then runs.
  reply = await broker.send({ op: 'create_agent_key', name: 'E2E-Befehle', entries: [E.bearerRw] });
  execAgentKey = typeof reply?.key === 'string' ? reply.key : null;
  const execKeyId = reply?.key_id;
  const keyEnv = { FINKSAFE_AGENT_KEY: execAgentKey ?? '' };
  term = await cli(['run', '--entry', E.bearerRw, '--', ...rememberArgs.argv], '', keyEnv);
  record(
    'finksafe-cli run mit FINKSAFE_AGENT_KEY: Schlüssel gibt den Eintrag frei, gemerkter Befehl läuft ohne Rückfrage, Exit 0, Ausgabe ohne Token',
    term.code === 0 && sawSecret({ stdout: term.stdout }, S.bearerRw) && !`${term.stdout}${term.stderr}`.includes(S.bearerRw),
    cliBrief(term),
  );
  term = await cli(['run', '--entry', E.bearerRw, '--wait', '0', '--reason', 'CLI-Prüfung', '--', 'fs-e2e-tool', '--label', 'cli'], '', keyEnv);
  const c6 = term.stdout.trim().split('\n')[0];
  record(
    'finksafe-cli run, neuer Befehl: Exit 75, request_id auf stdout, Hinweis auf Bestätigung auf stderr',
    term.code === 75 && /^[A-Za-z0-9_-]{16,}$/.test(c6) && term.stderr.includes('Bestätigung'),
    cliBrief(term),
  );
  status = await broker.send({ op: 'command_approve', request: c6 });
  term = await cli(['run', '--request', c6, '--wait', '0'], '', keyEnv);
  record(
    'finksafe-cli run --request nach command_approve: läuft, Exit 0, Kind sah das Token',
    status?.ok === true && term.code === 0 && sawSecret({ stdout: term.stdout }, S.bearerRw) && toolOut({ stdout: term.stdout }).label === 'cli',
    cliBrief(term),
  );
  term = await cli(['commands', E.bearerRw]);
  record(
    'finksafe-cli commands <eintrag>: gemerkter Befehl mit id, Befehlszeile und Läufen, ohne Passwort',
    term.code === 0 && term.stdout.includes(fingerprint ?? '–') && term.stdout.includes('fs-e2e-tool --label gemerkt') && /4× benutzt/.test(term.stdout),
    cliBrief(term),
  );

  // command_forget: the next run asks again.
  const forgetUnknown = await broker.send({ op: 'command_forget', entry: E.bearerRw, command: 'f'.repeat(64) });
  status = await broker.send({ op: 'command_forget', entry: E.bearerRw, command: fingerprint });
  reply = await execRw({ ...rememberArgs, wait_seconds: 0 });
  record(
    'command_forget: unbekannter Befehl → unknown_command; gemerkter Befehl entfernt, nächster Lauf trotz Freigabe wieder approval_required',
    forgetUnknown?.error === 'unknown_command' &&
      status?.ok === true &&
      (entryStatus(status, 'bearerRw')?.commands ?? []).length === 0 &&
      reply.status === 'approval_required',
    `${outcome(forgetUnknown)}, ${outcome(status)}, ${brief(reply)}`,
  );
  status = await broker.send({ op: 'deny_request', id: reply.request_id });
  await broker.send({ op: 'revoke_agent_key', id: execKeyId });
  await broker.send({ op: 'lock' });
  record('Befehlsprüfung beendet: keine offenen Anfragen', status?.ok === true && status.pending_requests?.length === 0, outcome(status));
  await sleep(500); // command pushes to the iPhone are sent in the background; the APNs checks below count from here

  // Push token changes; a token Apple reports gone is dropped.
  const iphoneToken2 = crypto.randomBytes(32).toString('hex');
  api = await phoneCall(iphone, 'update_token', { apns_token: iphoneToken2, apns_environment: 'production' });
  iphoneEntry = await deviceStatus(iphone.id);
  record('update_token: ok, Status zeigt Push an, production', api.json?.status === 'ok' && iphoneEntry?.push === true && iphoneEntry.environment === 'production', `${apiBrief(api)}, ${JSON.stringify(iphoneEntry ?? null)}`);
  apnsCount = (await apnsPushes()).length;
  reply = await broker.send({ op: 'remote_test_push' });
  const testPushes = (await apnsPushes(apnsCount + 1)).slice(apnsCount);
  record(
    'remote_test_push: Testnachricht per APNs an das neue Token (ntfy aus), ohne Kategorie',
    reply?.ok === true &&
      reply.push === 'sent' &&
      testPushes.length === 1 &&
      testPushes[0].token === iphoneToken2 &&
      testPushes[0].status === 200 &&
      testPushes[0].jwt?.valid === true &&
      canonical(testPushes[0].body) === canonical({ aps: { alert: { title: 'Finksafe: Testnachricht', body: 'Push-Nachrichten kommen an.' }, sound: 'default' } }),
    `${outcome(reply)}, ${testPushes.length} Push`,
  );
  apns.markGone(iphoneToken2);
  reply = await broker.send({ op: 'remote_test_push' });
  iphoneEntry = await deviceStatus(iphone.id);
  record(
    'Token bei Apple abgemeldet (410 Unregistered): remote_test_push → push_failed mit Grund, danach Push aus',
    reply?.ok === false && reply.error === 'push_failed' && /410/.test(reply.detail ?? '') && iphoneEntry?.push === false,
    `${outcome(reply)}, push ${iphoneEntry?.push}`,
  );
  apnsCount = (await apnsPushes()).length;
  reply = await access({ entries: [E.directus], minutes: 5, wait_seconds: 0 });
  await sleep(500);
  record('Ohne Push-Token: request_access pending, kein APNs-Push', reply.status === 'pending' && (await apnsPushes()).length === apnsCount, brief(reply));
  await broker.send({ op: 'deny_request', id: reply.request_id });
  api = await phoneCall(iphone, 'update_token', { apns_token: iphoneToken, apns_environment: 'sandbox' });
  iphoneEntry = await deviceStatus(iphone.id);
  record('update_token mit neuem Token: Push wieder an, sandbox', api.json?.status === 'ok' && iphoneEntry?.push === true && iphoneEntry.environment === 'sandbox', apiBrief(api));

  // Device management in the app.
  status = await broker.send({ op: 'remote_device_rename', id: iphone.id, name: 'Mein iPhone' });
  api = await phoneCall(iphone, 'status');
  const renameErrors = [
    await broker.send({ op: 'remote_device_rename', id: 'AAAAAAAAAAAAAAAA', name: 'Fremd' }),
    await broker.send({ op: 'remote_device_rename', id: iphone.id, name: '   ' }),
  ];
  record(
    'remote_device_rename: neuer Name in Status und beim iPhone; unbekannte id → unknown_device, leerer Name → invalid_name',
    status?.remote?.devices?.find((device) => device.id === iphone.id)?.name === 'Mein iPhone' &&
      api.json?.device?.name === 'Mein iPhone' &&
      renameErrors[0]?.error === 'unknown_device' &&
      renameErrors[1]?.error === 'invalid_name',
    `${outcome(status)}, ${renameErrors.map(outcome).join(', ')}`,
  );
  status = await broker.send({ op: 'remote_device_delete', id: ipad.id });
  const ipadGone = [await approval('POST', '/api/challenge', { json: { device: ipad.id } }), await phoneCall(ipad, 'status', {}, { challenge: 'AAAA' })];
  record(
    'remote_device_delete: iPad entfernt, seine Challenge und Aufrufe → unknown_device',
    status?.remote?.devices?.length === 1 && ipadGone.every((response) => response.status === 404 && response.json?.error === 'unknown_device'),
    `${outcome(status)}, ${ipadGone.map(apiBrief).join(', ')}`,
  );
  api = await phoneCall(iphone, 'unpair');
  status = await broker.send({ op: 'status' });
  reply = await access({ entries: [E.directus], minutes: 5, wait_seconds: 0 });
  const afterUnpair = await phoneCall(iphone, 'status', {}, { challenge: 'AAAA' });
  record(
    'unpair vom iPhone (Gerätschlüssel): unpaired, keine Geräte mehr, request_access not_configured, Aufrufe → unknown_device',
    api.json?.status === 'unpaired' && status?.remote?.devices?.length === 0 && reply.status === 'not_configured' && afterUnpair.json?.error === 'unknown_device',
    `${apiBrief(api)}, ${brief(reply)}, ${apiBrief(afterUnpair)}`,
  );
  await broker.send({ op: 'lock' });

  // Terminal: APNs key from the .p8 file, pairing from the QR code in the terminal, unpairing by id.
  const p8File = path.join(work, `AuthKey_${APNS_CLI_KEY}.p8`);
  fs.writeFileSync(p8File, apnsP8, { mode: 0o600 });
  const brokenP8 = path.join(work, 'AuthKey_KAPUTT.p8');
  fs.writeFileSync(brokenP8, 'kein Schlüssel\n', { mode: 0o600 });
  term = await cli(['--password-stdin', 'remote', 'apns', '--team-id', APNS_TEAM, '--key-id', APNS_CLI_KEY, '--key-file', brokenP8], password);
  record('finksafe-cli remote apns mit ungültiger .p8: Exit 1, „kein gültiger APNs-Schlüssel“', term.code === 1 && term.stderr.includes('kein gültiger APNs-Schlüssel'), cliBrief(term));
  term = await cli(['--password-stdin', 'remote', 'apns', '--team-id', APNS_TEAM, '--key-id', APNS_CLI_KEY, '--key-file', p8File], password);
  status = await broker.send({ op: 'status' });
  record(
    'finksafe-cli remote apns --key-file: Exit 0, Schlüssel mit neuer Key-ID gesetzt, Schlüssel nie ausgegeben',
    term.code === 0 &&
      term.stdout.includes('Apple-Push eingerichtet') &&
      status?.remote?.apns?.key_id === APNS_CLI_KEY &&
      status.remote.apns.key_set === true &&
      !apnsKeyParts.some((part) => `${term.stdout}${term.stderr}`.includes(part)),
    cliBrief(term),
  );
  term = await cli(['--password-stdin', 'remote', 'pair'], password);
  const cliPairUrl = decodeTerminalQR(term.stdout);
  let cliPair = null;
  try {
    cliPair = new URL(cliPairUrl);
  } catch {}
  const cliPairToken = cliPair?.protocol === 'finksafe:' && cliPair.host === 'pair' && cliPair.searchParams.get('o') === APPROVAL_ORIGIN ? cliPair.searchParams.get('t') : null;
  if (cliPairToken) remoteSecrets.push(['Kopplungs-Token (finksafe-cli)', cliPairToken]);
  record(
    'finksafe-cli remote pair: QR-Code im Terminal enthält finksafe://pair mit Freigabe-Origin und Token',
    term.code === 0 && /^[A-Za-z0-9_-]{16,}$/.test(cliPairToken ?? ''),
    `${cliBrief(term)}, QR ${cliPairUrl === null ? 'nicht lesbar' : cliPairToken ? 'ok' : 'ohne Kopplungsadresse'}`,
  );
  const termPhone = softPhone();
  const termToken = crypto.randomBytes(32).toString('hex');
  api = cliPairToken ? await pairPhone(termPhone, cliPairToken, { name: 'Terminal-iPhone', apnsToken: termToken }) : { status: 0, json: null };
  term = await cli(['remote', 'status']);
  record(
    'Kopplung mit dem Token aus dem QR-Code; finksafe-cli remote status listet das iPhone mit Push an und id',
    api.json?.status === 'paired' &&
      term.code === 0 &&
      term.stdout.includes('Terminal-iPhone') &&
      term.stdout.includes('Push an') &&
      term.stdout.includes(`id ${termPhone.id}`) &&
      !term.stdout.includes('Apple-Push nicht eingerichtet'),
    `${apiBrief(api)}, ${cliBrief(term)}`,
  );
  apnsCount = (await apnsPushes()).length;
  reply = await access({ entries: [E.form], minutes: 5, wait_seconds: 0 });
  const termPush = (await apnsPushes(apnsCount + 1))[apnsCount];
  record(
    'Push nach Einrichtung per Terminal: an das Terminal-iPhone, JWT mit der neuen Key-ID verifiziert',
    reply.status === 'pending' && termPush?.token === termToken && termPush.status === 200 && termPush.jwt?.valid === true && termPush.jwt.kid === APNS_CLI_KEY && termPush.body?.request_id === reply.request_id,
    `${brief(reply)}, ${JSON.stringify(termPush?.jwt ?? null)}`,
  );
  api = await phoneCall(termPhone, 'deny', { request: reply.request_id });
  record('deny vom Terminal-iPhone: denied', api.json?.status === 'denied', apiBrief(api));
  term = await cli(['--password-stdin', 'remote', 'delete-device', termPhone.id], password);
  status = await broker.send({ op: 'status' });
  const deletedAgain = await cli(['--password-stdin', 'remote', 'delete-device', termPhone.id], password);
  record(
    'finksafe-cli remote delete-device <id>: entkoppelt; dieselbe id nochmal → Exit 1 „Unbekanntes Gerät“',
    term.code === 0 && term.stdout.includes('entkoppelt') && status?.remote?.devices?.length === 0 && deletedAgain.code === 1 && deletedAgain.stderr.includes('Unbekanntes Gerät'),
    `${cliBrief(term)}; ${cliBrief(deletedAgain)}`,
  );
  status = await broker.send({ op: 'remote_apns_clear' });
  record('remote_apns_clear: APNs-Einstellungen gelöscht', status?.ok === true && status.remote?.apns === null, outcome(status));
  record(
    'Kein APNs-Schlüssel in einer Steuerantwort (auch nicht in denen nur für die App)',
    broker.control.length > 0 && broker.control.every((entry) => !apnsKeyParts.some((part) => entry.line.includes(part))),
  );
  status = await broker.send({ op: 'remote_disable' });
  await broker.send({ op: 'lock' });
  record('iPhone-App-Prüfung beendet: Fernfreigabe wieder aus', status?.ok === true && status.remote === null, outcome(status));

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
    // Fernfreigabe is switched off at this point (remote_disable above): request_access through the gateway → not_configured.
    const run = await compose(['run', '--rm', '-T', '-e', `FINKSAFE_PROBE_HOST_IP=${hostIp}`, '-e', `FINKSAFE_CHECK_ACCESS=${E.form}`, ...checkEnv, '--entrypoint', 'node', 'agent', '/opt/finksafe/agent-check.mjs']);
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
    record('Container: request_access über Gateway ohne Fernfreigabe → not_configured', report.mcp?.access?.status === 'not_configured', brief(report.mcp?.access));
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
    const relayAdmin = await compose([
      'exec', '-T', 'gateway', 'node', '-e',
      `const s = require('net').connect(47123, '127.0.0.1', () => s.write(JSON.stringify({ op: 'remote_admin', action: 'status', agent: { client: 'finksafe-e2e-gateway' } }) + '\\n')); let d = ''; s.on('data', (c) => (d += c)); s.on('error', () => {}); s.on('close', () => console.log(JSON.stringify(d)));`,
    ]);
    let relayed = null;
    try {
      relayed = JSON.parse(relayAdmin.stdout.trim());
    } catch {}
    record('Gateway leitet remote_admin nicht weiter (verworfen)', relayed === '', relayAdmin.stdout.trim().slice(0, 120) || relayAdmin.stderr.slice(-200));
    // Befehle through the gateway: finksafe_toolbox and finksafe_exec are relayed; the human confirms once.
    const containerExecCall = compose([
      'run', '--rm', '-T', '-w', '/opt/finksafe', '-e', `FINKSAFE_EXEC_ENTRY=${E.bearerRo}`, '-e', 'FINKSAFE_AGENT_NAME=E2E-Container',
      '--entrypoint', 'node', 'agent', '--input-type=module', '-e', fs.readFileSync(path.join(ROOT, 'Tests/e2e/container-exec.mjs'), 'utf8'),
    ]);
    const containerCommand = await commandRequest('--label container', 120000);
    status = containerCommand ? await broker.send({ op: 'command_approve', request: containerCommand.id }) : null;
    const execRun = await containerExecCall;
    agentVisible.push(execRun.stdout, execRun.stderr);
    let execReport = {};
    try {
      execReport = JSON.parse(execRun.stdout.trim().split('\n').at(-1));
    } catch {}
    const containerTool = execReport.toolbox?.tools?.find((item) => item.id === 'fs-e2e-tool');
    record(
      'Container: finksafe_toolbox über Gateway – fs-e2e-tool installiert (auf dem Mac), passt zu Bearer RO',
      execReport.toolbox?.status === 'ok' && containerTool?.installed === true && containerTool.entries?.includes(E.bearerRo) === true,
      execRun.status === 0 ? brief(execReport.toolbox) : execRun.stderr.slice(-300),
    );
    record(
      'Container: finksafe_exec über Gateway – Anfrage vom Agenten E2E-Container, nach command_approve ausgeführt, Kind sah das Token, Ausgabe ohne Token',
      containerCommand?.agent?.name === 'E2E-Container' &&
        status?.ok === true &&
        execReport.exec?.status === 'ok' &&
        execReport.exec.exit_code === 0 &&
        sawSecret(execReport.exec, S.bearerRo) &&
        !execRun.stdout.includes(S.bearerRo),
      `${containerCommand ? 'Anfrage da' : 'keine Anfrage'}, ${execBrief(execReport.exec)}`,
    );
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
    // Fernfreigabe on again with a passkey: request_access from the container opens a pending request.
    status = await broker.send({ op: 'remote_save', ...remote, ntfy_token: S.ntfyToken });
    reply = await enrollDevice(softAuthenticator('localhost'), 'iPhone');
    record('Fernfreigabe für die Container-Prüfung eingerichtet', status?.ok === true && reply?.status === 'enrolled', `${outcome(status)}, ${outcome(reply)}`);
    pushCount = (await ntfyPushes()).length;
    const locked = await compose(['run', '--rm', '-T', '-e', `FINKSAFE_CHECK_ACCESS=${E.form}`, ...checkEnv, '--entrypoint', 'node', 'agent', '/opt/finksafe/agent-check.mjs', '--mcp-only']);
    agentVisible.push(locked.stdout, locked.stderr);
    let lockedReport = {};
    try {
      lockedReport = JSON.parse(locked.stdout.trim().split('\n').at(-1));
    } catch {}
    record('Container: nach Sperre locked', lockedReport.mcp?.request?.status === 'locked', brief(lockedReport.mcp?.request));
    const containerAccess = lockedReport.mcp?.access;
    status = await broker.send({ op: 'status' });
    const containerPending = status?.pending_requests?.find((pending) => pending.id === containerAccess?.request_id);
    pushes = await ntfyPushes(pushCount + 1);
    record(
      'Container: request_access über Gateway → pending; offene Anfrage vom Agenten E2E-Container, Push gesendet',
      containerAccess?.status === 'pending' &&
        containerAccess.entries?.join() === 'Formular E2E' &&
        containerAccess.minutes === 5 &&
        containerPending?.agent?.name === 'E2E-Container' &&
        containerPending.entries?.join() === E.form &&
        pushes.length === pushCount + 1 &&
        pushes.at(-1).body?.click === `${APPROVAL_ORIGIN}/r/${containerAccess.request_id}`,
      `${brief(containerAccess)}, ${pushes.length - pushCount} Push`,
    );
    status = await broker.send({ op: 'deny_request', id: containerAccess?.request_id });
    reply = await broker.send({ op: 'remote_disable' });
    record('Container-Anfrage abgelehnt, Fernfreigabe wieder aus', status?.ok === true && status.pending_requests?.length === 0 && reply?.remote === null, `${outcome(status)}, ${outcome(reply)}`);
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
  const AGENT_ACTIONS = new Set(['list_entries', 'check_login', 'request', 'unlock', 'lock', 'request_access', 'remote_admin', 'exec', 'toolbox']);
  const APP_ACTIONS = new Set([
    'grant', 'lock', 'save_entry', 'delete_entry', 'check_entry', 'totp_code', 'copy_secret', 'passkey_create', 'passkey_delete', 'create_agent_key', 'revoke_agent_key', 'reload_vault',
    'approve_request', 'deny_request', 'request_expired',
    'remote_save', 'remote_disable', 'remote_enroll', 'remote_credential_delete', 'remote_credential_rename', 'remote_test_push',
    'remote_pair', 'remote_apns_save', 'remote_apns_clear', 'remote_device_delete', 'remote_device_rename', 'command_remember', 'command_forget',
  ]);
  // Decisions and enrollment on the approval page: actor app, name "Fernfreigabe …" (passkey, page, setup).
  const PAGE_ACTIONS = new Set(['approve_request', 'deny_request', 'remote_enroll']);
  // A paired iPhone: actor app, name "iPhone „<name>“"; the pairing itself as "iPhone-Kopplung".
  const DEVICE_ACTIONS = new Set(['approve_request', 'deny_request', 'lock', 'grant', 'remote_device_delete', 'command_remember', 'notaus', 'notaus_lift']);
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
      (r.actor?.kind === 'app' && r.actor.name === 'Finksafe-App' && APP_ACTIONS.has(r.action)) ||
      (r.actor?.kind === 'app' && /^Fernfreigabe/.test(r.actor.name ?? '') && PAGE_ACTIONS.has(r.action)) ||
      (r.actor?.kind === 'app' && r.actor.name === 'iPhone-Kopplung' && r.action === 'remote_pair') ||
      (r.actor?.kind === 'app' && r.actor.name === 'Not-Aus' && ['deny_request', 'notaus', 'notaus_lift'].includes(r.action)) ||
      (r.actor?.kind === 'app' && /^iPhone „.+“$/.test(r.actor.name ?? '') && DEVICE_ACTIONS.has(r.action)));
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
    (r) => !/^(GET|POST|PUT|PATCH|DELETE) \/[^\s?#]*( · (\d+ geschwärzt|Binärdaten zurückgehalten))*$/.test(r.detail ?? '') || typeof r.duration_ms !== 'number' || r.duration_ms < 0,
  );
  record(
    'Audit: Anfragen nur als Methode und Pfad (ohne Query, ohne Body), mit Dauer; Query-Aufruf als GET /api/pages',
    httpRequests.length >= 20 && !badDetail && mainRecords.filter((r) => isRequest(r, 'payload', 'GET /api/pages', 'HTTP 200')).length >= 4,
    badDetail ? `seq ${badDetail.seq}: ${badDetail.detail}` : `${httpRequests.length} Anfragen`,
  );
  record(
    'Audit: Schwärzung und zurückgehaltene Binärdaten stehen im Datensatz',
    records.some((r) => r.action === 'request' && r.detail === 'GET /v1/databases/prod · 5 geschwärzt') &&
      records.some((r) => r.action === 'request' && r.detail === 'GET /v1/backup · Binärdaten zurückgehalten'),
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
    ['copy_secret mit Feld, abgelehnte als Fehler', appDid('copy_secret', (r) => r.entry?.id === E.payload && r.detail === 'password' && r.result === 'ok') && appDid('copy_secret', (r) => r.result === 'unknown_entry')],
    ['passkey_create', appDid('passkey_create', (r) => r.entry?.id === E.passkey)],
    ['create_agent_key mit Schlüsselname', appDid('create_agent_key', (r) => (r.detail ?? '').includes('E2E-Agent'))],
    ['revoke_agent_key', appDid('revoke_agent_key')],
    ['lock', appDid('lock')],
  ].filter(([, ok]) => !ok);
  record(
    'Audit: App-Aktionen grant, save_entry, check_entry, totp_code, copy_secret, passkey_create, create/revoke_agent_key, lock als Finksafe-App',
    missingApp.length === 0,
    missingApp.map(([label]) => `fehlt: ${label}`).join('; '),
  );
  const expectedAgents = ['E2E-Hauptagent', 'E2E-Agent', ...(withContainer ? ['E2E-Container'] : [])];
  record('Audit: agents nennt alle Agenten', Array.isArray(audit?.agents) && expectedAgents.every((name) => audit.agents.includes(name)), audit?.agents?.join(','));

  const accessRecords = mainRecords.filter((r) => r.action === 'request_access');
  const missingAccess = [
    ['pending mit Einträgen und Dauer', accessRecords.some((r) => r.result === 'pending' && r.detail === 'Bearer E2E RW, Payload E2E · 5 min')],
    ...['approved', 'not_configured', 'too_many_requests', 'invalid_request'].map((result) => [result, accessRecords.some((r) => r.result === result)]),
  ].filter(([, ok]) => !ok);
  record(
    'Audit: request_access des Agenten mit Einträgen und Dauer; Ergebnisse pending, approved, not_configured, too_many_requests, invalid_request',
    missingAccess.length === 0,
    missingAccess.map(([label]) => `fehlt: ${label}`).join('; '),
  );
  const decisions = records.filter((r) => r.action === 'approve_request' || r.action === 'deny_request');
  const missingDecisions = [
    [
      'Passkey-Freigabe als „Fernfreigabe (Passkey „iPhone“)“',
      decisions.some(
        (r) =>
          r.actor?.kind === 'app' &&
          r.actor.name === 'Fernfreigabe (Passkey „iPhone“)' &&
          r.action === 'approve_request' &&
          r.result === 'approved' &&
          r.detail === 'E2E-Hauptagent: Bearer E2E RW, Payload E2E · 5 min',
      ),
    ],
    ...['wrong_origin', 'wrong_challenge', 'bad_signature', 'user_not_verified', 'replayed_counter'].map((code) => [
      `Fehlversuch ${code}`,
      decisions.some((r) => r.action === 'approve_request' && r.result === code),
    ]),
    ['Ablehnung auf der Seite', decisions.some((r) => r.action === 'deny_request' && r.result === 'denied' && r.actor?.name === 'Fernfreigabe (Seite)' && r.detail === 'E2E-Hauptagent: Directus E2E · 10 min')],
    ['App: approve_request', decisions.some((r) => r.actor?.name === 'Finksafe-App' && r.action === 'approve_request' && r.result === 'approved' && r.detail === 'E2E-Hauptagent: Directus E2E · 10 min')],
    ['App: deny_request', decisions.some((r) => r.actor?.name === 'Finksafe-App' && r.action === 'deny_request' && r.result === 'denied' && r.detail === 'E2E-Hauptagent: Formular E2E · 10 min')],
  ].filter(([, ok]) => !ok);
  record(
    'Audit: approve_request/deny_request mit Agent, Einträgen, Dauer; Passkey, Seite, Fehlversuche mit Fehlercode, App als Finksafe-App',
    missingDecisions.length === 0,
    missingDecisions.map(([label]) => `fehlt: ${label}`).join('; ') || `${decisions.length} Entscheidungen`,
  );
  const byPhone = (r, name, action, result, detail) =>
    r.actor?.kind === 'app' && r.actor.name === `iPhone „${name}“` && r.action === action && r.result === result && (detail === undefined || r.detail === detail);
  const byApp = (r, action, result, detail) => r.actor?.name === 'Finksafe-App' && r.action === action && r.result === result && (detail === undefined || r.detail === detail);
  const phoneGrantDetail = `${[E.form, E.bearerRo].sort().map((id) => Object.values(definitions).find((definition) => definition.id === id)?.name).join(', ')} · 5 min`;
  const missingPhone = [
    ['Kopplung „E2E-iPhone“ als iPhone-Kopplung', (r) => r.actor?.kind === 'app' && r.actor.name === 'iPhone-Kopplung' && r.action === 'remote_pair' && r.detail === 'E2E-iPhone' && r.result === 'ok'],
    ['Kopplung „Terminal-iPhone“', (r) => r.actor?.name === 'iPhone-Kopplung' && r.action === 'remote_pair' && r.detail === 'Terminal-iPhone'],
    ['approve_request', (r) => byPhone(r, 'E2E-iPhone', 'approve_request', 'approved', 'E2E-Hauptagent: Bearer E2E RW, Payload E2E · 5 min')],
    ['deny_request', (r) => byPhone(r, 'E2E-iPhone', 'deny_request', 'denied', 'E2E-Hauptagent: Directus E2E · 10 min')],
    ['deny_request Terminal-iPhone', (r) => byPhone(r, 'Terminal-iPhone', 'deny_request', 'denied', 'E2E-Hauptagent: Formular E2E · 5 min')],
    ['lock', (r) => byPhone(r, 'E2E-iPhone', 'lock', 'locked')],
    ['grant mit Einträgen und Dauer', (r) => byPhone(r, 'E2E-iPhone', 'grant', 'ok', phoneGrantDetail)],
    ['notaus über iPhone', (r) => byPhone(r, 'E2E-iPhone', 'notaus', 'triggered') && /^ausgelöst laut .+ über iPhone$/.test(r.detail ?? '')],
    ['notaus_lift über iPhone', (r) => byPhone(r, 'E2E-iPhone', 'notaus_lift', 'lifted') && /^aufgehoben laut .+ über iPhone$/.test(r.detail ?? '')],
    ['grant im Not-Aus', (r) => byPhone(r, 'E2E-iPhone', 'grant', 'emergency_stop')],
    ['unpair als remote_device_delete', (r) => byPhone(r, 'Mein iPhone', 'remote_device_delete', 'ok', 'Mein iPhone')],
    ['App: remote_pair', (r) => byApp(r, 'remote_pair', 'ok', 'Kopplungslink erstellt')],
    ['App: remote_pair not_configured', (r) => byApp(r, 'remote_pair', 'not_configured')],
    ['App: remote_apns_save mit Key-ID und Team', (r) => byApp(r, 'remote_apns_save', 'ok', `Schlüssel ${APNS_KEY} (Team ${APNS_TEAM})`)],
    ['App: remote_apns_save invalid_apns_key', (r) => byApp(r, 'remote_apns_save', 'invalid_apns_key')],
    ['App: remote_device_rename', (r) => byApp(r, 'remote_device_rename', 'ok', 'E2E-iPhone')],
    ['App: remote_device_rename unknown_device', (r) => byApp(r, 'remote_device_rename', 'unknown_device')],
    ['App: remote_device_delete', (r) => byApp(r, 'remote_device_delete', 'ok', 'E2E-iPad')],
    ['App: remote_apns_clear', (r) => byApp(r, 'remote_apns_clear', 'ok')],
  ].filter(([, match]) => !records.some(match));
  record(
    'Audit: iPhone-App – Kopplung als iPhone-Kopplung; approve/deny/lock/grant/unpair als iPhone „…“ mit Agent, Einträgen, Dauer; App-Aktionen dazu',
    missingPhone.length === 0,
    missingPhone.map(([label]) => `fehlt: ${label}`).join('; '),
  );
  if (withContainer) {
    const sandbox = records.filter((r) => r.actor?.via === 'sandbox');
    record(
      'Audit: Anfragen über das Gateway (request, request_access not_configured und pending) mit via sandbox, ohne Prozess und PID',
      sandbox.some((r) => r.actor.name === 'E2E-Container' && clientOf(r) === 'finksafe-container-check' && isRequest(r, 'bearerRo', 'GET /v1/servers', 'HTTP 200')) &&
        sandbox.some((r) => r.actor.name === 'E2E-Container' && isRequest(r, 'bearerRo', 'GET /v1/servers', 'locked')) &&
        sandbox.every((r) => r.actor.pid === null && r.actor.process === null) &&
        sandbox.some((r) => r.actor.name === 'E2E-Container' && r.action === 'request_access' && r.result === 'not_configured') &&
        sandbox.some((r) => r.actor.name === 'E2E-Container' && r.action === 'request_access' && r.result === 'pending' && r.detail === 'Formular E2E · 5 min'),
      actorSample(sandbox),
    );
    record(
      'Audit: exec über das Gateway mit via sandbox, Agent E2E-Container, Ergebnis exit 0',
      sandbox.some((r) => r.actor.name === 'E2E-Container' && r.action === 'exec' && r.result === 'exit 0' && r.detail?.startsWith('fs-e2e-tool --label container')),
    );
  }
  // Befehle: every agent call, the decisions and remembered/forgotten commands; argv for humans, never a secret.
  const execRecords = records.filter((r) => r.action === 'exec');
  const missingExec = [
    ['toolbox', records.some((r) => r.action === 'toolbox' && r.actor?.name === 'E2E-Hauptagent' && r.result === 'ok')],
    ['secret_in_arguments', execRecords.some((r) => r.entry?.id === E.bearerRw && r.result === 'secret_in_arguments')],
    ['pending mit argv', execRecords.some((r) => r.result === 'pending' && r.detail === onceDisplay)],
    ['einmal: exit 0', execRecords.some((r) => r.result === 'exit 0' && r.entry?.id === E.bearerRw && r.detail === `${onceDisplay} · einmalig bestätigt`)],
    ['gemerkt: exit 0', execRecords.some((r) => r.result === 'exit 0' && r.detail === 'fs-e2e-tool --label gemerkt · gemerkt')],
    ['geschwärzt, exit 3', execRecords.some((r) => r.result === 'exit 3' && /^fs-e2e-tool --leak --exit 3 · \d+ geschwärzt · einmalig bestätigt$/.test(r.detail ?? ''))],
    ['timeout', execRecords.some((r) => r.result === 'timeout' && r.detail?.startsWith('fs-e2e-tool --sleep 37'))],
    ['locked und expired', execRecords.some((r) => r.result === 'locked') && execRecords.some((r) => r.result === 'expired')],
    ['finksafe-cli mit Schlüssel', execRecords.some((r) => r.actor?.name === 'E2E-Befehle' && r.actor.verified === true && clientOf(r) === 'finksafe-cli' && r.result === 'exit 0')],
    ['App: command_approve als approve_request', records.some((r) => r.actor?.name === 'Finksafe-App' && r.action === 'approve_request' && r.result === 'approved' && r.detail?.includes('Befehl „fs-e2e-tool --stdin'))],
    ['iPhone: command_remember', records.some((r) => r.actor?.name === 'iPhone „E2E-iPhone“' && r.action === 'command_remember' && r.entry?.id === E.bearerRw)],
    ['Seite: deny_request', records.some((r) => r.action === 'deny_request' && /^Fernfreigabe/.test(r.actor?.name ?? '') && r.detail?.includes('fs-e2e-tool --label abgelehnt'))],
    ['App: command_forget', records.some((r) => r.actor?.name === 'Finksafe-App' && r.action === 'command_forget' && r.detail === 'fs-e2e-tool --label gemerkt' && r.result === 'ok')],
  ].filter(([, ok]) => !ok);
  record(
    'Audit: Befehle – toolbox, exec mit argv für Menschen und Ergebnis (pending, exit N, timeout, locked, expired, secret_in_arguments), Entscheidungen, command_remember/forget',
    missingExec.length === 0 && !JSON.stringify(execRecords).includes(S.bearerRw),
    missingExec.map(([label]) => `fehlt: ${label}`).join('; '),
  );
  const adminRecords = records.filter((r) => r.action === 'remote_admin');
  const byCli = (r) =>
    r.actor?.kind === 'agent' &&
    r.actor.name === 'finksafe-cli (Terminal)' &&
    clientOf(r) === 'finksafe-cli' &&
    r.actor.verified === false &&
    r.actor.process === 'finksafe-cli' &&
    r.actor.via === 'local' &&
    (r.entry === null || (r.detail === 'command_list' && r.entry?.id === E.bearerRw));
  const missingAdmin = [
    ['status', 'ok'], ['setup', 'ok'], ['enroll', 'ok'], ['test_push', 'ok'], ['delete_passkey', 'ok'], ['test_push', 'denied'], ['disable', 'blocked'], ['disable', 'ok'],
    ['apns', 'invalid_apns_key'], ['apns', 'ok'], ['pair', 'ok'], ['delete_device', 'ok'], ['delete_device', 'unknown_device'], ['command_list', 'ok'],
  ].filter(([detail, result]) => !adminRecords.some((r) => r.detail === detail && r.result === result));
  const auditRaw = fs.existsSync(auditFile) ? fs.readFileSync(auditFile, 'utf8') : '';
  record(
    'Audit: remote_admin von finksafe-cli (Terminal), lokal, mit Aktion; ok, 3× denied, blocked; nie das Passwort, nichts über das Gateway',
    adminRecords.length > 0 &&
      adminRecords.every(byCli) &&
      missingAdmin.length === 0 &&
      adminRecords.filter((r) => r.result === 'denied').length === 3 &&
      !auditRaw.includes(S.adminPassword) &&
      !auditRaw.includes(S.adminWrong),
    missingAdmin.map(([detail, result]) => `fehlt: ${detail} → ${result}`).join('; ') || actorSample(adminRecords.filter((r) => !byCli(r))),
  );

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
    ...remoteSecrets.map(([label, value], index) => [`${label} ${index + 1}`, value]),
    ...apnsKeyParts.map((value, index) => [`APNs-Schlüssel (.p8) Teil ${index + 1}`, value]),
    ...phonePrivateKeys.map((value, index) => [`iPhone-Schlüssel (privat) ${index + 1}`, value]),
    ...mocks.issuedSecrets().map((value, index) => [`Sitzungswert ${index + 1}`, value]),
  ];
  const withKey = [...named, ...(agentKey ? [['Agentenschlüssel', agentKey]] : []), ...(execAgentKey ? [['Agentenschlüssel (Befehle)', execAgentKey]] : [])];
  // Agent keys live in the MCP servers' environment on purpose, and the e2e admin password on the broker's command
  // line, so ps -E is scanned without them.
  const keyless = named.filter(([label]) => label !== 'falscher Agentenschlüssel' && label !== 'adminPassword');
  const minutes = Math.ceil((Date.now() - startedAt) / 60000) + 1;
  const leaks = [
    ['MCP-Antworten', agentVisible.join('\n'), withKey, true],
    ['MCP-Server stderr', fs.existsSync(logs.mcp) ? fs.readFileSync(logs.mcp, 'utf8') : '', withKey, false],
    ['Broker-Log', fs.existsSync(logs.broker) ? fs.readFileSync(logs.broker, 'utf8') : '', withKey, false],
    ['Broker-Steuerantworten (ohne create_agent_key/totp_code/copy_secret/remote_enroll/remote_pair)', broker.control.filter((entry) => !APP_ONLY_OPS.has(entry.op)).map((entry) => entry.line).join('\n'), withKey, true],
    [
      'Mock-Logs',
      `${fs.readFileSync(logs.mocks, 'utf8')}\n${JSON.stringify(Object.fromEntries(['payload', 'directus', 'form', 'passkey', 'bearer'].map((key) => [key, mocks[key].requests])))}\n${JSON.stringify(apns.pushes)}`,
      withKey,
      true,
    ],
    ['Audit-Protokoll', fs.existsSync(auditFile) ? fs.readFileSync(auditFile, 'utf8') : '', withKey, true],
    ['Prozessargumente und Umgebung (ps -E, ohne Agentenschlüssel)', spawnSync('ps', ['-axwwE', '-o', 'command='], { encoding: 'utf8', maxBuffer: 64 << 20 }).stdout, keyless, true],
    ['Zwischenablage', spawnSync('pbpaste', { encoding: 'utf8' }).stdout ?? '', withKey, false],
    [
      'finksafe-cli-Ausgaben',
      cliOutput.join('\n'),
      [
        ['adminPassword', S.adminPassword],
        ['adminWrong', S.adminWrong],
        ['cliNtfyToken', S.cliNtfyToken],
        ['bearerRw (finksafe-cli run)', S.bearerRw],
        ...(execAgentKey ? [['Agentenschlüssel (Befehle)', execAgentKey]] : []),
        ...apnsKeyParts.map((value, index) => [`APNs-Schlüssel (.p8) Teil ${index + 1}`, value]),
      ],
      true,
    ],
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
  await ntfy?.close();
  await apns?.close();
}

const failed = results.filter((result) => !result.ok);
console.log(`\n${results.length - failed.length}/${results.length} bestanden${failed.length ? `; Logs: ${work}` : ''}`);
if (!failed.length) fs.rmSync(work, { recursive: true, force: true });
process.exit(failed.length ? 1 : 0);
