// Finksafe gateway: the only container with a route out of the agent network.
//  :47123  relays one broker request (list_entries, check_login, request, unlock, lock, request_access, exec,
//          toolbox), rebuilt from its known fields only, and returns exactly one JSON reply line.
//          Anything else is dropped; an exec request with out-of-range fields is answered invalid_request.
//  :3128   HTTPS CONNECT proxy, port 443 only, to hosts in FINKSAFE_EGRESS_ALLOW (exact match).
// The agent container never reaches the Mac (keychain, test service, loopback) directly.
import http from 'node:http';
import net from 'node:net';

const UPSTREAM_HOST = process.env.FINKSAFE_UPSTREAM_HOST || 'host.docker.internal';
const UPSTREAM_PORT = Number(process.env.FINKSAFE_UPSTREAM_PORT || 47123);
const ALLOW = (process.env.FINKSAFE_EGRESS_ALLOW ?? 'api.anthropic.com')
  .split(',')
  .map((host) => host.trim().toLowerCase())
  .filter(Boolean);
const MAX_REQUEST_BYTES = 8 * 1024 * 1024;
const MAX_REPLY_BYTES = 16 * 1024 * 1024;
const UNAVAILABLE = '{"status":"unavailable"}';
const TIMEOUT_MS = 90000;
const INVALID = Symbol('invalid');
const MAX_ARGV = 200;
const MAX_ENV = 50;
const MAX_FILES = 20;
const MAX_INPUT_BYTES = 1024 * 1024;
const MAX_ARGUMENT_BYTES = 8 * 1024;
const MAX_TEMPLATE_BYTES = 64 * 1024;

/** exec fields with the broker's types and bounds (UTF-8 bytes); INVALID if one does not fit. null counts as absent. */
function execRequest(request, agent) {
  const bytes = (value) => Buffer.byteLength(value, 'utf8');
  const absent = (value) => value === undefined || value === null;
  const string = (value, limit) => absent(value) || (typeof value === 'string' && bytes(value) <= limit);
  const integer = (value, min, max) => absent(value) || (Number.isInteger(value) && value >= min && value <= max);
  const map = (value, limit) =>
    absent(value) ||
    (typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length <= limit &&
      Object.entries(value).every(([key, item]) => bytes(key) >= 1 && bytes(key) <= 128 && typeof item === 'string' && bytes(item) <= MAX_TEMPLATE_BYTES));
  const { entry, tool, argv, env, stdin, files, cwd, input, timeout_seconds, reason, wait_seconds, request_id } = request;
  const valid =
    (typeof entry === 'string' ? entry.length > 0 && bytes(entry) <= 200 : absent(entry) && typeof request_id === 'string') &&
    (absent(argv) ? typeof request_id === 'string' : Array.isArray(argv) && argv.length > 0 && argv.length <= MAX_ARGV &&
      argv.every((item) => typeof item === 'string' && bytes(item) <= MAX_ARGUMENT_BYTES)) &&
    string(tool, 64) && map(env, MAX_ENV) && map(files, MAX_FILES) && string(stdin, MAX_TEMPLATE_BYTES) && string(cwd, 4096) &&
    string(input, MAX_INPUT_BYTES) && integer(timeout_seconds, 1, 600) && integer(wait_seconds, 0, 120) &&
    string(reason, 2000) && string(request_id, 200);
  if (!valid) return INVALID;
  return { op: 'exec', entry, tool, argv, env, stdin, files, cwd, input, timeout_seconds, reason, wait_seconds, request_id, agent };
}

/** Rebuilds a broker request from its known fields; null if it is not one. */
function normalize(line) {
  let request;
  try {
    request = JSON.parse(line);
  } catch {
    return null;
  }
  // Audit identity from inside the sandbox: strings only, marked as coming through the gateway; pid is meaningless here.
  const text = (value, limit) => (typeof value === 'string' && value ? value.slice(0, limit) : null);
  const agent = {
    client: text(request?.agent?.client, 100),
    name: text(request?.agent?.name, 60),
    key: text(request?.agent?.key, 200),
    via: 'sandbox',
  };
  switch (request?.op) {
    case 'list_entries':
    case 'lock':
    case 'toolbox':
      return { op: request.op, agent };
    case 'check_login':
      return { op: 'check_login', entry: request.entry, agent };
    case 'request': {
      const { entry, method, path, query, body, raw } = request;
      return { op: 'request', entry, method, path, query, body, raw, agent };
    }
    case 'unlock':
      return { op: 'unlock', agent_key: request.agent_key, agent };
    case 'request_access': {
      const { entries, minutes, reason, request_id, wait_seconds } = request;
      return { op: 'request_access', entries, minutes, reason, request_id, wait_seconds, agent };
    }
    case 'exec':
      return execRequest(request, agent);
    default:
      return null;
  }
}

/** request_access waits up to wait_seconds (≤ 120) for the human; exec also waits, then runs up to timeout_seconds
 *  (absent: the longest the broker may take); everything else answers quickly. */
function timeoutFor(request) {
  if (request.op === 'exec') {
    const wait = request.wait_seconds ?? 120;
    const run = request.timeout_seconds ?? 120;
    return Math.max(TIMEOUT_MS, (wait + run) * 1000 + 20000);
  }
  if (request.op !== 'request_access') return TIMEOUT_MS;
  const wait = Number.isFinite(request.wait_seconds) ? Math.min(Math.max(request.wait_seconds, 0), 120) : 60;
  return Math.max(TIMEOUT_MS, wait * 1000 + 20000);
}

function validReply(line) {
  try {
    const reply = JSON.parse(line);
    return typeof reply?.status === 'string';
  } catch {
    return false;
  }
}

const log = (message) => process.stderr.write(`${new Date().toISOString()} gateway: ${message}\n`);

net
  .createServer((client) => {
    const chunks = [];
    let size = 0;
    client.setTimeout(TIMEOUT_MS, () => client.destroy());
    client.on('error', () => {});
    client.on('data', function onRequest(chunk) {
      chunks.push(chunk);
      size += chunk.length;
      if (size > MAX_REQUEST_BYTES) return client.destroy();
      if (!chunk.includes(0x0a)) return;
      client.off('data', onRequest);
      const text = Buffer.concat(chunks).toString('utf8');
      const request = normalize(text.slice(0, text.indexOf('\n')));
      if (request === INVALID) {
        log('rejected exec request with out-of-range fields');
        return client.end('{"status":"invalid_request"}\n');
      }
      if (!request) {
        log('dropped malformed broker request');
        return client.destroy();
      }
      const timeout = timeoutFor(request);
      client.setTimeout(timeout);
      const replyChunks = [];
      let replySize = 0;
      const upstream = net.connect(UPSTREAM_PORT, UPSTREAM_HOST, () => upstream.write(JSON.stringify(request) + '\n'));
      upstream.setTimeout(timeout, () => upstream.destroy());
      const answer = (line) => {
        upstream.destroy();
        client.end(line + '\n');
      };
      upstream.on('data', (part) => {
        replyChunks.push(part);
        replySize += part.length;
        if (replySize > MAX_REPLY_BYTES) return answer(UNAVAILABLE);
        if (!part.includes(0x0a)) return;
        const reply = Buffer.concat(replyChunks).toString('utf8');
        const line = reply.slice(0, reply.indexOf('\n'));
        answer(validReply(line) ? line : UNAVAILABLE);
      });
      upstream.on('error', () => answer(UNAVAILABLE));
      upstream.on('close', () => {
        if (!client.writableEnded) answer(UNAVAILABLE);
      });
    });
  })
  .listen(47123, '0.0.0.0', () => log(`broker relay :47123 -> ${UPSTREAM_HOST}:${UPSTREAM_PORT}`));

const proxy = http.createServer((req, res) => {
  res.writeHead(403).end('only CONNECT to allowlisted hosts\n');
});
proxy.on('connect', (req, client, head) => {
  const match = /^([a-z0-9.-]+):(\d+)$/i.exec(req.url || '');
  const host = match?.[1].toLowerCase();
  if (!match || match[2] !== '443' || !ALLOW.includes(host)) {
    log(`egress denied: ${req.url}`);
    return client.end('HTTP/1.1 403 Forbidden\r\n\r\n');
  }
  const upstream = net.connect(443, host, () => {
    client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (head?.length) upstream.write(head);
    upstream.pipe(client);
    client.pipe(upstream);
  });
  upstream.on('error', () => client.end('HTTP/1.1 502 Bad Gateway\r\n\r\n'));
  client.on('error', () => upstream.destroy());
});
proxy.listen(3128, '0.0.0.0', () => log(`egress proxy :3128 allow=${ALLOW.join(',') || '(none)'}`));
