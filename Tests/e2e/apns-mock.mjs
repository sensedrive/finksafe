// Stand-in for Apple's push service (api.push.apple.com) during the e2e run, over plain HTTP/1.1. Verifies the
// provider token (ES256 JWT) against the public key of the test .p8 and keeps every push in memory for assertions.
// Payloads, tokens and header values never reach the log file.
//   POST /3/device/:token   push; 200 like APNs, 403 InvalidProviderToken, 400 MissingTopic/BadPayload,
//                           410 Unregistered for tokens starting with "gone" or marked with markGone(token)
//   GET  /_e2e/pushes       inspection: [{token, authorization, topic, push_type, priority, expiration, content_type,
//                           body, jwt: {valid, alg, kid, iss, iat, error}, status, reason}] oldest first
//   DELETE /_e2e/pushes     forget all recorded pushes
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';

/** Decodes and verifies an `authorization: bearer <jwt>` header; never throws. */
function checkJwt(authorization, publicKey) {
  const match = /^bearer ([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/i.exec(authorization ?? '');
  if (!match) return { valid: false, error: 'missing' };
  let header;
  let claims;
  try {
    header = JSON.parse(Buffer.from(match[1], 'base64url').toString('utf8'));
    claims = JSON.parse(Buffer.from(match[2], 'base64url').toString('utf8'));
  } catch {
    return { valid: false, error: 'malformed' };
  }
  const info = { alg: header?.alg ?? null, kid: header?.kid ?? null, iss: claims?.iss ?? null, iat: claims?.iat ?? null };
  const signature = Buffer.from(match[3], 'base64url');
  // JOSE ES256: raw r||s (64 bytes), not DER.
  const verified =
    signature.length === 64 &&
    crypto.verify('sha256', Buffer.from(`${match[1]}.${match[2]}`), { key: publicKey, dsaEncoding: 'ieee-p1363' }, signature);
  const now = Date.now() / 1000;
  const error = !verified
    ? 'signature'
    : info.alg !== 'ES256'
      ? 'alg'
      : typeof info.kid !== 'string' || typeof info.iss !== 'string'
        ? 'claims'
        : !Number.isInteger(info.iat) || Math.abs(now - info.iat) > 3600
          ? 'iat'
          : null;
  return { valid: error === null, ...info, error };
}

/** publicKey: KeyObject or PEM of the test .p8's public key. */
export async function startApnsMock({ port, logFile, publicKey }) {
  const pushes = [];
  const gone = new Set();
  let failStatus = 0;
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const url = new URL(req.url, `http://127.0.0.1:${port}`);
    const device = /^\/3\/device\/([^/]+)$/.exec(url.pathname)?.[1];
    const reply = (status, value) => {
      const shown = device ? `/3/device/${device.slice(0, 6)}…` : url.pathname;
      fs.appendFileSync(logFile, `${new Date().toISOString()} apns ${req.method} ${shown} -> ${status}\n`);
      const body = value === undefined ? '' : JSON.stringify(value);
      res.writeHead(status, { 'Content-Type': 'application/json', 'apns-id': crypto.randomUUID().toUpperCase() });
      res.end(body);
    };
    if (url.pathname === '/_e2e/pushes') {
      if (req.method === 'GET') return reply(200, pushes);
      if (req.method === 'DELETE') return (pushes.length = 0), reply(200, { cleared: true });
    }
    if (!device) return reply(404, { reason: 'BadPath' });
    if (req.method !== 'POST') return reply(405, { reason: 'MethodNotAllowed' });
    let body = null;
    try {
      body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    } catch {}
    const jwt = checkJwt(req.headers.authorization, publicKey);
    const topic = req.headers['apns-topic'] ?? null;
    const [status, reason] = !jwt.valid
      ? [403, 'InvalidProviderToken']
      : !topic
        ? [400, 'MissingTopic']
        : body === null || typeof body.aps !== 'object'
          ? [400, 'BadPayload']
          : device.startsWith('gone') || gone.has(device)
            ? [410, 'Unregistered']
            : failStatus
              ? [failStatus, 'InternalServerError']
              : [200, null];
    pushes.push({
      token: device,
      authorization: req.headers.authorization ?? null,
      topic,
      push_type: req.headers['apns-push-type'] ?? null,
      priority: req.headers['apns-priority'] ?? null,
      expiration: req.headers['apns-expiration'] ?? null,
      content_type: req.headers['content-type'] ?? null,
      body,
      jwt,
      status,
      reason,
    });
    if (status === 200) return reply(200);
    return reply(status, status === 410 ? { reason, timestamp: Date.now() } : { reason });
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', resolve);
  });
  return {
    port,
    pushes,
    /** Answers pushes to this device token with 410 Unregistered from now on. */
    markGone: (token) => gone.add(token),
    /** Answers every valid push with `status` (0 = normal operation). */
    failWith: (status) => {
      failStatus = status;
    },
    close: () =>
      new Promise((done) => {
        server.closeAllConnections();
        server.close(done);
      }),
  };
}

/** ES256 provider token as Apple expects it (header {alg, kid}, claims {iss, iat}, signature raw r||s). */
export function apnsJwt({ privateKey, keyId, teamId, issuedAt = Math.floor(Date.now() / 1000) }) {
  const part = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const input = `${part({ alg: 'ES256', kid: keyId })}.${part({ iss: teamId, iat: issuedAt })}`;
  const signature = crypto.sign('sha256', Buffer.from(input), { key: privateKey, dsaEncoding: 'ieee-p1363' });
  return `${input}.${signature.toString('base64url')}`;
}
