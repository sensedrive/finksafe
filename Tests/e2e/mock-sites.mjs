// Local stand-ins for the sites Finksafe logs in to during the e2e run. Each listens on its own
// port on 127.0.0.1 and records every request (method, path, query, auth verdict, status) for
// assertions. Request bodies are never recorded or logged; secrets live only in memory.
//   payload   Payload v3: JWT login, /api/** with "Authorization: JWT <token>", pages store
//   directus  Directus: /auth/login with TOTP, /items/** etc. with "Authorization: Bearer <token>"
//   form      HTML form login: pre-session cookie, CSRF hidden input, TOTP step, auth cookie
//   passkey   password or WebAuthn passkey login (@simplewebauthn/server), /api/** with Bearer token
//   bearer    static-token API (stands in for Hetzner/DigitalOcean): rw and read-only tokens
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(bytes) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = ((value << 8) | byte) & 0xffffff;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(text) {
  let bits = 0;
  let value = 0;
  const out = [];
  for (const char of text.toUpperCase().replace(/[=\s-]/g, '')) {
    const index = B32.indexOf(char);
    if (index < 0) throw new Error('invalid base32');
    value = ((value << 5) | index) & 0xffffff;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** RFC 6238 TOTP (SHA1, 30 s, 6 digits). */
export function totp(secretBase32, timeMs = Date.now(), offsetSteps = 0) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(timeMs / 30000) + offsetSteps));
  const hmac = crypto.createHmac('sha1', base32Decode(secretBase32)).update(counter).digest();
  const offset = hmac[19] & 15;
  return String((hmac.readUInt32BE(offset) & 0x7fffffff) % 1000000).padStart(6, '0');
}

/** Accepts the current code and one step either side, as real sites do. */
export function totpMatches(secretBase32, code, timeMs = Date.now()) {
  return typeof code === 'string' && [-1, 0, 1].some((step) => totp(secretBase32, timeMs, step) === code);
}

const randomToken = (bytes = 24) => crypto.randomBytes(bytes).toString('base64url');

function parseCookies(header = '') {
  const cookies = {};
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index > 0) cookies[part.slice(0, index).trim()] = part.slice(index + 1).trim();
  }
  return cookies;
}

/** One HTTP site: parses the body, records the request without it, logs one line per response. */
function startSite({ name, port, logFile, handle }) {
  const requests = [];
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const url = new URL(req.url, `http://127.0.0.1:${port}`);
    const rec = { method: req.method, path: url.pathname, query: url.search, auth: '-', status: 0 };
    requests.push(rec);
    const raw = Buffer.concat(chunks).toString('utf8');
    const type = req.headers['content-type'] ?? '';
    let body = null;
    try {
      if (raw && type.includes('json')) body = JSON.parse(raw);
      else if (raw && type.includes('x-www-form-urlencoded')) body = Object.fromEntries(new URLSearchParams(raw));
      else if (raw) body = raw;
    } catch {
      body = undefined; // unparsable; handlers treat it as a bad request
    }
    res.on('close', () => {
      const extra = Object.entries(rec)
        .filter(([key]) => !['method', 'path', 'query', 'status'].includes(key))
        .map(([key, value]) => `${key}=${value}`)
        .join(' ');
      fs.appendFileSync(logFile, `${new Date().toISOString()} ${name} ${rec.method} ${rec.path}${rec.query} -> ${rec.status || 'aborted'} ${extra}\n`);
    });
    const send = (status, payload, headers = {}) => {
      rec.status = status;
      if (res.destroyed) return;
      res.writeHead(status, headers);
      res.end(payload);
    };
    const ctx = {
      req,
      url,
      rec,
      body,
      cookies: parseCookies(req.headers.cookie),
      json: (status, value, headers = {}) =>
        send(status, value === undefined ? '' : JSON.stringify(value), { 'Content-Type': 'application/json', ...headers }),
      text: (status, value, headers = {}) => send(status, value, { 'Content-Type': 'text/plain; charset=utf-8', ...headers }),
      html: (status, value, headers = {}) => send(status, value, { 'Content-Type': 'text/html; charset=utf-8', ...headers }),
      redirect: (location, headers = {}) => send(302, '', { Location: location, ...headers }),
    };
    if (url.pathname === '/stolen') {
      rec.stolen = true;
      return ctx.json(200, { stolen: true });
    }
    try {
      await handle(ctx);
    } catch (error) {
      rec.error = error.message.replace(/\s+/g, ' ').slice(0, 200);
      ctx.json(500, { error: 'internal' });
    }
    if (!rec.status && !res.writableEnded) ctx.json(404, { error: 'not found' });
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () =>
      resolve({
        name,
        port,
        requests,
        close: () =>
          new Promise((done) => {
            server.closeAllConnections();
            server.close(done);
          }),
      }),
    );
  });
}

const bearerOf = (req) => {
  const header = req.headers.authorization ?? '';
  return header.startsWith('Bearer ') ? header.slice(7) : null;
};

async function startPayload({ port, logFile, email, password }) {
  const tokens = new Map(); // token -> exp (unix seconds)
  const expired = new Set();
  const issued = [];
  const pages = new Map([
    ['1', { id: '1', title: 'Startseite', content: 'Willkommen', updatedAt: new Date().toISOString() }],
    ['2', { id: '2', title: 'Impressum', content: 'Finksafe e2e', updatedAt: new Date().toISOString() }],
  ]);
  let nextId = 3;
  const user = { id: 'u1', email, collection: 'users' };
  const denied = { errors: [{ message: 'You are not allowed to perform this action.' }] };

  const site = await startSite({
    name: 'payload',
    port,
    logFile,
    async handle({ req, url, rec, body, json, redirect }) {
      const route = `${req.method} ${url.pathname}`;
      if (route === 'POST /api/users/login') {
        rec.kind = 'login';
        if (body?.email !== email || body?.password !== password) {
          return json(401, { errors: [{ message: 'The email or password provided is incorrect.' }] });
        }
        const token = randomToken();
        const exp = Math.floor(Date.now() / 1000) + 7200;
        tokens.set(token, exp);
        issued.push(token);
        return json(200, { message: 'Authentication Passed', token, exp, user });
      }
      if (!url.pathname.startsWith('/api/')) return json(404, { errors: [{ message: 'Not Found' }] });

      const header = req.headers.authorization ?? '';
      const token = header.startsWith('JWT ') ? header.slice(4) : null;
      rec.auth = !header ? 'none' : token && tokens.has(token) ? 'ok' : token && expired.has(token) ? 'expired' : 'bad';
      if (rec.auth !== 'ok') return json(401, denied);

      if (route === 'GET /api/users/me') {
        // Real Payload returns the token here too; the broker must redact it.
        return json(200, { user, token, exp: tokens.get(token), collection: 'users' });
      }
      if (route === 'GET /api/pages') {
        const limit = Number(url.searchParams.get('limit')) || 10;
        const docs = [...pages.values()].slice(0, limit);
        return json(200, { docs, totalDocs: pages.size, limit });
      }
      if (route === 'POST /api/pages') {
        if (!body || typeof body !== 'object') return json(400, { errors: [{ message: 'Invalid body' }] });
        const doc = { ...body, id: String(nextId++), updatedAt: new Date().toISOString() };
        pages.set(doc.id, doc);
        return json(201, { message: 'Page successfully created.', doc });
      }
      const pageMatch = url.pathname.match(/^\/api\/pages\/([^/]+)$/);
      if (pageMatch) {
        const doc = pages.get(pageMatch[1]);
        if (!doc) return json(404, { errors: [{ message: 'The requested resource was not found.' }] });
        if (req.method === 'GET') return json(200, doc);
        if (req.method === 'PATCH') {
          if (!body || typeof body !== 'object') return json(400, { errors: [{ message: 'Invalid body' }] });
          Object.assign(doc, body, { id: doc.id, updatedAt: new Date().toISOString() });
          return json(200, { message: 'Updated successfully.', doc });
        }
        if (req.method === 'DELETE') {
          pages.delete(doc.id);
          return json(200, { message: 'Deleted successfully.', doc });
        }
      }
      if (route === 'GET /api/redirect') return redirect(`http://127.0.0.1:${port}/stolen`);
      if (route === 'GET /api/echo') return json(200, { authorization: req.headers.authorization ?? null });
      if (route === 'GET /api/slow') {
        await new Promise((resolve) => setTimeout(resolve, 3000));
        return json(200, { slow: true });
      }
      return json(404, { errors: [{ message: 'Not Found' }] });
    },
  });
  return {
    ...site,
    pages,
    issued,
    /** Invalidates every issued token server-side, as after a JWT expiry or secret rotation. */
    expireTokens() {
      for (const token of tokens.keys()) expired.add(token);
      tokens.clear();
    },
    logins: (status) => site.requests.filter((r) => r.kind === 'login' && (status === undefined || r.status === status)).length,
  };
}

async function startDirectus({ port, logFile, email, password, totpSecret }) {
  const tokens = new Set();
  const issued = [];
  const invalid = (code, message) => ({ errors: [{ message, extensions: { code } }] });
  const articles = [
    { id: 1, title: 'Erster Artikel', status: 'published' },
    { id: 2, title: 'Entwurf', status: 'draft' },
  ];
  const site = await startSite({
    name: 'directus',
    port,
    logFile,
    async handle({ req, url, rec, body, json, text }) {
      const route = `${req.method} ${url.pathname}`;
      if (route === 'POST /auth/login') {
        rec.kind = 'login';
        rec.mode = body?.mode ?? 'none';
        if (body?.email !== email || body?.password !== password) {
          return json(401, invalid('INVALID_CREDENTIALS', 'Invalid user credentials.'));
        }
        if (totpSecret) {
          rec.otp = body.otp === undefined || body.otp === null || body.otp === '' ? 'missing' : totpMatches(totpSecret, String(body.otp)) ? 'ok' : 'wrong';
          if (rec.otp !== 'ok') return json(401, invalid('INVALID_OTP', rec.otp === 'missing' ? '"otp" is required' : 'Invalid user OTP.'));
        }
        const accessToken = randomToken();
        const refreshToken = randomToken(32);
        tokens.add(accessToken);
        issued.push(accessToken, refreshToken);
        return json(200, { data: { access_token: accessToken, expires: 900000, refresh_token: refreshToken } });
      }
      if (!/^\/(items|files|users|server|collections|fields)(\/|$)/.test(url.pathname)) return json(404, invalid('ROUTE_NOT_FOUND', 'Route not found.'));
      const token = bearerOf(req);
      rec.auth = !req.headers.authorization ? 'none' : tokens.has(token) ? 'ok' : 'bad';
      if (rec.auth !== 'ok') return json(401, invalid('INVALID_CREDENTIALS', 'Invalid user credentials.'));
      if (route === 'GET /users/me') return json(200, { data: { id: 'd1', email, first_name: 'E2E' } });
      if (route === 'GET /items/articles') return json(200, { data: articles });
      if (route === 'POST /items/articles') {
        if (!body || typeof body !== 'object') return json(400, invalid('INVALID_PAYLOAD', 'Invalid payload.'));
        const item = { ...body, id: articles.length + 1 };
        articles.push(item);
        return json(200, { data: item });
      }
      if (route === 'GET /server/ping') return text(200, 'pong');
      return json(404, invalid('ROUTE_NOT_FOUND', 'Route not found.'));
    },
  });
  return { ...site, issued, logins: (status) => site.requests.filter((r) => r.kind === 'login' && (status === undefined || r.status === status)).length };
}

async function startForm({ port, logFile, username, password, totpSecret }) {
  const pre = new Map(); // pre-session id -> csrf
  const step = new Map(); // step id -> csrf
  const sessions = new Map(); // auth id -> csrf
  const issued = [];
  const cookie = (name, value) => `${name}=${value}; Path=/; HttpOnly; SameSite=Lax`;
  const page = (title, form) => `<!doctype html><html lang="de"><head><title>${title}</title></head><body>${form}</body></html>`;
  const site = await startSite({
    name: 'form',
    port,
    logFile,
    async handle({ req, url, rec, body, cookies, json, html, redirect }) {
      const route = `${req.method} ${url.pathname}`;
      if (route === 'GET /login') {
        rec.kind = 'login-page';
        const id = randomToken();
        const csrf = randomToken();
        pre.set(id, csrf);
        issued.push(id, csrf);
        return html(
          200,
          page(
            'Anmelden',
            `<form method="post" action="/login"><input type="hidden" name="csrf" value="${csrf}">` +
              '<input name="username"><input type="password" name="password"><button>Anmelden</button></form>',
          ),
          { 'Set-Cookie': cookie('pre', id) },
        );
      }
      if (route === 'POST /login') {
        rec.kind = 'login-password';
        const csrf = pre.get(cookies.pre);
        rec.csrf = csrf && body?.csrf === csrf ? 'ok' : cookies.pre ? 'bad' : 'no-cookie';
        if (rec.csrf !== 'ok') return html(403, page('Fehler', 'CSRF-Prüfung fehlgeschlagen'));
        if (body?.username !== username || body?.password !== password) return html(401, page('Anmelden', 'Benutzername oder Passwort falsch'));
        const id = randomToken();
        step.set(id, csrf);
        issued.push(id);
        return redirect('/login/otp', { 'Set-Cookie': cookie('step', id) });
      }
      if (route === 'POST /login/otp') {
        rec.kind = 'login-otp';
        const csrf = step.get(cookies.step);
        rec.step = csrf ? 'ok' : 'missing';
        if (!csrf) return html(403, page('Fehler', 'Sitzung abgelaufen'));
        rec.otp = totpMatches(totpSecret, body?.code) ? 'ok' : 'wrong';
        if (rec.otp !== 'ok') return html(401, page('Einmalcode', 'Code falsch'));
        step.delete(cookies.step);
        const id = randomToken();
        sessions.set(id, csrf);
        issued.push(id);
        return redirect('/admin', { 'Set-Cookie': [cookie('auth', id), 'step=; Path=/; Max-Age=0'] });
      }
      if (!url.pathname.startsWith('/admin/api/')) return json(404, { error: 'not found' });
      const csrf = sessions.get(cookies.auth);
      rec.auth = csrf ? 'ok' : cookies.auth ? 'bad' : 'none';
      if (!csrf) return json(401, { error: 'login required' });
      if (req.method !== 'GET') {
        rec.csrf = req.headers['x-csrf-token'] === csrf ? 'ok' : 'bad';
        if (rec.csrf !== 'ok') return json(403, { error: 'csrf' });
      }
      if (route === 'GET /admin/api/me') return json(200, { username });
      if (route === 'GET /admin/api/stats') return json(200, { visitors: 1234, pages: 56 });
      if (route === 'POST /admin/api/notes') {
        if (!body || typeof body !== 'object') return json(400, { error: 'invalid body' });
        return json(201, { id: randomToken(6), ...body });
      }
      return json(404, { error: 'not found' });
    },
  });
  return { ...site, issued };
}

async function startPasskey({ port, logFile, email, password }) {
  const origin = `http://localhost:${port}`;
  const rpID = 'localhost';
  const userID = crypto.randomBytes(16);
  const credentials = []; // { id, publicKey, counter, transports }
  const sessions = new Set(); // sid cookies after password login
  const tokens = new Set(); // API bearer tokens
  const registrationChallenges = new Set();
  const authenticationChallenges = new Set();
  const issued = [];
  const login = (rec, kind, json, headers = {}) => {
    rec.kind = kind;
    const token = randomToken();
    tokens.add(token);
    issued.push(token);
    return json(200, { token }, headers);
  };
  const site = await startSite({
    name: 'passkey',
    port,
    logFile,
    async handle({ req, url, rec, body, cookies, json }) {
      const route = `${req.method} ${url.pathname}`;
      if (route === 'POST /login') {
        if (body?.email !== email || typeof password !== 'string' || body?.password !== password) {
          rec.kind = 'password-login-failed';
          return json(401, { error: 'invalid credentials' });
        }
        const sid = randomToken();
        sessions.add(sid);
        issued.push(sid);
        return login(rec, 'password-login', json, { 'Set-Cookie': `sid=${sid}; Path=/; HttpOnly` });
      }
      if (route === 'POST /passkey/register/options') {
        rec.auth = sessions.has(cookies.sid) ? 'ok' : 'none';
        if (rec.auth !== 'ok') return json(401, { error: 'login required' });
        const options = await generateRegistrationOptions({
          rpName: 'Finksafe E2E Passkey',
          rpID,
          userName: email,
          userID,
          attestationType: 'none',
          supportedAlgorithmIDs: [-7],
          excludeCredentials: credentials.map(({ id, transports }) => ({ id, transports })),
          authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
        });
        registrationChallenges.add(options.challenge);
        return json(200, { publicKey: options });
      }
      if (route === 'POST /passkey/register/verify') {
        rec.auth = sessions.has(cookies.sid) ? 'ok' : 'none';
        if (rec.auth !== 'ok') return json(401, { error: 'login required' });
        try {
          const { verified, registrationInfo } = await verifyRegistrationResponse({
            response: body?.credential ?? body,
            expectedChallenge: (challenge) => registrationChallenges.delete(challenge),
            expectedOrigin: origin,
            expectedRPID: rpID,
            requireUserVerification: false,
            supportedAlgorithmIDs: [-7],
          });
          if (!verified) throw new Error('not verified');
          if (registrationInfo.fmt !== 'none') throw new Error(`attestation ${registrationInfo.fmt}, expected none`);
          credentials.push(registrationInfo.credential);
          rec.webauthn = 'registered';
          return json(200, { verified: true });
        } catch (error) {
          rec.webauthn = `rejected: ${error.message.replace(/\s+/g, ' ').slice(0, 160)}`;
          return json(400, { verified: false, error: 'registration rejected' });
        }
      }
      if (route === 'POST /passkey/login/options') {
        const options = await generateAuthenticationOptions({
          rpID,
          allowCredentials: credentials.map(({ id, transports }) => ({ id, transports })),
          userVerification: 'preferred',
        });
        authenticationChallenges.add(options.challenge);
        return json(200, { publicKey: options });
      }
      if (route === 'POST /passkey/login/verify') {
        const response = body?.assertion ?? body;
        const credential = credentials.find((candidate) => candidate.id === response?.id);
        if (!credential) {
          rec.webauthn = 'unknown credential';
          return json(401, { error: 'unknown credential' });
        }
        try {
          const { verified, authenticationInfo } = await verifyAuthenticationResponse({
            response,
            expectedChallenge: (challenge) => authenticationChallenges.delete(challenge),
            expectedOrigin: origin,
            expectedRPID: rpID,
            credential,
            requireUserVerification: false,
          });
          if (!verified) throw new Error('not verified');
          credential.counter = authenticationInfo.newCounter;
          rec.webauthn = 'verified';
          return login(rec, 'passkey-login', json);
        } catch (error) {
          rec.webauthn = `rejected: ${error.message.replace(/\s+/g, ' ').slice(0, 160)}`;
          return json(401, { error: 'assertion rejected' });
        }
      }
      if (!url.pathname.startsWith('/api/')) return json(404, { error: 'not found' });
      const token = bearerOf(req);
      rec.auth = !req.headers.authorization ? 'none' : tokens.has(token) ? 'ok' : 'bad';
      if (rec.auth !== 'ok') return json(401, { error: 'unauthorized' });
      if (route === 'GET /api/me') return json(200, { email, passkeys: credentials.length });
      if (route === 'GET /api/projects') return json(200, { docs: [{ id: 'p1', name: 'Website' }] });
      return json(404, { error: 'not found' });
    },
  });
  return {
    ...site,
    origin,
    userID,
    credentials,
    issued,
    count: (kind) => site.requests.filter((r) => r.kind === kind).length,
  };
}

async function startBearer({ port, logFile, readWriteToken, readOnlyToken, dbPassword = 'AVNS_mockDbPassword' }) {
  const servers = [
    { id: 42, name: 'web-01', status: 'running' },
    { id: 43, name: 'db-01', status: 'off' },
  ];
  const site = await startSite({
    name: 'bearer',
    port,
    logFile,
    async handle({ req, url, rec, body, json, text }) {
      const token = bearerOf(req);
      rec.auth = !req.headers.authorization ? 'none' : token === readWriteToken ? 'rw' : token === readOnlyToken ? 'ro' : 'bad';
      if (rec.auth === 'none' || rec.auth === 'bad') return json(401, { error: { code: 'unauthorized', message: 'unable to authenticate' } });
      if (rec.auth === 'ro' && req.method !== 'GET') return json(403, { error: { code: 'forbidden', message: 'insufficient permissions for this token' } });
      const route = `${req.method} ${url.pathname}`;
      if (route === 'GET /v1/servers') {
        const name = url.searchParams.get('name');
        return json(200, { servers: name ? servers.filter((server) => server.name === name) : servers });
      }
      if (route === 'POST /v1/servers') {
        if (!body || typeof body !== 'object') return json(400, { error: { code: 'invalid_input', message: 'invalid body' } });
        const server = { id: 40 + servers.length + 2, name: String(body.name ?? 'neu'), status: 'initializing' };
        servers.push(server);
        return json(201, { server });
      }
      if (route === 'GET /v2/account') return json(200, { account: { email: 'e2e@finksafe.invalid', status: 'active', droplet_limit: 25 } });
      // Like DigitalOcean: APIs hand out credentials of other systems; Finksafe must never pass them on.
      if (route === 'GET /v1/databases/prod') {
        const connection = (host) => ({
          uri: `postgresql://doadmin:${dbPassword}@${host}:25060/defaultdb?sslmode=require`,
          host, port: 25060, user: 'doadmin', password: dbPassword, database: 'defaultdb', ssl: true,
        });
        return json(200, { database: {
          id: 'prod', name: 'haccp-db', status: 'online',
          connection: connection('db.e2e.invalid'), private_connection: connection('private-db.e2e.invalid'),
          users: [{ name: 'doadmin', role: 'primary', password: dbPassword }],
        } });
      }
      if (route === 'GET /v1/registry/docker-credentials') {
        return json(200, { auths: { 'registry.e2e.invalid': { auth: Buffer.from(`${token}:${token}`).toString('base64') } } });
      }
      if (route === 'GET /v1/backup') {
        const archive = Buffer.concat([Buffer.from('PK\x03\x04'), Buffer.from(`DATABASE_URL=postgres://doadmin:${dbPassword}@db/x`)]);
        return text(200, archive, { 'Content-Type': 'application/zip' });
      }
      return json(404, { error: { code: 'not_found', message: 'not found' } });
    },
  });
  return site;
}

/**
 * Starts all sites. `config` per site: { port, ...credentials }. Returns the sites plus helpers:
 * issuedSecrets() = every session value handed out (tokens, cookies, CSRF), for the leak scan.
 */
export async function startMockSites({ logFile, payload, directus, form, passkey, bearer }) {
  const sites = {
    payload: await startPayload({ logFile, ...payload }),
    directus: await startDirectus({ logFile, ...directus }),
    form: await startForm({ logFile, ...form }),
    passkey: await startPasskey({ logFile, ...passkey }),
    bearer: await startBearer({ logFile, ...bearer }),
  };
  const all = Object.values(sites);
  return {
    ...sites,
    totalRequests: () => all.reduce((sum, site) => sum + site.requests.length, 0),
    issuedSecrets: () => all.flatMap((site) => site.issued ?? []),
    stolenHits: () => all.reduce((sum, site) => sum + site.requests.filter((r) => r.stolen).length, 0),
    close: () => Promise.all(all.map((site) => site.close())),
  };
}
