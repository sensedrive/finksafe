// Exercises the e2e mock sites directly with fetch (no broker), including a WebAuthn round trip
// with a minimal software authenticator (attestation none, ES256), to catch bugs in the mocks.
//   node Tests/e2e/smoke-mocks.mjs
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { isoBase64URL, isoCBOR } from '@simplewebauthn/server/helpers';
import { apnsJwt, startApnsMock } from './apns-mock.mjs';
import { base32Encode, startMockSites, totp } from './mock-sites.mjs';
import { startNtfyMock } from './ntfy-mock.mjs';

const PORTS = { payload: 47140, directus: 47141, form: 47142, passkey: 47143, bearer: 47144 };
const pw = () => `SMOKE-${crypto.randomBytes(8).toString('hex')}`;
const S = { payload: pw(), directus: pw(), form: pw(), passkey: pw(), rw: pw(), ro: pw(), ntfy: pw() };
const seeds = { directus: base32Encode(crypto.randomBytes(20)), form: base32Encode(crypto.randomBytes(20)) };
const logFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'finksafe-mocks-')), 'mocks.log');
const mocks = await startMockSites({
  logFile,
  payload: { port: PORTS.payload, email: 'p@e2e.invalid', password: S.payload },
  directus: { port: PORTS.directus, email: 'd@e2e.invalid', password: S.directus, totpSecret: seeds.directus },
  form: { port: PORTS.form, username: 'bot', password: S.form, totpSecret: seeds.form },
  passkey: { port: PORTS.passkey, email: 'k@e2e.invalid', password: S.passkey },
  bearer: { port: PORTS.bearer, readWriteToken: S.rw, readOnlyToken: S.ro },
});
const ntfy = await startNtfyMock({ port: 47145, logFile });
// The test .p8: P-256 key pair, private key as PKCS#8 PEM like Apple's AuthKey_<id>.p8.
const apnsKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const p8 = apnsKeys.privateKey.export({ type: 'pkcs8', format: 'pem' });
const apns = await startApnsMock({ port: 47146, logFile, publicKey: apnsKeys.publicKey });

let failures = 0;
const check = (name, ok, detail = '') => {
  if (!ok) failures += 1;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`);
};
const call = async (port, method, pathname, { json, form, headers = {}, host = '127.0.0.1' } = {}) => {
  const init = { method, headers: { ...headers }, redirect: 'manual' };
  if (json !== undefined) {
    init.body = JSON.stringify(json);
    init.headers['Content-Type'] = 'application/json';
  } else if (form) {
    init.body = new URLSearchParams(form).toString();
    init.headers['Content-Type'] = 'application/x-www-form-urlencoded';
  }
  const res = await fetch(`http://${host}:${port}${pathname}`, init);
  const text = await res.text();
  let body = text;
  try {
    body = JSON.parse(text);
  } catch {}
  return { status: res.status, body, headers: res.headers };
};

// Minimal software authenticator: P-256 key, "none" attestation, UP+UV flags, counter 0.
function authenticator(origin, rpID) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const credentialId = crypto.randomBytes(16);
  const rpIdHash = crypto.createHash('sha256').update(rpID).digest();
  let userHandle;
  const clientData = (type, challenge) => Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
  return {
    create(options) {
      userHandle = options.user.id;
      const cose = new Map([
        [1, 2],
        [3, -7],
        [-1, 1],
        [-2, Buffer.from(jwk.x, 'base64url')],
        [-3, Buffer.from(jwk.y, 'base64url')],
      ]);
      const idLength = Buffer.alloc(2);
      idLength.writeUInt16BE(credentialId.length);
      const authData = Buffer.concat([rpIdHash, Buffer.from([0x45]), Buffer.alloc(4), Buffer.alloc(16), idLength, credentialId, Buffer.from(isoCBOR.encode(cose))]);
      const attestationObject = isoCBOR.encode(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', new Uint8Array(authData)]]));
      const id = credentialId.toString('base64url');
      return {
        id,
        rawId: id,
        type: 'public-key',
        response: {
          clientDataJSON: clientData('webauthn.create', options.challenge).toString('base64url'),
          attestationObject: isoBase64URL.fromBuffer(attestationObject),
          transports: ['internal'],
        },
        clientExtensionResults: {},
        authenticatorAttachment: 'platform',
      };
    },
    get(options) {
      const authData = Buffer.concat([rpIdHash, Buffer.from([0x05]), Buffer.alloc(4)]);
      const cdj = clientData('webauthn.get', options.challenge);
      const signature = crypto.sign('sha256', Buffer.concat([authData, crypto.createHash('sha256').update(cdj).digest()]), privateKey);
      const id = credentialId.toString('base64url');
      return {
        id,
        rawId: id,
        type: 'public-key',
        response: {
          authenticatorData: authData.toString('base64url'),
          clientDataJSON: cdj.toString('base64url'),
          signature: signature.toString('base64url'),
          userHandle,
        },
        clientExtensionResults: {},
        authenticatorAttachment: 'platform',
      };
    },
  };
}

try {
  // Payload
  const P = PORTS.payload;
  check('payload: falsches Passwort 401', (await call(P, 'POST', '/api/users/login', { json: { email: 'p@e2e.invalid', password: 'x' } })).status === 401);
  const login = await call(P, 'POST', '/api/users/login', { json: { email: 'p@e2e.invalid', password: S.payload } });
  const jwt = { Authorization: `JWT ${login.body.token}` };
  check('payload: Login liefert token/exp/user', login.status === 200 && login.body.token && login.body.exp > Date.now() / 1000 && login.body.user?.email);
  check('payload: ohne Token 401', (await call(P, 'GET', '/api/pages')).status === 401);
  check('payload: Bearer statt JWT 401', (await call(P, 'GET', '/api/pages', { headers: { Authorization: `Bearer ${login.body.token}` } })).status === 401);
  check('payload: /api/users/me', (await call(P, 'GET', '/api/users/me', { headers: jwt })).body.user?.email === 'p@e2e.invalid');
  const list = await call(P, 'GET', '/api/pages?limit=1', { headers: jwt });
  check('payload: GET /api/pages?limit=1', list.status === 200 && list.body.docs.length === 1 && list.body.totalDocs === 2);
  const created = await call(P, 'POST', '/api/pages', { json: { title: 'Neu' }, headers: jwt });
  check('payload: POST /api/pages', created.status === 201 && created.body.doc.id === '3');
  const patched = await call(P, 'PATCH', '/api/pages/1', { json: { content: 'Geändert' }, headers: jwt });
  check('payload: PATCH /api/pages/1', patched.status === 200 && mocks.payload.pages.get('1').content === 'Geändert');
  check('payload: DELETE /api/pages/3', (await call(P, 'DELETE', '/api/pages/3', { headers: jwt })).status === 200 && !mocks.payload.pages.has('3'));
  const redirect = await call(P, 'GET', '/api/redirect', { headers: jwt });
  check('payload: Redirect 302 auf /stolen', redirect.status === 302 && redirect.headers.get('location').endsWith('/stolen') && mocks.stolenHits() === 0);
  check('payload: Echo', (await call(P, 'GET', '/api/echo', { headers: jwt })).body.authorization === jwt.Authorization);
  const t0 = Date.now();
  check('payload: /api/slow ~3 s', (await call(P, 'GET', '/api/slow', { headers: jwt })).status === 200 && Date.now() - t0 >= 2900);
  mocks.payload.expireTokens();
  check('payload: nach expireTokens 401 (expired)', (await call(P, 'GET', '/api/pages', { headers: jwt })).status === 401 && mocks.payload.requests.at(-1).auth === 'expired');

  // Directus
  const D = PORTS.directus;
  const dl = (extra) => call(D, 'POST', '/auth/login', { json: { email: 'd@e2e.invalid', password: S.directus, mode: 'json', ...extra } });
  check('directus: ohne otp 401 INVALID_OTP', (await dl({})).body.errors?.[0]?.extensions?.code === 'INVALID_OTP');
  check('directus: falscher otp 401', (await dl({ otp: totp(seeds.directus, Date.now() - 300000) })).status === 401);
  check('directus: falsches Passwort 401', (await dl({ password: 'x', otp: totp(seeds.directus) })).body.errors?.[0]?.extensions?.code === 'INVALID_CREDENTIALS');
  const dlogin = await dl({ otp: totp(seeds.directus, Date.now() - 30000) });
  check('directus: Login mit otp (−1 Schritt)', dlogin.status === 200 && dlogin.body.data.access_token && dlogin.body.data.refresh_token);
  const bearer = { Authorization: `Bearer ${dlogin.body.data.access_token}` };
  check('directus: /items/articles', (await call(D, 'GET', '/items/articles', { headers: bearer })).body.data?.length === 2);
  check('directus: /users/me', (await call(D, 'GET', '/users/me', { headers: bearer })).body.data?.email === 'd@e2e.invalid');
  check('directus: /server/ping Text', (await call(D, 'GET', '/server/ping', { headers: bearer })).body === 'pong');
  check('directus: ohne Token 401', (await call(D, 'GET', '/items/articles')).status === 401);

  // Form site
  const F = PORTS.form;
  const page = await call(F, 'GET', '/login');
  const csrf = page.body.match(/name="csrf" value="([^"]+)"/)?.[1];
  const pre = page.headers.get('set-cookie').split(';')[0];
  check('form: Anmeldeseite mit CSRF und Cookie', page.status === 200 && csrf && pre.startsWith('pre='));
  check('form: ohne CSRF 403', (await call(F, 'POST', '/login', { form: { username: 'bot', password: S.form }, headers: { Cookie: pre } })).status === 403);
  check('form: falsches Passwort 401', (await call(F, 'POST', '/login', { form: { csrf, username: 'bot', password: 'x' }, headers: { Cookie: pre } })).status === 401);
  const step1 = await call(F, 'POST', '/login', { form: { csrf, username: 'bot', password: S.form }, headers: { Cookie: pre } });
  const stepCookie = step1.headers.get('set-cookie').split(';')[0];
  check('form: Passwort -> 302 + step-Cookie', step1.status === 302 && stepCookie.startsWith('step='));
  check('form: falscher Code 401', (await call(F, 'POST', '/login/otp', { form: { code: '000000' === totp(seeds.form) ? '111111' : '000000' }, headers: { Cookie: `${pre}; ${stepCookie}` } })).status === 401);
  const step2 = await call(F, 'POST', '/login/otp', { form: { code: totp(seeds.form) }, headers: { Cookie: `${pre}; ${stepCookie}` } });
  const authCookie = step2.headers.getSetCookie().find((c) => c.startsWith('auth=')).split(';')[0];
  check('form: Code -> 302 + auth-Cookie', step2.status === 302 && authCookie);
  check('form: /admin/api/stats mit Cookie', (await call(F, 'GET', '/admin/api/stats', { headers: { Cookie: authCookie } })).status === 200);
  check('form: /admin/api/stats ohne Cookie 401', (await call(F, 'GET', '/admin/api/stats')).status === 401);
  check('form: POST ohne CSRF-Header 403', (await call(F, 'POST', '/admin/api/notes', { json: { text: 'x' }, headers: { Cookie: authCookie } })).status === 403);
  check('form: POST mit CSRF-Header 201', (await call(F, 'POST', '/admin/api/notes', { json: { text: 'x' }, headers: { Cookie: authCookie, 'X-CSRF-Token': csrf } })).status === 201);

  // Passkey site. The entry URL uses host name localhost (WebAuthn origin); the mock listens on 127.0.0.1.
  const K = PORTS.passkey;
  const kcall = (method, pathname, options = {}) => call(K, method, pathname, options);
  const plogin = await kcall('POST', '/login', { json: { email: 'k@e2e.invalid', password: S.passkey } });
  const sid = plogin.headers.get('set-cookie').split(';')[0];
  check('passkey: Passwort-Login -> token + sid', plogin.status === 200 && plogin.body.token && sid.startsWith('sid='));
  check('passkey: Registrierungsoptionen ohne Cookie 401', (await kcall('POST', '/passkey/register/options')).status === 401);
  const regOptions = (await kcall('POST', '/passkey/register/options', { headers: { Cookie: sid } })).body.publicKey;
  check('passkey: Registrierungsoptionen', regOptions?.rp?.id === 'localhost' && regOptions.challenge && regOptions.pubKeyCredParams?.[0]?.alg === -7);
  const device = authenticator(mocks.passkey.origin, 'localhost');
  const wrongOrigin = authenticator('http://evil.example', 'localhost').create(regOptions);
  check('passkey: falscher Origin abgelehnt', (await kcall('POST', '/passkey/register/verify', { json: { credential: wrongOrigin }, headers: { Cookie: sid } })).status === 400);
  const regOptions2 = (await kcall('POST', '/passkey/register/options', { headers: { Cookie: sid } })).body.publicKey;
  const reg = await kcall('POST', '/passkey/register/verify', { json: { credential: device.create(regOptions2) }, headers: { Cookie: sid } });
  check('passkey: Registrierung verifiziert', reg.status === 200 && mocks.passkey.credentials.length === 1, mocks.passkey.requests.at(-1).webauthn);
  const authOptions = (await kcall('POST', '/passkey/login/options', { json: { email: 'k@e2e.invalid' } })).body.publicKey;
  check('passkey: Anmeldeoptionen', authOptions?.rpId === 'localhost' && authOptions.allowCredentials?.length === 1);
  const verify = await kcall('POST', '/passkey/login/verify', { json: { assertion: device.get(authOptions) } });
  check('passkey: Anmeldung per Passkey -> token', verify.status === 200 && verify.body.token, mocks.passkey.requests.at(-1).webauthn);
  check('passkey: Challenge nur einmal gültig', (await kcall('POST', '/passkey/login/verify', { json: { assertion: device.get(authOptions) } })).status === 401);
  check('passkey: /api/me mit Bearer', (await kcall('GET', '/api/me', { headers: { Authorization: `Bearer ${verify.body.token}` } })).body.passkeys === 1);
  check('passkey: /api/me ohne Token 401', (await kcall('GET', '/api/me')).status === 401);

  // Bearer API
  const B = PORTS.bearer;
  check('bearer: unbekanntes Token 401', (await call(B, 'GET', '/v1/servers', { headers: { Authorization: 'Bearer nope' } })).status === 401);
  check('bearer: rw GET /v1/servers', (await call(B, 'GET', '/v1/servers', { headers: { Authorization: `Bearer ${S.rw}` } })).body.servers?.length === 2);
  check('bearer: rw POST /v1/servers 201', (await call(B, 'POST', '/v1/servers', { json: { name: 'x' }, headers: { Authorization: `Bearer ${S.rw}` } })).status === 201);
  check('bearer: ro GET /v2/account', (await call(B, 'GET', '/v2/account', { headers: { Authorization: `Bearer ${S.ro}` } })).status === 200);
  check('bearer: ro POST 403', (await call(B, 'POST', '/v1/servers', { json: { name: 'x' }, headers: { Authorization: `Bearer ${S.ro}` } })).status === 403);

  // ntfy: JSON publish with token, inspection endpoint, forced failure
  const N = 47145;
  const publish = (json) => call(N, 'POST', '/', { json, headers: { Authorization: `Bearer ${S.ntfy}` } });
  const sent = await publish({ topic: 'finksafe-smoke01', title: 'Finksafe: Testnachricht', message: 'Hallo' });
  check('ntfy: Veröffentlichung 200 wie ntfy (event message, topic)', sent.status === 200 && sent.body.event === 'message' && sent.body.topic === 'finksafe-smoke01');
  check('ntfy: ohne topic 400', (await call(N, 'POST', '/', { json: { message: 'x' } })).status === 400);
  ntfy.failWith(403);
  check('ntfy: failWith(403)', (await publish({ topic: 'finksafe-smoke01', message: 'x' })).status === 403);
  ntfy.failWith(0);
  const inspected = await call(N, 'GET', '/_e2e/pushes');
  check(
    'ntfy: Prüfendpunkt liefert Body, Authorization und Status je Push',
    inspected.status === 200 &&
      inspected.body.length === 3 &&
      inspected.body[0].body.title === 'Finksafe: Testnachricht' &&
      inspected.body[0].authorization === `Bearer ${S.ntfy}` &&
      inspected.body[0].content_type === 'application/json' &&
      inspected.body.map((push) => push.status).join() === '200,400,403',
  );
  check('ntfy: Prüfendpunkt leeren', (await call(N, 'DELETE', '/_e2e/pushes')).status === 200 && ntfy.pushes.length === 0);
  check('ntfy: andere Pfade 404', (await call(N, 'GET', '/finksafe-smoke01/json')).status === 404);

  // APNs: provider token verified against the test .p8, headers and payload recorded, gone tokens 410
  const A = 47146;
  const deviceToken = crypto.randomBytes(32).toString('hex');
  const providerToken = apnsJwt({ privateKey: crypto.createPrivateKey(p8), keyId: 'SMOKEKEY01', teamId: 'ABCDE12345' });
  const apnsHeaders = (token = providerToken) => ({
    authorization: `bearer ${token}`,
    'apns-topic': 'de.finksmart.finksafe.ios',
    'apns-push-type': 'alert',
    'apns-priority': '10',
    'apns-expiration': String(Math.floor(Date.now() / 1000) + 300),
  });
  const alert = { aps: { alert: { title: 'Finksafe: Testnachricht', body: 'Push-Nachrichten kommen an.' }, sound: 'default' } };
  const pushed = await call(A, 'POST', `/3/device/${deviceToken}`, { json: alert, headers: apnsHeaders() });
  const first = apns.pushes[0];
  check(
    'apns: Push mit gültigem JWT 200, Token, Header, Payload und JWT-Angaben aufgezeichnet',
    pushed.status === 200 &&
      Boolean(pushed.headers.get('apns-id')) &&
      first?.token === deviceToken &&
      first.topic === 'de.finksmart.finksafe.ios' &&
      first.push_type === 'alert' &&
      first.priority === '10' &&
      Number(first.expiration) > Date.now() / 1000 &&
      first.content_type === 'application/json' &&
      first.body?.aps?.alert?.title === 'Finksafe: Testnachricht' &&
      first.jwt.valid === true &&
      first.jwt.kid === 'SMOKEKEY01' &&
      first.jwt.iss === 'ABCDE12345',
    JSON.stringify(first?.jwt),
  );
  const otherKey = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
  const forged = apnsJwt({ privateKey: otherKey, keyId: 'SMOKEKEY01', teamId: 'ABCDE12345' });
  let answer = await call(A, 'POST', `/3/device/${deviceToken}`, { json: alert, headers: apnsHeaders(forged) });
  check('apns: JWT eines fremden Schlüssels → 403 InvalidProviderToken', answer.status === 403 && answer.body.reason === 'InvalidProviderToken' && apns.pushes.at(-1).jwt.error === 'signature');
  const [head, claims, signature] = providerToken.split('.');
  const der = crypto.sign('sha256', Buffer.from(`${head}.${claims}`), crypto.createPrivateKey(p8)).toString('base64url');
  answer = await call(A, 'POST', `/3/device/${deviceToken}`, { json: alert, headers: apnsHeaders(`${head}.${claims}.${der}`) });
  check('apns: DER- statt r||s-Signatur → 403', answer.status === 403 && signature.length === 86);
  const stale = apnsJwt({ privateKey: crypto.createPrivateKey(p8), keyId: 'SMOKEKEY01', teamId: 'ABCDE12345', issuedAt: Math.floor(Date.now() / 1000) - 7200 });
  answer = await call(A, 'POST', `/3/device/${deviceToken}`, { json: alert, headers: apnsHeaders(stale) });
  check('apns: JWT älter als eine Stunde → 403', answer.status === 403 && apns.pushes.at(-1).jwt.error === 'iat');
  answer = await call(A, 'POST', `/3/device/${deviceToken}`, { json: alert, headers: { authorization: `bearer ${providerToken}` } });
  check('apns: ohne apns-topic → 400 MissingTopic', answer.status === 400 && answer.body.reason === 'MissingTopic');
  answer = await call(A, 'POST', `/3/device/gone${deviceToken.slice(4)}`, { json: alert, headers: apnsHeaders() });
  check('apns: Token „gone…“ → 410 Unregistered', answer.status === 410 && answer.body.reason === 'Unregistered');
  apns.markGone(deviceToken);
  answer = await call(A, 'POST', `/3/device/${deviceToken}`, { json: alert, headers: apnsHeaders() });
  check('apns: markGone(token) → 410 Unregistered', answer.status === 410 && answer.body.reason === 'Unregistered');
  const inspectedApns = await call(A, 'GET', '/_e2e/pushes');
  check(
    'apns: Prüfendpunkt liefert alle Pushes mit Status',
    inspectedApns.status === 200 && inspectedApns.body.map((push) => push.status).join() === '200,403,403,403,400,410,410',
    inspectedApns.body.map?.((push) => push.status).join(),
  );
  check('apns: Prüfendpunkt leeren', (await call(A, 'DELETE', '/_e2e/pushes')).status === 200 && apns.pushes.length === 0);
  check(
    'apns: GET auf Gerätepfad 405, andere Pfade 404',
    (await call(A, 'GET', `/3/device/${deviceToken}`)).status === 405 && (await call(A, 'POST', '/3/other', { json: alert })).status === 404,
  );

  const log = fs.readFileSync(logFile, 'utf8');
  const secrets = [...Object.values(S), ...Object.values(seeds), ...mocks.issuedSecrets(), providerToken, deviceToken, ...p8.split('\n').filter((line) => line && !line.startsWith('-----'))];
  check('Mock-Log ohne Geheimnisse und Bodies', log.length > 0 && secrets.every((secret) => !log.includes(secret)) && !log.includes('Geändert'));
} catch (error) {
  check('Ablauf ohne Ausnahme', false, error.stack);
} finally {
  await Promise.all([mocks.close(), ntfy.close(), apns.close()]);
}
console.log(failures ? `${failures} Fehler` : 'Alle Mocks ok');
process.exit(failures ? 1 : 0);
