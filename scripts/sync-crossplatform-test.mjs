// Sync Mac ↔ Linux (docs/adr/0003, 0005): the Mac e2e broker (own run id, temporary audit file, driven over its
// control pipe like Tests/e2e/run.mjs) and a Linux broker in Docker (admin socket, finksafe-cli) share a bind-mounted
// temporary folder. Creates the group on the Mac, joins from Linux, compares the join fingerprint programmatically,
// then checks entries both ways, an edit and a delete, and that removing the Linux device rotates the vault key.
// Prints one PASS/FAIL line per check and never a secret.
//   node scripts/sync-crossplatform-test.mjs     (via scripts/sync-crossplatform-test.sh)
// Env: FINKSAFE_SWIFT_IMAGE (default swift:6.1-jammy), FINKSAFE_LINUX_BINS (default build/linux/<arch>).
import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { setTimeout as sleep } from 'node:timers/promises';

const ROOT = path.resolve(import.meta.dirname, '..');
const BROKER_BIN = path.join(ROOT, 'build/Finksafe.app/Contents/MacOS/finksafe-broker');
const PLUGINS_DIR = path.join(ROOT, 'Tests/e2e/plugins');
const IMAGE = process.env.FINKSAFE_SWIFT_IMAGE || 'swift:6.1-jammy';

const runId = `sync${crypto.randomBytes(5).toString('hex')}`;
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'finksafe-sync-e2e-'));
const folder = path.join(work, 'sync');
fs.mkdirSync(folder, { mode: 0o777 });
fs.chmodSync(folder, 0o777); // the Linux broker (root in the container) writes here too
const auditFile = path.join(work, 'audit.jsonl');
const brokerLog = path.join(work, 'broker.log');
const container = `finksafe-sync-${runId}`;
// Artificial secrets, generated per run. Never printed.
const secret = (tag) => `FS${tag}-${crypto.randomBytes(12).toString('hex')}`;
const S = { mac: secret('SYNCMAC'), linux: secret('SYNCLINUX'), edited: secret('SYNCEDIT'), late: secret('SYNCLATE') };
const results = [];

function record(name, ok, detail = '') {
  results.push({ name, ok });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`);
}

/** The Mac broker as the app runs it: newline JSON on stdin/stdout, replies in order. */
class Broker {
  #queue = [];
  #waiters = [];
  start() {
    const stderr = fs.openSync(brokerLog, 'a');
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
      const waiter = this.#waiters.shift();
      waiter ? waiter(message) : this.#queue.push(message);
    });
    return this.#next();
  }
  #next() {
    if (this.#queue.length) return Promise.resolve(this.#queue.shift());
    return Promise.race([new Promise((resolve) => this.#waiters.push(resolve)), sleep(30000, null)]);
  }
  send(message) {
    this.proc.stdin.write(JSON.stringify(message) + '\n');
    return this.#next();
  }
  async stop() {
    if (!this.proc || this.proc.exitCode !== null || this.proc.signalCode !== null) return;
    this.proc.stdin.end();
    const exited = await Promise.race([new Promise((resolve) => this.proc.once('exit', () => resolve(true))), sleep(3000, false)]);
    if (!exited) this.proc.kill('SIGKILL');
  }
}

/** docker with captured output; `input` goes to stdin. Never throws. */
function docker(args, input = '') {
  const run = spawnSync('docker', args, { input, encoding: 'utf8', maxBuffer: 64 << 20, timeout: 300000 });
  return { code: run.status, stdout: run.stdout ?? '', stderr: run.stderr ?? '' };
}
/** finksafe-cli in the container as root (admin socket). */
const linuxCli = (args, input = '') => docker(['exec', '-i', container, '/usr/local/bin/finksafe-cli', ...args], input);
/** One raw request on the Linux admin socket (what finksafe-cli sends), parsed reply. */
function linuxOp(message) {
  const script = `
import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect("/run/finksafe/admin.sock"); s.sendall(sys.stdin.buffer.read() + b"\\n")
data = b""
while b"\\n" not in data:
    chunk = s.recv(65536)
    if not chunk:
        break
    data += chunk
sys.stdout.write(data.split(b"\\n")[0].decode())`;
  const run = docker(['exec', '-i', container, 'python3', '-c', script], JSON.stringify(message));
  try {
    return JSON.parse(run.stdout);
  } catch {
    return null;
  }
}
const cliBrief = (run) => `Exit ${run.code}${run.stderr.trim() ? `: ${run.stderr.trim().slice(0, 160)}` : ''}`;
const outcome = (reply) => (reply ? (reply.ok === false ? reply.error : 'ok') : 'keine Antwort');

/** Fingerprint as SyncFolder.fingerprint: base32 (RFC 4648) of SHA-256 of the raw public key, first 12 chars as ABCD-EFGH-IJKL. */
function fingerprint(publicKeyBase64) {
  const digest = crypto.createHash('sha256').update(Buffer.from(publicKeyBase64, 'base64')).digest();
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const byte of digest) bits += byte.toString(2).padStart(8, '0');
  let text = '';
  for (let index = 0; index + 5 <= bits.length && text.length < 12; index += 5) text += alphabet[Number.parseInt(bits.slice(index, index + 5), 2)];
  return `${text.slice(0, 4)}-${text.slice(4, 8)}-${text.slice(8, 12)}`;
}

/** Repeats `sync now` on both sides until `done(macStatus, linuxStatus)` holds (≤ 30 s). */
async function converge(done) {
  const deadline = Date.now() + 30000;
  for (;;) {
    const mac = await broker.send({ op: 'sync_now' });
    const linux = linuxOp({ op: 'sync_now' });
    if (done(mac, linux) || Date.now() > deadline) return { mac, linux };
    await sleep(500);
  }
}
const named = (status, name) => status?.entries?.find((entry) => entry.name === name);
const macSecret = async (id) => (await broker.send({ op: 'copy_secret', id, field: 'token' }))?.value;
const listing = (dir) => (fs.existsSync(dir) ? fs.readdirSync(dir).sort() : []);

const broker = new Broker();
let linuxStarted = false;

try {
  // --- Linux broker in Docker: layout as scripts/install-linux.sh, vault key from a file, root uses the admin socket.
  const arch = docker(['run', '--rm', IMAGE, 'uname', '-m']).stdout.trim();
  const bins = process.env.FINKSAFE_LINUX_BINS || path.join(ROOT, 'build/linux', arch);
  if (!fs.existsSync(path.join(bins, 'finksafe-broker'))) throw new Error(`${bins}/finksafe-broker missing – run scripts/linux-build.sh --no-test`);
  const started = docker(['run', '-d', '--rm', '--name', container, '-v', `${ROOT}:/src:ro`, '-v', `${bins}:/bins:ro`, '-v', `${folder}:/sync`, IMAGE, 'sleep', 'infinity']);
  linuxStarted = started.code === 0;
  const setup = docker(['exec', container, 'bash', '-euo', 'pipefail', '-c', `
    install -m 0755 /bins/finksafe-broker /bins/finksafe-cli /usr/local/bin/
    install -d -m 0755 /usr/local/share/finksafe/plugins /usr/local/share/finksafe/toolbox
    install -m 0644 /src/plugins/*.json /src/Tests/e2e/plugins/e2e-bearer.json /usr/local/share/finksafe/plugins/
    install -m 0644 /src/toolbox/*.json /usr/local/share/finksafe/toolbox/
    groupadd --system finksafe-admin
    install -d -m 0700 /var/lib/finksafe /etc/finksafe-e2e
    install -d -m 0755 /run/finksafe
    head -c 32 /dev/urandom >/etc/finksafe-e2e/vault-key
    chmod 0400 /etc/finksafe-e2e/vault-key
    (/usr/local/bin/finksafe-broker --vault-key-file /etc/finksafe-e2e/vault-key >/tmp/broker.log 2>&1 &)
    for _ in $(seq 1 100); do grep -q "ready, admin socket" /tmp/broker.log && exit 0; sleep 0.1; done
    exit 1`]);
  record(`Linux-Broker (${IMAGE}, ${arch}) startet im Container, Sync-Ordner eingebunden`, linuxStarted && setup.code === 0, setup.stderr.trim().slice(-200));

  // --- Mac broker (e2e profile).
  const ready = await broker.start();
  record('Mac-Broker (e2e-Profil, eigene Run-ID, temporäres Audit) startet', ready?.event === 'ready' && ready.profile === 'e2e', JSON.stringify(ready ?? null).slice(0, 120));

  let mac = await broker.send({ op: 'save_entry', entry: { name: 'Mac-Eintrag', plugin: 'e2e-bearer', values: { url: 'http://mac.invalid', token: S.mac } } });
  const macEntry = mac?.saved_id;
  record('Mac: Eintrag angelegt', mac?.ok === true && typeof macEntry === 'string', outcome(mac));

  // --- Mac creates the group.
  mac = await broker.send({ op: 'sync_create', folder, name: 'Mac-E2E' });
  const macId = mac?.sync?.device_id;
  const firstKeys = listing(path.join(folder, 'keys'));
  record(
    'Mac: sync_create – Verbund aktiv, Marker, Mitglied, Umschlag und Gerätedatei im Ordner',
    mac?.ok === true &&
      mac.sync?.joined === true &&
      mac.sync.members?.length === 1 &&
      fs.existsSync(path.join(folder, 'finksafe-sync.json')) &&
      fs.existsSync(path.join(folder, 'members', `${macId}.json`)) &&
      firstKeys.length === 1 &&
      fs.existsSync(path.join(folder, 'keys', firstKeys[0] ?? '-', `${macId}.key`)) &&
      fs.existsSync(path.join(folder, 'devices', `${macId}.fsync`)),
    outcome(mac),
  );

  // --- Linux asks to join with finksafe-cli over the admin socket.
  const join = linuxCli(['sync', 'join', '/sync', '--name', 'Linux-E2E']);
  let linux = linuxOp({ op: 'status' });
  const linuxId = linux?.sync?.device_id;
  const linuxFingerprint = linux?.sync?.fingerprint;
  record(
    'Linux: finksafe-cli sync join /sync – Beitritt angefragt, Prüfcode ausgegeben, noch nicht zugelassen',
    join.code === 0 && join.stdout.includes(`Prüfcode dieses Geräts: ${linuxFingerprint}`) && linux?.sync?.joined === false && /^[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}$/.test(linuxFingerprint ?? ''),
    cliBrief(join),
  );
  const linuxMember = JSON.parse(fs.readFileSync(path.join(folder, 'members', `${linuxId}.json`), 'utf8'));
  mac = await broker.send({ op: 'sync_now' });
  const pending = mac?.sync?.pending?.find((member) => member.id === linuxId);
  record(
    'Mac: Beitrittsanfrage sichtbar; Prüfcode gleich dem des Linux-Geräts und dem aus seinem öffentlichen Schlüssel berechneten',
    pending?.name === 'Linux-E2E' && pending.platform === 'linux' && pending.fingerprint === linuxFingerprint && fingerprint(linuxMember.public_key) === linuxFingerprint,
    `${pending ? 'Anfrage da' : 'keine Anfrage'}`,
  );
  mac = pending?.fingerprint === linuxFingerprint ? await broker.send({ op: 'sync_approve', member: linuxId }) : null;
  record('Mac: sync_approve nach Vergleich – zwei Mitglieder', mac?.ok === true && mac.sync?.members?.length === 2 && mac.sync.pending?.length === 0, outcome(mac));

  // --- Mac → Linux.
  let both = await converge((_, l) => l?.sync?.joined === true && named(l, 'Mac-Eintrag'));
  linux = both.linux;
  record(
    'Linux: nach sync now zugelassen; Mac-Eintrag mit Adresse und gesetztem Token angekommen',
    linux?.sync?.joined === true && named(linux, 'Mac-Eintrag')?.values?.url === 'http://mac.invalid' && named(linux, 'Mac-Eintrag')?.secrets?.token === true,
    `joined ${linux?.sync?.joined}, ${linux?.entries?.length ?? 0} Einträge`,
  );
  record('Linux: Mitglieder Mac und Linux, Status ohne Fehler', linux?.sync?.members?.length === 2 && !linux.sync.last_error, linux?.sync?.last_error ?? '');

  // --- Linux → Mac.
  const added = linuxCli(['entry', 'add', 'e2e-bearer', '--name', 'Linux-Eintrag', '--field', 'url=http://linux.invalid', '--stdin'], `${S.linux}\n`);
  both = await converge((m) => named(m, 'Linux-Eintrag'));
  const linuxEntry = named(both.mac, 'Linux-Eintrag');
  record(
    'Linux: finksafe-cli entry add → auf dem Mac angekommen, Geheimnis stimmt',
    added.code === 0 && linuxEntry?.values?.url === 'http://linux.invalid' && (linuxEntry ? (await macSecret(linuxEntry.id)) === S.linux : false),
    cliBrief(added),
  );

  // --- An edit on Linux wins on the Mac (newer revision).
  const edited = linuxCli(['entry', 'edit', macEntry, '--field', 'url=http://edited.invalid', '--secret', 'token', '--stdin'], `${S.edited}\n`);
  both = await converge((m) => named(m, 'Mac-Eintrag')?.values?.url === 'http://edited.invalid');
  record(
    'Linux: entry edit des Mac-Eintrags → Mac übernimmt Adresse und neues Geheimnis',
    edited.code === 0 && named(both.mac, 'Mac-Eintrag')?.values?.url === 'http://edited.invalid' && (await macSecret(macEntry)) === S.edited,
    cliBrief(edited),
  );

  // --- A delete propagates (Mac deletes the Linux entry).
  mac = await broker.send({ op: 'delete_entry', id: linuxEntry?.id });
  both = await converge((_, l) => l?.entries && !named(l, 'Linux-Eintrag'));
  record(
    'Mac: delete_entry → Eintrag auch auf Linux gelöscht, der andere bleibt',
    mac?.ok === true && !named(both.linux, 'Linux-Eintrag') && named(both.linux, 'Mac-Eintrag')?.values?.url === 'http://edited.invalid',
    outcome(mac),
  );

  // --- Removing the Linux device rotates the vault key; Linux cannot read what is written afterwards.
  mac = await broker.send({ op: 'sync_remove', member: linuxId });
  const keyIds = listing(path.join(folder, 'keys'));
  const newKey = keyIds.find((id) => id !== firstKeys[0]);
  record(
    'Mac: sync_remove(Linux) – ein Mitglied, neuer Tresorschlüssel mit Umschlag nur für den Mac',
    mac?.ok === true &&
      mac.sync?.members?.length === 1 &&
      keyIds.length === 2 &&
      newKey !== undefined &&
      listing(path.join(folder, 'keys', newKey)).join() === `${macId}.key`,
    `${outcome(mac)}, Schlüssel ${keyIds.length}`,
  );
  mac = await broker.send({ op: 'save_entry', entry: { name: 'Nach-Entfernung', plugin: 'e2e-bearer', values: { url: 'http://late.invalid', token: S.late } } });
  await broker.send({ op: 'sync_now' });
  const macDoc = fs.readFileSync(path.join(folder, 'devices', `${macId}.fsync`));
  for (let attempt = 0; attempt < 4; attempt += 1) {
    linux = linuxOp({ op: 'sync_now' });
    await sleep(500);
  }
  linux = linuxOp({ op: 'status' });
  record(
    'Linux: neue Dokumente unlesbar – „Nach-Entfernung“ kommt nicht an, alte Einträge bleiben',
    mac?.ok === true && macDoc.subarray(0, 4).toString() === 'FSY1' && Array.isArray(linux?.entries) && !named(linux, 'Nach-Entfernung') && named(linux, 'Mac-Eintrag') !== undefined,
    `${linux?.entries?.length ?? '?'} Einträge auf Linux${linux?.sync?.last_error ? `, Fehler: ${linux.sync.last_error}` : ''}`,
  );
  // The removed device cannot tell (the revocation travels inside documents it can no longer read), but whatever it
  // still writes is ignored by the group.
  const revokedEdit = linuxCli(['entry', 'edit', macEntry, '--field', 'url=http://revoked.invalid']);
  linuxOp({ op: 'sync_now' });
  await sleep(500);
  mac = await broker.send({ op: 'sync_now' });
  record(
    'Änderung des entfernten Linux-Geräts wird auf dem Mac ignoriert',
    revokedEdit.code === 0 && named(mac, 'Mac-Eintrag')?.values?.url === 'http://edited.invalid' && (await macSecret(macEntry)) === S.edited,
    `${cliBrief(revokedEdit)}, Mac-Adresse ${named(mac, 'Mac-Eintrag')?.values?.url === 'http://edited.invalid' ? 'unverändert' : 'geändert'}`,
  );

  // --- No secret in plain text anywhere outside the vaults.
  const folderText = [];
  const walk = (dir) => {
    for (const name of fs.readdirSync(dir)) {
      const file = path.join(dir, name);
      fs.statSync(file).isDirectory() ? walk(file) : folderText.push(fs.readFileSync(file, 'latin1'));
    }
  };
  walk(folder);
  const linuxLog = docker(['exec', container, 'cat', '/tmp/broker.log', '/var/lib/finksafe/audit.jsonl']).stdout;
  const sources = [
    ['Sync-Ordner', folderText.join('\n')],
    ['Mac-Broker-Log', fs.readFileSync(brokerLog, 'utf8')],
    ['Mac-Audit', fs.existsSync(auditFile) ? fs.readFileSync(auditFile, 'utf8') : ''],
    ['Linux-Broker-Log und Audit', linuxLog],
  ];
  for (const [label, text] of sources) {
    const found = Object.entries(S).filter(([, value]) => text.includes(value)).map(([key]) => key);
    record(`Keine Geheimnisse im Klartext: ${label}`, text.length > 0 && found.length === 0, `${text.length} Zeichen${found.length ? `; gefunden: ${found.join(', ')}` : ''}`);
  }
  record(
    'Keine Eintragsnamen im Klartext im Sync-Ordner',
    !['Mac-Eintrag', 'Linux-Eintrag', 'Nach-Entfernung', 'edited.invalid'].some((value) => folderText.join('\n').includes(value)),
  );
} catch (error) {
  record('Ablauf ohne Ausnahme', false, error.stack);
} finally {
  if (broker.proc) {
    await broker.send({ op: 'sync_leave' }).catch(() => null);
    const cleanup = await broker.send({ op: 'delete_vault' }).catch(() => null);
    record('Aufräumen: e2e-Tresor auf dem Mac gelöscht', cleanup?.ok === true, outcome(cleanup));
    await broker.stop();
  }
  if (linuxStarted) docker(['rm', '-f', container]);
}

const failed = results.filter((result) => !result.ok);
console.log(`\nSync Mac ↔ Linux: ${results.length - failed.length}/${results.length} bestanden${failed.length ? `; Logs: ${work}` : ''}`);
if (!failed.length) fs.rmSync(work, { recursive: true, force: true });
process.exit(failed.length ? 1 : 0);
