// Stand-in for an ntfy server (https://ntfy.sh) during the e2e run: accepts JSON publishes (POST /)
// and keeps them in memory for assertions. Bodies and header values never reach the log file.
//   POST /               publish; body {"topic","title","message","click",…}; 200 like ntfy, or failWith(status)
//   GET  /_e2e/pushes    inspection: [{topic, authorization, content_type, body, status}] oldest first
//   DELETE /_e2e/pushes  forget all recorded pushes
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';

export async function startNtfyMock({ port, logFile }) {
  const pushes = [];
  let failStatus = 0;
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const url = new URL(req.url, `http://127.0.0.1:${port}`);
    const reply = (status, value) => {
      fs.appendFileSync(logFile, `${new Date().toISOString()} ntfy ${req.method} ${url.pathname} -> ${status}\n`);
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(value));
    };
    if (url.pathname === '/_e2e/pushes') {
      if (req.method === 'GET') return reply(200, pushes);
      if (req.method === 'DELETE') return (pushes.length = 0), reply(200, { cleared: true });
    }
    if (req.method !== 'POST' || url.pathname !== '/') return reply(404, { code: 40401, http: 404, error: 'page not found' });
    let body = null;
    try {
      body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    } catch {}
    const status = failStatus || (body && typeof body.topic === 'string' ? 200 : 400);
    pushes.push({
      topic: body?.topic ?? null,
      authorization: req.headers.authorization ?? null,
      content_type: req.headers['content-type'] ?? null,
      body,
      status,
    });
    if (status === 400) return reply(400, { code: 40001, http: 400, error: 'invalid request: unable to parse JSON body' });
    if (status !== 200) return reply(status, { code: status * 100 + 1, http: status, error: 'forbidden' });
    const time = Math.floor(Date.now() / 1000);
    return reply(200, {
      id: crypto.randomBytes(6).toString('base64url'),
      time,
      expires: time + 43200,
      event: 'message',
      topic: body.topic,
      title: body.title,
      message: body.message,
    });
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', resolve);
  });
  return {
    port,
    pushes,
    /** Answers every publish with `status` (0 = normal operation). */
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
