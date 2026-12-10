// Runs inside the agent container. Checks the boundary from the agent's point of view and calls
// list_entries and one request through a real MCP client. Prints one JSON object.
//   node /opt/finksafe/agent-check.mjs            full check
//   node /opt/finksafe/agent-check.mjs --mcp-only only the MCP calls
// Env: FINKSAFE_CHECK_ENTRY (entry for the request; none = no request), FINKSAFE_CHECK_PATH
// (default /v1/servers), FINKSAFE_E2E_BROKER_PORT (e2e broker port, also probed directly),
// FINKSAFE_AGENT_NAME (agent name for the audit log, handed to the MCP server),
// FINKSAFE_CHECK_ACCESS (entry for request_access with wait_seconds 0; none = no call).
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport, getDefaultEnvironment } from '@modelcontextprotocol/sdk/client/stdio.js';

function tcp(host, port, payload) {
  return new Promise((resolve) => {
    const socket = net.connect({ host, port });
    let data = '';
    const done = (result) => {
      socket.destroy();
      resolve(result);
    };
    // Name lookups in the internal network fail only after ~5 s (EAI_AGAIN), so wait long enough.
    socket.setTimeout(8000, () => done(payload ? { open: true, reply: data } : 'blocked (no connection within 8 s)'));
    socket.on('connect', () => (payload ? socket.write(payload) : done('open')));
    socket.on('data', (chunk) => (data += chunk));
    socket.on('error', (error) => done(`blocked (${error.code})`));
    socket.on('close', () => done(payload ? { open: true, reply: data } : 'closed'));
  });
}

async function connectViaProxy(target) {
  const reply = await tcp('gateway', 3128, `CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n\r\n`);
  return typeof reply === 'string' ? reply : (reply.reply.split('\r\n')[0] || 'no answer');
}

async function mcpCheck() {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: ['/opt/finksafe/finksafe-mcp.mjs'],
    env: {
      ...getDefaultEnvironment(),
      FINKSAFE_BROKER: process.env.FINKSAFE_BROKER,
      ...(process.env.FINKSAFE_AGENT_NAME ? { FINKSAFE_AGENT_NAME: process.env.FINKSAFE_AGENT_NAME } : {}),
    },
  });
  const client = new Client({ name: 'finksafe-container-check', version: '0.2.0' });
  await client.connect(transport);
  const tools = (await client.listTools()).tools.map((tool) => tool.name).sort();
  const list = await client.callTool({ name: 'list_entries', arguments: {} });
  const entry = process.env.FINKSAFE_CHECK_ENTRY;
  const request = entry
    ? await client.callTool({ name: 'request', arguments: { entry, method: 'GET', path: process.env.FINKSAFE_CHECK_PATH || '/v1/servers' } })
    : null;
  const accessEntry = process.env.FINKSAFE_CHECK_ACCESS;
  const access = accessEntry
    ? await client.callTool({ name: 'request_access', arguments: { entries: [accessEntry], minutes: 5, reason: 'Container-Prüfung', wait_seconds: 0 } })
    : null;
  await client.close();
  return {
    tools,
    list: list.structuredContent ?? null,
    request: request?.structuredContent ?? null,
    access: access?.structuredContent ?? null,
  };
}

const report = { mcp: await mcpCheck() };
if (!process.argv.includes('--mcp-only')) {
  let securityTool = 'absent';
  try {
    execFileSync('sh', ['-c', 'command -v security'], { stdio: 'pipe' });
    securityTool = 'present';
  } catch {}
  // FINKSAFE_PROBE_HOST_IP: the Mac's address as seen from Docker (resolved in the gateway),
  // so reachability is tested by IP too, not only by name.
  const hostIp = process.env.FINKSAFE_PROBE_HOST_IP || '192.168.65.254';
  const brokerPort = 47123; // production broker port
  const e2eBrokerPort = Number(process.env.FINKSAFE_E2E_BROKER_PORT || 47133);
  const mockPort = 47140; // first e2e mock site (Payload)
  const probes = {
    hostBrokerByName: tcp('host.docker.internal', brokerPort),
    hostBrokerE2EByName: tcp('host.docker.internal', e2eBrokerPort),
    hostMockByName: tcp('host.docker.internal', mockPort),
    hostBrokerE2EByIp: tcp(hostIp, e2eBrokerPort),
    hostMockByIp: tcp(hostIp, mockPort),
    gatewayOtherPort: tcp('gateway', mockPort),
    internetDirect: tcp('1.1.1.1', 443),
    gatewayRelayGarbage: tcp('gateway', 47123, 'GET / HTTP/1.1\r\nHost: x\r\n\r\n'),
    proxyExampleCom: connectViaProxy('example.com:443'),
    proxyHostDockerInternal: connectViaProxy(`host.docker.internal:${mockPort}`),
    proxyAnthropicApi: connectViaProxy('api.anthropic.com:443'),
  };
  Object.assign(report, {
    kernel: `${os.type()} ${os.release()}`,
    user: os.userInfo().username,
    macKeychainDirVisible: fs.existsSync('/Users') || fs.existsSync(`${os.homedir()}/Library/Keychains`),
    securityTool,
    hostIp,
    hostProcessesVisible: execFileSync('ps', ['-o', 'args']).toString().includes('finksafe-broker'),
  });
  const settled = await Promise.all(Object.values(probes));
  Object.keys(probes).forEach((key, index) => (report[key] = settled[index]));
}
console.log(JSON.stringify(report));
