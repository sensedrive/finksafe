// Runs inside the agent container (node --input-type=module -e, working directory /opt/finksafe for the MCP SDK):
// finksafe_toolbox and finksafe_exec through the gateway with a real MCP client. Prints one JSON object with the
// tool list and the exec reply (fs-e2e-tool prints only length and SHA-256 of the token, never the token).
// Env: FINKSAFE_EXEC_ENTRY (entry for the command), FINKSAFE_AGENT_NAME, FINKSAFE_BROKER (gateway, set by compose).
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport, getDefaultEnvironment } from '@modelcontextprotocol/sdk/client/stdio.js';

const transport = new StdioClientTransport({
  command: process.execPath,
  args: ['/opt/finksafe/finksafe-mcp.mjs'],
  env: { ...getDefaultEnvironment(), FINKSAFE_BROKER: process.env.FINKSAFE_BROKER, FINKSAFE_AGENT_NAME: process.env.FINKSAFE_AGENT_NAME ?? '' },
});
const client = new Client({ name: 'finksafe-container-exec', version: '0.2.0' });
await client.connect(transport);
const toolbox = await client.callTool({ name: 'finksafe_toolbox', arguments: {} });
// Waits for the human (the test approves over the control pipe meanwhile).
const exec = await client.callTool({
  name: 'finksafe_exec',
  arguments: { entry: process.env.FINKSAFE_EXEC_ENTRY, argv: ['fs-e2e-tool', '--label', 'container'], reason: 'Container-Prüfung', wait_seconds: 60 },
});
await client.close();
console.log(JSON.stringify({ toolbox: toolbox.structuredContent ?? null, exec: exec.structuredContent ?? null }));
