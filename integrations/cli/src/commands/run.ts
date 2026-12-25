/**
 * bolyra run — spawn a local stdio MCP server behind an HTTP listener on the
 * loopback interface (127.0.0.1), with mock (dev) verification of tool calls.
 *
 * Dev mode only: run has no credential resolver, so without --dev it refuses
 * to start (see the guard in run()).
 *
 * Usage:
 *   bolyra run --dev -- npx @modelcontextprotocol/server-filesystem /tmp
 *   bolyra run --port 8787 --dev -- node my-server.js
 *   bolyra run --dev --policy run-policy.yaml -- npx some-mcp-server
 */

import { spawn, ChildProcess } from 'child_process';
import * as http from 'http';
import * as readline from 'readline';
import { parseArgs } from 'node:util';
import type { AddressInfo } from 'net';

/**
 * The listener binds to IPv4 loopback only. Passing no host to
 * `server.listen` binds every interface, which would expose the wrapped
 * server to the network.
 */
const LISTEN_HOST = '127.0.0.1';

const HELP = `
bolyra run — run a local stdio MCP server with mock verification (--dev required)

Usage:
  bolyra run --dev [options] -- <server command>

Options:
  --port <n>       HTTP port on 127.0.0.1 (default: 4100)
  --dev            Dev mode (mock verification, no real ZKP). Required: see below
  --policy <path>  Policy YAML file (supported fields below)
  --help           Show this help

The HTTP listener binds to 127.0.0.1 (loopback) only.

This command has no credential resolver, so it cannot verify production
(non-dev) proof bundles. Without --dev it refuses to start. Dev mode accepts
dev bundles with mock verification and is for local testing only. For
production verification, use @bolyra/mcp with a resolveCredential.

Policy file. Only these fields are supported. Any other field, including
minScore and maxChainDepth, is a startup error rather than being ignored:
  defaultDeny: <true|false>     true = deny every tool not listed under tools
  tools:
    <tool name>:
      requireBitmask: <int>     permission bits the caller must hold
    <tool name>: {}             listed, no bitmask requirement
A full Shield configuration (shield.yaml with devMode, nonce, receipts) is
rejected. Write a separate run-policy.yaml, or run the server under
@bolyra/shield.

Examples:
  bolyra run --dev -- npx @modelcontextprotocol/server-filesystem /tmp
  bolyra run --port 8787 --dev -- node my-server.js
  bolyra run --dev --policy run-policy.yaml -- npx some-mcp-server
`.trim();

/** The subset of a Shield policy file that `bolyra run` enforces. */
export interface RunPolicy {
  /** true = a tool that is not an own key of `tools` is denied. */
  defaultDeny: boolean;
  /** Null-prototype map, so inherited names (`constructor`, `__proto__`) never match. */
  tools: Record<string, { requireBitmask?: bigint }>;
}

const POLICY_TOP_LEVEL_FIELDS = ['defaultDeny', 'tools'];
const POLICY_TOOL_FIELDS = ['requireBitmask'];
const POLICY_SUPPORTED =
  'bolyra run supports only: defaultDeny (boolean) and tools.<name>.requireBitmask (non-negative integer)';

function isPlainMapping(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function parseBitmask(value: unknown, tool: string): bigint {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) {
    return BigInt(value);
  }
  if (typeof value === 'string' && /^(\d+|0x[0-9a-fA-F]+|0b[01]+|0o[0-7]+)$/.test(value)) {
    return BigInt(value);
  }
  throw new Error(
    `tools.${tool}.requireBitmask must be a non-negative integer, got ${JSON.stringify(value)}`,
  );
}

/**
 * Validate a parsed policy document. Throws on anything `bolyra run` does not
 * enforce: a field that is accepted but ignored reads as a control that is in
 * force when it is not.
 */
export function parseRunPolicy(config: unknown): RunPolicy {
  if (!isPlainMapping(config)) {
    throw new Error(`policy must be a YAML mapping. ${POLICY_SUPPORTED}`);
  }
  for (const key of Object.keys(config)) {
    if (!POLICY_TOP_LEVEL_FIELDS.includes(key)) {
      throw new Error(`unsupported policy field "${key}". ${POLICY_SUPPORTED}`);
    }
  }

  let defaultDeny = false;
  if (Object.hasOwn(config, 'defaultDeny')) {
    if (typeof config.defaultDeny !== 'boolean') {
      throw new Error(`defaultDeny must be true or false, got ${JSON.stringify(config.defaultDeny)}`);
    }
    defaultDeny = config.defaultDeny;
  }

  const tools: RunPolicy['tools'] = Object.create(null);
  if (Object.hasOwn(config, 'tools')) {
    if (!isPlainMapping(config.tools)) {
      throw new Error('tools must be a mapping of tool name to policy');
    }
    for (const [name, pol] of Object.entries(config.tools)) {
      if (!isPlainMapping(pol)) {
        throw new Error(
          `tools.${name} must be a mapping: set requireBitmask, or use {} to list the tool with no bitmask requirement`,
        );
      }
      for (const key of Object.keys(pol)) {
        if (!POLICY_TOOL_FIELDS.includes(key)) {
          throw new Error(`unsupported policy field "tools.${name}.${key}". ${POLICY_SUPPORTED}`);
        }
      }
      tools[name] = Object.hasOwn(pol, 'requireBitmask')
        ? { requireBitmask: parseBitmask(pol.requireBitmask, name) }
        : {};
    }
  }

  return { defaultDeny, tools };
}

export async function run(argv: string[]): Promise<void> {
  // Split on '--' to separate bolyra args from server command
  const dashIdx = argv.indexOf('--');
  const bolyraArgs = dashIdx >= 0 ? argv.slice(0, dashIdx) : argv;
  const serverArgs = dashIdx >= 0 ? argv.slice(dashIdx + 1) : [];

  let parsed;
  try {
    parsed = parseArgs({
      args: bolyraArgs,
      options: {
        port: { type: 'string', default: '4100' },
        dev: { type: 'boolean', default: false },
        policy: { type: 'string' },
        help: { type: 'boolean', default: false },
      },
      strict: true,
    });
  } catch (err) {
    console.error(`Error: ${(err as Error).message}`);
    process.exit(1);
  }

  if (parsed.values.help || serverArgs.length === 0) {
    console.log(HELP);
    if (serverArgs.length === 0 && !parsed.values.help) {
      console.error('\nError: server command required after --');
    }
    process.exit(parsed.values.help ? 0 : 1);
  }

  const port = parseInt(parsed.values.port as string, 10);
  const devMode = parsed.values.dev as boolean;
  const policyPath = parsed.values.policy as string | undefined;

  // Load policy if provided
  let policy: RunPolicy = { defaultDeny: false, tools: Object.create(null) };
  // `!== undefined`, not truthiness: an explicitly supplied empty path
  // (--policy "" or --policy=) must not fall back to the no-policy default.
  if (policyPath !== undefined) {
    if (policyPath === '') {
      console.error('Error: --policy requires a file path (got an empty value)');
      process.exit(1);
    }
    try {
      const fs = await import('fs');
      const { parse } = await import('yaml');
      const raw = fs.readFileSync(policyPath, 'utf-8');
      policy = parseRunPolicy(parse(raw));
    } catch (err) {
      console.error(`Error loading policy ${policyPath}: ${(err as Error).message}`);
      process.exit(1);
    }
  }
  const toolPolicy = policy.tools;

  // Lazy-import verification from @bolyra/mcp
  const { verifyBundle, checkToolPolicy, MemoryNonceStore } = await import('@bolyra/mcp');
  const nonceStore = new MemoryNonceStore();

  const mcpConfig: any = {
    devMode,
    network: 'base-sepolia',
    nonceStore,
    toolPolicy,
    maxProofAge: 300,
  };

  // Fail closed at startup. Outside dev mode @bolyra/mcp's verifyBundle needs
  // config.resolveCredential and throws without one. This command has no way
  // to configure a resolver, so a production-mode run could never allow a
  // tool call. Refuse to start instead of presenting a listener that looks
  // production-ready. No resolver is invented and dev mode is never implied.
  if (!devMode && typeof mcpConfig.resolveCredential !== 'function') {
    console.error(
      'Error: bolyra run cannot verify production (non-dev) proof bundles: ' +
      'this command has no credential resolver. Refusing to start.\n' +
      '  For local testing with dev bundles (mock verification, not for production), pass --dev.\n' +
      '  For production verification, use @bolyra/mcp with a resolveCredential.',
    );
    process.exit(1);
  }

  // Spawn the child MCP server
  const serverCmd = serverArgs[0];
  const serverCmdArgs = serverArgs.slice(1);
  const child: ChildProcess = spawn(serverCmd, serverCmdArgs, {
    stdio: ['pipe', 'pipe', 'inherit'],
  });

  child.on('error', (err) => {
    console.error(`Failed to start server: ${err.message}`);
    process.exit(1);
  });

  // Track pending requests (id -> response callback)
  const pending = new Map<string | number, (body: any) => void>();
  let nextInternalId = 1;

  // Read responses from child
  const childReader = readline.createInterface({ input: child.stdout! });
  childReader.on('line', (line: string) => {
    try {
      const msg = JSON.parse(line);
      const resolver = pending.get(msg.id);
      if (resolver) {
        pending.delete(msg.id);
        resolver(msg);
      }
    } catch { /* ignore */ }
  });

  // Send request to child and wait for response
  function sendToChild(msg: any): Promise<any> {
    return new Promise((resolve, reject) => {
      const id = msg.id ?? nextInternalId++;
      const toSend = { ...msg, id };
      const timeout = setTimeout(() => {
        pending.delete(id);
        reject(new Error('Child server timeout'));
      }, 30000);
      pending.set(id, (resp) => {
        clearTimeout(timeout);
        resolve(resp);
      });
      child.stdin!.write(JSON.stringify(toSend) + '\n');
    });
  }

  // HTTP server
  const server = http.createServer(async (req, res) => {
    // Health check
    if (req.method === 'GET' && req.url === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', uptime: process.uptime() }));
      return;
    }

    // Only accept POST
    if (req.method !== 'POST') {
      res.writeHead(405, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Method not allowed' }));
      return;
    }

    // Read body
    let body = '';
    req.on('data', (chunk: Buffer) => { body += chunk.toString(); });
    req.on('end', async () => {
      let msg: any;
      try {
        msg = JSON.parse(body);
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }));
        return;
      }

      const method = msg?.method;

      // Auth-exempt methods
      if (method !== 'tools/call') {
        try {
          const childResp = await sendToChild(msg);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(childResp));
        } catch (err) {
          res.writeHead(502, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code: -32000, message: 'Server error' } }));
        }
        return;
      }

      // Extract proof from Authorization header or _meta.bolyra
      let bundle: any;
      const authHeader = req.headers['authorization'];
      if (authHeader && typeof authHeader === 'string' && authHeader.startsWith('Bolyra ')) {
        try {
          bundle = JSON.parse(Buffer.from(authHeader.slice(7), 'base64').toString());
        } catch { /* fall through to _meta */ }
      }
      if (!bundle) {
        bundle = msg?.params?._meta?.bolyra;
      }

      if (!bundle) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code: -32000, message: 'Bolyra auth required: missing proof bundle' } }));
        process.stderr.write(JSON.stringify({ decision: 'deny', toolName: msg?.params?.name, reason: 'missing proof', timestamp: new Date().toISOString() }) + '\n');
        return;
      }

      // Verify + policy. Anything thrown here is a denial: the caller gets a
      // JSON-RPC error and the call is not forwarded. The error text is not
      // returned or logged.
      const toolName = msg?.params?.name ?? '';
      let authCtx: Awaited<ReturnType<typeof verifyBundle>>;
      try {
        authCtx = await verifyBundle(bundle, mcpConfig);
        if (!authCtx.verified) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code: -32000, message: `Bolyra auth failed: ${authCtx.reason}` } }));
          process.stderr.write(JSON.stringify({ decision: 'deny', toolName: msg?.params?.name, reason: authCtx.reason, timestamp: new Date().toISOString() }) + '\n');
          return;
        }

        // Default-deny: explicit membership only, decided on the name the caller
        // actually sent. Object.hasOwn on a string name, so inherited properties
        // and coerced non-string names never match; and the raw name, not the
        // display fallback, so a missing or null name never matches a policy
        // that lists the empty-string key.
        const sentName: unknown = msg?.params?.name;
        if (policy.defaultDeny && !(typeof sentName === 'string' && Object.hasOwn(toolPolicy, sentName))) {
          res.writeHead(403, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code: -32001, message: 'Bolyra policy denied: tool not in policy (defaultDeny enabled)' } }));
          process.stderr.write(JSON.stringify({ decision: 'deny', toolName, reason: 'defaultDeny: tool not in policy', timestamp: new Date().toISOString() }) + '\n');
          return;
        }

        // Check tool policy
        const decision = checkToolPolicy(toolName, authCtx, mcpConfig);
        if (!decision.allowed) {
          res.writeHead(403, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code: -32001, message: `Bolyra policy denied: ${decision.reason}` } }));
          process.stderr.write(JSON.stringify({ decision: 'deny', toolName, reason: decision.reason, timestamp: new Date().toISOString() }) + '\n');
          return;
        }
      } catch (err) {
        if (!res.headersSent) {
          res.writeHead(500, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: msg?.id ?? null, error: { code: -32603, message: 'Bolyra auth error: verification could not be completed; request denied' } }));
        }
        // Stable reason only. Decision lines are exported and copied into
        // other files (bolyra observe), and an exception message can carry
        // caller-supplied input, so the message is not written anywhere. A
        // separate plain-text line names the error class for the operator.
        process.stderr.write(JSON.stringify({ decision: 'deny', toolName: msg?.params?.name, reason: 'verifier_error', timestamp: new Date().toISOString() }) + '\n');
        const errorClass = err instanceof Error && /^[A-Za-z][A-Za-z0-9]{0,63}$/.test(err.name) ? err.name : 'unknown';
        process.stderr.write(`bolyra run: verifier error (${errorClass}); detail withheld\n`);
        return;
      }

      // Authorized — forward to child
      try {
        const childResp = await sendToChild(msg);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(childResp));
        process.stderr.write(JSON.stringify({ decision: 'allow', toolName, did: authCtx.did, score: authCtx.score, timestamp: new Date().toISOString() }) + '\n');
      } catch (err) {
        res.writeHead(502, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code: -32000, message: 'Server error' } }));
      }
    });
  });

  server.listen(port, LISTEN_HOST, () => {
    const bound = server.address() as AddressInfo;
    const endpoint = `http://${bound.address}:${bound.port}`;
    const policyCount = Object.keys(toolPolicy).length;
    console.log(`@bolyra/cli — run`);
    console.log(`  MCP endpoint: ${endpoint}`);
    console.log(`  Server:       ${serverArgs.join(' ')}`);
    console.log('  Verification: local mock verification (--dev); not for production');
    console.log(`  Transport:    stdio → http`);
    const unlisted = policy.defaultDeny ? 'unlisted tools denied (defaultDeny)' : 'unlisted tools pass for verified callers';
    console.log(`  Policies:     ${policyCount} tools, ${unlisted}`);
    console.log(`  Receipts:     stderr`);
    console.log(`  Health:       ${endpoint}/healthz`);
    console.log('');
  });

  // Cleanup
  child.on('exit', (code) => {
    server.close();
    process.exit(code ?? 0);
  });

  process.on('SIGTERM', () => {
    child.kill('SIGTERM');
    server.close();
  });

  process.on('SIGINT', () => {
    child.kill('SIGTERM');
    server.close();
  });
}
