/**
 * Legit client — full-permission agent with valid Bolyra proof.
 * Both read and write tools succeed.
 */
import { spawn } from 'child_process';
import * as readline from 'readline';
import { ALLOWED } from './checks';
import { SHIELD_BIN, MOCK_SERVER, CONFIG, DEMO_DIR, printHeader, expectResult, finish, jsonRpcInit, jsonRpcCall, proveFullAccess, tick } from './shared';


async function main() {
  printHeader('Scenario 2: Legit Agent (full permissions)');

  const auth = await proveFullAccess();
  console.log(`  Proof bundle generated (v=${auth.bundle.v}, dev=${!!auth.bundle._dev})\n`);

  const shield = spawn('node', [SHIELD_BIN, '--server', MOCK_SERVER, '--config', CONFIG], {
    cwd: DEMO_DIR,
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  const queue: Array<(v: any) => void> = [];
  const rl = readline.createInterface({ input: shield.stdout! });
  rl.on('line', (line) => {
    try {
      const parsed = JSON.parse(line);
      const resolver = queue.shift();
      if (resolver) resolver(parsed);
    } catch {}
  });

  function send(msg: string): Promise<any> {
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('timeout')), 5000);
      queue.push((v) => { clearTimeout(t); resolve(v); });
      shield.stdin!.write(msg + '\n');
    });
  }

  await new Promise<void>(r => shield.stderr!.once('data', () => setTimeout(r, 500)));
  await send(jsonRpcInit(1));

  console.log('  Calling search_recent_posts with proof...');
  const call2 = JSON.parse(jsonRpcCall(2, 'search_recent_posts', { query: 'bolyra' }));
  call2.params._meta = { bolyra: auth.bundle };
  const res1 = await send(JSON.stringify(call2));
  expectResult('search_recent_posts', res1, ALLOWED);

  await tick(); // ensure unique nonce
  const auth2 = await proveFullAccess();
  console.log('  Calling add_bookmark with proof...');
  const call3 = JSON.parse(jsonRpcCall(3, 'add_bookmark', { post_id: '456' }));
  call3.params._meta = { bolyra: auth2.bundle };
  const res2 = await send(JSON.stringify(call3));
  expectResult('add_bookmark', res2, ALLOWED);

  await tick();
  const auth3 = await proveFullAccess();
  console.log('  Calling create_article with proof...');
  const call4 = JSON.parse(jsonRpcCall(4, 'create_article', { title: 'Hello from Bolyra', body: 'ZKP-authenticated post' }));
  call4.params._meta = { bolyra: auth3.bundle };
  const res3 = await send(JSON.stringify(call4));
  expectResult('create_article', res3, ALLOWED);

  shield.kill('SIGTERM');
  finish('All 3 calls allowed. Full-permission agent passes all policy checks.');
}

main().catch(e => { console.error(e); process.exit(1); });
