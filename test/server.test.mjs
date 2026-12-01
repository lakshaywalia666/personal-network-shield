import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { blank } from '../policy.mjs';

test('loopback login, origin checks, revision conflicts, persistence and audit', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'shield-test-'));
  const probe = createServer();
  probe.listen(0, '127.0.0.1');
  await once(probe, 'listening');
  const port = probe.address().port;
  await new Promise((resolve) => probe.close(resolve));
  const origin = 'http://127.0.0.1:' + port;
  let child;
  const stop = async () => {
    if (child && child.exitCode === null && !child.signalCode) {
      const end = once(child, 'exit');
      child.kill();
      await end;
    }
  };
  t.after(async () => {
    await stop();
    await rm(dir, { recursive: true, force: true });
  });
  async function start() {
    child = spawn(process.execPath, [fileURLToPath(new URL('../server.mjs', import.meta.url))], {
      env: { ...process.env, SHIELD_PORT: String(port), SHIELD_STATE_DIR: dir },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const key = await new Promise((resolve, reject) => {
      let output = '';
      child.once('exit', () => reject(new Error('Server exited')));
      child.stdout.on('data', (chunk) => {
        output += chunk;
        const match = output.match(/#login=([\w-]+)\n/);
        if (match) resolve(match[1]);
      });
    });
    const login = () =>
      fetch(origin + '/api/login', {
        method: 'POST',
        headers: { Origin: origin, 'Content-Type': 'application/json' },
        body: JSON.stringify({ key }),
      });
    const auth = await login();
    assert.equal(auth.status, 200);
    assert.equal((await login()).status, 401);
    return auth.headers.get('set-cookie').split(';')[0];
  }
  let cookie = await start();
  assert.equal((await fetch(origin + '/api/state')).status, 401);
  const request = (method, referer, body) =>
    fetch(origin + '/api/policy', {
      method,
      headers: { Cookie: cookie, Origin: referer, 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
  const policy = blank();
  policy.blocked = ['ads.corp.example'];
  assert.equal(
    (await request('PUT', 'https://external.example', { policy, revision: 0 })).status,
    403,
  );
  assert.equal((await request('PUT', origin, { policy, revision: 0 })).status, 200);
  assert.equal((await request('PUT', origin, { policy, revision: 0 })).status, 409);
  const pending = await fetch(origin + '/api/publish/dns', {
    method: 'POST',
    headers: { Cookie: cookie, Origin: origin, 'Content-Type': 'application/json' },
    body: '{"revision":0}',
  });
  assert.equal(pending.status, 409);
  await stop();
  cookie = await start();
  const r = await (await fetch(origin + '/api/state', { headers: { Cookie: cookie } })).json();
  assert.deepEqual(r.policy, policy);
  assert.equal(r.revision, 1);
  assert.ok(r.events.find((e) => e.message.includes('revision 1')));
});
