import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync, spawn } from 'node:child_process';
import { mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { createServer } from 'node:net';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('../cli.mjs', import.meta.url));
test(
  'CLI initializes an independent company instance and issues working login links',
  { timeout: 20000 },
  async (t) => {
    const sandbox = await mkdtemp(join(tmpdir(), 'shield-cli-'));
    const home = join(sandbox, 'company');
    const env = { ...process.env, SHIELD_HOME: home };
    delete env.SHIELD_PORT;
    delete env.SHIELD_STATE_DIR;
    const run = (...args) =>
      spawnSync(process.execPath, [cli, ...args], { env, cwd: sandbox, encoding: 'utf8' });
    let server;
    t.after(async () => {
      if (server && server.exitCode === null && !server.signalCode) {
        const stopped = once(server, 'exit');
        server.kill();
        await stopped;
      }
      await rm(sandbox, { recursive: true, force: true });
    });
    assert.equal(run('--help').status, 0);
    assert.equal(run('login').status, 1);
    assert.equal(existsSync(home), false);
    assert.equal(run('init').status, 0);
    const probe = createServer().listen(0, '127.0.0.1');
    await once(probe, 'listening');
    const port = probe.address().port;
    await new Promise((resolve) => probe.close(resolve));
    const config = 'SHIELD_PORT=' + port + '\n';
    await writeFile(join(home, '.env'), config);
    await writeFile(join(home, 'network', 'control.compose.yaml'), 'company-owned edits');
    assert.equal(run('init').status, 0);
    assert.equal(await readFile(join(home, '.env'), 'utf8'), config);
    assert.equal(
      await readFile(join(home, 'network', 'control.compose.yaml'), 'utf8'),
      'company-owned edits',
    );
    server = spawn(process.execPath, [cli, 'start'], {
      env,
      cwd: sandbox,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const [ready] = await Promise.race([
      once(server.stdout, 'data'),
      once(server, 'exit').then(() => {
        throw Error('CLI start failed');
      }),
    ]);
    assert.match(String(ready), /Shield is listening/);
    assert.doesNotMatch(String(ready), /login=/);
    const link = run('login');
    assert.equal(link.status, 0);
    const url = new URL(link.stdout.trim());
    assert.equal(url.port, String(port));
    const login = await fetch(url.origin + '/api/login', {
      method: 'POST',
      headers: { Origin: url.origin, 'Content-Type': 'application/json' },
      body: JSON.stringify({ key: url.hash.slice(7) }),
    });
    assert.equal(login.status, 200);
    assert.ok(existsSync(join(home, 'state', 'shield.sqlite')));
  },
);

test('endpoint CLI validates controller and device arguments before enrollment', () => {
  const result = spawnSync(
    process.execPath,
    [
      cli,
      'enroll',
      '--controller',
      'http://untrusted.example',
      '--device',
      'pilot',
      '--key-file',
      'missing',
    ],
    { encoding: 'utf8' },
  );
  assert.equal(result.status, 1);
  assert.match(result.stderr, /HTTPS controller/);
});
