import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { mkdtempSync, rmSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { once } from 'node:events';
import net from 'node:net';
import http from 'node:http';
import { createOperations } from '../operations.mjs';
import { expectedProfileDigest } from '../endpoint.mjs';
import {
  generateSigningKeys,
  signArchive,
  verifyManifest,
  installVerifiedRelease,
} from '../release-tools.mjs';
import { attachGateway } from '../access-gateway.mjs';
const devices = ['pilot', 'fleet'].map((id) => ({
  id,
  name: id,
  platform: 'linux',
  environment: 'vm',
  enabled: true,
  group: 'team',
  sites: ['work.company.example'],
}));
function testOps(t) {
  const folder = mkdtempSync(join(tmpdir(), 'shield-company-'));
  const db = new DatabaseSync(':memory:');
  t.after(() => {
    db.close();
    rmSync(folder, { recursive: true, force: true });
  });
  db.exec(
    'CREATE TABLE policy(id INTEGER PRIMARY KEY,rev INTEGER,body TEXT); CREATE TABLE deployment(target TEXT PRIMARY KEY,rev INTEGER,at TEXT)',
  );
  const initial = {
    devices,
    groups: [{ id: 'team', name: 'Staff', resources: [] }],
    resources: [{ id: 'portal', name: 'Portal', host: 'service.company.example', port: 443 }],
    blocked: [],
  };
  db.prepare('INSERT INTO policy VALUES(1,0,?)').run(JSON.stringify(initial));
  const read = () => {
    const r = db.prepare('SELECT * FROM policy').get();
    return { revision: r.rev, policy: JSON.parse(r.body) };
  };
  const events = [];
  const env = {
    SHIELD_ACCESS_CERT: 'cert',
    SHIELD_ACCESS_KEY: 'key',
    SHIELD_RELEASE_DIR: folder,
    SHIELD_RELEASE_PUBLIC_KEY: join(folder, 'trusted.pub'),
  };
  const ops = createOperations(db, { read, audit: (m, a) => events.push([m, a]), env });
  return { folder, db, ops, read, events };
}
const report = (version = '0.3.0') => ({
  version,
  os: 'linux',
  encryption: 'unknown',
  firewall: 'enabled',
  profileDigest: null,
});
test('history restores a new revision, previews per-device grants, and preserves observed revision on subsequent edits', (t) => {
  const { db, ops, read } = testOps(t);
  db.exec("INSERT INTO deployment VALUES('access',0,'now')");
  const p = read().policy;
  p.groups[0].resources.push('portal');
  ops.save(p, 0, 'user-a', 'Saved');
  const initial = ops.revision(0);
  assert.equal(ops.snapshot().impact.added.length, 2);
  assert.ok(ops.snapshot().impact.added.every((g) => g.endsWith('tag:app-portal tcp:443')));
  const v = report();
  v.profileDigest = expectedProfileDigest(p, p.devices[0]);
  ops.checkin(p.devices[0], v);
  ops.save(initial, 1, 'user-b', 'Restored');
  assert.equal(ops.snapshot().health[0].matchesRevision, 1);
  assert.equal(read().revision, 2);
  assert.deepEqual(ops.snapshot().impact.added, []);
  assert.throws(() => ops.save(p, 1, 'stale', 'Saved'), /Reload/);
});
test('scoped credentials rotate, expire on identity change, and prevent cross-device reports', (t) => {
  const { ops, read } = testOps(t);
  const p = read().policy;
  const raw = ops.token('pilot', 'report', 'support').token;
  assert.equal(ops.authenticate('Bearer ' + raw, 'report').id, 'pilot');
  assert.throws(() => ops.authenticate('Bearer ' + raw, 'access'));
  ops.token('pilot', 'report', 'support');
  assert.throws(() => ops.authenticate('Bearer ' + raw, 'report'));
  const raw2 = ops.token('pilot', 'access', 'admin').token;
  p.devices[0].enabled = false;
  ops.save(p, 0, 'admin', 'Saved');
  assert.throws(() => ops.authenticate('Bearer ' + raw2, 'access'));
});
test('temporary approval selects stored resource, ends at deadline and can be revoked', (t) => {
  const { db, ops } = testOps(t);
  const { id } = ops.leaseRequest(
    { device: 'pilot', resource: 'portal', minutes: 120, reason: 'contract' },
    'requester',
  );
  assert.equal(ops.liveLease('pilot', 'portal'), undefined);
  ops.leaseDecision(id, 'approve', 'approver');
  assert.equal(ops.liveLease('pilot', 'portal').host, 'service.company.example');
  assert.equal(ops.liveLease('fleet', 'portal'), undefined);
  db.prepare('UPDATE lease SET expires=? WHERE id=?').run(Date.now() - 1, id);
  assert.equal(ops.liveLease('pilot', 'portal'), undefined);
  assert.equal(ops.snapshot().leases[0].effective, 'expired');
  ops.leaseDecision(id, 'revoke', 'approver');
  assert.equal(ops.snapshot().leases[0].effective, 'revoked');
});
function fixtureArchive(folder) {
  const pkg = { name: 'personal-network-shield', version: '0.4.0', bin: { shield: './cli.mjs' } };
  const entries = [];
  for (const [path, data] of [
    ['package/package.json', JSON.stringify(pkg)],
    ['package/cli.mjs', 'console.log("test")'],
  ]) {
    const head = Buffer.alloc(512);
    head.write(path);
    head.write(Buffer.byteLength(data).toString(8).padStart(11, '0'), 124);
    head[156] = 48;
    const bytes = Buffer.alloc(512);
    bytes.write(data);
    entries.push(head, bytes);
  }
  const path = join(folder, 'personal-network-shield-0.4.0.tgz');
  writeFileSync(path, gzipSync(Buffer.concat([...entries, Buffer.alloc(1024)])));
  return path;
}
test('signed rollout verifies content, isolates pilots, gates promotion on confirmation and stops offers when paused', (t) => {
  const { ops, folder, read } = testOps(t);
  const priv = join(folder, 'signing.key'),
    pub = join(folder, 'trusted.pub');
  generateSigningKeys(priv, pub);
  const archive = fixtureArchive(folder),
    envelope = signArchive(archive, readFileSync(priv));
  const forged = structuredClone(envelope);
  forged.manifest.sha256 = '0'.repeat(64);
  assert.throws(() => verifyManifest(forged, readFileSync(pub)), /signature/);
  const { id } = ops.campaign({ envelope, pilots: ['pilot'] }, 'admin'),
    [pilot, fleet] = read().policy.devices;
  assert.equal(ops.checkin(fleet, report()).update, null);
  assert.equal(ops.checkin(pilot, report()).update.id, id);
  assert.throws(() => ops.fetchArchive(fleet, id));
  assert.deepEqual(ops.fetchArchive(pilot, id), readFileSync(archive));
  ops.recordUpdate(pilot, id, false);
  assert.throws(() => ops.transition(id, 'promote', 'admin'));
  ops.recordUpdate(pilot, id, true);
  assert.throws(() => ops.transition(id, 'promote', 'admin'));
  ops.checkin(pilot, report('0.4.0'));
  ops.transition(id, 'promote', 'admin');
  assert.equal(ops.checkin(fleet, report()).update.id, id);
  ops.transition(id, 'pause', 'admin');
  assert.throws(() => ops.fetchArchive(fleet, id));
  ops.transition(id, 'resume', 'admin');
  assert.equal(ops.checkin(fleet, report()).update, null);
  assert.throws(
    () =>
      installVerifiedRelease({
        envelope,
        archivePath: archive,
        publicKeyPem: readFileSync(pub),
        currentVersion: '0.4.0',
      }),
    /newer/,
  );
  writeFileSync(archive, Buffer.alloc(envelope.manifest.size));
  assert.throws(() => ops.fetchArchive(pilot, id), /digest/);
});
test('gateway closes an established TCP connection on expiry', { timeout: 5000 }, async (t) => {
  const upstream = net.createServer((s) => s.pipe(s));
  upstream.listen(0, '127.0.0.1');
  await once(upstream, 'listening');
  const gateway = http.createServer();
  const expires = Date.now() + 600;
  const lease = { id: 1, host: '127.0.0.1', port: upstream.address().port, expires };
  attachGateway(
    gateway,
    {
      authenticate: () => ({ id: 'pilot' }),
      liveLease: () => (Date.now() < expires ? lease : null),
    },
    () => {},
  );
  gateway.listen(0, '127.0.0.1');
  await once(gateway, 'listening');
  t.after(() => {
    gateway.close();
    upstream.close();
  });
  const req = http.request({
    host: '127.0.0.1',
    port: gateway.address().port,
    path: '/access/portal',
    method: 'CONNECT',
  });
  req.end();
  const [response, socket] = await once(req, 'connect');
  assert.equal(response.statusCode, 200);
  socket.write('hello');
  const [data] = await once(socket, 'data');
  assert.equal(data.toString(), 'hello');
  await once(socket, 'close');
  assert.ok(Date.now() >= expires - 10);
  const denied = http.request({
    host: '127.0.0.1',
    port: gateway.address().port,
    path: '/access/portal',
    method: 'CONNECT',
  });
  denied.end();
  const [r, s] = await once(denied, 'connect');
  assert.equal(r.statusCode, 403);
  s.destroy();
});
