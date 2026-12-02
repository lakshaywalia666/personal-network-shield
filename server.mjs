import http from 'node:http';
import https from 'node:https';
import { randomBytes, createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { ensurePrivateDirectory } from './private-dir.mjs';
import { blank, validate, accessPolicy, dnsRules } from './policy.mjs';
import { configured, publish } from './integrations.mjs';
import { intuneTargets, sendWindows } from './windows.mjs';
import { platforms, environments } from './platforms.mjs';
import { deviceExport, enrollmentGuide } from './device-exports.mjs';
import { createSso, mayWrite } from './sso.mjs';
import { createOperations } from './operations.mjs';
import { attachGateway } from './access-gateway.mjs';

const root = dirname(fileURLToPath(import.meta.url));
const dir = resolve(process.env.SHIELD_STATE_DIR || join(root, '.state'));
ensurePrivateDirectory(dir);
const db = new DatabaseSync(join(dir, 'shield.sqlite'));
db.exec(
  'PRAGMA journal_mode=WAL; PRAGMA busy_timeout=3000; CREATE TABLE IF NOT EXISTS policy(id INTEGER PRIMARY KEY, rev INTEGER, body TEXT); CREATE TABLE IF NOT EXISTS event(id INTEGER PRIMARY KEY, at TEXT, message TEXT); CREATE TABLE IF NOT EXISTS login(code TEXT PRIMARY KEY, expires INTEGER); CREATE TABLE IF NOT EXISTS deployment(target TEXT PRIMARY KEY, rev INTEGER, at TEXT)',
);
db.prepare('INSERT OR IGNORE INTO policy VALUES(1,0,?)').run(JSON.stringify(blank()));
const digest = (v) => createHash('sha256').update(v).digest('hex');
const port = Number(process.env.SHIELD_PORT || 4387);
const sso = createSso();
if (process.env.SHIELD_PUBLIC_ORIGIN && !sso)
  throw new Error('Company browser access requires OIDC configuration');
const origin = sso?.origin || 'http://127.0.0.1:' + port;
function loginLink() {
  const key = randomBytes(24).toString('base64url');
  db.prepare('DELETE FROM login WHERE expires < ?').run(Date.now());
  db.prepare('INSERT INTO login VALUES(?,?)').run(digest(key), Date.now() + 5 * 60000);
  return origin + '/#login=' + key;
}
if (process.argv[2] === 'login') {
  console.log(sso ? origin : loginLink());
  db.close();
  process.exit(0);
}
const sessions = new Map();
const read = () => {
  const row = db.prepare('SELECT * FROM policy WHERE id=1').get();
  return { revision: row.rev, policy: JSON.parse(row.body) };
};
if (
  !db
    .prepare('PRAGMA table_info(event)')
    .all()
    .some((col) => col.name === 'actor')
) {
  db.exec("ALTER TABLE event ADD COLUMN actor TEXT DEFAULT 'legacy'");
}
const audit = (msg, actor = 'local-admin') =>
  db
    .prepare('INSERT INTO event(at,message,actor) VALUES(?,?,?)')
    .run(new Date().toISOString(), msg, actor);
let recheckAccess = () => {};
const ops = createOperations(db, { read, audit, onAccessChange: () => recheckAccess() });
const err = (status, message) => Object.assign(new Error(message), { status });
async function body(req) {
  if (req.headers['content-type']?.split(';')[0] !== 'application/json')
    throw err(415, 'JSON required');
  const parts = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 512 * 1024) throw err(413, 'Request too large');
    parts.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(parts));
  } catch {
    throw err(400, 'Invalid JSON');
  }
}
const files = new Map([
  ['/', ['index.html', 'text/html']],
  ['/app.js', ['app.js', 'text/javascript']],
  ['/enterprise.js', ['enterprise.js', 'text/javascript']],
  ['/style.css', ['style.css', 'text/css']],
]);
let publishing = false;
async function agentApi(req, res, path) {
  if (req.method !== 'POST' || req.headers.origin) throw err(403, 'Device client required');
  const input = await body(req);
  const device = ops.authenticate(req.headers.authorization, 'report');
  if (path === '/api/agent/archive') {
    const bytes = ops.fetchArchive(device, input.id);
    res.writeHead(200, {
      'Content-Type': 'application/octet-stream',
      'Content-Length': bytes.length,
    });
    return res.end(bytes);
  }
  let result;
  if (path === '/api/agent/check-in') result = ops.checkin(device, input);
  else if (path === '/api/agent/result') {
    ops.recordUpdate(device, input.id, input.ok);
    result = { ok: true };
  } else throw err(404, 'Unknown device endpoint');
  res.setHeader('Content-Type', 'application/json');
  res.end(JSON.stringify(result));
}
const server = http.createServer(async (req, res) => {
  const send = (status, value, type = 'application/json') => {
    res.statusCode = status;
    res.setHeader('Content-Type', type + '; charset=utf-8');
    res.end(type === 'application/json' ? JSON.stringify(value) : value);
  };
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'",
  );
  try {
    if (req.headers.host !== new URL(origin).host) throw err(403, 'Invalid host');
    const path = new URL(req.url, origin).pathname;
    if (path.startsWith('/api/agent/')) return await agentApi(req, res, path);
    if (req.method === 'GET' && files.has(path)) {
      const [file, type] = files.get(path);
      return send(200, readFileSync(join(root, 'dashboard', file)), type);
    }
    if (req.method !== 'GET' && req.headers.origin !== origin)
      throw err(403, 'Invalid request origin');
    if (path === '/api/login' && req.method === 'POST') {
      if (sso) throw err(403, 'Company SSO is required');
      const { key } = await body(req);
      if (
        typeof key !== 'string' ||
        !db.prepare('DELETE FROM login WHERE code=? AND expires>=?').run(digest(key), Date.now())
          .changes
      )
        throw err(401, 'Login link expired. Generate a fresh link on the admin computer.');
      const session = randomBytes(32).toString('hex');
      for (const [k, until] of sessions) if (until <= Date.now()) sessions.delete(k);
      sessions.set(session, Date.now() + 8 * 3600000);
      res.setHeader(
        'Set-Cookie',
        'shield=' + session + '; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800',
      );
      audit('Administrator signed in');
      return send(200, { ok: true });
    }
    const session = req.headers.cookie?.match(/(?:^|; )shield=([0-9a-f]{64})(?:;|$)/)?.[1];
    const actor = sso
      ? await sso.authenticate(req.headers.authorization)
      : { id: 'local-admin', displayName: 'Local administrator', role: 'admin' };
    if (!sso && !(sessions.get(session) > Date.now()))
      throw err(401, 'Sign in from the admin computer');
    if (path === '/api/logout' && req.method === 'POST') {
      sessions.delete(session);
      res.setHeader('Set-Cookie', 'shield=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0');
      return send(200, { ok: true, sso: !!sso });
    }
    if (req.method !== 'GET' && !mayWrite(actor.role, path, 'report'))
      throw err(403, 'Your role cannot perform this action');
    const state = read();
    if (path === '/api/state' && req.method === 'GET')
      return send(200, {
        ...state,
        actor,
        sso: !!sso,
        operations: ops.snapshot(),
        platforms,
        environments,
        events: db.prepare('SELECT * FROM event ORDER BY id DESC LIMIT 100').all(),
        services: {
          access: configured('access'),
          dns: configured('dns'),
          windows: Object.keys(intuneTargets()),
        },
        deployments: db.prepare('SELECT * FROM deployment').all(),
      });
    if (path === '/api/policy' && req.method === 'PUT') {
      const input = await body(req);
      validate(input.policy);
      if (publishing) throw err(409, 'A publish is in progress');
      return send(200, ops.save(input.policy, input.revision, actor.id, 'Saved'));
    }
    if (
      req.method === 'POST' &&
      [
        '/api/restore',
        '/api/device-token',
        '/api/requests',
        '/api/decision',
        '/api/rollouts',
        '/api/rollout-stage',
      ].includes(path)
    ) {
      const input = await body(req);
      if (path === '/api/restore') {
        if (publishing) throw err(409, 'A publish is in progress');
        return send(
          200,
          ops.save(
            ops.revision(input.from),
            input.revision,
            actor.id,
            'Restored r' + input.from + ' as',
          ),
        );
      }
      if (path === '/api/device-token') {
        if (!mayWrite(actor.role, path, input.scope)) throw err(403, 'Administrator required');
        return send(200, ops.token(input.device, input.scope, actor.id));
      }
      if (path === '/api/requests') return send(200, ops.leaseRequest(input, actor.id));
      if (path === '/api/decision') ops.leaseDecision(input.id, input.action, actor.id);
      if (path === '/api/rollouts') return send(200, ops.campaign(input, actor.id));
      if (path === '/api/rollout-stage') ops.transition(input.id, input.action, actor.id);
      return send(200, { ok: true });
    }
    const profile = path.match(/^\/api\/devices\/([a-z][a-z0-9-]*)\/(profile|enrollment)$/);
    if (profile && req.method === 'GET') {
      const generate = profile[2] === 'enrollment' ? enrollmentGuide : deviceExport;
      const file = generate(state.policy, profile[1], process.env.HEADSCALE_URL);
      res.setHeader('Content-Disposition', 'attachment; filename="' + file.name + '"');
      return send(200, file.text, 'text/plain');
    }
    if (req.method === 'GET' && path === '/api/export/access')
      return send(200, accessPolicy(state.policy));
    if (req.method === 'GET' && path === '/api/export/dns')
      return send(200, dnsRules(state.policy).join('\n'), 'text/plain');
    const target = path.match(/^\/api\/publish\/(access|dns|windows\/([a-z][a-z0-9-]*))$/);
    if (target && req.method === 'POST') {
      const input = await body(req);
      const snapshot = read();
      if (publishing || input.revision !== snapshot.revision)
        throw err(409, 'Policy changed or another publish is running');
      publishing = true;
      try {
        if (target[2]) await sendWindows(snapshot.policy, target[2]);
        else await publish(target[1], snapshot.policy);
        db.prepare('INSERT OR REPLACE INTO deployment VALUES(?,?,?)').run(
          target[1],
          snapshot.revision,
          new Date().toISOString(),
        );
        audit('Published revision ' + snapshot.revision + ' to ' + target[1], actor.id);
        db.prepare('INSERT OR IGNORE INTO publication VALUES(?,?)').run(target[1],snapshot.revision);
      } catch (e) {
        audit('Publish unconfirmed · ' + target[1], actor.id);
        throw err(502, e.message);
      } finally {
        publishing = false;
      }
      return send(200, { ok: true });
    }
    throw err(404, 'Not found');
  } catch (e) {
    send(e.status || 400, { error: e.message });
  }
});
server.requestTimeout = 15000;
if (process.env.SHIELD_ACCESS_CERT || process.env.SHIELD_ACCESS_KEY) {
  const gateway = https.createServer(
    {
      cert: readFileSync(process.env.SHIELD_ACCESS_CERT),
      key: readFileSync(process.env.SHIELD_ACCESS_KEY),
      minVersion: 'TLSv1.2',
    },
    async (req, res) => {
      res.setHeader('Cache-Control', 'no-store');
      try {
        await agentApi(req, res, req.url);
      } catch (e) {
        res.writeHead(e.status || 400);
        res.end('Device request failed');
      }
    },
  );
  gateway.requestTimeout = 15000;
  recheckAccess = attachGateway(gateway, ops, audit);
  gateway.listen(
    Number(process.env.SHIELD_ACCESS_PORT || 4443),
    process.env.SHIELD_ACCESS_BIND || '127.0.0.1',
  );
}
server.listen(port, '127.0.0.1', () => {
  if (sso) {
    console.log('Company SSO console: ' + origin);
    return;
  }
  if (process.argv[2] === 'start') {
    console.log(
      'Shield is listening on ' + origin + '\nRun shield login in another terminal to sign in.',
    );
    return;
  }
  console.log(
    'Personal Network Shield\nOpen this one-time admin link within five minutes:\n' +
      loginLink() +
      '\nGenerate another with: node server.mjs login',
  );
});
