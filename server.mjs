import http from 'node:http';
import { randomBytes, createHash } from 'node:crypto';
import { mkdirSync, readFileSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { execFileSync } from 'node:child_process';
import { blank, validate, accessPolicy, dnsRules } from './policy.mjs';
import { configured, publish } from './integrations.mjs';
import { intuneTargets, sendWindows } from './windows.mjs';
import { platforms, environments } from './platforms.mjs';
import { deviceExport, enrollmentGuide } from './device-exports.mjs';

const root = dirname(fileURLToPath(import.meta.url));
const dir = resolve(process.env.SHIELD_STATE_DIR || join(root, '.state'));
const created = mkdirSync(dir, { recursive: true, mode: 0o700 });
if (created && process.platform === 'win32') {
  const identity = execFileSync('whoami.exe', ['/user', '/fo', 'csv', '/nh'], {
    encoding: 'utf8',
    windowsHide: true,
  });
  const sid = identity.match(/S-1-\d+(?:-\d+)+/i)?.[0];
  if (!sid) throw new Error('Could not determine the admin workstation identity');
  execFileSync(
    'icacls.exe',
    [
      dir,
      '/inheritance:r',
      '/grant:r',
      '*' + sid + ':(OI)(CI)F',
      '*S-1-5-18:(OI)(CI)F',
      '*S-1-5-32-544:(OI)(CI)F',
    ],
    { windowsHide: true },
  );
}
const db = new DatabaseSync(join(dir, 'shield.sqlite'));
db.exec(
  'PRAGMA journal_mode=WAL; PRAGMA busy_timeout=3000; CREATE TABLE IF NOT EXISTS policy(id INTEGER PRIMARY KEY, rev INTEGER, body TEXT); CREATE TABLE IF NOT EXISTS event(id INTEGER PRIMARY KEY, at TEXT, message TEXT); CREATE TABLE IF NOT EXISTS login(code TEXT PRIMARY KEY, expires INTEGER); CREATE TABLE IF NOT EXISTS deployment(target TEXT PRIMARY KEY, rev INTEGER, at TEXT)',
);
db.prepare('INSERT OR IGNORE INTO policy VALUES(1,0,?)').run(JSON.stringify(blank()));
const digest = (v) => createHash('sha256').update(v).digest('hex');
const port = Number(process.env.SHIELD_PORT || 4387);
const origin = 'http://127.0.0.1:' + port;
function loginLink() {
  const key = randomBytes(24).toString('base64url');
  db.prepare('DELETE FROM login WHERE expires < ?').run(Date.now());
  db.prepare('INSERT INTO login VALUES(?,?)').run(digest(key), Date.now() + 5 * 60000);
  return origin + '/#login=' + key;
}
if (process.argv[2] === 'login') {
  console.log(loginLink());
  db.close();
  process.exit(0);
}
const sessions = new Map();
const read = () => {
  const row = db.prepare('SELECT * FROM policy WHERE id=1').get();
  return { revision: row.rev, policy: JSON.parse(row.body) };
};
const audit = (msg) =>
  db.prepare('INSERT INTO event(at,message) VALUES(?,?)').run(new Date().toISOString(), msg);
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
  ['/style.css', ['style.css', 'text/css']],
]);
let publishing = false;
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
    if (req.headers.host !== '127.0.0.1:' + port) throw err(403, 'Invalid host');
    const path = new URL(req.url, origin).pathname;
    if (req.method === 'GET' && files.has(path)) {
      const [file, type] = files.get(path);
      return send(200, readFileSync(join(root, 'dashboard', file)), type);
    }
    if (req.method !== 'GET' && req.headers.origin !== origin)
      throw err(403, 'Invalid request origin');
    if (path === '/api/login' && req.method === 'POST') {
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
    if (!(sessions.get(session) > Date.now())) throw err(401, 'Sign in from the admin computer');
    if (path === '/api/logout' && req.method === 'POST') {
      sessions.delete(session);
      res.setHeader('Set-Cookie', 'shield=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0');
      return send(200, { ok: true });
    }
    const state = read();
    if (path === '/api/state' && req.method === 'GET')
      return send(200, {
        ...state,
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
      db.exec('BEGIN IMMEDIATE');
      try {
        const prev = read();
        if (input.revision !== prev.revision)
          throw err(409, 'Another edit was saved. Reload and retry.');
        const changed = Object.keys(prev.policy).filter(
          (k) => JSON.stringify(prev.policy[k]) !== JSON.stringify(input.policy[k]),
        );
        if (changed.length) {
          db.prepare('UPDATE policy SET rev=rev+1,body=? WHERE id=1').run(
            JSON.stringify(input.policy),
          );
          audit('Saved revision ' + (prev.revision + 1) + ' · ' + changed.join(', '));
        }
        db.exec('COMMIT');
      } catch (e) {
        db.exec('ROLLBACK');
        throw e;
      }
      return send(200, read());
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
        audit('Published revision ' + snapshot.revision + ' to ' + target[1]);
      } catch (e) {
        audit('Publish unconfirmed · ' + target[1]);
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
server.listen(port, '127.0.0.1', () =>
  console.log(
    'Personal Network Shield\nOpen this one-time admin link within five minutes:\n' +
      loginLink() +
      '\nGenerate another with: node server.mjs login',
  ),
);
