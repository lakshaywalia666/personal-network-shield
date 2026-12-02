import { randomBytes, createHash } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { accessPolicy, validate } from './policy.mjs';
import { platformOf } from './platforms.mjs';
import { expectedProfileDigest, validateHealth } from './endpoint.mjs';
import { verifyManifest, newer } from './release-tools.mjs';

const sha = (value) => createHash('sha256').update(value).digest('hex');
const now = () => new Date().toISOString();
const check = (ok, msg, status = 400) => {
  if (!ok) throw Object.assign(new Error(msg), { status });
};
export const supportedAgent = (d) =>
  ['windows', 'windows-server', 'macos', 'linux'].includes(platformOf(d));
const identity = (d) =>
  JSON.stringify([platformOf(d), d.environment || 'local', d.serial || '', d.account || '']);
export function preview(before, after) {
  function enumerate(p) {
    return new Set(
      accessPolicy(p).grants.flatMap((g) =>
        g.src.flatMap((src) =>
          g.dst.flatMap((dst) => g.ip.map((port) => src + ' → ' + dst + ' ' + port)),
        ),
      ),
    );
  }
  const old = enumerate(before),
    next = enumerate(after);
  const difference = (a, b) => [...a].filter((k) => !b.has(k)).sort();
  return {
    added: difference(next, old),
    removed: difference(old, next),
    blocked: difference(new Set(after.blocked), new Set(before.blocked)),
    unblocked: difference(new Set(before.blocked), new Set(after.blocked)),
  };
}
export function createOperations(
  db,
  { read, audit, env = process.env, onAccessChange = () => {} },
) {
  db.exec(
    'CREATE TABLE IF NOT EXISTS history(rev INTEGER PRIMARY KEY, body TEXT NOT NULL, actor TEXT, at TEXT); CREATE TABLE IF NOT EXISTS credential(device TEXT, scope TEXT, hash TEXT UNIQUE, PRIMARY KEY(device,scope)); CREATE TABLE IF NOT EXISTS health(device TEXT PRIMARY KEY, at INTEGER, report TEXT); CREATE TABLE IF NOT EXISTS lease(id INTEGER PRIMARY KEY, device TEXT, resource TEXT, host TEXT, port INTEGER, minutes INTEGER, reason TEXT, requester TEXT, approver TEXT, status TEXT, expires INTEGER); CREATE TABLE IF NOT EXISTS rollout(id INTEGER PRIMARY KEY, envelope TEXT, pilots TEXT, stage TEXT, at INTEGER); CREATE TABLE IF NOT EXISTS result(rollout INTEGER,device TEXT,state TEXT,at INTEGER,PRIMARY KEY(rollout,device))',
  );
  const initial = read();
  db.exec('CREATE TABLE IF NOT EXISTS observation(device TEXT PRIMARY KEY,rev INTEGER)');
  db.exec(
    'CREATE TABLE IF NOT EXISTS profile_history(device TEXT,identity TEXT,digest TEXT,rev INTEGER,PRIMARY KEY(device,identity,digest)); CREATE TABLE IF NOT EXISTS publication(target TEXT,rev INTEGER,PRIMARY KEY(target,rev)); INSERT OR IGNORE INTO publication SELECT target,rev FROM deployment',
  );
  function indexProfiles(policy, rev) {
    const write = db.prepare('INSERT OR REPLACE INTO profile_history VALUES(?,?,?,?)');
    for (const d of policy.devices) {
      const digest = expectedProfileDigest(policy, d);
      if (digest) write.run(d.id, identity(d), digest, rev);
    }
  }
  indexProfiles(initial.policy, initial.revision);
  db.prepare('INSERT OR IGNORE INTO history VALUES(?,?,?,?)').run(
    initial.revision,
    JSON.stringify(initial.policy),
    'migration',
    now(),
  );
  function revision(id) {
    const row = db.prepare('SELECT body FROM history WHERE rev=?').get(id);
    check(row, 'Revision unavailable', 404);
    return JSON.parse(row.body);
  }
  function save(policy, rev, actor, reason) {
    validate(policy);
    db.exec('BEGIN IMMEDIATE');
    try {
      const prev = read();
      check(prev.revision === rev, 'Another edit was saved. Reload and retry.', 409);
      if (JSON.stringify(policy) !== JSON.stringify(prev.policy)) {
        for (const d of prev.policy.devices) {
          const next = policy.devices.find((x) => x.id === d.id);
          if (!next || !next.enabled || identity(next) !== identity(d)) {
            db.prepare('DELETE FROM credential WHERE device=?').run(d.id);
            db.prepare('DELETE FROM health WHERE device=?').run(d.id);
            db.prepare('DELETE FROM result WHERE device=?').run(d.id);
            db.prepare(
              "UPDATE lease SET status='revoked' WHERE device=? AND status IN ('pending','approved')",
            ).run(d.id);
          }
        }
        for (const r of prev.policy.resources) {
          const next = policy.resources.find((x) => x.id === r.id);
          if (!next || next.host !== r.host || next.port !== r.port)
            db.prepare(
              "UPDATE lease SET status='revoked' WHERE resource=? AND status IN ('pending','approved')",
            ).run(r.id);
        }
        const body = JSON.stringify(policy);
        db.prepare('UPDATE policy SET rev=?,body=? WHERE id=1').run(rev + 1, body);
        db.prepare('INSERT INTO history VALUES(?,?,?,?)').run(rev + 1, body, actor, now());
        indexProfiles(policy, rev + 1);
        audit(reason + ' revision ' + (rev + 1), actor);
      }
      db.exec('COMMIT');
    } catch (e) {
      db.exec('ROLLBACK');
      throw e;
    }
    onAccessChange();
    return read();
  }
  function enabled(id) {
    const d = read().policy.devices.find((d) => d.id === id && d.enabled);
    check(d, 'An enabled device is required', 403);
    return d;
  }
  function token(device, scope, actor) {
    enabled(device);
    check(['report', 'access'].includes(scope), 'Invalid credential type');
    const value = randomBytes(32).toString('base64url');
    db.prepare('INSERT OR REPLACE INTO credential VALUES(?,?,?)').run(device, scope, sha(value));
    if (scope === 'report') db.prepare('DELETE FROM health WHERE device=?').run(device);
    audit('Rotated ' + scope + ' credential for ' + device, actor);
    onAccessChange();
    return { token: value };
  }
  function authenticate(auth, scope) {
    const raw = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(auth || '')?.[1];
    check(raw, 'Device authentication required', 401);
    const row = db
      .prepare('SELECT device FROM credential WHERE scope=? AND hash=?')
      .get(scope, sha(raw));
    check(row, 'Invalid device credential', 401);
    return enabled(row.device);
  }
  function leaseRequest(input, actor) {
    enabled(input.device);
    const r = read().policy.resources.find((r) => r.id === input.resource);
    check(
      r &&
        Number.isInteger(input.minutes) &&
        input.minutes >= 1 &&
        input.minutes <= 1440 &&
        typeof input.reason === 'string' &&
        input.reason.trim() &&
        input.reason.length <= 300,
      'Specify a resource, reason and duration of 1–1440 minutes',
    );
    const id = Number(
      db
        .prepare(
          "INSERT INTO lease(device,resource,host,port,minutes,reason,requester,status) VALUES(?,?,?,?,?,?,?,'pending')",
        )
        .run(input.device, r.id, r.host, r.port, input.minutes, input.reason.trim(), actor)
        .lastInsertRowid,
    );
    audit('Requested access #' + id + ' for ' + input.device + ' to ' + r.id, actor);
    return { id };
  }
  function leaseDecision(id, action, actor) {
    const l = db.prepare('SELECT * FROM lease WHERE id=?').get(id);
    check(l, 'Unknown request', 404);
    if (action === 'approve') {
      check(
        env.SHIELD_ACCESS_CERT && env.SHIELD_ACCESS_KEY,
        'Configure the TLS access gateway before approval',
      );
      check(l.status === 'pending', 'Request is no longer pending', 409);
      if (env.SHIELD_OIDC_ISSUER)
        check(l.requester !== actor, 'A different administrator must approve this request', 403);
      enabled(l.device);
      db.prepare("UPDATE lease SET status='approved',approver=?,expires=? WHERE id=?").run(
        actor,
        Date.now() + l.minutes * 60000,
        id,
      );
    } else {
      check(action === 'revoke', 'Invalid decision');
      db.prepare("UPDATE lease SET status='revoked' WHERE id=?").run(id);
    }
    audit(action + ' temporary access #' + id, actor);
    onAccessChange();
  }
  function liveLease(device, resource) {
    return db
      .prepare(
        "SELECT * FROM lease WHERE device=? AND resource=? AND status='approved' AND expires>? ORDER BY expires DESC LIMIT 1",
      )
      .get(device, resource, Date.now());
  }
  const active = () =>
    db
      .prepare(
        "SELECT * FROM rollout WHERE stage IN ('pilot','fleet','paused') ORDER BY id DESC LIMIT 1",
      )
      .get();
  function releaseKey() {
    check(env.SHIELD_RELEASE_PUBLIC_KEY, 'Configure the trusted release public key');
    return readFileSync(env.SHIELD_RELEASE_PUBLIC_KEY);
  }
  function archive(m) {
    check(env.SHIELD_RELEASE_DIR, 'Configure the release archive directory');
    const file = join(env.SHIELD_RELEASE_DIR, m.filename);
    check(statSync(file).size === m.size, 'Archive size mismatch');
    const bytes = readFileSync(file);
    check(bytes.length === m.size && sha(bytes) === m.sha256, 'Archive digest mismatch');
    return bytes;
  }
  function campaign(input, actor) {
    check(!active(), 'Finish or cancel the current rollout first', 409);
    const m = verifyManifest(input.envelope, releaseKey());
    archive(m);
    const pilots = input.pilots;
    check(
      Array.isArray(pilots) &&
        pilots.length > 0 &&
        pilots.length <= 100 &&
        new Set(pilots).size === pilots.length,
      'Choose 1–100 unique pilot devices',
    );
    for (const id of pilots)
      check(supportedAgent(enabled(id)), 'Pilot requires an installed Shield endpoint CLI');
    const id = Number(
      db
        .prepare("INSERT INTO rollout(envelope,pilots,stage,at) VALUES(?,?,'pilot',?)")
        .run(JSON.stringify(input.envelope), JSON.stringify(pilots), Date.now()).lastInsertRowid,
    );
    audit('Started pilot rollout #' + id + ' for ' + m.version, actor);
    return { id };
  }
  function transition(id, action, actor) {
    const r = active();
    check(r && r.id === id, 'Rollout is no longer active', 409);
    const next = {
      promote: 'fleet',
      pause: 'paused',
      resume: 'pilot',
      finish: 'finished',
      cancel: 'cancelled',
    }[action];
    check(next, 'Unknown rollout action');
    if (action === 'promote') {
      check(r.stage === 'pilot', 'A running pilot is required', 409);
      const target = JSON.parse(r.envelope).manifest.version;
      for (const d of JSON.parse(r.pilots)) {
        const h = db.prepare('SELECT * FROM health WHERE device=?').get(d);
        const status = db
          .prepare('SELECT state FROM result WHERE rollout=? AND device=?')
          .get(id, d);
        check(
          h &&
            h.at >= r.at &&
            Date.now() - h.at <= 86400000 &&
            JSON.parse(h.report).version === target &&
            status?.state === 'confirmed',
          'Every pilot must report the target version after rollout start',
          409,
        );
      }
    }
    if (action === 'resume') check(r.stage === 'paused', 'Only paused rollouts can resume', 409);
    if (action === 'finish') check(r.stage === 'fleet', 'Promote or cancel the rollout first', 409);
    db.prepare('UPDATE rollout SET stage=? WHERE id=?').run(next, id);
    audit('Rollout #' + id + ' ' + next, actor);
  }
  function offered(r, d) {
    return (
      r &&
      supportedAgent(d) &&
      (r.stage === 'fleet' || (r.stage === 'pilot' && JSON.parse(r.pilots).includes(d.id)))
    );
  }
  function result(id, device, state) {
    db.prepare('INSERT OR REPLACE INTO result VALUES(?,?,?,?)').run(id, device, state, Date.now());
  }
  function checkin(d, input) {
    validateHealth(input);
    const platform = platformOf(d);
    check(
      input.os === (platform === 'windows-server' ? 'windows' : platform),
      'Reported OS differs from enrolled device',
      409,
    );
    const match =
      input.profileDigest &&
      db
        .prepare('SELECT rev FROM profile_history WHERE device=? AND identity=? AND digest=?')
        .get(d.id, identity(d), input.profileDigest);
    db.prepare('INSERT OR REPLACE INTO observation VALUES(?,?)').run(d.id, match?.rev ?? null);
    db.prepare('INSERT OR REPLACE INTO health VALUES(?,?,?)').run(
      d.id,
      Date.now(),
      JSON.stringify(input),
    );
    const r = active();
    if (!offered(r, d)) return { update: null };
    const envelope = JSON.parse(r.envelope),
      m = verifyManifest(envelope, releaseKey());
    if (input.version === m.version) {
      result(r.id, d.id, 'confirmed');
      return { update: null };
    }
    if (!newer(m.version, input.version)) return { update: null };
    db.prepare('INSERT OR IGNORE INTO result VALUES(?,?,?,?)').run(
      r.id,
      d.id,
      'offered',
      Date.now(),
    );
    return { update: { id: r.id, envelope } };
  }
  function fetchArchive(d, id) {
    const r = active();
    check(offered(r, d) && r.id === id, 'No active update for this device', 403);
    const bytes = archive(verifyManifest(JSON.parse(r.envelope), releaseKey()));
    result(id, d.id, 'downloaded');
    return bytes;
  }
  function recordUpdate(d, id, ok) {
    check(
      typeof ok === 'boolean' &&
        db.prepare('SELECT 1 FROM result WHERE rollout=? AND device=?').get(id, d.id),
      'Unknown update report',
      409,
    );
    db.prepare(
      "UPDATE result SET state=?,at=? WHERE rollout=? AND device=? AND state<>'confirmed'",
    ).run(ok ? 'installed, awaiting check-in' : 'failed', Date.now(), id, d.id);
    audit('Rollout #' + id + ' installation ' + (ok ? 'reported' : 'failed'), 'device/' + d.id);
  }
  function snapshot() {
    const { policy } = read(),
      r = active() || db.prepare('SELECT * FROM rollout ORDER BY id DESC LIMIT 1').get();
    const deployments = db.prepare('SELECT * FROM deployment').all();
    const baseline = (target) => {
      const dep = deployments.find((s) => s.target === target);
      const h = dep && db.prepare('SELECT body FROM history WHERE rev=?').get(dep.rev);
      return h ? JSON.parse(h.body) : null;
    };
    const base = baseline('access'),
      dns = baseline('dns');
    const impact = preview(base || { devices: [], resources: [], groups: [], blocked: [] }, policy);
    impact.blocked = policy.blocked.filter((h) => !dns?.blocked.includes(h));
    impact.unblocked = (dns?.blocked || []).filter((h) => !policy.blocked.includes(h));
    // DNS and access may have been published at different revisions. Compare independently.
    const health = db
      .prepare('SELECT health.*,observation.rev FROM health LEFT JOIN observation USING(device)')
      .all()
      .map((h) => {
        const report = JSON.parse(h.report);
        return {
          device: h.device,
          at: h.at,
          ...report,
          matchesRevision: h.rev,
        };
      });
    return {
      history: db.prepare('SELECT rev,actor,at FROM history ORDER BY rev DESC LIMIT 100').all(),
      publications: db
        .prepare(
          'SELECT target,rev FROM publication WHERE rev IN (SELECT rev FROM history ORDER BY rev DESC LIMIT 100)',
        )
        .all(),
      impact: { ...impact, accessBaseline: !!base, dnsBaseline: !!dns },
      health,
      leases: db
        .prepare(
          "SELECT *,CASE WHEN status='approved' AND expires<=? THEN 'expired' ELSE status END AS effective FROM lease ORDER BY id DESC LIMIT 200",
        )
        .all(Date.now()),
      rollout: r
        ? {
            id: r.id,
            stage: r.stage,
            version: JSON.parse(r.envelope).manifest.version,
            pilots: JSON.parse(r.pilots),
            results: db.prepare('SELECT device,state,at FROM result WHERE rollout=?').all(r.id),
          }
        : null,
    };
  }
  return {
    save,
    revision,
    token,
    authenticate,
    leaseRequest,
    leaseDecision,
    liveLease,
    campaign,
    transition,
    checkin,
    fetchArchive,
    recordUpdate,
    snapshot,
  };
}
