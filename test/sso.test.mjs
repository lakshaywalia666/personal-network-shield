import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { createSso, mayWrite } from '../sso.mjs';
const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256' };
const issuer = 'https://identity.test',
  now = 1800000000;
const env = {
  SHIELD_OIDC_ISSUER: issuer,
  SHIELD_OIDC_JWKS_URL: issuer + '/keys',
  SHIELD_OIDC_AUDIENCE: 'shield',
  SHIELD_PUBLIC_ORIGIN: 'https://console.test',
  SHIELD_OIDC_GROUP_ROLES: '{"a":"admin","h":"helpdesk","v":"viewer"}',
};
const token = (change = {}, header = { alg: 'RS256', kid: 'k1' }) => {
  const encode = (x) => Buffer.from(JSON.stringify(x)).toString('base64url');
  const body =
    encode(header) +
    '.' +
    encode({
      sub: 'user',
      iss: issuer,
      aud: 'shield',
      iat: now - 20,
      exp: now + 60,
      groups: ['a'],
      amr: ['mfa'],
      ...change,
    });
  return (
    'Bearer ' + body + '.' + sign('RSA-SHA256', Buffer.from(body), privateKey).toString('base64url')
  );
};
const adapter = (config = env) =>
  createSso(config, { request: async () => Response.json({ keys: [jwk] }), now: () => now * 1000 });
test('signed company identity requires the configured MFA and exactly one mapped role', async () => {
  const auth = adapter();
  for (const [group, role] of [
    ['a', 'admin'],
    ['h', 'helpdesk'],
    ['v', 'viewer'],
  ])
    assert.equal((await auth.authenticate(token({ groups: [group] }))).role, role);
  for (const claims of [
    { amr: ['pwd'] },
    { groups: [] },
    { groups: ['a', 'v'] },
    { exp: now },
    { aud: 'other' },
    { iss: 'https://other.test' },
    { nbf: now + 300 },
  ])
    await assert.rejects(auth.authenticate(token(claims)));
  await assert.rejects(auth.authenticate(token().replace(/.$/, '!')));
  await assert.rejects(auth.authenticate(token({}, { alg: 'none', kid: 'k1' })));
  assert.throws(() => createSso({ SHIELD_OIDC_ISSUER: issuer }));
  assert.equal(createSso({}), null);
  assert.equal(
    (
      await adapter({ ...env, SHIELD_OIDC_MFA_ACR: 'strong' }).authenticate(
        token({ amr: [], acr: 'strong' }),
      )
    ).role,
    'admin',
  );
});
test('server write grants isolate roles and device credential scopes', () => {
  for (const path of [
    '/api/policy',
    '/api/publish/access',
    '/api/restore',
    '/api/decision',
    '/api/rollouts',
    '/api/rollout-stage',
  ]) {
    assert.ok(mayWrite('admin', path));
    assert.ok(!mayWrite('helpdesk', path));
    assert.ok(!mayWrite('viewer', path));
  }
  assert.ok(mayWrite('helpdesk', '/api/device-token', 'report'));
  assert.ok(!mayWrite('helpdesk', '/api/device-token', 'access'));
  assert.ok(mayWrite('helpdesk', '/api/requests'));
  assert.ok(!mayWrite('viewer', '/api/requests'));
});
