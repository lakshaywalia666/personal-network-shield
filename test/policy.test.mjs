import test from 'node:test';
import assert from 'node:assert/strict';
import { blank, validate, accessPolicy, dnsRules, windowsProfile } from '../policy.mjs';
import { deviceScript, sendWindows } from '../windows.mjs';
import { publish } from '../integrations.mjs';

function pilot() {
  return {
    resources: [{ id: 'portal', name: 'Operations', host: 'portal.corp.example', port: 443 }],
    groups: [{ id: 'ops', name: 'Operations', resources: ['portal'] }],
    devices: [
      {
        id: 'pc1',
        name: 'Pilot laptop',
        serial: 'TEST0001',
        account: 'pilot@corp.example',
        group: 'ops',
        enabled: true,
        sites: ['portal.corp.example'],
      },
    ],
    blocked: ['ads.corp.example'],
  };
}
test('empty and suspended policies grant no network access', () => {
  assert.deepEqual(accessPolicy(blank()).grants, []);
  const p = pilot();
  p.devices[0].enabled = false;
  assert.deepEqual(accessPolicy(p).grants, []);
  assert.throws(() => windowsProfile(p, 'pc1'));
});
test('each device receives only assigned resource ports and DNS', () => {
  const p = pilot();
  p.groups.push({ id: 'other', name: 'Other', resources: [] });
  p.devices.push({ ...p.devices[0], group: 'other', serial: 'TEST0002', id: 'pc2' });
  const { grants, tagOwners } = accessPolicy(p);
  assert.deepEqual(
    grants.filter((g) => g.dst.includes('tag:app-portal')),
    [{ src: ['tag:device-pc1'], dst: ['tag:app-portal'], ip: ['tcp:443'] }],
  );
  assert.deepEqual(
    grants.filter((g) => g.src.includes('tag:device-pc2')),
    [{ src: ['tag:device-pc2'], dst: ['tag:shield-dns'], ip: ['udp:53', 'tcp:53'] }],
  );
  assert.ok(Object.values(tagOwners).every((arr) => arr.length === 0));
});
test('invalid identifiers, stale relationships, mixed DNS policy and ambiguous identity fail validation', () => {
  for (const change of [
    (p) => p.groups[0].resources.push('missing'),
    (p) => (p.resources[0].port = 0),
    (p) => (p.devices[0].account = 'a<&@corp.example'),
    (p) => (p.devices[0].sites = ['*.example.com']),
    (p) => (p.devices[0].sites = ['x.ads.corp.example']),
    (p) => (p.devices[0].serial = 'bad"serial'),
    (p) => (p.resources[0].id = '*'),
  ]) {
    const p = pilot();
    change(p);
    assert.throws(() => validate(p));
  }
});
test('Windows restricts one named account and exact HTTPS sites on the specified serial', () => {
  const p = pilot(),
    profile = windowsProfile(p, 'pc1');
  assert.match(profile.assignedAccessXml, /AzureAD\\pilot@corp.example/);
  assert.deepEqual(profile.edgeMandatory.URLBlocklist, ['*']);
  assert.deepEqual(profile.edgeMandatory.URLAllowlist, ['https://.portal.corp.example:443']);
  assert.match(deviceScript(p, 'pc1'), /Device serial mismatch/);
  assert.deepEqual(dnsRules(p), ['||ads.corp.example^']);
});
test('access publisher checks remote policy equality', async () => {
  const env = { HEADSCALE_URL: 'https://coord.corp.example', HEADSCALE_KEY: 'test' };
  const calls = [];
  const service = async (_, opts) => {
    calls.push(opts);
    return Response.json(
      opts.method === 'GET' ? { policy: JSON.stringify(accessPolicy(pilot())) } : {},
    );
  };
  await publish('access', pilot(), env, service);
  assert.deepEqual(
    calls.map((x) => x.method),
    ['PUT', 'GET'],
  );
  await assert.rejects(
    publish('access', pilot(), env, async () => Response.json({ policy: '{}' })),
    /readback/,
  );
});
test('DNS publisher refuses to replace an existing unmanaged list', async () => {
  let writes = 0;
  const service = async (_, opts) => {
    if (opts.method !== 'GET') writes++;
    return Response.json({ user_rules: ['||existing.example^'] });
  };
  await assert.rejects(
    publish(
      'dns',
      pilot(),
      { ADGUARD_URL: 'http://127.0.0.1:3000', ADGUARD_USER: 'admin', ADGUARD_PASSWORD: 'test' },
      service,
    ),
    /dedicated/,
  );
  assert.equal(writes, 0);
});
test('Intune publishes only the mapped 64-bit SYSTEM profile and verifies stored content', async () => {
  const guid = '11111111-2222-3333-4444-555555555555';
  const env = {
    INTUNE_TENANT: guid,
    INTUNE_CLIENT: guid,
    INTUNE_SECRET: 'test',
    INTUNE_SCRIPT_IDS: JSON.stringify({ pc1: guid }),
  };
  let saved = '',
    name = 'Shield / pc1',
    writes = 0;
  const service = async (url, opts) => {
    if (url.includes('/oauth2/')) return Response.json({ access_token: 'test' });
    if (opts.method === 'PATCH') {
      writes++;
      saved = JSON.parse(opts.body).scriptContent;
      return Response.json({});
    }
    return Response.json({
      displayName: name,
      runAsAccount: 'system',
      runAs32Bit: false,
      enforceSignatureCheck: false,
      scriptContent: saved,
    });
  };
  await sendWindows(pilot(), 'pc1', env, service);
  assert.equal(writes, 1);
  name = 'Another policy';
  await assert.rejects(sendWindows(pilot(), 'pc1', env, service), /dedicated/);
  assert.equal(writes, 1);
});
