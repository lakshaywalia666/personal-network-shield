import test from 'node:test';
import assert from 'node:assert/strict';
import { accessPolicy, validate, windowsProfile } from '../policy.mjs';
import { platforms } from '../platforms.mjs';
import { deviceExport, enrollmentGuide } from '../device-exports.mjs';

function sample(platform, environment) {
  const d = {
    id: 'pilot',
    name: 'Test device',
    platform,
    environment,
    group: 'staff',
    enabled: true,
  };
  if (['windows', 'macos', 'linux'].includes(platform)) d.sites = ['work.company.example'];
  if (platform === 'windows')
    Object.assign(d, { serial: 'TEST1234', account: 'user@company.example' });
  return {
    devices: [d],
    groups: [{ id: 'staff', name: 'Staff', resources: ['portal'] }],
    resources: [{ id: 'portal', name: 'Portal', host: 'work.company.example', port: 443 }],
    blocked: [],
  };
}

for (const [platform, spec] of Object.entries(platforms)) {
  test(platform + ' enrollment, grants and platform-specific downloads', () => {
    for (const hosting of spec.hosts) {
      const p = sample(platform, hosting);
      const guide = enrollmentGuide(p, 'pilot', 'https://vpn.company.example');
      assert.match(guide.text, /tag:device-pilot/);
      assert.match(guide.text, /https:\/\/vpn\.company\.example/);
      if (hosting === 'vm') assert.match(guide.text, /guest after cloning/);
      if (hosting === 'ec2') assert.match(guide.text, /Systems Manager/);
      assert.deepEqual(accessPolicy(p).grants[1], {
        src: ['tag:device-pilot'],
        dst: ['tag:app-portal'],
        ip: ['tcp:443'],
      });
      if (platform !== 'windows') assert.throws(() => windowsProfile(p, 'pilot'), /Windows/);
      if (spec.profile === 'network') assert.throws(() => deviceExport(p, 'pilot'), /enrollment/);
      else {
        const file = deviceExport(p, 'pilot', 'https://vpn.company.example');
        if (platform === 'windows') assert.match(file.text, /MDM_AssignedAccess/);
        if (platform === 'linux')
          assert.deepEqual(JSON.parse(file.text).URLAllowlist, [
            'https://.work.company.example:443',
          ]);
        if (platform === 'macos')
          assert.match(file.text, /<string>https:\/\/\.work\.company\.example:443<\/string>/);
        if (platform === 'docker') {
          assert.match(file.text, /file:\/run\/secrets\/enrollment_key/);
          assert.match(file.text, /socks5h:\/\/127\.0\.0\.1:1055/);
          assert.match(file.text, /--login-server=https:\/\/vpn\.company\.example/);
        }
      }
      p.devices[0].enabled = false;
      assert.deepEqual(accessPolicy(p).grants, []);
      assert.throws(() => enrollmentGuide(p, 'pilot'), /enabled/);
      assert.throws(() => deviceExport(p, 'pilot'), /enabled/);
    }
  });
}

test('legacy and explicit Windows records export the same kiosk', () => {
  const p = sample('windows', 'local'),
    expected = deviceExport(p, 'pilot');
  delete p.devices[0].platform;
  delete p.devices[0].environment;
  assert.deepEqual(deviceExport(p, 'pilot'), expected);
});

test('unrecognized platforms, invalid hosting, stale Windows fields and unsafe controller input are rejected', () => {
  for (const value of ['ec2', 'constructor', null]) {
    const p = sample('linux', 'vm');
    p.devices[0].platform = value;
    assert.throws(() => validate(p), /platform/);
  }
  assert.throws(() => validate(sample('ios', 'ec2')), /hosting/);
  const p = sample('docker', 'ec2');
  p.devices[0].sites = [];
  assert.throws(() => validate(p), /field/);
  for (const url of [
    'http://public.example',
    'https://user:pass@vpn.example',
    'https://vpn.example/?secret=1',
  ]) {
    assert.throws(() => deviceExport(sample('docker', 'local'), 'pilot', url), /HTTPS controller/);
  }
});

test('network-only Linux fleet enrolls without Windows identity fields or Chrome policy', () => {
  const p = sample('linux', 'ec2');
  p.devices[0].sites = [];
  p.devices.push({ ...p.devices[0], id: 'second' });
  assert.doesNotThrow(() => validate(p));
  assert.throws(() => deviceExport(p, 'pilot'), /enrollment/);
  assert.match(enrollmentGuide(p, 'pilot').text, /Replace the example controller/);
});
