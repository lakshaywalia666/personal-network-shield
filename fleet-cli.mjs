import { parseArgs } from 'node:util';
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { collectHealth, agentRequest } from './endpoint.mjs';
import {
  generateSigningKeys,
  signArchive,
  verifyManifest,
  installVerifiedRelease,
} from './release-tools.mjs';
import { connectLocal } from './access-gateway.mjs';

const flags = {
  'check-in': ['console', 'token-file'],
  update: ['console', 'token-file', 'public-key', 'prefix'],
  'release-keygen': ['private-key', 'public-key'],
  'release-sign': ['archive', 'private-key', 'out'],
  connect: ['gateway', 'resource', 'token-file', 'port'],
};
export const isFleetCommand = (command) => Object.hasOwn(flags, command);
export async function fleetCommand(command, args) {
  const options = Object.fromEntries(flags[command].map((k) => [k, { type: 'string' }]));
  const { values: v } = parseArgs({ args, options });
  for (const key of flags[command])
    if (key !== 'prefix' && !v[key]) throw new Error('Missing --' + key);
  if (command === 'release-keygen') {
    generateSigningKeys(v['private-key'], v['public-key']);
    return;
  }
  if (command === 'release-sign') {
    const envelope = signArchive(v.archive, readFileSync(v['private-key']));
    writeFileSync(v.out, JSON.stringify(envelope, null, 2) + '\n', { flag: 'wx' });
    return;
  }
  if (command === 'connect') {
    connectLocal({
      gateway: v.gateway,
      resource: v.resource,
      tokenFile: v['token-file'],
      port: Number(v.port),
    });
    return;
  }
  const connection = { consoleUrl: v.console, tokenFile: v['token-file'] };
  const report = collectHealth();
  const { update } = await agentRequest(connection, 'check-in', report);
  if (command === 'check-in') {
    console.log(
      'Health reported. ' +
        (update ? 'Update available: ' + update.envelope.manifest.version : 'No update offered.'),
    );
    return;
  }
  if (!update) {
    console.log('No update offered for this device.');
    return;
  }
  const publicKeyPem = readFileSync(v['public-key']);
  const manifest = verifyManifest(update.envelope, publicKeyPem);
  const dir = mkdtempSync(join(tmpdir(), 'shield-download-'));
  try {
    const bytes = await agentRequest(connection, 'archive', { id: update.id }, manifest.size);
    const archivePath = join(dir, manifest.filename);
    writeFileSync(archivePath, bytes, { flag: 'wx', mode: 0o600 });
    installVerifiedRelease({
      envelope: update.envelope,
      publicKeyPem,
      archivePath,
      currentVersion: report.version,
      prefix: v.prefix,
    });
  } catch (error) {
    await agentRequest(connection, 'result', { id: update.id, ok: false }).catch(() => {});
    throw error;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  await agentRequest(connection, 'result', { id: update.id, ok: true });
  console.log(
    'Installed Shield ' + manifest.version + '. Run the installed shield check-in to confirm.',
  );
}
