import {
  createHash,
  generateKeyPairSync,
  sign,
  verify,
  createPublicKey,
  createPrivateKey,
} from 'node:crypto';
import { readFileSync, writeFileSync, statSync, existsSync, mkdtempSync, rmSync } from 'node:fs';
import { dirname, join, resolve, delimiter } from 'node:path';
import { tmpdir } from 'node:os';
import { gunzipSync } from 'node:zlib';
import { execFileSync } from 'node:child_process';

export const versionPattern = /^(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})$/;
export function newer(a, b) {
  if (!versionPattern.test(a) || !versionPattern.test(b)) return false;
  const left = a.split('.').map(Number),
    right = b.split('.').map(Number);
  const pos = left.findIndex((v, i) => v !== right[i]);
  return pos >= 0 && left[pos] > right[pos];
}
const name = 'personal-network-shield';
const maxSize = 16 * 1024 * 1024;
function canonical(m) {
  if (
    !m ||
    m.package !== name ||
    m.schema !== 1 ||
    !versionPattern.test(m.version) ||
    m.filename !== name + '-' + m.version + '.tgz' ||
    !/^[a-f0-9]{64}$/.test(m.sha256) ||
    !Number.isSafeInteger(m.size) ||
    m.size < 1 ||
    m.size > maxSize ||
    Object.keys(m).length !== 6
  )
    throw new Error('Invalid Shield update manifest');
  return JSON.stringify([m.schema, m.package, m.version, m.filename, m.size, m.sha256]);
}
export function verifyManifest(envelope, pem) {
  const data = canonical(envelope?.manifest),
    key = createPublicKey(pem);
  const signature = Buffer.from(envelope.signature || '', 'base64');
  if (
    key.asymmetricKeyType !== 'ed25519' ||
    signature.length !== 64 ||
    !verify(null, Buffer.from(data), key, signature)
  )
    throw new Error('Release signature verification failed');
  return envelope.manifest;
}
export function generateSigningKeys(privateFile, publicFile) {
  if (existsSync(privateFile) || existsSync(publicFile))
    throw new Error('Choose two unused key paths');
  const pair = generateKeyPairSync('ed25519');
  writeFileSync(privateFile, pair.privateKey.export({ type: 'pkcs8', format: 'pem' }), {
    flag: 'wx',
    mode: 0o600,
  });
  writeFileSync(publicFile, pair.publicKey.export({ type: 'spki', format: 'pem' }), { flag: 'wx' });
}
function inspect(buffer) {
  const tar = gunzipSync(buffer, { maxOutputLength: 32 * 1024 * 1024 });
  let pkg;
  const seen = new Set();
  for (let i = 0; i + 512 <= tar.length;) {
    const header = tar.subarray(i, i + 512);
    if (header.every((v) => v === 0)) break;
    const text = (a, b) => header.toString('utf8', a, b).replace(/\0.*$/s, '');
    const path = text(0, 100);
    const size = parseInt(text(124, 136).trim(), 8);
    if (
      !/^package\/[a-zA-Z0-9._/-]+$/.test(path) ||
      path.split('/').some((x) => ['', '..', '.'].includes(x)) ||
      header[345] !== 0 ||
      ![0, 48].includes(header[156]) ||
      !Number.isSafeInteger(size) ||
      size < 0 ||
      i + 512 + size > tar.length ||
      seen.has(path)
    )
      throw new Error('Unexpected release archive entry');
    seen.add(path);
    if (path === 'package/package.json')
      pkg = JSON.parse(tar.toString('utf8', i + 512, i + 512 + size));
    i += 512 + Math.ceil(size / 512) * 512;
  }
  if (
    pkg?.name !== name ||
    !versionPattern.test(pkg.version) ||
    pkg.bin?.shield !== './cli.mjs' ||
    !seen.has('package/cli.mjs') ||
    [
      'dependencies',
      'optionalDependencies',
      'peerDependencies',
      'bundleDependencies',
      'bundledDependencies',
    ].some((k) => Object.keys(pkg[k] || {}).length)
  )
    throw new Error('Expected a standalone Shield CLI package');
  return pkg.version;
}
function archive(path) {
  if (statSync(path).size > maxSize) throw new Error('Release archive exceeds size limit');
  return readFileSync(path);
}
export function signArchive(path, pem) {
  const bytes = archive(path),
    version = inspect(bytes),
    key = createPrivateKey(pem);
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('An Ed25519 signing key is required');
  const manifest = {
    schema: 1,
    package: name,
    version,
    filename: name + '-' + version + '.tgz',
    size: bytes.length,
    sha256: createHash('sha256').update(bytes).digest('hex'),
  };
  return {
    manifest,
    signature: sign(null, Buffer.from(canonical(manifest)), key).toString('base64'),
  };
}
export function installVerifiedRelease({
  envelope,
  publicKeyPem,
  archivePath,
  currentVersion,
  prefix,
}) {
  const m = verifyManifest(envelope, publicKeyPem);
  if (!newer(m.version, currentVersion))
    throw new Error('Only an upgrade to a newer release is allowed');
  const bytes = archive(archivePath);
  if (
    bytes.length !== m.size ||
    createHash('sha256').update(bytes).digest('hex') !== m.sha256 ||
    inspect(bytes) !== m.version
  )
    throw new Error('Release archive verification failed');
  const paths = [dirname(process.execPath), ...(process.env.PATH || '').split(delimiter)];
  const npm =
    process.env.SHIELD_NPM_CLI ||
    paths
      .flatMap((d) => [
        join(d, 'node_modules/npm/bin/npm-cli.js'),
        resolve(d, '../lib/node_modules/npm/bin/npm-cli.js'),
      ])
      .find(existsSync);
  if (!npm) throw new Error('Set SHIELD_NPM_CLI to your npm-cli.js path');
  const staging = mkdtempSync(join(tmpdir(), 'shield-verified-'));
  try {
    const file = join(staging, m.filename);
    writeFileSync(file, bytes, { flag: 'wx', mode: 0o600 });
    execFileSync(
      process.execPath,
      [
        npm,
        'install',
        '--global',
        '--offline',
        '--ignore-scripts',
        '--no-fund',
        '--no-audit',
        ...(prefix ? ['--prefix', resolve(prefix)] : []),
        file,
      ],
      { stdio: 'inherit', windowsHide: true },
    );
  } finally {
    rmSync(staging, { recursive: true, force: true });
  }
}
