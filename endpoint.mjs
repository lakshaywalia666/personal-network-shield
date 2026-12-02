import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { buildWindowsProfile } from './policy.mjs';
import { platformOf } from './platforms.mjs';
import { versionPattern } from './release-tools.mjs';

const version = JSON.parse(
  readFileSync(new URL('./package.json', import.meta.url), 'utf8'),
).version;
const states = ['enabled', 'disabled', 'unknown'];
const sorted = (value) =>
  Array.isArray(value)
    ? value.map(sorted)
    : value && typeof value === 'object'
      ? Object.fromEntries(
          Object.keys(value)
            .sort()
            .map((k) => [k, sorted(value[k])]),
        )
      : value;
const fingerprint = (value) =>
  createHash('sha256')
    .update(JSON.stringify(sorted(value)))
    .digest('hex');
export function expectedProfileDigest(policy, d) {
  if (!d.enabled) return null;
  const os = platformOf(d);
  if (os === 'windows') {
    const { assignedAccessXml, edgeMandatory } = buildWindowsProfile(d);
    return fingerprint({ assignedAccessXml, edgeMandatory });
  }
  if (['linux', 'macos'].includes(os) && d.sites.length)
    return fingerprint({
      URLBlocklist: ['*'],
      URLAllowlist: d.sites.map((h) => 'https://.' + h + ':443'),
      DnsOverHttpsMode: 'off',
    });
  return null;
}
function probe(command, args) {
  try {
    return execFileSync(command, args, {
      encoding: 'utf8',
      timeout: 4000,
      maxBuffer: 256 * 1024,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
  } catch {
    return '';
  }
}
function chromeDigest(sources) {
  const result = {};
  for (const obj of sources)
    for (const k of ['URLBlocklist', 'URLAllowlist', 'DnsOverHttpsMode']) {
      if (!Object.hasOwn(obj, k)) continue;
      if (Object.hasOwn(result, k) && JSON.stringify(result[k]) !== JSON.stringify(obj[k]))
        return null;
      result[k] = obj[k];
    }
  return Object.keys(result).length === 3 ? fingerprint(result) : null;
}
const winProbe = String.raw`
$ErrorActionPreference='Stop'
$out=@{encryption='unknown';firewall='unknown';profile=$null}
try {
  $b=Get-BitLockerVolume -MountPoint $env:SystemDrive
  if($b.ProtectionStatus -eq 'On' -and $b.VolumeStatus -eq 'FullyEncrypted'){$out.encryption='enabled'}
  elseif($b.ProtectionStatus -eq 'Off'){$out.encryption='disabled'}
}catch{}
try {
  $profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore)
  if($profiles.Count -eq 3){$out.firewall=if(@($profiles|Where-Object {$_.Enabled -ne 'True'}).Count){'disabled'}else{'enabled'}}
}catch{}
try{
  $reg='HKLM:\SOFTWARE\Policies\Microsoft\Edge'
  $edge=@{}
  foreach($k in @('URLBlocklist','URLAllowlist')){
    $key=Get-Item -LiteralPath "$reg\$k"
    $edge[$k]=@($key.GetValueNames() | Sort-Object {[int]$_} | ForEach-Object {$key.GetValue($_)})
  }
  foreach($k in @('DownloadRestrictions','DeveloperToolsAvailability','DnsOverHttpsMode','ConfigureKeyboardShortcuts')){$edge[$k]=Get-ItemPropertyValue $reg $k}
  foreach($k in @('BrowserGuestModeEnabled','BrowserAddProfileEnabled','PrintingEnabled')){$edge[$k]=[bool](Get-ItemPropertyValue $reg $k)}
  $xml=(Get-CimInstance -Namespace root\cimv2\mdm\dmmap -ClassName MDM_AssignedAccess).Configuration
  if ($xml){$out.profile=@{assignedAccessXml=[Net.WebUtility]::HtmlDecode($xml);edgeMandatory=$edge}}
}catch{}
$out|ConvertTo-Json -Depth 6 -Compress
`;
export function collectHealth() {
  const os = { win32: 'windows', darwin: 'macos', linux: 'linux' }[process.platform] || 'other';
  const report = { version, os, encryption: 'unknown', firewall: 'unknown', profileDigest: null };
  if (os === 'windows') {
    const result = probe('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', winProbe]);
    if (result) {
      const v = JSON.parse(result);
      report.encryption = v.encryption;
      report.firewall = v.firewall;
      if (v.profile) report.profileDigest = fingerprint(v.profile);
    }
  } else if (os === 'macos') {
    const disk = probe('/usr/bin/fdesetup', ['status']),
      fw = probe('/usr/libexec/ApplicationFirewall/socketfilterfw', ['--getglobalstate']);
    if (/FileVault is On/.test(disk)) report.encryption = 'enabled';
    else if (/FileVault is Off/.test(disk)) report.encryption = 'disabled';
    if (/enabled/i.test(fw)) report.firewall = 'enabled';
    else if (/disabled/i.test(fw)) report.firewall = 'disabled';
    const plist = probe('/usr/bin/plutil', [
      '-convert',
      'json',
      '-o',
      '-',
      '/Library/Managed Preferences/com.google.Chrome.plist',
    ]);
    if (plist) report.profileDigest = chromeDigest([JSON.parse(plist)]);
  } else if (os === 'linux') {
    const root = probe('findmnt', ['-n', '-o', 'SOURCE', '/']);
    if (
      root.startsWith('/dev/') &&
      probe('lsblk', ['-snro', 'TYPE', root.split('[')[0]])
        .split(/\s+/)
        .includes('crypt')
    )
      report.encryption = 'enabled';
    const fw = probe('ufw', ['status']);
    if (/^Status: active/m.test(fw) || probe('firewall-cmd', ['--state']) === 'running')
      report.firewall = 'enabled';
    try {
      const folder = '/etc/opt/chrome/policies/managed';
      report.profileDigest = chromeDigest(
        readdirSync(folder)
          .filter((f) => f.endsWith('.json'))
          .map((f) => JSON.parse(readFileSync(join(folder, f), 'utf8'))),
      );
    } catch {}
  }
  return validateHealth(report);
}
export function validateHealth(report) {
  if (
    !report ||
    Object.keys(report).sort().join() !== 'encryption,firewall,os,profileDigest,version' ||
    !versionPattern.test(report.version) ||
    !['linux', 'windows', 'macos', 'other'].includes(report.os) ||
    !states.includes(report.encryption) ||
    !states.includes(report.firewall) ||
    !(
      report.profileDigest === null ||
      (typeof report.profileDigest === 'string' && /^[a-f0-9]{64}$/.test(report.profileDigest))
    )
  )
    throw new Error('Invalid endpoint health report');
  return report;
}
export async function agentRequest({ consoleUrl, tokenFile }, path, body, expectedSize) {
  const base = new URL(consoleUrl);
  if (
    (base.protocol !== 'https:' && !(base.protocol === 'http:' && base.hostname === '127.0.0.1')) ||
    base.username ||
    base.password ||
    base.pathname !== '/' ||
    base.hash ||
    base.search
  )
    throw new Error('Use an HTTPS console origin or HTTP loopback');
  const token = readFileSync(tokenFile, 'utf8').trim();
  if (!/^[A-Za-z0-9_-]{43}$/.test(token)) throw new Error('Invalid device token file');
  const res = await fetch(new URL('/api/agent/' + path, base), {
    method: 'POST',
    headers: {
      Authorization: 'Bearer ' + token,
      'Content-Type': 'application/json',
      Connection: 'close',
    },
    body: JSON.stringify(body),
    redirect: 'error',
    signal: AbortSignal.timeout(15000),
  });
  if (!res.ok) throw new Error('Device request failed (HTTP ' + res.status + ')');
  if (path === 'archive') {
    if (
      Number(res.headers.get('content-length')) !== expectedSize ||
      expectedSize > 16 * 1024 * 1024
    )
      throw new Error('Update size mismatch');
    const chunks = [];
    let length = 0;
    for await (const chunk of res.body) {
      length += chunk.length;
      if (length > expectedSize) throw new Error('Update exceeds signed size');
      chunks.push(chunk);
    }
    if (length !== expectedSize) throw new Error('Incomplete update');
    return Buffer.concat(chunks);
  }
  return res.json();
}
