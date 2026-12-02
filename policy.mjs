import { isIP } from 'node:net';
import { platforms, platformOf } from './platforms.mjs';

export const blank = () => ({ devices: [], groups: [], resources: [], blocked: [] });
const must = (value, message) => {
  if (!value) throw new Error(message);
};
const idPattern = /^[a-z][a-z0-9-]{0,29}$/;
export function hostname(value) {
  return (
    typeof value === 'string' &&
    value.length <= 253 &&
    !isIP(value) &&
    /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(value)
  );
}
function list(value, label, maximum = 300) {
  must(Array.isArray(value) && value.length <= maximum, 'Invalid list for ' + label);
  must(new Set(value).size === value.length, 'Duplicate entry in ' + label);
}
function keys(obj, expected) {
  must(
    obj &&
      typeof obj === 'object' &&
      Object.keys(obj).length === expected.length &&
      expected.every((k) => Object.hasOwn(obj, k)),
    'Unexpected or missing policy field',
  );
}
export function validate(p) {
  keys(p, ['devices', 'groups', 'resources', 'blocked']);
  for (const type of ['resources', 'groups', 'devices']) {
    list(p[type], type);
    const seen = new Set();
    for (const row of p[type]) {
      let fields = {
        resources: ['host', 'port'],
        groups: ['resources'],
        devices: ['serial', 'account', 'group', 'enabled', 'sites'],
      }[type];
      if (type === 'devices' && Object.hasOwn(row, 'platform')) {
        must(
          typeof row.platform === 'string' && Object.hasOwn(platforms, row.platform),
          'Unknown platform',
        );
        const spec = platforms[row.platform];
        must(spec.hosts.includes(row.environment), 'Unsupported hosting environment');
        fields = ['platform', 'environment', 'group', 'enabled'];
        if (spec.profile === 'kiosk') fields.push('serial', 'account', 'sites');
        if (spec.profile === 'chrome') fields.push('sites');
      }
      keys(row, ['id', 'name', ...fields]);
      must(
        idPattern.test(row.id) && typeof row.id === 'string' && !seen.has(row.id),
        'Use a unique lowercase ID for each ' + type + ' entry',
      );
      seen.add(row.id);
      must(
        typeof row.name === 'string' && row.name.trim() && row.name.length <= 80,
        'A display name is required',
      );
    }
  }
  for (const r of p.resources) {
    must(hostname(r.host), 'Resource needs a fully qualified hostname');
    must(Number.isInteger(r.port) && r.port > 0 && r.port <= 65535, 'Invalid TCP port');
  }
  for (const g of p.groups) {
    list(g.resources, 'group resources');
    must(
      g.resources.every((id) => p.resources.some((r) => r.id === id)),
      'A group refers to a missing resource',
    );
  }
  list(p.blocked, 'DNS rules', 5000);
  must(p.blocked.every(hostname), 'DNS rules must be fully qualified lowercase domains');
  for (const d of p.devices) {
    must(
      typeof d.enabled === 'boolean' && p.groups.some((g) => g.id === d.group),
      'Device needs a valid group and state',
    );
    const profile = platforms[platformOf(d)].profile;
    if (profile === 'kiosk') {
      must(
        typeof d.serial === 'string' && /^[A-Z0-9][A-Z0-9-]{3,39}$/.test(d.serial),
        'Enter the uppercase BIOS serial number',
      );
      must(
        typeof d.account === 'string' &&
          /^[a-z0-9._+-]+@/i.test(d.account) &&
          hostname(d.account.split('@')[1]) &&
          d.account.split('@').length === 2,
        'Enter a valid Entra user principal name',
      );
    }
    if (profile !== 'chrome' && profile !== 'kiosk') continue;
    list(d.sites, 'work websites');
    must(
      (profile !== 'kiosk' || d.sites.length > 0) && d.sites.every(hostname),
      'Enter exact HTTPS hostnames. A Windows kiosk requires a home page.',
    );
    must(
      !d.sites.some((s) => p.blocked.some((b) => s === b || s.endsWith('.' + b))),
      'A work website is blocked by a DNS rule',
    );
  }
  list(
    p.devices.filter((d) => platformOf(d) === 'windows').map((d) => d.serial),
    'hardware serials',
  );
  return p;
}
export function accessPolicy(p) {
  validate(p);
  const tagOwners = { 'tag:shield-dns': [] };
  const grants = [];
  for (const r of p.resources) tagOwners['tag:app-' + r.id] = [];
  for (const d of p.devices) {
    const tag = 'tag:device-' + d.id;
    tagOwners[tag] = [];
    if (!d.enabled) continue;
    grants.push({ src: [tag], dst: ['tag:shield-dns'], ip: ['udp:53', 'tcp:53'] });
    for (const id of p.groups.find((g) => g.id === d.group).resources) {
      const r = p.resources.find((r) => r.id === id);
      grants.push({ src: [tag], dst: ['tag:app-' + id], ip: ['tcp:' + r.port] });
    }
  }
  return { tagOwners, grants };
}
export const dnsRules = (p) => validate(p).blocked.map((h) => '||' + h + '^');
export function windowsProfile(p, id) {
  const d = validate(p).devices.find((row) => row.id === id);
  must(d && d.enabled, 'An enabled device is required');
  must(platformOf(d) === 'windows', 'Windows workstation profile required');
  return buildWindowsProfile(d);
}
export function buildWindowsProfile(d) {
  const guid = '{028E9565-6519-44FB-AB4A-39DBBAF1B532}';
  const xml =
    '<?xml version="1.0" encoding="utf-8"?>\n' +
    '<AssignedAccessConfiguration xmlns="http://schemas.microsoft.com/AssignedAccess/2017/config" xmlns:v4="http://schemas.microsoft.com/AssignedAccess/2021/config">\n' +
    '  <Profiles><Profile Id="' +
    guid +
    '"><KioskModeApp v4:ClassicAppPath="%ProgramFiles(x86)%\\Microsoft\\Edge\\Application\\msedge.exe" v4:ClassicAppArguments="--kiosk https://' +
    d.sites[0] +
    '/ --edge-kiosk-type=fullscreen --no-first-run"/></Profile></Profiles>\n' +
    '  <Configs><Config><Account>AzureAD\\' +
    d.account +
    '</Account><DefaultProfile Id="' +
    guid +
    '"/></Config></Configs>\n</AssignedAccessConfiguration>';
  const edgeMandatory = {
    URLBlocklist: ['*'],
    URLAllowlist: d.sites.map((host) => 'https://.' + host + ':443'),
    DownloadRestrictions: 3,
    DeveloperToolsAvailability: 2,
    DnsOverHttpsMode: 'off',
    BrowserGuestModeEnabled: false,
    BrowserAddProfileEnabled: false,
    PrintingEnabled: false,
    ConfigureKeyboardShortcuts: JSON.stringify({ disabled: ['open_file', 'save_page'] }),
  };
  return { assignedAccessXml: xml, edgeMandatory, tunnelTag: 'tag:device-' + d.id };
}
