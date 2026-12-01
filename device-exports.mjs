import { validate } from './policy.mjs';
import { platformOf, platforms, environments } from './platforms.mjs';
import { deviceScript } from './windows.mjs';

function enabledDevice(policy, id) {
  const device = validate(policy).devices.find((entry) => entry.id === id);
  if (!device || !device.enabled) throw new Error('An enabled device is required');
  return device;
}

export function controllerOrigin(value) {
  if (!value) return 'https://control.company.example';
  const url = new URL(value);
  if (
    url.protocol !== 'https:' ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    url.pathname !== '/' ||
    !/^[a-z0-9.:[\]-]+$/i.test(url.host)
  )
    throw new Error('Set HEADSCALE_URL to the public HTTPS controller origin');
  return url.origin;
}

function dockerCompose(id, controller) {
  return [
    'name: shield-' + id,
    'services:',
    '  shield:',
    '    image: tailscale/tailscale:v1.104.7',
    '    restart: unless-stopped',
    '    environment:',
    '      TS_HOSTNAME: "' + id + '"',
    '      TS_AUTHKEY: "file:/run/secrets/enrollment_key"',
    '      TS_AUTH_ONCE: "true"',
    '      TS_USERSPACE: "true"',
    '      TS_ACCEPT_DNS: "true"',
    '      TS_EXTRA_ARGS: "--login-server=' + controller + '"',
    '      TS_SOCKS5_SERVER: "127.0.0.1:1055"',
    '      TS_STATE_DIR: /var/lib/tailscale',
    '    secrets: [enrollment_key]',
    '    volumes: [shield-state:/var/lib/tailscale]',
    '  workload:',
    '    image: "${WORKLOAD_IMAGE:?Set WORKLOAD_IMAGE to the application image}"',
    '    network_mode: service:shield',
    '    environment:',
    '      ALL_PROXY: "socks5h://127.0.0.1:1055"',
    'secrets:',
    '  enrollment_key:',
    '    file: "${SHIELD_KEY_FILE:?Set SHIELD_KEY_FILE to the private enrollment key file}"',
    'volumes:',
    '  shield-state: {}',
    '',
  ].join('\n');
}

export function deviceExport(policy, id, controller) {
  const d = enabledDevice(policy, id);
  const platform = platformOf(d);
  const file = (suffix, text) => ({ name: 'shield-' + id + suffix, text });
  if (platform === 'windows') return file('.ps1', deviceScript(policy, id));
  if (platform === 'docker')
    return file('.compose.yaml', dockerCompose(id, controllerOrigin(controller)));
  if (platforms[platform].profile !== 'chrome' || !d.sites.length)
    throw new Error('This device uses the enrollment guide and private access policy');
  const rules = {
    URLBlocklist: ['*'],
    URLAllowlist: d.sites.map((host) => 'https://.' + host + ':443'),
    DnsOverHttpsMode: 'off',
  };
  if (platform === 'linux') return file('.chrome.json', JSON.stringify(rules, null, 2) + '\n');
  const allowedValues = rules.URLAllowlist.map((url) => '    <string>' + url + '</string>');
  return file(
    '.chrome.plist',
    [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
      '<plist version="1.0"><dict>',
      '  <key>URLBlocklist</key><array><string>*</string></array>',
      '  <key>URLAllowlist</key><array>',
      ...allowedValues,
      '  </array>',
      '  <key>DnsOverHttpsMode</key><string>off</string>',
      '</dict></plist>',
      '',
    ].join('\n'),
  );
}

export function enrollmentGuide(policy, id, controller) {
  const device = enabledDevice(policy, id);
  const platform = platformOf(device);
  const url = controllerOrigin(controller);
  const tag = 'tag:device-' + id;
  const host = device.environment || 'local';
  const mobile = ['ios', 'android'].includes(platform);
  const windows = ['windows', 'windows-server'].includes(platform);
  const lines = [
    '# Enroll ' + id,
    '',
    platforms[platform].name + ' · ' + environments[host],
    '',
    'Publish the private access policy in Shield before enrollment. Use a separate identity for each device.',
    'Controller: ' + url,
  ];
  if (!controller)
    lines.push(
      'Replace the example controller URL in every exported file with your organization’s public HTTPS controller.',
    );
  if (host === 'vm')
    lines.push('Enroll inside the guest after cloning. Keep Tailscale state out of VM templates.');
  if (host === 'ec2')
    lines.push(
      'Enroll this instance after launch using your approved administrative channel (for example, AWS Systems Manager Session Manager). Keep enrollment keys and joined client state out of AMIs, launch templates and user data.',
    );
  lines.push('');
  if (mobile) {
    lines.push(
      'Install the Tailscale app. Select the custom coordination server in the app, connect using the controller above, and approve the intended registration in Headscale. Verify the device identity in the node list. On the controller apply its dedicated tag:',
      '',
      '    headscale nodes tag -i <verified-node-id> -t ' + tag,
      '',
      'Enable organization DNS in the client. For required managed VPN or app restrictions, assign the corresponding profile with your mobile device manager.',
    );
  } else {
    lines.push(
      'On the controller, create a single-use enrollment key bound to the device tag:',
      '',
      '    headscale preauthkeys create --tags ' + tag,
      '',
    );
    if (platform === 'docker') {
      lines.push(
        'Download the Compose export. Set SHIELD_KEY_FILE to a local file containing only the enrollment key, with access restricted to the operator. Set WORKLOAD_IMAGE to your application image. Start the stack:',
        '',
        '    docker compose -f shield-' + id + '.compose.yaml up -d',
        '',
        'The workload shares the sidecar network namespace. Configure it to use socks5h://127.0.0.1:1055 for private resources and proxy-side name resolution. Confirm the application supports SOCKS5 with remote DNS. Direct application traffic keeps its ordinary network path.',
        'Check the enrolled identity with docker compose -f shield-' +
          id +
          '.compose.yaml exec shield tailscale status.',
      );
    } else {
      lines.push(
        'Install the official Tailscale client for this OS. Start the client or service and make its CLI available to the administrator. Use a fresh device or guest. Save the single-use key in an administrator-readable file. Replace KEY_FILE below with its absolute path and run:',
        '',
        '    ' +
          (platform === 'linux' ? 'sudo ' : '') +
          'tailscale up --login-server="' +
          url +
          '" --auth-key="file:KEY_FILE" --hostname=' +
          id +
          ' --accept-dns=true',
        '',
        'With the Shield CLI installed on the endpoint, the equivalent command is:',
        '',
        '    shield enroll --controller "' + url + '" --device ' + id + ' --key-file "KEY_FILE"',
        '',
        'Remove the spent key file and run tailscale status to verify the connection.',
      );
      if (platform === 'windows')
        lines.push(
          'Deploy the Windows work profile separately through Intune to apply the employee Edge kiosk.',
        );
      if (platform === 'macos' && device.sites.length)
        lines.push(
          'Import the exported Chrome plist into your macOS MDM as managed preferences for com.google.Chrome and assign it to this Mac. Verify the effective settings in chrome://policy.',
        );
      if (platform === 'linux' && device.sites.length)
        lines.push(
          'For Google Chrome, install the exported JSON as a root-owned file under /etc/opt/chrome/policies/managed/ with mode 0644. Verify the effective settings in chrome://policy.',
        );
      if (windows)
        lines.push(
          'For unattended operation across Windows sign-outs, configure the supported unattended-mode policy.',
        );
    }
  }
  lines.push(
    '',
    'In Headscale verify the node has only ' +
      tag +
      '. From this endpoint test an allowed resource, a denied resource and a blocked DNS domain through the organization resolver. Suspend the device in Shield and publish private access to revoke its grants.',
    '',
  );
  return { name: 'shield-' + id + '-enrollment.txt', text: lines.join('\n') };
}
