#!/usr/bin/env node
import {
  accessSync,
  constants,
  writeFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  statSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { spawnSync } from 'node:child_process';
import { ensurePrivateDirectory } from './private-dir.mjs';
import { controllerOrigin } from './device-exports.mjs';
import { isFleetCommand, fleetCommand } from './fleet-cli.mjs';

const root = dirname(fileURLToPath(import.meta.url));
const [command, ...args] = process.argv.slice(2);
const help = `Personal Network Shield
  shield init        Prepare a private company instance and deployment templates
  shield start       Run the admin console in the foreground
  shield login       Print a five-minute administrator sign-in link
  shield enroll --controller HTTPS_ORIGIN --device POLICY_ID --key-file FILE
                     Join a company network using the installed Tailscale client
  shield --version   Show the installed version
  shield check-in --console URL --token-file FILE
  shield update --console URL --token-file FILE --public-key PEM [--prefix PATH]
  shield connect --gateway HTTPS_ORIGIN --resource ID --token-file FILE --port LOCAL_PORT
  shield release-keygen --private-key PEM --public-key PEM
  shield release-sign --archive TGZ --private-key PEM --out MANIFEST

Set SHIELD_HOME to an absolute instance directory to override the per-user default.`;

function instanceDir() {
  if (process.env.SHIELD_HOME) {
    if (!isAbsolute(process.env.SHIELD_HOME))
      throw new Error('SHIELD_HOME requires an absolute directory path');
    return resolve(process.env.SHIELD_HOME);
  }
  const base =
    process.platform === 'win32'
      ? process.env.LOCALAPPDATA || join(homedir(), 'AppData', 'Local')
      : process.platform === 'darwin'
        ? join(homedir(), 'Library', 'Application Support')
        : process.env.XDG_DATA_HOME || join(homedir(), '.local', 'share');
  return join(base, 'personal-network-shield');
}

function initialize(home) {
  ensurePrivateDirectory(home);
  mkdirSync(join(home, 'network'), { recursive: true, mode: 0o700 });
  mkdirSync(join(home, 'docs'), { recursive: true, mode: 0o700 });
  const templates = [
    'control.compose.yaml',
    'deny-all.json',
    'headscale.example.yaml',
    'resolver.compose.yaml',
  ];
  for (const [source, target] of [
    ['.env.example', '.env'],
    ['README.md', 'README.md'],
    ['docs/company-controls.md', 'docs/company-controls.md'],
    ...templates.map((name) => [join('network', name), join('network', name)]),
  ]) {
    try {
      writeFileSync(join(home, target), readFileSync(join(root, source)), {
        flag: 'wx',
        mode: 0o600,
      });
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
    }
  }
  console.log(
    'Company instance: ' +
      home +
      '\nIntegration settings: ' +
      join(home, '.env') +
      '\nDeployment templates: ' +
      join(home, 'network') +
      '\nRun shield start to launch the console.',
  );
}

function enroll() {
  const { values } = parseArgs({
    args,
    options: {
      controller: { type: 'string' },
      device: { type: 'string' },
      'key-file': { type: 'string' },
    },
  });
  if (
    !values.controller ||
    !/^[a-z][a-z0-9-]{0,29}$/.test(values.device || '') ||
    !values['key-file']
  )
    throw new Error(
      'Use shield enroll --controller HTTPS_ORIGIN --device POLICY_ID --key-file FILE',
    );
  const origin = controllerOrigin(values.controller);
  const keyFile = resolve(values['key-file']);
  if (!statSync(keyFile).isFile())
    throw new Error('Choose a file containing the single-use device key');
  accessSync(keyFile, constants.R_OK);
  const binary = process.platform === 'win32' ? 'tailscale.exe' : 'tailscale';
  const run = spawnSync(
    binary,
    [
      'up',
      '--login-server=' + origin,
      '--auth-key=file:' + keyFile,
      '--hostname=' + values.device,
      '--accept-dns=true',
    ],
    { stdio: 'inherit', windowsHide: true },
  );
  if (run.error?.code === 'ENOENT')
    throw new Error('Install the official Tailscale client and add its CLI to PATH');
  if (run.error) throw run.error;
  if (run.status !== 0)
    throw new Error(
      'Tailscale enrollment did not complete. Check client permissions and the enrollment key.',
    );
  console.log('Client enrollment command completed. Verify the assigned device tag in Headscale.');
}

try {
  if (Number(process.versions.node.split('.')[0]) < 24)
    throw new Error('Install Node.js 24 or newer');
  if (isFleetCommand(command)) {
    await fleetCommand(command, args);
  } else if (command === 'enroll') {
    enroll();
  } else {
    if (args.length) throw new Error('Unexpected arguments. Run shield --help');
    switch (command) {
      case undefined:
      case '--help':
      case '-h':
        console.log(help);
        break;
      case '--version':
        console.log(JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).version);
        break;
      case 'init':
        initialize(instanceDir());
        break;
      case 'start':
      case 'login': {
        const home = instanceDir();
        const config = join(home, '.env');
        if (!existsSync(config)) throw new Error('Run shield init first for this company instance');
        process.loadEnvFile(config);
        process.env.SHIELD_STATE_DIR = resolve(home, process.env.SHIELD_STATE_DIR || 'state');
        const port = Number(process.env.SHIELD_PORT || 4387);
        if (!Number.isInteger(port) || port < 1 || port > 65535)
          throw new Error('SHIELD_PORT must be between 1 and 65535');
        await import('./server.mjs');
        break;
      }
      default:
        throw new Error('Unknown command. Run shield --help');
    }
  }
} catch (error) {
  console.error('shield: ' + error.message);
  process.exitCode = 1;
}
