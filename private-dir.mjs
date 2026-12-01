import { mkdirSync } from 'node:fs';
import { execFileSync } from 'node:child_process';

export function ensurePrivateDirectory(dir) {
  const created = mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (!created || process.platform !== 'win32') return;
  const identity = execFileSync('whoami.exe', ['/user', '/fo', 'csv', '/nh'], {
    encoding: 'utf8',
    windowsHide: true,
  });
  const sid = identity.match(/S-1-\d+(?:-\d+)+/i)?.[0];
  if (!sid) throw new Error('Could not determine the administrator account');
  execFileSync(
    'icacls.exe',
    [
      dir,
      '/inheritance:r',
      '/grant:r',
      '*' + sid + ':(OI)(CI)F',
      '*S-1-5-18:(OI)(CI)F',
      '*S-1-5-32-544:(OI)(CI)F',
    ],
    { windowsHide: true },
  );
}
