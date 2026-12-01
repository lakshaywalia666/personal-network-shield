import { windowsProfile } from './policy.mjs';

export function deviceScript(policy, id) {
  const profile = windowsProfile(policy, id);
  const device = policy.devices.find((d) => d.id === id);
  const data = JSON.stringify({ serial: device.serial, ...profile });
  // Serial, UPN and hostnames have already passed strict character validation.
  return [
    '# Personal Network Shield | Managed Windows work profile',
    "$ErrorActionPreference = 'Stop'",
    "$profileData = @'",
    data,
    "'@ | ConvertFrom-Json",
    "if ((Get-CimInstance Win32_BIOS).SerialNumber.Trim() -ne $profileData.serial) { throw 'Device serial mismatch' }",
    "if ([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') { throw 'Intune SYSTEM context required' }",
    "if (-not [Environment]::Is64BitProcess) { throw '64-bit host required' }",
    "$edgeKey = 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge'",
    'if (-not (Test-Path -LiteralPath $edgeKey)) { New-Item -Path $edgeKey -Force | Out-Null }',
    'foreach ($entry in $profileData.edgeMandatory.PSObject.Properties) {',
    '  if ($entry.Value -is [array]) {',
    '    $path = Join-Path $edgeKey $entry.Name',
    '    if (-not (Test-Path -LiteralPath $path)) { New-Item -Path $path -Force | Out-Null }',
    // Restrictive blocklist first. Rebuild only the two dedicated list policies.
    '    $old = Get-Item -LiteralPath $path',
    '    foreach ($name in $old.GetValueNames()) { Remove-ItemProperty -LiteralPath $path -Name $name }',
    '    for ($i = 0; $i -lt $entry.Value.Count; $i++) {',
    '      New-ItemProperty -LiteralPath $path -Name ([string]($i+1)) -Value $entry.Value[$i] -PropertyType String -Force | Out-Null',
    '    }',
    '  } elseif ($entry.Value -is [string]) {',
    '    New-ItemProperty -LiteralPath $edgeKey -Name $entry.Name -Value $entry.Value -PropertyType String -Force | Out-Null',
    '  } else {',
    '    New-ItemProperty -LiteralPath $edgeKey -Name $entry.Name -Value ([int]$entry.Value) -PropertyType DWord -Force | Out-Null',
    '  }',
    '}',
    "$instance = Get-CimInstance -Namespace 'root\\cimv2\\mdm\\dmmap' -ClassName MDM_AssignedAccess",
    '$instance.Configuration = [System.Net.WebUtility]::HtmlEncode($profileData.assignedAccessXml)',
    'Set-CimInstance -CimInstance $instance | Out-Null',
    "Write-Output 'Work profile configured. Verify the kiosk at the next employee sign-in.'",
    '',
  ].join('\r\n');
}

const uuid = /^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i;
export function intuneTargets(env = process.env) {
  if (
    !uuid.test(env.INTUNE_TENANT || '') ||
    !uuid.test(env.INTUNE_CLIENT || '') ||
    !env.INTUNE_SECRET
  )
    return {};
  const map = JSON.parse(env.INTUNE_SCRIPT_IDS || '{}');
  if (
    !map ||
    Array.isArray(map) ||
    typeof map !== 'object' ||
    !Object.values(map).every((v) => typeof v === 'string' && uuid.test(v)) ||
    new Set(Object.values(map)).size !== Object.keys(map).length
  )
    throw new Error('Invalid Intune script map');
  return map;
}
export async function sendWindows(policy, id, env = process.env, request = fetch) {
  const scriptId = intuneTargets(env)[id];
  if (!uuid.test(scriptId || ''))
    throw new Error('Map this device to its dedicated Intune script on the dashboard host');
  const content = Buffer.from(deviceScript(policy, id)).toString('base64');
  const opts = { redirect: 'error', signal: AbortSignal.timeout(12000) };
  const token = await request(
    'https://login.microsoftonline.com/' + env.INTUNE_TENANT + '/oauth2/v2.0/token',
    {
      ...opts,
      method: 'POST',
      body: new URLSearchParams({
        client_id: env.INTUNE_CLIENT,
        client_secret: env.INTUNE_SECRET,
        grant_type: 'client_credentials',
        scope: 'https://graph.microsoft.com/.default',
      }),
    },
  );
  if (!token.ok) throw new Error('Intune application authentication failed');
  const { access_token: bearer } = await token.json();
  const endpoint =
    'https://graph.microsoft.com/beta/deviceManagement/deviceManagementScripts/' + scriptId;
  const headers = { Authorization: 'Bearer ' + bearer, 'Content-Type': 'application/json' };
  async function read() {
    const r = await request(endpoint, {
      headers,
      redirect: 'error',
      signal: AbortSignal.timeout(12000),
    });
    if (!r.ok) throw new Error('Intune script read failed (' + r.status + ')');
    return r.json();
  }
  const before = await read();
  if (
    before.displayName !== 'Shield / ' + id ||
    before.runAsAccount !== 'system' ||
    before.runAs32Bit !== false ||
    before.enforceSignatureCheck !== false
  )
    throw new Error(
      'The Intune script needs the dedicated name, SYSTEM context, 64-bit host and unsigned pilot configuration',
    );
  const update = await request(endpoint, {
    headers,
    method: 'PATCH',
    redirect: 'error',
    signal: AbortSignal.timeout(12000),
    body: JSON.stringify({ scriptContent: content }),
  });
  if (!update.ok) throw new Error('Intune update failed (' + update.status + ')');
  if ((await read()).scriptContent !== content) throw new Error('Intune script readback differs');
}
