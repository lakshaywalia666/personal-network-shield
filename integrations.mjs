import { isDeepStrictEqual } from 'node:util';
import { accessPolicy, dnsRules } from './policy.mjs';

function connection(type, env) {
  if (type === 'access' && env.HEADSCALE_URL && env.HEADSCALE_KEY)
    return { url: env.HEADSCALE_URL, auth: 'Bearer ' + env.HEADSCALE_KEY };
  if (type === 'dns' && env.ADGUARD_URL && env.ADGUARD_USER && env.ADGUARD_PASSWORD)
    return {
      url: env.ADGUARD_URL,
      auth:
        'Basic ' + Buffer.from(env.ADGUARD_USER + ':' + env.ADGUARD_PASSWORD).toString('base64'),
    };
}
export const configured = (type, env = process.env) => Boolean(connection(type, env));
export async function publish(type, policy, env = process.env, request = fetch) {
  const c = connection(type, env);
  if (!c) throw new Error('Configure the service connection on the dashboard host');
  const base = new URL(c.url);
  if (
    base.username ||
    base.password ||
    (base.protocol !== 'https:' &&
      !(base.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(base.hostname)))
  )
    throw new Error('Use HTTPS or a loopback HTTP service');
  async function call(path, method = 'GET', body) {
    const r = await request(new URL(path, base), {
      method,
      headers: { Authorization: c.auth, 'Content-Type': 'application/json' },
      body: body && JSON.stringify(body),
      signal: AbortSignal.timeout(10000),
      redirect: 'error',
    });
    if (!r.ok) throw new Error('Service returned HTTP ' + r.status);
    return r;
  }
  if (type === 'access') {
    const desired = accessPolicy(policy);
    await call('/api/v1/policy', 'PUT', { policy: JSON.stringify(desired) });
    const result = await (await call('/api/v1/policy')).json();
    if (!isDeepStrictEqual(JSON.parse(result.policy), desired))
      throw new Error('Access policy readback differs');
    return;
  }
  const rules = dnsRules(policy);
  const read = async () => (await (await call('/control/filtering/status')).json()).user_rules;
  const current = await read();
  const marker = '! Managed by Personal Network Shield';
  if (!Array.isArray(current) || (current.some((s) => s.trim()) && current[0] !== marker))
    throw new Error('Use a dedicated AdGuard instance with an empty custom-rule list');
  const desired = [marker, ...rules];
  await call('/control/filtering/set_rules', 'POST', { rules: desired });
  if (!isDeepStrictEqual(await read(), desired)) throw new Error('DNS rule readback differs');
}
