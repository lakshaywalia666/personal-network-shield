import { createPublicKey, verify } from 'node:crypto';

const knownRoles = new Set(['admin', 'helpdesk', 'viewer']);
export function mayWrite(role, path, scope) {
  return (
    role === 'admin' ||
    (role === 'helpdesk' &&
      (path === '/api/requests' || (path === '/api/device-token' && scope === 'report')))
  );
}
const textDecoder = new TextDecoder('utf-8', { fatal: true });
const fault = (status, message) => Object.assign(new Error(message), { status });
const rejectIdentity = () => fault(401, 'A valid company identity token is required');
const rejectRole = () => fault(403, 'Company MFA and one authorized Shield role are required');
const plain = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const clean = (v, limit = 256) =>
  typeof v === 'string' &&
  v.length > 0 &&
  v.length <= limit &&
  v.trim() === v &&
  !/[\u0000-\u001f\u007f]/.test(v);

function httpsUrl(value, name) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error('Configure an HTTPS URL for ' + name);
  }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash)
    throw new Error('Configure an HTTPS URL without credentials, query or fragment for ' + name);
  return url;
}

function parsePart(part) {
  const bytes = Buffer.from(part, 'base64url');
  if (bytes.toString('base64url') !== part) throw rejectIdentity();
  let parsed;
  try {
    parsed = JSON.parse(textDecoder.decode(bytes));
  } catch {
    throw rejectIdentity();
  }
  if (!plain(parsed)) throw rejectIdentity();
  return parsed;
}

async function fetchKeys(endpoint, request) {
  const response = await request(endpoint, {
    redirect: 'error',
    signal: AbortSignal.timeout(5000),
    headers: { Accept: 'application/json' },
  });
  if (!response.ok || !response.body) throw new Error('Key discovery failed');
  let size = 0;
  const chunks = [];
  for await (const chunk of response.body) {
    size += chunk.length;
    if (size > 256 * 1024) throw new Error('Key document exceeds size limit');
    chunks.push(chunk);
  }
  const { keys } = JSON.parse(textDecoder.decode(Buffer.concat(chunks)));
  if (!Array.isArray(keys) || keys.length > 128) throw new Error('Invalid key set');
  const byId = new Map();
  for (const jwk of keys) {
    if (
      !plain(jwk) ||
      jwk.kty !== 'RSA' ||
      !clean(jwk.kid) ||
      (jwk.use !== undefined && jwk.use !== 'sig') ||
      (jwk.alg !== undefined && jwk.alg !== 'RS256') ||
      (jwk.key_ops !== undefined &&
        (!Array.isArray(jwk.key_ops) || !jwk.key_ops.includes('verify')))
    )
      continue;
    if (byId.has(jwk.kid) || jwk.d !== undefined) throw new Error('Ambiguous signing key');
    const key = createPublicKey({ key: jwk, format: 'jwk' });
    const bits = key.asymmetricKeyDetails?.modulusLength;
    if (key.asymmetricKeyType !== 'rsa' || bits < 2048 || bits > 8192)
      throw new Error('Invalid RSA key size');
    byId.set(jwk.kid, key);
  }
  if (!byId.size) throw new Error('No usable signing keys');
  return byId;
}

// The gateway owns the browser authorization-code flow and its nonce/PKCE checks.
// Shield verifies the ID token independently for every protected API call.
export function createSso(env = process.env, { request = fetch, now = Date.now } = {}) {
  if (!Object.entries(env).some(([key, value]) => key.startsWith('SHIELD_OIDC_') && value))
    return null;
  const issuer = env.SHIELD_OIDC_ISSUER;
  httpsUrl(issuer, 'SHIELD_OIDC_ISSUER');
  const endpoint = httpsUrl(env.SHIELD_OIDC_JWKS_URL, 'SHIELD_OIDC_JWKS_URL').href;
  const origin = httpsUrl(env.SHIELD_PUBLIC_ORIGIN, 'SHIELD_PUBLIC_ORIGIN');
  if (origin.pathname !== '/') throw new Error('SHIELD_PUBLIC_ORIGIN must be an origin');
  const audience = env.SHIELD_OIDC_AUDIENCE;
  if (!clean(audience)) throw new Error('Configure SHIELD_OIDC_AUDIENCE');
  let groups;
  try {
    groups = JSON.parse(env.SHIELD_OIDC_GROUP_ROLES);
  } catch {
    throw new Error('Configure SHIELD_OIDC_GROUP_ROLES as a JSON object');
  }
  if (
    !plain(groups) ||
    !Object.keys(groups).length ||
    !Object.entries(groups).every(([id, role]) => clean(id) && knownRoles.has(role))
  )
    throw new Error(
      'SHIELD_OIDC_GROUP_ROLES must map exact group IDs to admin, helpdesk or viewer',
    );
  const roleMap = new Map(Object.entries(groups));
  const groupClaim = env.SHIELD_OIDC_GROUP_CLAIM || 'groups';
  if (!clean(groupClaim)) throw new Error('Invalid group claim name');
  const mfaAcr = env.SHIELD_OIDC_MFA_ACR;
  if (mfaAcr && !clean(mfaAcr)) throw new Error('Invalid MFA assurance value');

  let cache = new Map(),
    refreshedAt = -Infinity,
    lastAttempt = -Infinity,
    pending;
  async function findKey(id) {
    const t = now();
    const fresh = t - refreshedAt < 300000;
    if (fresh && cache.has(id)) return cache.get(id);
    if (!pending && t - lastAttempt >= 10000) {
      lastAttempt = t;
      pending = fetchKeys(endpoint, request)
        .then((keys) => {
          cache = keys;
          refreshedAt = now();
        })
        .finally(() => {
          pending = undefined;
        });
    }
    if (pending) {
      try {
        await pending;
      } catch {
        throw fault(503, 'Company signing keys are unavailable');
      }
    }
    if (now() - refreshedAt >= 300000) throw fault(503, 'Company signing keys are unavailable');
    const key = cache.get(id);
    if (!key) throw rejectIdentity();
    return key;
  }

  return {
    origin: origin.origin,
    async authenticate(authorization) {
      if (typeof authorization !== 'string' || authorization.length > 16384) throw rejectIdentity();
      const match = /^Bearer ([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/.exec(
        authorization,
      );
      if (!match) throw rejectIdentity();
      const [, protectedHeader, payload, encodedSignature] = match;
      const header = parsePart(protectedHeader);
      if (
        header.alg !== 'RS256' ||
        !clean(header.kid) ||
        (header.typ !== undefined &&
          !['JWT', 'ID_TOKEN'].includes(String(header.typ).toUpperCase())) ||
        ['crit', 'b64', 'jku', 'jwk', 'x5u', 'x5c'].some((k) => Object.hasOwn(header, k))
      )
        throw rejectIdentity();
      const signature = Buffer.from(encodedSignature, 'base64url');
      if (signature.toString('base64url') !== encodedSignature) throw rejectIdentity();
      const key = await findKey(header.kid);
      if (!verify('RSA-SHA256', Buffer.from(protectedHeader + '.' + payload), key, signature))
        throw rejectIdentity();

      const claims = parsePart(payload);
      const t = Math.floor(now() / 1000);
      const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
      if (
        claims.iss !== issuer ||
        aud.length !== 1 ||
        aud[0] !== audience ||
        (claims.azp !== undefined && claims.azp !== audience) ||
        (claims.token_use !== undefined && claims.token_use !== 'id') ||
        !clean(claims.sub, 255) ||
        !Number.isSafeInteger(claims.iat) ||
        !Number.isSafeInteger(claims.exp) ||
        claims.exp <= t ||
        claims.iat > t + 30 ||
        claims.iat >= claims.exp ||
        (claims.nbf !== undefined && (!Number.isSafeInteger(claims.nbf) || claims.nbf > t))
      )
        throw rejectIdentity();
      const methods = claims.amr;
      const mfa =
        Array.isArray(methods) &&
        methods.every((v) => typeof v === 'string') &&
        methods.includes('mfa');
      if (!mfa && !(mfaAcr && claims.acr === mfaAcr)) throw rejectRole();
      const memberships = Object.hasOwn(claims, groupClaim) && claims[groupClaim];
      if (!Array.isArray(memberships) || !memberships.every((v) => clean(v))) throw rejectRole();
      const roles = new Set(memberships.map((group) => roleMap.get(group)).filter(Boolean));
      if (roles.size !== 1) throw rejectRole();
      const role = roles.values().next().value;
      return {
        id: JSON.stringify([issuer, claims.sub]),
        displayName: clean(claims.name) ? claims.name : claims.sub,
        role,
      };
    },
  };
}
