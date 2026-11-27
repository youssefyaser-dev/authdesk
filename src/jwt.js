import { subtle, enc, dec, b64u, unb64u, safeEqual } from './webcrypto.js';

const key = (secret) => subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
const part = (o) => b64u(enc.encode(JSON.stringify(o)));
export class TokenError extends Error {}

export async function sign(payload, secret, { expiresIn, now = () => Math.floor(Date.now() / 1000) } = {}) {
  const body = { ...payload, iat: now() }; if (expiresIn) body.exp = body.iat + expiresIn;
  const data = `${part({ alg: 'HS256', typ: 'JWT' })}.${part(body)}`;
  return `${data}.${b64u(await subtle.sign('HMAC', await key(secret), enc.encode(data)))}`;
}

export function decode(token) {
  const p = String(token).split('.'); if (p.length !== 3) throw new TokenError('Token must have three parts');
  try { return { header: JSON.parse(dec.decode(unb64u(p[0]))), payload: JSON.parse(dec.decode(unb64u(p[1]))) }; } catch { throw new TokenError('Token is not valid JSON'); }
}

export async function verify(token, secret, { now = () => Math.floor(Date.now() / 1000), leeway = 0 } = {}) {
  const { header, payload } = decode(token);
  if (header.alg !== 'HS256') throw new TokenError(`Algorithm "${header.alg}" is not accepted`); // blocks alg=none tricks
  const [h, p, s] = token.split('.');
  const expected = new Uint8Array(await subtle.sign('HMAC', await key(secret), enc.encode(`${h}.${p}`)));
  if (!safeEqual(expected, unb64u(s))) throw new TokenError('Signature does not match');
  const t = now();
  if (payload.exp !== undefined && t > payload.exp + leeway) throw new TokenError('Token has expired');
  if (payload.nbf !== undefined && t + leeway < payload.nbf) throw new TokenError('Token is not valid yet');
  return payload;
}
