import { subtle, enc, getRandomValues } from './webcrypto.js';

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function base32Encode(bytes) { let bits = '', out = ''; for (const b of bytes) bits += b.toString(2).padStart(8, '0'); for (let i = 0; i < bits.length; i += 5) out += ALPHABET[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)]; return out; }
export function base32Decode(s) { const clean = s.replace(/[\s=]/g, '').toUpperCase(); let bits = ''; for (const c of clean) { const i = ALPHABET.indexOf(c); if (i < 0) throw new Error('Not a valid base32 secret'); bits += i.toString(2).padStart(5, '0'); } const out = []; for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2)); return Uint8Array.from(out); }
export const newSecret = (n = 20) => base32Encode(getRandomValues(new Uint8Array(n)));

// RFC 4226 HOTP / RFC 6238 TOTP. `algo` is SHA-1 by default, which is what authenticator apps expect.
export async function hotp(secretBytes, counter, { digits = 6, algo = 'SHA-1' } = {}) {
  const msg = new Uint8Array(8); new DataView(msg.buffer).setBigUint64(0, BigInt(counter));
  const k = await subtle.importKey('raw', secretBytes, { name: 'HMAC', hash: algo }, false, ['sign']);
  const h = new Uint8Array(await subtle.sign('HMAC', k, msg)), o = h[h.length - 1] & 15;
  const bin = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(bin % 10 ** digits).padStart(digits, '0');
}
export const totp = (secretBytes, timeSec, { step = 30, ...o } = {}) => hotp(secretBytes, Math.floor(timeSec / step), o);
export async function verifyTotp(secretBase32, code, timeSec, { window = 1, step = 30, ...o } = {}) {
  const key = base32Decode(secretBase32), c = Math.floor(timeSec / step);
  for (let d = -window; d <= window; d++) if (await hotp(key, c + d, o) === String(code).trim()) return true;
  return false;
}
export const otpauthUrl = (secret, account, issuer) => `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(account)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&digits=6&period=30`;
