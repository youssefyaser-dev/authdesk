import { subtle, enc, b64u, unb64u, getRandomValues, safeEqual } from './webcrypto.js';

// PBKDF2-SHA256 hashes in the form  pbkdf2$<iterations>$<salt>$<hash>
const derive = async (password, salt, iterations) => {
  const key = await subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, key, 256));
};
export async function hashPassword(password, { iterations = 120000 } = {}) {
  if (typeof password !== 'string' || password.length < 8) throw new Error('Password must be at least 8 characters');
  const salt = getRandomValues(new Uint8Array(16));
  return `pbkdf2$${iterations}$${b64u(salt)}$${b64u(await derive(password, salt, iterations))}`;
}
export async function verifyPassword(password, stored) {
  const [scheme, it, salt, hash] = String(stored).split('$');
  if (scheme !== 'pbkdf2' || !it || !salt || !hash) return false;
  return safeEqual(await derive(password, unb64u(salt), Number(it)), unb64u(hash));
}
export const needsRehash = (stored, iterations = 120000) => Number(String(stored).split('$')[1]) < iterations;

const COMMON = new Set(['password', '12345678', 'qwerty123', 'letmein1', 'iloveyou']);
export function passwordIssues(p) {
  const out = [];
  if (p.length < 10) out.push('Use at least 10 characters');
  if (COMMON.has(p.toLowerCase())) out.push('This password is very common');
  if (!/[a-z]/.test(p) || !/[A-Z]/.test(p)) out.push('Mix upper and lower case letters');
  if (!/\d/.test(p)) out.push('Add a number');
  return out;
}
