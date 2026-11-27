// WebCrypto works in browsers and in Node. Older Node versions expose it through node:crypto.
const wc = globalThis.crypto?.subtle ? globalThis.crypto : (await import('node:crypto')).webcrypto;
export const subtle = wc.subtle;
export const getRandomValues = (a) => wc.getRandomValues(a);
export const enc = new TextEncoder(), dec = new TextDecoder();
export const toHex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
export const fromHex = (h) => Uint8Array.from(h.match(/../g) || [], (x) => parseInt(x, 16));
export const b64u = (buf) => { let s = ''; for (const b of new Uint8Array(buf)) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
export const unb64u = (s) => { const t = atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')); return Uint8Array.from(t, (c) => c.charCodeAt(0)); };
export const safeEqual = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; };
