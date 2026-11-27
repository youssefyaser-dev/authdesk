import test from 'node:test';
import assert from 'node:assert/strict';
import { hashPassword, verifyPassword, needsRehash, passwordIssues } from '../src/password.js';
import { sign, verify, decode, TokenError } from '../src/jwt.js';
import { hotp, totp, base32Encode, base32Decode, verifyTotp, newSecret, otpauthUrl } from '../src/totp.js';
import { Access, RateLimiter } from '../src/access.js';
import { enc, b64u, unb64u } from '../src/webcrypto.js';

test('passwords: hash, verify, salt, rehash flag', async () => {
  const a = await hashPassword('Correct horse 42', { iterations: 1000 }), b = await hashPassword('Correct horse 42', { iterations: 1000 });
  assert.notEqual(a, b); assert.equal(await verifyPassword('Correct horse 42', a), true); assert.equal(await verifyPassword('correct horse 42', a), false);
  assert.equal(await verifyPassword('x', 'garbage'), false); assert.equal(needsRehash(a), true); await assert.rejects(() => hashPassword('short'), /at least 8/);
});

test('password strength hints', () => {
  assert.deepEqual(passwordIssues('Tr1cky-Passphrase'), []); assert.ok(passwordIssues('password').length >= 3); assert.ok(passwordIssues('alllowercase12345').includes('Mix upper and lower case letters'));
});

test('base64url round trip', () => { for (const s of ['', 'a', 'ab', 'abc', '??>>']) assert.equal(new TextDecoder().decode(unb64u(b64u(enc.encode(s)))), s); });

test('JWT: known HS256 vector', async () => {
  // header {"alg":"HS256","typ":"JWT"}, payload {"sub":"1234567890","name":"John Doe","iat":1516239022}, secret "your-256-bit-secret"
  const t = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
  assert.equal((await verify(t, 'your-256-bit-secret')).name, 'John Doe'); await assert.rejects(() => verify(t, 'other'), /Signature/);
});

test('JWT: sign, expiry, not-before, tampering, alg none', async () => {
  let now = 1000; const clock = () => now;
  const t = await sign({ sub: 'u1', role: 'editor' }, 's3cret', { expiresIn: 60, now: clock });
  assert.equal((await verify(t, 's3cret', { now: clock })).sub, 'u1');
  now = 1061; await assert.rejects(() => verify(t, 's3cret', { now: clock }), /expired/); assert.equal((await verify(t, 's3cret', { now: clock, leeway: 5 })).sub, 'u1');
  const [h, , s] = t.split('.'); const forged = `${h}.${b64u(enc.encode(JSON.stringify({ sub: 'u1', role: 'admin' })))}.${s}`;
  now = 1000; await assert.rejects(() => verify(forged, 's3cret', { now: clock }), /Signature/);
  const none = `${b64u(enc.encode('{"alg":"none"}'))}.${b64u(enc.encode('{"sub":"x"}'))}.`; await assert.rejects(() => verify(none, 's3cret'), /not accepted/);
  const nb = await sign({ nbf: 2000 }, 'k', { now: clock }); await assert.rejects(() => verify(nb, 'k', { now: clock }), /not valid yet/);
  assert.throws(() => decode('a.b'), TokenError);
});

test('base32 matches RFC 4648 examples', () => {
  assert.equal(base32Encode(enc.encode('foobar')), 'MZXW6YTBOI'); assert.equal(new TextDecoder().decode(base32Decode('MZXW6YTBOI======')), 'foobar'); assert.throws(() => base32Decode('1!'), /base32/);
});

test('HOTP: RFC 4226 test values', async () => {
  const key = enc.encode('12345678901234567890');
  assert.deepEqual(await Promise.all([0, 1, 2, 3, 9].map((c) => hotp(key, c))), ['755224', '287082', '359152', '969429', '520489']);
});

test('TOTP: RFC 6238 test values for SHA-1, SHA-256, SHA-512', async () => {
  const k1 = enc.encode('12345678901234567890'), k2 = enc.encode('12345678901234567890123456789012'), k3 = enc.encode('1234567890123456789012345678901234567890123456789012345678901234');
  assert.equal(await totp(k1, 59, { digits: 8 }), '94287082'); assert.equal(await totp(k1, 1111111109, { digits: 8 }), '07081804');
  assert.equal(await totp(k2, 59, { digits: 8, algo: 'SHA-256' }), '46119246'); assert.equal(await totp(k3, 59, { digits: 8, algo: 'SHA-512' }), '90693936');
});

test('TOTP verify allows one step of clock drift', async () => {
  const secret = base32Encode(enc.encode('12345678901234567890')), code = await totp(enc.encode('12345678901234567890'), 1000000);
  assert.equal(await verifyTotp(secret, code, 1000000), true); assert.equal(await verifyTotp(secret, code, 1000029), true); assert.equal(await verifyTotp(secret, code, 1000090), false);
  assert.equal(newSecret().length, 32); assert.match(otpauthUrl('ABC', 'nour@studio.test', 'Harbor Labs'), /^otpauth:\/\/totp\/Harbor%20Labs:nour%40studio.test\?secret=ABC/);
});

test('roles inherit and support wildcards', () => {
  const a = new Access({ viewer: { can: ['docs:read'] }, editor: { inherits: ['viewer'], can: ['docs:write'] }, admin: { can: ['*'] }, billing: { can: ['invoices:*'] } });
  assert.equal(a.can('editor', 'docs:read'), true); assert.equal(a.can('viewer', 'docs:write'), false); assert.equal(a.can('admin', 'anything:at-all'), true);
  assert.equal(a.can(['viewer', 'billing'], 'invoices:refund'), true); assert.equal(a.can('ghost', 'docs:read'), false);
  assert.throws(() => new Access({ a: { inherits: ['b'] }, b: { inherits: ['a'] } }).can('a', 'x'), /loop/);
});

test('rate limiter blocks, reports wait and recovers', () => {
  let t = 0; const r = new RateLimiter({ max: 3, windowMs: 1000, now: () => t });
  assert.equal(r.fail('ip'), true); assert.equal(r.fail('ip'), true); assert.equal(r.fail('ip'), false); assert.equal(r.allowed('ip'), false); assert.equal(r.retryAfter('ip'), 1);
  t = 1001; assert.equal(r.allowed('ip'), true); r.fail('ip'); r.success('ip'); assert.equal(r.retryAfter('ip'), 0); assert.equal(r.allowed('other'), true);
});
