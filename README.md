# AuthDesk

Authentication building blocks that run in the browser and in Node, built only on WebCrypto. No dependencies.

![AuthDesk](docs/screenshots/inspector.png)

## Parts
- `src/password.js`: PBKDF2-SHA256 hashing with a random salt per password, constant-time compare, a `needsRehash` check for raising the cost later, and plain strength hints.
- `src/jwt.js`: HS256 tokens. `verify` checks the signature in constant time, rejects any algorithm other than HS256 (so `alg: none` tokens fail), and enforces `exp` and `nbf` with optional leeway.
- `src/totp.js`: HOTP and TOTP (RFC 4226 and 6238) with base32 secrets and an `otpauth://` URL for authenticator apps. Verification accepts one step of clock drift.
- `src/access.js`: role based access with inheritance and wildcards (`invoices:*`, `*`), plus a sliding-window login rate limiter.

The tests use the published vectors: RFC 4226 HOTP values, RFC 6238 TOTP values for SHA-1, SHA-256 and SHA-512, and the well-known HS256 example token.

```js
import { sign, verify } from './src/jwt.js';
const token = await sign({ sub: 'nour' }, 'signing-key', { expiresIn: 3600 });
await verify(token, 'signing-key');      // payload, or throws TokenError
```

![Dark](docs/screenshots/denied-dark.png)

## Run and test
```
npm start      # http://localhost:8780
npm test
```
The signing key and 2FA secret in the page are throwaway sample values. MIT licensed.
