# Passwords, tokens and JWTs

## Password storage (SEC-CRYPTO-001)
Use a memory-hard or adaptive algorithm through a maintained library: Argon2id (preferred), scrypt,
bcrypt, or PBKDF2-HMAC-SHA256 with a high iteration count. Never MD5, SHA-1 or a single SHA-256.

```python
from argon2 import PasswordHasher
ph = PasswordHasher()
stored = ph.hash(password)
ph.verify(stored, attempt)
```

Rehash on login when parameters change (`check_needs_rehash`).

## Random values (SEC-CRYPTO-002)
Tokens, reset codes, session IDs and keys come from a CSPRNG: Python `secrets.token_urlsafe(32)`,
JavaScript `crypto.getRandomValues` / `crypto.randomUUID()`. `random` and `Math.random` are predictable.

## JWT (SEC-JWT-001)
- Always verify the signature; pass an explicit `algorithms=[...]` allowlist.
- Reject `alg: none`; never decode with `verify_signature: False` for authorisation decisions.
- Check `exp`, `nbf`, `iss` and `aud`. Keep token lifetimes short.
