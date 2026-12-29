# Web and API security essentials

The controls in this guide close the most common ways web services and APIs are attacked. Each section names the
UESH rule it supports and the standard it maps to.

## Resist brute force (SEC-AUTHN-001)
Limit attempts per account and per source address on login, password reset and MFA verification, and slow down
after failures. Give the same message and similar response time for "no such user" and "wrong password". Require
MFA for administrators. Check new passwords against known-breached lists rather than imposing complexity rules.

## Session cookies (SEC-SESSION-001)
State every flag explicitly: `Secure` (HTTPS only), `HttpOnly` (no JavaScript access), `SameSite=Lax` or
`Strict`. Issue a new session ID at login and when privileges change, and expire sessions on the server after an
idle and an absolute timeout. A CSRF token cookie may be readable by JavaScript (`httponly=False`) by design, but
its other flags still apply.

```python
response.set_cookie("session", token, secure=True, httponly=True, samesite="strict", max_age=3600)
```

## CORS (SEC-CORS-001)
List allowed origins explicitly from configuration. Never combine `*`, a reflected `Origin` or a catch-all regex
with `allow_credentials=True`. A public, unauthenticated API may use `*` without credentials.

## Security headers (SEC-HEADERS-001)
Send these from the app or the load balancer, and test that they are present:

| Header | Typical value |
|---|---|
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` |
| `Content-Security-Policy` | `default-src 'self'; frame-ancestors 'none'` (tighten per app) |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |

## File uploads (SEC-UPLOAD-001)
Cap the size before reading the body. Allow only the types you need and check the content (magic bytes), not the
file name or the client's Content-Type. Store under a generated name in object storage or outside the web root.
Serve user files from a separate domain or with `Content-Disposition: attachment`. Scan for malware when the
risk warrants it.

## Paths from user input (SEC-PATH-001)
Prefer looking files up by ID. If you must build a path, resolve it and check it stays inside the base folder:

```python
path = (BASE / name).resolve()
if not path.is_relative_to(BASE.resolve()):
    raise PermissionError(name)
```

## Redirects (SEC-REDIRECT-001)
Redirect only to relative paths or to hosts on an allowlist. For a `next` parameter, accept paths that start with
a single `/` and reject `//` and schemes.

## Mass assignment (SEC-MASS-001)
Validate each request into an input schema that lists only the fields this caller may set. Server-controlled
fields such as `role`, `owner_id`, `price`, `status` and `is_admin` never come from the request body. Use
separate schemas for create, update and admin operations. Pydantic models with `extra="forbid"` reject unknown
fields.

## Rate limits and resource limits (SEC-RATE-001)
Limit requests per client or API key at the gateway or load balancer, with stricter limits on expensive and
sensitive endpoints. Cap body size, page size, upload size and query complexity. Answer excess with 429 and
`Retry-After`. Keep limit counters in a shared store, because the load balancer spreads one client across
instances.

## Client address behind a proxy (SEC-PROXY-001)
`X-Forwarded-For` is whatever the client sent unless your load balancer overwrites it. Read the client address
through proxy-aware middleware that trusts only your load balancer's addresses.

## Errors (SEC-ERROR-001)
Return a generic message and a request ID. Log the exception with its stack trace on the server. Never put
exception text, SQL, file paths or library versions in a response.

```python
except Exception:
    log.exception("order lookup failed", extra={"request_id": rid})
    raise HTTPException(500, detail=f"Internal error (request {rid})")
```

## Security events (SEC-AUDIT-001)
Log logins, failures, lockouts, permission denials, role changes and admin actions with actor, action, target,
time, source address and outcome. Send them to a store the application cannot rewrite, keep them long enough to
investigate an incident, and alert on bursts of failures.

## CSRF (SEC-CSRF-001)
Cookie sessions need CSRF protection on every state-changing request: a synchroniser or double-submit token,
or a strict check of `Origin` / `Sec-Fetch-Site`, together with `SameSite` cookies. Never disable it app-wide;
exempt only endpoints that authenticate each request themselves (signed webhooks), and note why.

## Decompression bombs (SEC-UPLOAD-002)
Zip, docx and xlsx files are compressed. Before extracting or parsing one, add up the uncompressed member sizes
(`ZipInfo.file_size`), cap the entry count, reject `../` and absolute names, and parse workbooks in read-only
or streaming mode with a row limit.

## The proxy hop (SEC-PROXY-002)
If the backend trusts headers from the reverse proxy, make the proxy prove itself: a random shared secret of 32+
characters from the secret store (or mTLS), compared with `hmac.compare_digest` / `crypto.timingSafeEqual`.
Without it, any container on the same host can call the backend and claim any client IP.
