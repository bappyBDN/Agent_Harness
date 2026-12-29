# Secure configuration, transport and logging

## TLS (SEC-TLS-001)
Never disable certificate or hostname verification (`verify=False`, `ssl._create_unverified_context`,
`NODE_TLS_REJECT_UNAUTHORIZED=0`). For private CAs, configure the CA bundle explicitly.

## Debug modes (SEC-CONFIG-001)
Framework debug pages leak source, settings and sometimes give a code console. Drive debug flags from
configuration that defaults to off, and fail startup if debug is on in production.

## Outbound requests and SSRF (SEC-SSRF-001)
When the server fetches a URL influenced by a user:
- allowlist schemes (usually only `https`), hosts and ports;
- resolve the hostname and reject loopback, link-local, private and metadata addresses;
- disable redirects or re-validate each hop; set timeouts and response size limits.

## Logging (SEC-LOG-001)
- Never log passwords, tokens, API keys, session identifiers or full bodies containing personal data.
- Redact at the logging boundary (structured logging with a deny-list of keys).
- Clients receive a generic error message and a request ID; details stay in server logs.

## Network exposure (SEC-NET-001)
Never publish database, cache or broker ports: `ports: ["5432:5432"]` opens PostgreSQL to the internet, and
Docker's published ports skip many host firewalls. Leave internal services on the compose network, or bind
them to `127.0.0.1:5432:5432` for local tools. When a reverse proxy fronts the app, the app container publishes
nothing. Also close direct app ports (such as 8765) at the host firewall.

## API docs (SEC-CONFIG-002)
Turn off `/docs`, `/redoc` and `/openapi.json` in production, for example
`FastAPI(openapi_url=None if prod else "/openapi.json")`, or serve them only behind authentication.
