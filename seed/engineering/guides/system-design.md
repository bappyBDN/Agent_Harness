# System design: scaling, load balancing and resilience

A service is ready for real traffic when any instance can serve any request, the load balancer can tell healthy
instances from broken ones, and one failing dependency cannot take everything down. Each section names the UESH
rule it supports.

## Keep instances stateless (ENG-SYS-001)
A load balancer sends consecutive requests from one user to different instances, and instances are replaced on
every deploy and scale event. Anything a later request needs must live outside the process:

| State | Put it in |
|---|---|
| Sessions | The database or a shared cache (Redis); or signed, short-lived tokens |
| Uploaded files | Object storage, never the instance's disk |
| Rate-limit counters, locks | A shared cache with atomic operations |
| Caches | A shared cache; a per-process cache only for data that may differ briefly between instances |

Sticky sessions hide the problem until an instance dies. Avoid them.

## Health checks the load balancer can trust (ENG-SYS-002)
Use two endpoints with different jobs:

- **Liveness** (`/healthz`): returns 200 if the process can answer at all. No database call. A failure means
  "restart me".
- **Readiness** (`/health/ready`): checks what the instance needs to serve traffic (database reachable,
  migrations applied, warm-up done). A failure means "send traffic elsewhere for now".

Point the load balancer at readiness. Keep both fast, unauthenticated and free of side effects. Report details
in logs, not in the response body.

```python
@app.get("/healthz")
def live():
    return {"status": "ok"}

@app.get("/health/ready")
def ready(db=Depends(get_db)):
    db.execute(text("SELECT 1"))
    return {"status": "ready"}
```

## Shut down gracefully (ENG-SYS-003)
On SIGTERM: fail readiness so the load balancer stops sending new requests, wait for the deregistration delay,
finish in-flight requests and jobs, close pools, exit. Keep the whole sequence shorter than the platform's kill
timeout. Uvicorn and Gunicorn drain on SIGTERM; configure their graceful timeout to match.

## Never block the event loop (ENG-SYS-004)
In `async def` handlers, a single `time.sleep`, `requests.get` or heavy computation stops every other request on
that worker. Use `await asyncio.sleep`, async clients such as `httpx.AsyncClient`, and `asyncio.to_thread` or a
process pool for blocking or CPU-heavy work. If a library is sync-only, a plain `def` handler (run in a thread
pool by FastAPI) is better than an `async def` that blocks.

## Configuration from the environment (ENG-SYS-005)
Read endpoints, credentials and flags from environment variables, validate them once at startup with a settings
class, and fail fast if one is missing. Build one image and promote it unchanged from staging to production.

## Contain failures (ENG-SYS-006)
- **Timeouts** on every call, shorter than the caller's own timeout.
- **Retries** only for idempotent operations, a few at most, with exponential backoff and jitter, within a retry
  budget so retries cannot multiply load during an outage.
- **Circuit breakers**: after repeated failures, fail fast for a cool-down period instead of waiting on a dead
  dependency, then probe with a few requests.
- **Bulkheads**: separate pools per dependency, so one slow service cannot take every worker.
- **Backpressure and load shedding**: bound every queue; when full, reject quickly with 429 or 503 and
  `Retry-After` rather than accepting work you cannot finish.

## Caches that stay correct (ENG-SYS-007)
Every entry has a TTL and a way to invalidate it when the source changes. Keys for private data include the user
or tenant. Do not cache authorisation results longer than a permission can change. Protect hot keys from a
stampede when they expire: let one request rebuild the value while others wait or get the stale value, and add
jitter to TTLs.

## Connection pools sized for scale-out (ENG-SYS-008)
Total connections = instances x worker processes x pool size (plus overflow). Keep that below the database's
`max_connections` at your maximum instance count, leaving room for admin and migrations. Set an acquire timeout
so a full pool fails fast. With many instances or serverless functions, put a pooler such as PgBouncer in front
of the database.

## See what is happening (ENG-SYS-009)
- Generate or accept a request ID at the edge, log it on every line as structured JSON, and pass it to every
  downstream call.
- Export rate, errors and duration per endpoint, plus saturation of pools and queues.
- Propagate trace context (W3C `traceparent`) so one request can be followed across services.
- Alert on service level objectives (for example, 99.9% of requests under 300 ms over 30 days), not on every error.

## Move slow work to queues (ENG-SYS-010)
If work can outlast the request timeout, enqueue it and return 202 with a status URL. Workers must be
idempotent (the same message may arrive twice), retry with backoff a bounded number of times, and send
poisoned messages to a dead-letter queue that someone watches.

## Remove single points of failure (ENG-SYS-011)
For high-risk systems: at least two instances of each stateless tier in separate availability zones behind a
load balancer, a replicated database with automatic failover that you have actually tested, backups you have
restored, and written recovery time (RTO) and recovery point (RPO) objectives. Load balancing algorithms matter
less than this: round robin or least-outstanding-requests both work once instances are stateless and health
checks are honest.

## Trust client details only from your load balancer (SEC-PROXY-001)
Behind a load balancer, the client address arrives in `X-Forwarded-For`. Configure the framework's proxy
support with the load balancer's addresses (for example Uvicorn `--forwarded-allow-ips`), and make the load
balancer overwrite the header. Never read it directly from the request.
