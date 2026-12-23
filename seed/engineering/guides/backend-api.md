# Backend and API engineering

These practices keep services predictable under load and failure. Each section names the UESH rule it supports.

## Bound every outbound call (ENG-API-001)
A network call without a timeout can hold a worker, a connection and a database transaction forever. Set a
connect and read timeout on every client call, and prefer a shared client configured once.

```python
# bad
requests.get(url)
# good
requests.get(url, timeout=(3.05, 10))
with httpx.Client(timeout=httpx.Timeout(10.0, connect=3.0)) as client:
    client.get(url)
```

## Bound every collection response (ENG-API-002)
List endpoints return a page, never "everything". Enforce a server-side maximum page size, return the total or a
cursor, and order results deterministically so pages do not overlap.

```python
@router.get("/orders")
def list_orders(page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=100)):
    ...
```

## Never swallow errors (ENG-API-003)
`except: pass` hides failures and corrupts state silently. Catch the narrowest exception you can handle. When you
cannot handle it, log it with context and re-raise, or translate it into a typed error for the caller.

```python
try:
    payment = gateway.charge(order)
except GatewayTimeout:
    log.warning("charge timed out", extra={"order_id": order.id})
    raise PaymentPending(order.id)
```

## Type the boundary (ENG-API-004)
Parse request bodies into declared models (Pydantic, dataclasses with validation, or a schema library) rather
than reading raw JSON. Unknown fields should be rejected, not ignored, and responses should have a declared shape.

```python
class OrderIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sku: str = Field(min_length=1, max_length=64)
    quantity: int = Field(ge=1, le=1000)

@router.post("/orders")
def create_order(body: OrderIn) -> OrderOut: ...
```

## Make retried mutations idempotent (ENG-API-005)
Clients and proxies retry. A POST that creates or charges something should accept an idempotency key, store it
with the result, and return the stored result on replay instead of acting twice.

## Retry with limits (ENG-API-006)
Retry only operations that are safe to repeat, only for transient errors, with a small maximum number of attempts,
exponential backoff and jitter. Never retry in a tight loop, and never retry validation or authorisation errors.

## One unit of work per request (ENG-API-007)
A request either commits all of its changes or none. Open the transaction at the boundary, do the work, commit
once. Avoid commits inside loops and external calls inside an open transaction.
