# Object-level authorisation and tenant isolation

## The rule (SEC-AUTHZ-001, SEC-TENANT-001)
Every request that names a resource (`/orders/{id}`) must check, on the server, that *this* principal may
perform *this* action on *this* object. Hiding buttons in the UI is not authorisation.

## Tenant scope comes from identity
Derive `tenant_id` from the verified session or token. Never trust a tenant ID from the query string,
body or a header the client controls.

```python
# bad: tenant taken from the request, lookup not scoped
def get_order(order_id, tenant_id_from_query):
    return orders.get(order_id)

# good: scope every query with the principal's tenant
def get_order(order_id, principal):
    order = orders.get(order_id)
    if order is None or order.tenant_id != principal.tenant_id:
        raise NotFound()
    return order
```

Apply the same scoping to caches (tenant in the cache key), queues (tenant in the message, checked by the
consumer), object storage (per-tenant prefixes plus authorisation) and search indexes.

## Evidence: negative tests
Bind a test suite that proves tenant A cannot read, update or delete tenant B's data. Declare it in
`harness.yaml` under `test_suites` and bind it to the rule with the `pytest.suite` validator. A missing
suite makes the gate INCOMPLETE; it never silently passes.
