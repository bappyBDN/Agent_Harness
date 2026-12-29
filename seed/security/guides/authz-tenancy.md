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

## Deny by default (SEC-AUTHN-003, SEC-AUTHZ-002)
Require authentication for every route through middleware or a router dependency, and keep a short, reviewed
list of public routes. Add a test that lists every registered route and fails when one outside that list
answers without credentials.

An empty permission list means **no** access. Code such as `if not user.permissions: return True` grants
everything to every new or half-provisioned account.

## Module and action permissions (SEC-AUTHZ-003, SEC-AUTHZ-004, SEC-AUTHZ-005)
Check the permission for the exact module *and* action on each endpoint: `view`, `create`, `edit`, `export`.
A view permission never allows writes (including first-time setup and bulk import), and a permission for one
module (Production) never opens another (Finance). Shared lookup tables used by every tenant or business unit
(banks, suppliers, ports, exchange rates) are editable only by administrators.

Bind each of these to a negative test suite (`route-authentication`, `function-authorization`,
`read-only-access`, `shared-data-access`) to have them verified; without one they stay unverified.
