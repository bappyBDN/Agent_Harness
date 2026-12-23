# Database design: normalization, relationships and ACID

These practices keep data correct as the system grows and as many requests run at once. Each section names the
UESH rule it supports.

## Normalize to third normal form by default (ENG-DB-001)
Store each fact once, in the table where it belongs.

- **1NF:** one value per column. No comma-separated IDs, and no repeating `phone1`, `phone2` columns. A list
  becomes a child table.
- **2NF:** in a table with a composite key, every column depends on the whole key, not on part of it.
- **3NF:** no column depends on another non-key column. A customer's city belongs in `customers`, not copied into
  every order.

```sql
-- bad: one column holds a list, and customer details are copied into every order
orders(id, customer_name, customer_email, product_ids)
-- good
customers(id, name, email UNIQUE)
orders(id, customer_id REFERENCES customers(id) ON DELETE RESTRICT, placed_at)
order_lines(order_id REFERENCES orders(id) ON DELETE CASCADE, product_id REFERENCES products(id), quantity,
            PRIMARY KEY (order_id, product_id))
```

Denormalize only on purpose, for a measured read path, and write down how the copy is kept in sync (a trigger, a
transaction that updates both, or a rebuildable projection). JSON columns are fine for opaque documents and audit
payloads, not for data you join, filter or enforce rules on.

## Make every relationship explicit (ENG-DB-002)
Declare a foreign key for every reference, and choose what happens when the referenced row is deleted:

| `ondelete` | Use when |
|---|---|
| `RESTRICT` | The child is history or is still needed (orders of a customer, audit rows, versions). The default choice. |
| `CASCADE` | The child has no meaning without the parent (order lines of an order, sessions of a user). |
| `SET NULL` | The link is optional and the child should survive (an assignee who leaves). The column must be nullable. |

```python
customer_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("customers.id", ondelete="RESTRICT"), index=True)
```

Many-to-many relationships get a join table with two foreign keys and a composite primary key or unique
constraint. Index foreign key columns (ENG-DB-007), because joins and the database's own delete checks use them.

## Let the database enforce invariants (ENG-DB-003)
Application checks race; constraints do not. Declare `NOT NULL`, `UNIQUE`, `CHECK` and foreign keys for every rule
the data must always satisfy. Then treat a constraint violation as a normal conflict (HTTP 409), not a crash.

```python
__table_args__ = (UniqueConstraint("tenant_id", "email"), CheckConstraint("quantity > 0"))
```

## Keep changes atomic, consistent, isolated and durable (ENG-DB-004)
- **Atomic:** one business operation is one transaction. Commit once at the end, never inside a loop, and
  roll back on any error.
- **Consistent:** constraints (above) define what "consistent" means, and the database checks them on commit.
- **Isolated:** the default `READ COMMITTED` does not stop lost updates. Choose one of these:
  - Optimistic locking: a version column, with `UPDATE ... WHERE version = :read_version`. In SQLAlchemy this is
    `version_id_col`. A zero-row update is a 409.
  - `SELECT ... FOR UPDATE` on the rows you will change.
  - `SERIALIZABLE`, with a retry loop.
- **Durable:** do not turn off synchronous commit or fsync for data you cannot lose. Do not use autocommit for
  multi-statement changes.

Keep transactions short. Do no network calls, user waits or long computations while one is open.

## Name the columns you read (ENG-DB-005)
`SELECT *` breaks when columns are added or reordered, reads more data than needed, and can leak new sensitive
columns. Select explicit columns, or use the ORM's mapped entities.

## Make migrations reversible and reviewed (ENG-DB-006)
Every schema change is a versioned migration in the repository, with a working `downgrade()`. If a change really
cannot be undone (dropping data), make `downgrade()` raise an error that says so, rather than silently doing
nothing. For large tables, expand first (add a nullable column, backfill, then add the constraint) and contract in
a later release.

## Index for the queries you run (ENG-DB-007)
Add indexes for foreign keys, for columns in frequent `WHERE`/`ORDER BY` clauses, and for unique business keys.
Check plans with `EXPLAIN` for slow queries, and avoid N+1 query loops by loading related rows in one query
(`selectinload`, `joinedload`, or a join).
