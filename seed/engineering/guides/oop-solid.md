# Object-oriented design and SOLID, pragmatically

Use these principles to keep code easy to change and test. They are guidance for judgement, not a reason to add
abstraction that the code does not need yet.

## No mutable default arguments (ENG-OOP-001)
Python evaluates default values once, so a list or dict default is shared by every call.

```python
# bad
def add(item, bucket=[]):
    bucket.append(item)
# good
def add(item, bucket=None):
    bucket = [] if bucket is None else bucket
    bucket.append(item)
```

## Explicit imports (ENG-OOP-002)
`from module import *` hides what a module depends on and can silently shadow names. Import the names you use.

## Keep state explicit (ENG-OOP-003)
`global` turns a function into a hidden dependency on module state, which makes it order-dependent and hard to
test. Pass state in, return results out, or keep it in an object with a clear owner.

## One reason to change (ENG-OOP-004)
A class or module should have one responsibility. Warning signs: a name with "And" or "Manager", unrelated
dependencies in one constructor, and methods that touch disjoint sets of fields. Split along the reasons the code
changes (for example, pricing rules versus persistence).

## Depend on abstractions at the boundaries (ENG-OOP-005)
Business logic receives its collaborators (repositories, HTTP clients, clocks) rather than constructing them.
Define a small protocol for what the logic needs and inject an implementation. Tests then substitute fakes without
patching.

```python
class OrderRepository(Protocol):
    def get(self, order_id: str) -> Order | None: ...

class CancelOrder:
    def __init__(self, orders: OrderRepository, clock: Callable[[], datetime]):
        self.orders, self.clock = orders, clock
```

## Prefer composition over deep inheritance (ENG-OOP-006)
Inherit for a true "is-a" relationship with a stable contract (Liskov substitution: a subclass must work wherever
the base class is expected). Otherwise compose: hold a collaborator and delegate. More than two levels of
inheritance, or subclasses that override methods to do nothing, signal the wrong tool.
