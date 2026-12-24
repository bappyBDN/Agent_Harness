"""Typed applicability-condition DSL with deterministic tri-state evaluation.

A condition is a JSON tree built only from these node shapes:

    {"all": [node, ...]}          logical AND   (non-empty)
    {"any": [node, ...]}          logical OR    (non-empty)
    {"not": node}                 logical NOT
    {"field": "...", "operator": "...", "value": ...}   leaf comparison

Nothing is ever executed: fields come from a fixed registry, operators from a fixed
per-type table, and values are type-checked literals. Missing facts evaluate to
UNKNOWN (Kleene three-valued logic) instead of silently becoming FALSE, so callers
can apply mandatory rules conservatively.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache
from typing import Any

MAX_DEPTH = 8
MAX_NODES = 100
MAX_STRING_LEN = 200
MAX_LIST_ITEMS = 50

RISK_ORDER = ["low", "medium", "high", "critical"]


class Truth(str, Enum):
    TRUE = "TRUE"
    FALSE = "FALSE"
    UNKNOWN = "UNKNOWN"


class FieldType(str, Enum):
    BOOL = "bool"
    STRING = "string"
    ENUM = "enum"
    ORDINAL = "ordinal"
    STRING_LIST = "string_list"
    PATH_LIST = "path_list"


OPERATORS: dict[FieldType, tuple[str, ...]] = {
    FieldType.BOOL: ("eq", "ne", "exists"),
    FieldType.STRING: ("eq", "ne", "in", "not_in", "exists"),
    FieldType.ENUM: ("eq", "ne", "in", "not_in", "exists"),
    FieldType.ORDINAL: ("eq", "ne", "in", "not_in", "gt", "gte", "lt", "lte", "exists"),
    FieldType.STRING_LIST: ("contains", "not_contains", "contains_any", "contains_all", "exists"),
    FieldType.PATH_LIST: ("matches_glob", "exists"),
}

LIST_VALUE_OPERATORS = {"in", "not_in", "contains_any", "contains_all", "matches_glob"}


@dataclass(frozen=True)
class FieldSpec:
    name: str
    type: FieldType
    description: str
    values: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "type": self.type.value,
            "description": self.description,
            "values": list(self.values),
            "operators": list(OPERATORS[self.type]),
        }


PROJECT_TYPES = ("web_app", "api", "saas", "cli", "library", "mobile", "data_pipeline", "ai_app", "other")
TASK_STAGES = ("plan", "implement", "review", "verify")
TASK_TYPES = (
    "feature", "bugfix", "refactor", "api_change", "database_change", "auth_change",
    "dependency_change", "config_change", "ui_change", "ai_change", "docs", "other",
)

FIELD_REGISTRY: dict[str, FieldSpec] = {
    spec.name: spec
    for spec in (
        FieldSpec("project.type", FieldType.ENUM, "Primary project category", PROJECT_TYPES),
        FieldSpec("project.languages", FieldType.STRING_LIST, "Languages detected or declared (lowercase)"),
        FieldSpec("project.frameworks", FieldType.STRING_LIST, "Frameworks detected or declared (lowercase)"),
        FieldSpec("project.database", FieldType.STRING, "Primary database engine, e.g. postgresql"),
        FieldSpec("project.multi_tenant", FieldType.BOOL, "Serves multiple isolated tenants"),
        FieldSpec("project.risk_level", FieldType.ORDINAL, "Declared risk level", tuple(RISK_ORDER)),
        FieldSpec("project.has_auth", FieldType.BOOL, "Has user authentication"),
        FieldSpec("project.has_payments", FieldType.BOOL, "Processes payments"),
        FieldSpec("project.handles_pii", FieldType.BOOL, "Stores or processes personal data"),
        FieldSpec("project.exposes_api", FieldType.BOOL, "Exposes a network API"),
        FieldSpec("project.has_ai_tools", FieldType.BOOL, "Uses LLM agents, tools or RAG"),
        FieldSpec("task.stage", FieldType.ENUM, "Lifecycle stage of the current task", TASK_STAGES),
        FieldSpec("task.type", FieldType.ENUM, "Kind of change being made", TASK_TYPES),
        FieldSpec("change.paths", FieldType.PATH_LIST, "Repository-relative changed file paths"),
    )
}


@dataclass
class ConditionError:
    path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"path": self.path, "message": self.message}


class ConditionValidationError(ValueError):
    def __init__(self, errors: list[ConditionError]):
        self.errors = errors
        super().__init__("; ".join(f"{e.path}: {e.message}" for e in errors))


# --------------------------------------------------------------------------- validation


def validate_condition(node: Any) -> list[ConditionError]:
    """Return every structural/type error in a condition tree (empty list = valid).

    ``None`` means "no condition" (always applicable) and is valid.
    """
    if node is None:
        return []
    errors: list[ConditionError] = []
    counter = [0]
    _validate(node, "$", 1, errors, counter)
    if counter[0] > MAX_NODES:
        errors.append(ConditionError("$", f"condition has {counter[0]} nodes; maximum is {MAX_NODES}"))
    return errors


def ensure_valid(node: Any) -> None:
    errors = validate_condition(node)
    if errors:
        raise ConditionValidationError(errors)


def _validate(node: Any, path: str, depth: int, errors: list[ConditionError], counter: list[int]) -> None:
    counter[0] += 1
    if depth > MAX_DEPTH:
        errors.append(ConditionError(path, f"nesting deeper than {MAX_DEPTH} levels"))
        return
    if not isinstance(node, dict):
        errors.append(ConditionError(path, "node must be an object"))
        return
    keys = set(node.keys())
    if keys in ({"all"}, {"any"}):
        key = next(iter(keys))
        children = node[key]
        if not isinstance(children, list) or not children:
            errors.append(ConditionError(f"{path}.{key}", "group must be a non-empty list"))
            return
        if len(children) > MAX_LIST_ITEMS:
            errors.append(ConditionError(f"{path}.{key}", f"group has more than {MAX_LIST_ITEMS} children"))
            return
        for i, child in enumerate(children):
            _validate(child, f"{path}.{key}[{i}]", depth + 1, errors, counter)
        return
    if keys == {"not"}:
        _validate(node["not"], f"{path}.not", depth + 1, errors, counter)
        return
    if keys in ({"field", "operator", "value"}, {"field", "operator"}):
        _validate_leaf(node, path, errors)
        return
    errors.append(
        ConditionError(path, "unknown node shape; expected all/any/not group or field/operator/value leaf")
    )


def _validate_leaf(node: dict[str, Any], path: str, errors: list[ConditionError]) -> None:
    field_name = node.get("field")
    operator = node.get("operator")
    if not isinstance(field_name, str) or field_name not in FIELD_REGISTRY:
        errors.append(ConditionError(f"{path}.field", f"unknown field {field_name!r}"))
        return
    spec = FIELD_REGISTRY[field_name]
    if operator not in OPERATORS[spec.type]:
        errors.append(
            ConditionError(
                f"{path}.operator",
                f"operator {operator!r} not allowed for {spec.type.value} field {field_name}; "
                f"allowed: {', '.join(OPERATORS[spec.type])}",
            )
        )
        return
    if operator == "exists":
        if "value" in node and not isinstance(node["value"], bool):
            errors.append(ConditionError(f"{path}.value", "exists takes an optional boolean value"))
        return
    if "value" not in node:
        errors.append(ConditionError(f"{path}.value", "value is required"))
        return
    value = node["value"]
    vpath = f"{path}.value"
    if operator in LIST_VALUE_OPERATORS:
        if not isinstance(value, list) or not value:
            errors.append(ConditionError(vpath, f"{operator} requires a non-empty list"))
            return
        if len(value) > MAX_LIST_ITEMS:
            errors.append(ConditionError(vpath, f"list longer than {MAX_LIST_ITEMS} items"))
            return
        for i, item in enumerate(value):
            _validate_scalar(spec, operator, item, f"{vpath}[{i}]", errors)
    else:
        _validate_scalar(spec, operator, value, vpath, errors)


def _validate_scalar(spec: FieldSpec, operator: str, value: Any, path: str, errors: list[ConditionError]) -> None:
    if spec.type == FieldType.BOOL:
        if not isinstance(value, bool):
            errors.append(ConditionError(path, "value must be true or false"))
        return
    if not isinstance(value, str) or isinstance(value, bool):
        errors.append(ConditionError(path, "value must be a string"))
        return
    if not value.strip() or len(value) > MAX_STRING_LEN:
        errors.append(ConditionError(path, f"string must be 1..{MAX_STRING_LEN} characters"))
        return
    if spec.type in (FieldType.ENUM, FieldType.ORDINAL) and value.lower() not in spec.values:
        errors.append(ConditionError(path, f"{value!r} is not one of: {', '.join(spec.values)}"))
    if spec.type == FieldType.PATH_LIST:
        problem = glob_problem(value)
        if problem:
            errors.append(ConditionError(path, problem))


# --------------------------------------------------------------------------- globs


def normalize_path(path: str) -> str | None:
    """Normalise a repository-relative path; return None for unsafe/absolute paths."""
    p = path.replace("\\", "/").strip()
    while p.startswith("./"):
        p = p[2:]
    if not p or p.startswith("/") or re.match(r"^[A-Za-z]:", p):
        return None
    parts = [part for part in p.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        return None
    return "/".join(parts)


def glob_problem(pattern: str) -> str | None:
    if len(pattern) > MAX_STRING_LEN:
        return "glob too long"
    if pattern.startswith("/") or re.match(r"^[A-Za-z]:", pattern) or "\\" in pattern:
        return "glob must be a repository-relative forward-slash pattern"
    if ".." in pattern.split("/"):
        return "glob must not contain '..'"
    if re.search(r"[\[\]{}]", pattern):
        return "only *, ** and ? wildcards are supported"
    # Many wildcards make matching backtrack exponentially: keep patterns simple.
    segments = pattern.split("/")
    if any(seg != "**" and seg.count("*") > 2 for seg in segments) or sum("*" in seg for seg in segments) > 6:
        return "too many wildcards: at most 2 '*' per path part and 6 parts with wildcards"
    return None


@lru_cache(maxsize=512)
def _glob_regex(pattern: str) -> re.Pattern[str]:
    out: list[str] = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:[^/]+/)*")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$", re.IGNORECASE)


def glob_match(path: str, pattern: str) -> bool:
    normalized = normalize_path(path)
    if normalized is None:
        return False
    return bool(_glob_regex(pattern).match(normalized))


# --------------------------------------------------------------------------- evaluation


@dataclass
class Evaluation:
    result: Truth
    trace: list[str] = field(default_factory=list)
    unknown_fields: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"result": self.result.value, "trace": self.trace, "unknown_fields": sorted(set(self.unknown_fields))}


_MISSING = object()


def lookup(context: dict[str, Any], dotted: str) -> Any:
    current: Any = context
    for part in dotted.split("."):
        if not isinstance(current, dict) or part not in current:
            return _MISSING
        current = current[part]
    return _MISSING if current is None else current


def evaluate(node: Any, context: dict[str, Any]) -> Evaluation:
    """Evaluate a *validated* condition against a context. ``None`` means always TRUE."""
    if node is None:
        return Evaluation(Truth.TRUE, ["no condition: always applicable"])
    ensure_valid(node)
    ev = Evaluation(Truth.UNKNOWN)
    ev.result = _eval(node, context, ev, 0)
    return ev


def _eval(node: dict[str, Any], ctx: dict[str, Any], ev: Evaluation, depth: int) -> Truth:
    pad = "  " * depth
    if "all" in node:
        results = [_eval(c, ctx, ev, depth + 1) for c in node["all"]]
        res = Truth.FALSE if Truth.FALSE in results else Truth.UNKNOWN if Truth.UNKNOWN in results else Truth.TRUE
        ev.trace.append(f"{pad}ALL -> {res.value}")
        return res
    if "any" in node:
        results = [_eval(c, ctx, ev, depth + 1) for c in node["any"]]
        res = Truth.TRUE if Truth.TRUE in results else Truth.UNKNOWN if Truth.UNKNOWN in results else Truth.FALSE
        ev.trace.append(f"{pad}ANY -> {res.value}")
        return res
    if "not" in node:
        inner = _eval(node["not"], ctx, ev, depth + 1)
        res = {Truth.TRUE: Truth.FALSE, Truth.FALSE: Truth.TRUE, Truth.UNKNOWN: Truth.UNKNOWN}[inner]
        ev.trace.append(f"{pad}NOT -> {res.value}")
        return res
    res = _eval_leaf(node, ctx, ev)
    ev.trace.append(f"{pad}{node['field']} {node['operator']} {node.get('value')!r} -> {res.value}")
    return res


def _truth(flag: bool) -> Truth:
    return Truth.TRUE if flag else Truth.FALSE


def _norm(value: Any) -> Any:
    return value.strip().lower() if isinstance(value, str) else value


def _eval_leaf(node: dict[str, Any], ctx: dict[str, Any], ev: Evaluation) -> Truth:
    spec = FIELD_REGISTRY[node["field"]]
    op = node["operator"]
    actual = lookup(ctx, spec.name)
    if op == "exists":
        expected = node.get("value", True)
        return _truth((actual is not _MISSING) == expected)
    if actual is _MISSING:
        ev.unknown_fields.append(spec.name)
        return Truth.UNKNOWN
    value = node["value"]

    if spec.type == FieldType.BOOL:
        if not isinstance(actual, bool):
            ev.unknown_fields.append(spec.name)
            return Truth.UNKNOWN
        return _truth(actual == value) if op == "eq" else _truth(actual != value)

    if spec.type in (FieldType.STRING, FieldType.ENUM, FieldType.ORDINAL):
        if not isinstance(actual, str):
            ev.unknown_fields.append(spec.name)
            return Truth.UNKNOWN
        a = _norm(actual)
        if op == "eq":
            return _truth(a == _norm(value))
        if op == "ne":
            return _truth(a != _norm(value))
        if op == "in":
            return _truth(a in {_norm(v) for v in value})
        if op == "not_in":
            return _truth(a not in {_norm(v) for v in value})
        if a not in RISK_ORDER:
            ev.unknown_fields.append(spec.name)
            return Truth.UNKNOWN
        ai, vi = RISK_ORDER.index(a), RISK_ORDER.index(_norm(value))
        return _truth({"gt": ai > vi, "gte": ai >= vi, "lt": ai < vi, "lte": ai <= vi}[op])

    if not isinstance(actual, list):
        ev.unknown_fields.append(spec.name)
        return Truth.UNKNOWN

    if spec.type == FieldType.STRING_LIST:
        items = {_norm(x) for x in actual if isinstance(x, str)}
        if op == "contains":
            return _truth(_norm(value) in items)
        if op == "not_contains":
            return _truth(_norm(value) not in items)
        if op == "contains_any":
            return _truth(any(_norm(v) in items for v in value))
        return _truth(all(_norm(v) in items for v in value))

    # PATH_LIST / matches_glob: TRUE if any changed path matches any pattern
    return _truth(any(glob_match(p, pat) for p in actual if isinstance(p, str) for pat in value))


def field_catalog() -> list[dict[str, Any]]:
    return [spec.to_dict() for spec in FIELD_REGISTRY.values()]
