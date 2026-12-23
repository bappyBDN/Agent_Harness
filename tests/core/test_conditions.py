import pytest

from uesh_core.conditions import (
    MAX_DEPTH,
    Truth,
    evaluate,
    glob_match,
    normalize_path,
    validate_condition,
)

SAAS = {"all": [
    {"field": "project.type", "operator": "eq", "value": "saas"},
    {"field": "project.multi_tenant", "operator": "eq", "value": True},
    {"any": [
        {"field": "task.type", "operator": "eq", "value": "api_change"},
        {"field": "task.type", "operator": "eq", "value": "database_change"},
    ]},
]}


def ctx(**project):
    task = project.pop("task", {})
    return {"project": project, "task": task}


def test_blueprint_example_matches_saas():
    ev = evaluate(SAAS, ctx(type="saas", multi_tenant=True, task={"type": "api_change"}))
    assert ev.result == Truth.TRUE


def test_blueprint_example_rejects_non_saas():
    ev = evaluate(SAAS, ctx(type="cli", multi_tenant=False, task={"type": "api_change"}))
    assert ev.result == Truth.FALSE


def test_missing_fact_is_unknown_not_false():
    ev = evaluate(SAAS, ctx(type="saas", task={"type": "api_change"}))
    assert ev.result == Truth.UNKNOWN
    assert "project.multi_tenant" in ev.unknown_fields


def test_false_dominates_unknown_in_all():
    ev = evaluate(SAAS, ctx(type="cli", task={"type": "api_change"}))
    assert ev.result == Truth.FALSE


@pytest.mark.parametrize("a,b,all_,any_", [
    (Truth.TRUE, Truth.TRUE, Truth.TRUE, Truth.TRUE),
    (Truth.TRUE, Truth.FALSE, Truth.FALSE, Truth.TRUE),
    (Truth.TRUE, Truth.UNKNOWN, Truth.UNKNOWN, Truth.TRUE),
    (Truth.FALSE, Truth.UNKNOWN, Truth.FALSE, Truth.UNKNOWN),
    (Truth.UNKNOWN, Truth.UNKNOWN, Truth.UNKNOWN, Truth.UNKNOWN),
    (Truth.FALSE, Truth.FALSE, Truth.FALSE, Truth.FALSE),
])
def test_kleene_truth_table(a, b, all_, any_):
    def leaf(t):
        return {"field": "project.has_auth", "operator": "eq", "value": True}, (
            {"project": {"has_auth": True}} if t == Truth.TRUE else
            {"project": {"has_auth": False}} if t == Truth.FALSE else {"project": {}})

    # use two different fields so each side has its own truth value
    def leaf2(field, t):
        node = {"field": field, "operator": "eq", "value": True}
        val = {Truth.TRUE: True, Truth.FALSE: False, Truth.UNKNOWN: None}[t]
        return node, val

    n1, v1 = leaf2("project.has_auth", a)
    n2, v2 = leaf2("project.has_payments", b)
    context = {"project": {"has_auth": v1, "has_payments": v2}}
    assert evaluate({"all": [n1, n2]}, context).result == all_
    assert evaluate({"any": [n1, n2]}, context).result == any_


def test_not_keeps_unknown():
    node = {"not": {"field": "project.has_auth", "operator": "eq", "value": True}}
    assert evaluate(node, {"project": {}}).result == Truth.UNKNOWN
    assert evaluate(node, {"project": {"has_auth": False}}).result == Truth.TRUE


def test_exists_is_never_unknown():
    node = {"field": "project.database", "operator": "exists"}
    assert evaluate(node, {"project": {}}).result == Truth.FALSE
    assert evaluate(node, {"project": {"database": "postgresql"}}).result == Truth.TRUE


def test_ordinal_risk_comparison():
    node = {"field": "project.risk_level", "operator": "gte", "value": "high"}
    assert evaluate(node, {"project": {"risk_level": "critical"}}).result == Truth.TRUE
    assert evaluate(node, {"project": {"risk_level": "medium"}}).result == Truth.FALSE


def test_list_operators_case_insensitive():
    node = {"field": "project.frameworks", "operator": "contains_any", "value": ["FastAPI", "django"]}
    assert evaluate(node, {"project": {"frameworks": ["fastapi"]}}).result == Truth.TRUE
    node = {"field": "project.languages", "operator": "contains_all", "value": ["python", "typescript"]}
    assert evaluate(node, {"project": {"languages": ["python"]}}).result == Truth.FALSE


def test_glob_matching():
    assert glob_match("src/api/orders.py", "**/*.py")
    assert glob_match("orders.py", "**/*.py")
    assert glob_match("src\\api\\orders.py", "src/**")
    assert not glob_match("src/api/orders.py", "*.py")
    assert not glob_match("../etc/passwd", "**")
    node = {"field": "change.paths", "operator": "matches_glob", "value": ["**/migrations/**"]}
    assert evaluate(node, {"change": {"paths": ["app/db/migrations/001.py"]}}).result == Truth.TRUE
    assert evaluate(node, {"change": {"paths": []}}).result == Truth.FALSE


def test_normalize_path_rejects_unsafe():
    assert normalize_path("./a/b.py") == "a/b.py"
    assert normalize_path("/etc/passwd") is None
    assert normalize_path("C:/x") is None
    assert normalize_path("a/../../b") is None


@pytest.mark.parametrize("node,fragment", [
    ({"field": "project.nope", "operator": "eq", "value": 1}, "unknown field"),
    ({"field": "project.multi_tenant", "operator": "gt", "value": True}, "not allowed"),
    ({"field": "project.multi_tenant", "operator": "eq", "value": "yes"}, "true or false"),
    ({"field": "project.type", "operator": "eq", "value": "spaceship"}, "is not one of"),
    ({"field": "project.type", "operator": "in", "value": "saas"}, "non-empty list"),
    ({"all": []}, "non-empty"),
    ({"all": [{"field": "project.has_auth", "operator": "eq", "value": True}], "any": []}, "unknown node shape"),
    ({"field": "change.paths", "operator": "matches_glob", "value": ["../x"]}, ".."),
    ({"field": "change.paths", "operator": "matches_glob", "value": ["/abs/**"]}, "repository-relative"),
    ({"field": "project.type", "operator": "eq"}, "value is required"),
    ("eval('x')", "must be an object"),
])
def test_validation_errors(node, fragment):
    errors = validate_condition(node)
    assert errors and any(fragment in e.message for e in errors), errors


def test_depth_and_size_limits():
    node = {"field": "project.has_auth", "operator": "eq", "value": True}
    for _ in range(MAX_DEPTH + 1):
        node = {"not": node}
    assert any("nesting" in e.message for e in validate_condition(node))
    wide = {"any": [{"field": "project.has_auth", "operator": "eq", "value": True}] * 50}
    deep_wide = {"all": [wide, wide, wide]}
    assert any("nodes" in e.message for e in validate_condition(deep_wide))


def test_none_condition_always_applies():
    assert evaluate(None, {}).result == Truth.TRUE
