# Preventing injection and unsafe interpretation

## SQL (SEC-INJ-001)
Pass values as bound parameters. The query text must be a constant (or built from an allowlist of
identifiers), and every user-influenced value travels separately.

```python
# bad
cur.execute(f"SELECT * FROM orders WHERE id = {order_id}")
# good
cur.execute("SELECT * FROM orders WHERE id = %s", (order_id,))
```

With an ORM, prefer query builders (`select(Order).where(Order.id == order_id)`); be careful with raw
`text()` fragments. Dynamic column or sort names must come from an explicit allowlist.

## OS commands (SEC-INJ-002)
Use an argument list and `shell=False`. Never interpolate input into a shell string.

```python
subprocess.run(["convert", filename, "out.png"], check=True, timeout=30)
```

## Dynamic code (SEC-INJ-003)
`eval`, `exec`, `new Function` and similar APIs must not receive data that is not a reviewed constant.
Use `ast.literal_eval`, `json.loads` or a small parser instead.

## Deserialisation (SEC-DESER-001) and XML (SEC-XXE-001)
- `pickle`, `marshal` and `yaml.load` with the full loader can construct arbitrary objects.
  Use JSON or `yaml.safe_load`, then validate with a schema (for example Pydantic).
- For untrusted XML in Python use `defusedxml`.

## Evidence and limits
Semgrep (bundled UESH rules) and Bandit find common unsafe patterns. They do not prove a code path is
safe; reviewers still check data flow for anything the patterns cannot see.

## Templates (SEC-TPL-001, SEC-TPL-002)
A template is code. `render_template_string(user_text)`, `Environment().from_string(db_text)` and
`Handlebars.compile(req.body.tpl)` are server-side template injection. Ship templates with the code and pass
user data as variables. For admin-editable message templates, validate placeholders against an allowlist when
saving, render with `string.Template(...).safe_substitute(...)`, and catch errors per message.
