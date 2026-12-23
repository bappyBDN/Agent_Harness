import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { get, post } from "./api";

// Mirrors uesh_core.conditions: groups {all|any:[...]}, {not: node}; leaves {field, operator, value?}.
export type Cond = any;
type FieldSpec = { name: string; type: string; description: string; values: string[]; operators: string[] };

const LIST_OPS = new Set(["in", "not_in", "contains_any", "contains_all", "matches_glob"]);
const OP_LABEL: Record<string, string> = {
  eq: "is", ne: "is not", in: "is one of", not_in: "is none of", gt: "above", gte: "at least", lt: "below",
  lte: "at most", contains: "includes", not_contains: "excludes", contains_any: "includes any of",
  contains_all: "includes all of", matches_glob: "has a path matching", exists: "is known",
};

export function useFields() {
  return useQuery({ queryKey: ["condition-fields"], queryFn: () => get("/conditions/fields"), staleTime: Infinity });
}

function defaultValue(spec: FieldSpec, op: string): unknown {
  if (op === "exists") return undefined;
  if (spec.type === "bool") return true;
  if (LIST_OPS.has(op)) return spec.values.length ? [spec.values[0]] : [];
  return spec.values[0] ?? "";
}

function Leaf({ node, onChange, onRemove, fields, disabled }: {
  node: any; onChange: (n: any) => void; onRemove: () => void; fields: FieldSpec[]; disabled?: boolean;
}) {
  const spec = fields.find((f) => f.name === node.field) ?? fields[0];
  const setOp = (op: string) => {
    const n: any = { field: node.field, operator: op };
    const v = defaultValue(spec, op);
    if (v !== undefined) n.value = v;
    onChange(n);
  };
  const isList = LIST_OPS.has(node.operator);
  let valueInput = null;
  if (node.operator === "exists") valueInput = <span className="muted small">(value is set)</span>;
  else if (spec.type === "bool")
    valueInput = (
      <select value={String(node.value)} disabled={disabled}
        onChange={(e) => onChange({ ...node, value: e.target.value === "true" })}>
        <option value="true">true</option>
        <option value="false">false</option>
      </select>
    );
  else if (spec.values.length && !isList)
    valueInput = (
      <select value={node.value} disabled={disabled} onChange={(e) => onChange({ ...node, value: e.target.value })}>
        {spec.values.map((v) => <option key={v}>{v}</option>)}
      </select>
    );
  else
    valueInput = (
      <ListOrText list={isList} value={node.value} disabled={disabled}
        placeholder={node.operator === "matches_glob" ? "src/**/*.py, api/**" : spec.values.join(", ") || "value"}
        onChange={(v) => onChange({ ...node, value: v })} />
    );
  return (
    <div className="cond-leaf">
      <select aria-label="Fact" value={node.field} disabled={disabled}
        onChange={(e) => {
          const s = fields.find((f) => f.name === e.target.value)!;
          const op = s.operators[0];
          const n: any = { field: s.name, operator: op };
          const v = defaultValue(s, op);
          if (v !== undefined) n.value = v;
          onChange(n);
        }}>
        {fields.map((f) => <option key={f.name} value={f.name} title={f.description}>{f.name}</option>)}
      </select>
      <select aria-label="Operator" value={node.operator} disabled={disabled} onChange={(e) => setOp(e.target.value)}>
        {spec.operators.map((o) => <option key={o} value={o}>{OP_LABEL[o] ?? o}</option>)}
      </select>
      {valueInput}
      {!disabled && <button type="button" className="btn small" onClick={onRemove} aria-label="Remove condition">Remove</button>}
    </div>
  );
}

function ListOrText({ list, value, onChange, placeholder, disabled }: {
  list: boolean; value: any; onChange: (v: any) => void; placeholder?: string; disabled?: boolean;
}) {
  const [text, setText] = useState(Array.isArray(value) ? value.join(", ") : String(value ?? ""));
  useEffect(() => setText(Array.isArray(value) ? value.join(", ") : String(value ?? "")), [JSON.stringify(value)]);
  return (
    <input type="text" value={text} placeholder={placeholder} disabled={disabled}
      onChange={(e) => setText(e.target.value)}
      onBlur={() => onChange(list ? text.split(",").map((s) => s.trim()).filter(Boolean) : text.trim())} />
  );
}

function Group({ node, onChange, onRemove, fields, disabled, depth }: {
  node: any; onChange: (n: any) => void; onRemove?: () => void; fields: FieldSpec[]; disabled?: boolean; depth: number;
}) {
  if (node.not !== undefined) {
    return (
      <div className="cond-group not">
        <div className="row">
          <span className="cond-op">Not</span>
          {!disabled && onRemove && <button type="button" className="btn small" onClick={onRemove}>Remove group</button>}
        </div>
        <div className="cond-children">
          <Node node={node.not} fields={fields} disabled={disabled} depth={depth + 1}
            onChange={(c) => onChange({ not: c })} onRemove={onRemove ?? (() => {})} />
        </div>
      </div>
    );
  }
  const kind = node.all ? "all" : "any";
  const children: any[] = node[kind];
  const set = (list: any[]) => onChange({ [kind]: list });
  const first = fields[0];
  return (
    <div className="cond-group">
      <div className="row">
        <select aria-label="Group type" value={kind} disabled={disabled} style={{ width: "auto" }}
          onChange={(e) => onChange({ [e.target.value]: children })}>
          <option value="all">All of these are true</option>
          <option value="any">Any of these is true</option>
        </select>
        {!disabled && (
          <>
            <button type="button" className="btn small"
              onClick={() => set([...children, { field: first.name, operator: first.operators[0],
                ...(defaultValue(first, first.operators[0]) !== undefined ? { value: defaultValue(first, first.operators[0]) } : {}) }])}>
              Add condition
            </button>
            {depth < 6 && (
              <>
                <button type="button" className="btn small" onClick={() => set([...children, { any: [{ field: first.name, operator: "exists" }] }])}>Add group</button>
                <button type="button" className="btn small" onClick={() => set([...children, { not: { field: first.name, operator: "exists" } }])}>Add exclusion</button>
              </>
            )}
            {onRemove && <button type="button" className="btn small" onClick={onRemove}>Remove group</button>}
          </>
        )}
      </div>
      <div className="cond-children">
        {children.map((c, i) => (
          <Node key={i} node={c} fields={fields} disabled={disabled} depth={depth + 1}
            onChange={(n) => set(children.map((x, j) => (j === i ? n : x)))}
            onRemove={() => {
              const next = children.filter((_, j) => j !== i);
              if (next.length) set(next);
              else onRemove?.();
            }} />
        ))}
      </div>
    </div>
  );
}

function Node(props: { node: any; onChange: (n: any) => void; onRemove: () => void; fields: FieldSpec[];
  disabled?: boolean; depth: number }) {
  const n = props.node;
  if (n && (n.all || n.any || n.not !== undefined)) return <Group {...props} />;
  return <Leaf {...props} />;
}

export function ConditionBuilder({ value, onChange, disabled }: {
  value: Cond | null; onChange: (c: Cond | null) => void; disabled?: boolean;
}) {
  const f = useFields();
  const [raw, setRaw] = useState(false);
  const [rawText, setRawText] = useState("");
  const [rawErr, setRawErr] = useState("");
  if (!f.data) return <div className="muted small">Loading fields...</div>;
  const fields: FieldSpec[] = f.data.fields;
  return (
    <div>
      <div className="row" style={{ marginBottom: 8 }}>
        {value === null ? (
          <span className="small muted">Applies to every project in the selected packs.</span>
        ) : (
          <span className="small muted">Missing project facts evaluate to unknown; mandatory rules then apply conservatively.</span>
        )}
        <span style={{ flex: 1 }} />
        {!disabled && value === null && (
          <button type="button" className="btn small"
            onClick={() => onChange({ all: [{ field: "project.exposes_api", operator: "eq", value: true }] })}>
            Add applicability condition
          </button>
        )}
        {!disabled && value !== null && (
          <button type="button" className="btn small" onClick={() => onChange(null)}>Apply always</button>
        )}
        <button type="button" className="btn small" onClick={() => {
          setRaw(!raw); setRawText(JSON.stringify(value, null, 2)); setRawErr("");
        }}>{raw ? "Visual editor" : "JSON"}</button>
      </div>
      {raw ? (
        <div>
          <textarea rows={10} value={rawText} disabled={disabled} onChange={(e) => setRawText(e.target.value)}
            aria-label="Condition JSON" />
          {rawErr && <div className="notice error">{rawErr}</div>}
          {!disabled && (
            <button type="button" className="btn small" onClick={async () => {
              try {
                const parsed = rawText.trim() ? JSON.parse(rawText) : null;
                const res = await post("/conditions/validate", { condition: parsed });
                if (!res.valid) { setRawErr(res.errors.map((e: any) => `${e.path}: ${e.message}`).join("\n")); return; }
                onChange(parsed); setRaw(false);
              } catch (e) { setRawErr(String(e)); }
            }}>Apply JSON</button>
          )}
        </div>
      ) : value !== null && (
        <Node node={value.all || value.any || value.not !== undefined ? value : { all: [value] }} fields={fields}
          disabled={disabled} depth={1} onChange={onChange} onRemove={() => onChange(null)} />
      )}
    </div>
  );
}

export function ConditionPreview({ value }: { value: Cond | null }) {
  const q = useQuery({
    queryKey: ["cond-eval", JSON.stringify(value)],
    queryFn: () => post("/conditions/evaluate", { condition: value }),
    retry: false,
  });
  return (
    <div>
      <h3 style={{ marginBottom: 8 }}>Preview against sample projects</h3>
      {q.error ? <div className="notice error">{(q.error as Error).message}</div> : null}
      {q.data && (
        <table>
          <tbody>
            {Object.entries(q.data.results).map(([name, r]: any) => (
              <tr key={name}>
                <td>{name}</td>
                <td><span className={`truth ${r.result}`}>{r.result}</span></td>
                <td className="small muted">{r.unknown_fields.length ? `unknown: ${r.unknown_fields.join(", ")}` : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
