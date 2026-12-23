import { useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { get, patch, post, qs, type Paged } from "../api";
import { useAuth } from "../auth";
import { ConditionBuilder, ConditionPreview } from "../condition";
import { ReviewBar, useAction, VersionTimeline } from "../lifecycle";
import { Empty, ErrorNote, Field, Hash, Loading, Markdown, PageHead, Pager, Severity, Stamp, TagInput, When } from "../ui";

const SEVERITIES = ["critical", "high", "medium", "low"];
const STATES = ["draft", "in_review", "approved", "rejected"];

export function RulesList() {
  const nav = useNavigate();
  const { can } = useAuth();
  const [sp, setSp] = useSearchParams();
  const f = Object.fromEntries(sp.entries());
  const page = Number(f.page ?? 1);
  const cats = useQuery({ queryKey: ["categories"], queryFn: () => get("/rule-categories") });
  const q = useQuery({
    queryKey: ["rules", f],
    queryFn: () => get<Paged<any>>(`/rules${qs({ ...f, page, page_size: 25 })}`),
  });
  const set = (k: string, v: string) => {
    const n = new URLSearchParams(sp);
    if (v) n.set(k, v); else n.delete(k);
    n.delete("page");
    setSp(n);
  };
  return (
    <>
      <PageHead title="Rules" intro="Each rule is a versioned directive with its applicability, enforcement and the checks that verify it."
        actions={can("rules.write") && <Link className="btn primary" to="/rules/new">New rule</Link>} />
      <div className="toolbar">
        <input type="search" placeholder="Search ID, name or directive" defaultValue={f.q ?? ""}
          onKeyDown={(e) => e.key === "Enter" && set("q", (e.target as HTMLInputElement).value)} aria-label="Search rules" />
        <select value={f.category ?? ""} onChange={(e) => set("category", e.target.value)} aria-label="Category">
          <option value="">All categories</option>
          {(cats.data ?? []).map((c: any) => <option key={c.key} value={c.key}>{c.name}</option>)}
        </select>
        <select value={f.severity ?? ""} onChange={(e) => set("severity", e.target.value)} aria-label="Severity">
          <option value="">Any severity</option>
          {SEVERITIES.map((s) => <option key={s}>{s}</option>)}
        </select>
        <select value={f.state ?? ""} onChange={(e) => set("state", e.target.value)} aria-label="State">
          <option value="">Any state</option>
          {STATES.map((s) => <option key={s} value={s}>{s.replace("_", " ")}</option>)}
        </select>
        <select value={f.lifecycle ?? "active"} onChange={(e) => set("lifecycle", e.target.value)} aria-label="Lifecycle">
          <option value="active">Active</option>
          <option value="archived">Archived</option>
        </select>
      </div>
      <div className="panel" style={{ padding: 0 }}>
        <ErrorNote error={q.error} />
        {q.isLoading ? <Loading /> : q.data && q.data.items.length === 0 ? (
          <Empty action={can("rules.write") && <Link className="btn" to="/rules/new">Create the first rule</Link>}>
            No rules match these filters.
          </Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Rule</th><th>Name</th><th>Severity</th><th>Category</th><th>Latest</th><th>Published-eligible</th><th>Updated</th></tr>
              </thead>
              <tbody>
                {q.data?.items.map((r) => (
                  <tr key={r.id} className="link" onClick={() => nav(`/rules/${r.public_id}`)}>
                    <td><Link to={`/rules/${r.public_id}`} className="mono">{r.public_id}</Link></td>
                    <td>{r.latest?.name}</td>
                    <td><Severity value={r.latest?.severity} /></td>
                    <td className="muted">{r.category}</td>
                    <td>v{r.latest?.version} <Stamp state={r.latest?.state} /></td>
                    <td>{r.approved_version ? `v${r.approved_version}` : <span className="muted">none approved</span>}</td>
                    <td className="muted"><When value={r.updated_at} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {q.data && <Pager page={page} total={q.data.total} size={25}
        onPage={(p) => { const n = new URLSearchParams(sp); n.set("page", String(p)); setSp(n); }} />}
    </>
  );
}

// ---------------------------------------------------------------- editor

type Content = {
  name: string; severity: string; priority: number; short_directive: string; rationale: string;
  guide_markdown: string; condition: any; technologies: string[]; examples: any[];
  enforcement: { mode: string; mandatory: boolean; waivable: boolean; manual_review_required: boolean };
  checks: any[]; sources: any[]; tags: string[]; knowledge_links: { document_version_id: string; link_type: string }[];
  change_reason?: string;
};

const EMPTY: Content = {
  name: "", severity: "high", priority: 50, short_directive: "", rationale: "", guide_markdown: "", condition: null,
  technologies: [], examples: [], enforcement: { mode: "warn", mandatory: false, waivable: true, manual_review_required: false },
  checks: [], sources: [], tags: [], knowledge_links: [],
};

function fromDetail(d: any): Content {
  return {
    name: d.name, severity: d.severity, priority: d.priority, short_directive: d.short_directive,
    rationale: d.rationale ?? "", guide_markdown: d.guide_markdown ?? "", condition: d.condition ?? null,
    technologies: d.technologies ?? [], examples: d.examples ?? [],
    enforcement: { ...EMPTY.enforcement, ...(d.enforcement ?? {}) }, checks: d.checks ?? [], sources: d.sources ?? [],
    tags: d.tags ?? [],
    knowledge_links: (d.knowledge_links ?? []).map((l: any) => ({ document_version_id: l.document_version_id, link_type: l.link_type })),
  };
}

function CheckEditor({ checks, onChange, disabled }: { checks: any[]; onChange: (c: any[]) => void; disabled?: boolean }) {
  const cat = useQuery({ queryKey: ["validators"], queryFn: () => get("/validators") });
  const [texts, setTexts] = useState<string[]>(checks.map((c) => JSON.stringify(c.config ?? {}, null, 1)));
  const [errs, setErrs] = useState<Record<number, string>>({});
  const update = (i: number, c: any) => onChange(checks.map((x, j) => (j === i ? c : x)));
  return (
    <div className="stack">
      {checks.length === 0 && <p className="small muted">No checks. This rule is guidance only and is never reported as verified.</p>}
      {checks.map((c, i) => {
        const spec = cat.data?.find((v: any) => v.key === c.validator);
        return (
          <div key={i} className="cond-group">
            <div className="row">
              <select value={c.validator} disabled={disabled} style={{ width: "auto" }} aria-label="Validator"
                onChange={(e) => update(i, { ...c, validator: e.target.value, config: {} })}>
                {(cat.data ?? []).map((v: any) => <option key={v.key} value={v.key}>{v.name}</option>)}
              </select>
              <label className="check" style={{ margin: 0 }}>
                <input type="checkbox" checked={c.required !== false} disabled={disabled}
                  onChange={(e) => update(i, { ...c, required: e.target.checked })} /> Required for the gate
              </label>
              <span style={{ flex: 1 }} />
              {!disabled && <button type="button" className="btn small" onClick={() => onChange(checks.filter((_, j) => j !== i))}>Remove</button>}
            </div>
            {spec && <p className="small muted" style={{ margin: "6px 0" }}>{spec.description} {spec.limitations}</p>}
            <textarea rows={3} disabled={disabled} value={texts[i] ?? "{}"} aria-label="Validator configuration"
              onChange={(e) => setTexts(texts.map((t, j) => (j === i ? e.target.value : t)))}
              onBlur={async () => {
                try {
                  const config = JSON.parse(texts[i] || "{}");
                  const r = await post("/validators/validate-config", { validator: c.validator, config });
                  setErrs({ ...errs, [i]: r.valid ? "" : r.errors.join("; ") });
                  if (r.valid) update(i, { ...c, config: r.config });
                } catch (e) { setErrs({ ...errs, [i]: "Configuration must be a JSON object" }); }
              }} />
            {errs[i] && <div className="notice error">{errs[i]}</div>}
            {spec && <small className="muted">Allowed settings: {Object.keys(spec.config_schema.properties ?? {}).join(", ") || "none"}. Commands cannot be configured here.</small>}
          </div>
        );
      })}
      {!disabled && (
        <button type="button" className="btn small" onClick={() => {
          onChange([...checks, { validator: cat.data?.[0]?.key ?? "gitleaks.secrets", config: {}, required: true }]);
          setTexts([...texts, "{}"]);
        }}>Add check</button>
      )}
    </div>
  );
}

function LinkEditor({ links, onChange, disabled }: { links: Content["knowledge_links"]; onChange: (l: Content["knowledge_links"]) => void; disabled?: boolean }) {
  const docs = useQuery({ queryKey: ["docs-all"], queryFn: () => get<Paged<any>>("/knowledge/documents?page_size=100") });
  const versions = (docs.data?.items ?? []).flatMap((d: any) => d.versions.map((v: any) => ({ ...v, doc: d.public_id })));
  const label = (id: string) => {
    const v = versions.find((x: any) => x.id === id);
    return v ? `${v.doc} v${v.version} - ${v.title}` : id;
  };
  const [pick, setPick] = useState("");
  return (
    <div className="stack">
      {links.length === 0 && <p className="small muted">No knowledge linked.</p>}
      {links.map((l, i) => {
        const v = versions.find((x: any) => x.id === l.document_version_id);
        return (
          <div key={l.document_version_id} className="row small">
            <span>{label(l.document_version_id)}</span>
            {v && <Stamp state={v.state} />}
            <select value={l.link_type} disabled={disabled} style={{ width: "auto" }} aria-label="Link type"
              onChange={(e) => onChange(links.map((x, j) => (j === i ? { ...x, link_type: e.target.value } : x)))}>
              <option value="implementation_guide">implementation guide</option>
              <option value="reference">reference</option>
              <option value="example">example</option>
              <option value="test_guide">test guide</option>
            </select>
            {!disabled && <button type="button" className="btn small" onClick={() => onChange(links.filter((_, j) => j !== i))}>Remove</button>}
          </div>
        );
      })}
      {!disabled && (
        <div className="row">
          <select value={pick} onChange={(e) => setPick(e.target.value)} style={{ maxWidth: 420 }} aria-label="Document version">
            <option value="">Choose a document version</option>
            {versions.map((v: any) => <option key={v.id} value={v.id}>{v.doc} v{v.version} ({v.state}) - {v.title}</option>)}
          </select>
          <button type="button" className="btn small" disabled={!pick || links.some((l) => l.document_version_id === pick)}
            onClick={() => { onChange([...links, { document_version_id: pick, link_type: "implementation_guide" }]); setPick(""); }}>Link</button>
        </div>
      )}
      <small className="muted">Only approved document versions ship in a release. Draft links block the release candidate.</small>
    </div>
  );
}

function ListEditor<T extends Record<string, any>>({ items, onChange, disabled, blank, render, addLabel }: {
  items: T[]; onChange: (v: T[]) => void; disabled?: boolean; blank: T; addLabel: string;
  render: (item: T, set: (v: T) => void) => React.ReactNode;
}) {
  return (
    <div className="stack">
      {items.map((it, i) => (
        <div key={i} className="cond-group">
          {render(it, (v) => onChange(items.map((x, j) => (j === i ? v : x))))}
          {!disabled && <button type="button" className="btn small" style={{ marginTop: 6 }} onClick={() => onChange(items.filter((_, j) => j !== i))}>Remove</button>}
        </div>
      ))}
      {!disabled && <button type="button" className="btn small" onClick={() => onChange([...items, { ...blank }])}>{addLabel}</button>}
    </div>
  );
}

export function RuleForm({ initial, disabled, onSave, saving, header }: {
  initial: Content; disabled?: boolean; onSave?: (c: Content) => void; saving?: boolean; header?: React.ReactNode;
}) {
  const [c, setC] = useState<Content>(initial);
  const set = <K extends keyof Content>(k: K, v: Content[K]) => setC({ ...c, [k]: v });
  const enf = c.enforcement;
  return (
    <form onSubmit={(e) => { e.preventDefault(); onSave?.(c); }}>
      {header}
      <div className="panel">
        <h2>Directive</h2>
        <Field label="Name"><input type="text" value={c.name} disabled={disabled} onChange={(e) => set("name", e.target.value)} required minLength={3} /></Field>
        <Field label="Directive" hint="One or two sentences an agent must follow. Shipped to every applicable project.">
          <textarea className="prose" rows={3} value={c.short_directive} disabled={disabled} onChange={(e) => set("short_directive", e.target.value)} />
        </Field>
        <Field label="Rationale"><textarea className="prose" rows={2} value={c.rationale} disabled={disabled} onChange={(e) => set("rationale", e.target.value)} /></Field>
        <div className="cols">
          <Field label="Severity">
            <select value={c.severity} disabled={disabled} onChange={(e) => set("severity", e.target.value)}>
              {SEVERITIES.map((s) => <option key={s}>{s}</option>)}
            </select>
          </Field>
          <Field label="Priority" hint="1 to 100; higher is surfaced first.">
            <input type="number" min={1} max={100} value={c.priority} disabled={disabled} onChange={(e) => set("priority", Number(e.target.value))} />
          </Field>
          <Field label="Technologies"><TagInput value={c.technologies} disabled={disabled} onChange={(v) => set("technologies", v)} placeholder="python, fastapi" /></Field>
          <Field label="Tags"><TagInput value={c.tags} disabled={disabled} onChange={(v) => set("tags", v)} placeholder="owasp-a03" /></Field>
        </div>
      </div>

      <div className="panel">
        <h2>When it applies</h2>
        <div className="grid-2">
          <ConditionBuilder value={c.condition} disabled={disabled} onChange={(v) => set("condition", v)} />
          <ConditionPreview value={c.condition} />
        </div>
      </div>

      <div className="panel">
        <h2>Enforcement</h2>
        <div className="cols">
          <Field label="When violated">
            <select value={enf.mode} disabled={disabled} onChange={(e) => set("enforcement", { ...enf, mode: e.target.value })}>
              <option value="block">Block the change</option>
              <option value="review">Require human review</option>
              <option value="warn">Warn only</option>
            </select>
          </Field>
          <div>
            <label className="check"><input type="checkbox" checked={enf.mandatory} disabled={disabled}
              onChange={(e) => set("enforcement", { ...enf, mandatory: e.target.checked })} />
              <span>Mandatory: cannot be disabled by a project, applies when facts are unknown</span></label>
            <label className="check"><input type="checkbox" checked={enf.waivable} disabled={disabled}
              onChange={(e) => set("enforcement", { ...enf, waivable: e.target.checked })} />
              <span>Waivable through a reviewed, expiring exception</span></label>
            <label className="check"><input type="checkbox" checked={enf.manual_review_required} disabled={disabled}
              onChange={(e) => set("enforcement", { ...enf, manual_review_required: e.target.checked })} />
              <span>Always needs a human attestation</span></label>
          </div>
        </div>
        {c.severity === "critical" && enf.mandatory && enf.waivable && (
          <div className="notice warn">Critical mandatory rules must be non-waivable. The release candidate will be refused.</div>
        )}
        <h3 style={{ margin: "8px 0" }}>Trusted checks</h3>
        <CheckEditor checks={c.checks} disabled={disabled} onChange={(v) => set("checks", v)} />
      </div>

      <div className="panel">
        <h2>Knowledge and references</h2>
        <LinkEditor links={c.knowledge_links} disabled={disabled} onChange={(v) => set("knowledge_links", v)} />
        <h3 style={{ margin: "16px 0 8px" }}>Sources</h3>
        <ListEditor items={c.sources} disabled={disabled} addLabel="Add source" onChange={(v) => set("sources", v)}
          blank={{ framework: "OWASP ASVS", reference: "", url: "", license: "" }}
          render={(s, setS) => (
            <div className="cols">
              <input type="text" aria-label="Framework" value={s.framework} disabled={disabled} onChange={(e) => setS({ ...s, framework: e.target.value })} placeholder="Framework" />
              <input type="text" aria-label="Reference" value={s.reference} disabled={disabled} onChange={(e) => setS({ ...s, reference: e.target.value })} placeholder="v5.0.0-1.2.5" />
              <input type="text" aria-label="URL" value={s.url} disabled={disabled} onChange={(e) => setS({ ...s, url: e.target.value })} placeholder="https://" />
              <input type="text" aria-label="License" value={s.license} disabled={disabled} onChange={(e) => setS({ ...s, license: e.target.value })} placeholder="License" />
            </div>
          )} />
        <h3 style={{ margin: "16px 0 8px" }}>Examples</h3>
        <ListEditor items={c.examples} disabled={disabled} addLabel="Add example" onChange={(v) => set("examples", v)}
          blank={{ kind: "good", language: "python", code: "", note: "" }}
          render={(x, setX) => (
            <div className="stack">
              <div className="row">
                <select value={x.kind} disabled={disabled} style={{ width: "auto" }} onChange={(e) => setX({ ...x, kind: e.target.value })} aria-label="Example kind">
                  <option value="good">Correct</option><option value="bad">Incorrect</option>
                </select>
                <input type="text" value={x.language} disabled={disabled} style={{ width: 140 }} aria-label="Language" onChange={(e) => setX({ ...x, language: e.target.value })} />
              </div>
              <textarea rows={4} value={x.code} disabled={disabled} aria-label="Code" onChange={(e) => setX({ ...x, code: e.target.value })} />
            </div>
          )} />
        <h3 style={{ margin: "16px 0 8px" }}>Implementation guide</h3>
        <div className="grid-2">
          <textarea rows={12} value={c.guide_markdown} disabled={disabled} aria-label="Guide markdown" onChange={(e) => set("guide_markdown", e.target.value)} />
          <div className="panel" style={{ margin: 0 }}>{c.guide_markdown ? <Markdown text={c.guide_markdown} /> : <span className="muted small">Markdown preview. Raw HTML is never rendered.</span>}</div>
        </div>
      </div>
      {!disabled && onSave && (
        <div className="panel row">
          <input type="text" placeholder="What changed and why" value={c.change_reason ?? ""} style={{ maxWidth: 480 }}
            onChange={(e) => set("change_reason", e.target.value)} aria-label="Change reason" />
          <button className="btn primary" disabled={saving}>Save draft</button>
        </div>
      )}
    </form>
  );
}

export function RuleNew() {
  const nav = useNavigate();
  const cats = useQuery({ queryKey: ["categories"], queryFn: () => get("/rule-categories") });
  const [id, setId] = useState("SEC-");
  const [cat, setCat] = useState("");
  const create = useAction((c: Content) => post("/rules", { ...c, public_id: id, category: cat }),
    { done: "Draft created", invalidate: [["rules"]], onSuccess: (r) => nav(`/rules/${r.public_id}`) });
  return (
    <>
      <PageHead title="New rule" crumbs={<Link to="/rules">Rules</Link>} intro="Rules start as a draft. Nothing reaches a project until it is approved and published." />
      <ErrorNote error={create.error} />
      <RuleForm initial={EMPTY} saving={create.isPending} onSave={(c) => create.mutate(c)} header={
        <div className="panel cols">
          <Field label="Rule ID" hint="Permanent; IDs are never reused. Format SEC-AREA-001.">
            <input type="text" value={id} onChange={(e) => setId(e.target.value.toUpperCase())} pattern="[A-Z][A-Z0-9]{1,15}(-[A-Z0-9]{1,15}){0,3}-[0-9]{3,4}" required />
          </Field>
          <Field label="Category">
            <select value={cat} onChange={(e) => setCat(e.target.value)} required>
              <option value="">Choose</option>
              {(cats.data ?? []).map((c: any) => <option key={c.key} value={c.key}>{c.name} ({c.key})</option>)}
            </select>
          </Field>
        </div>
      } />
    </>
  );
}

export function RuleDetail() {
  const { id, v } = useParams();
  const nav = useNavigate();
  const { can } = useAuth();
  const rule = useQuery({ queryKey: ["rule", id], queryFn: () => get(`/rules/${id}`) });
  const vno = v ? Number(v) : rule.data?.latest?.version;
  const detail = useQuery({
    queryKey: ["rule", id, "v", vno], enabled: !!vno,
    queryFn: () => get(`/rules/${id}/versions/${vno}`),
  });
  const diff = useQuery({
    queryKey: ["rule", id, "diff", vno], enabled: !!vno && vno > 1,
    queryFn: () => get(`/rules/${id}/versions/${vno}/diff`),
  });
  const inv = [["rule", id], ["rules"]];
  const save = useAction((c: Content) => patch(`/rules/${id}/versions/${vno}`, { ...c, revision: detail.data.revision }),
    { done: "Draft saved", invalidate: inv });
  const newVersion = useAction(() => post(`/rules/${id}/versions`, { change_reason: "Revise approved rule", from_version: vno }),
    { done: "New draft version created", invalidate: inv, onSuccess: (d) => nav(`/rules/${id}/v/${d.version}`) });
  const archive = useAction(() => post(`/rules/${id}/${rule.data.lifecycle === "archived" ? "unarchive" : "archive"}`),
    { done: "Rule lifecycle updated", invalidate: inv });
  if (rule.isLoading || detail.isLoading) return <Loading />;
  if (rule.error) return <ErrorNote error={rule.error} />;
  const d = detail.data;
  const r = rule.data;
  const editable = d.state === "draft" && can("rules.write");
  const hasOpen = r.versions.some((x: any) => x.state === "draft" || x.state === "in_review");
  return (
    <>
      <PageHead crumbs={<><Link to="/rules">Rules</Link> / <span className="mono">{r.public_id}</span></>}
        title={<>{r.public_id} <span style={{ fontWeight: 400 }}>{d.name}</span></>}
        intro={<>Version {d.version} <Stamp state={d.state} /> <Severity value={d.severity} /> {r.category}{r.lifecycle === "archived" && <> <Stamp state="archived" /></>}</>}
        actions={<>
          {can("rules.write") && !hasOpen && <button className="btn" onClick={() => newVersion.mutate()}>Create new version</button>}
          {can("rules.write") && <button className="btn" onClick={() => archive.mutate()}>{r.lifecycle === "archived" ? "Restore" : "Archive"}</button>}
        </>} />
      {d.artifact_errors?.length > 0 && <div className="notice error">This version cannot ship: {d.artifact_errors.join("; ")}</div>}
      <div className="grid-2">
        <div>
          <RuleForm key={`${vno}-${d.revision}`} initial={fromDetail(d)} disabled={!editable} saving={save.isPending}
            onSave={(c) => save.mutate(c)} />
        </div>
        <div>
          <ReviewBar v={d} base={`/rules/${id}`} invalidate={inv} author={d.authored_by} />
          <div className="panel">
            <h2>Versions</h2>
            <VersionTimeline versions={r.versions} current={vno} hrefFor={(n) => `/rules/${id}/v/${n}`} />
          </div>
          {diff.data && (
            <div className="panel">
              <h2>Changes from version {diff.data.against}</h2>
              {diff.data.changes.length === 0 ? <p className="small muted">No content changes.</p> : (
                <ul className="small">
                  {diff.data.changes.map((ch: any) => <li key={ch.field}><code>{ch.field}</code></li>)}
                </ul>
              )}
            </div>
          )}
          <div className="panel small stack">
            <h2>History</h2>
            <div>Authored by {d.authored_by ?? "unknown"} <When value={d.created_at} /></div>
            {d.reviewed_by && <div>Reviewed by {d.reviewed_by} <When value={d.reviewed_at} /></div>}
            <div>Change reason: {d.change_reason || "-"}</div>
            {d.approvals.map((a: any, i: number) => (
              <div key={i}><Stamp state={a.decision} /> {a.reviewer} on <Hash value={a.content_hash} /> {a.note}</div>
            ))}
          </div>
        </div>
      </div>
    </>
  );
}
