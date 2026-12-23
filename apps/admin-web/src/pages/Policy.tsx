import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { get, patch, post, type Paged } from "../api";
import { useAuth } from "../auth";
import { ReviewBar, useAction, VersionTimeline } from "../lifecycle";
import { Empty, ErrorNote, Field, Loading, PageHead, Severity, Stamp } from "../ui";

const LAYERS = ["baseline", "risk", "domain", "profile", "stack", "project"];
const MODES = ["warn", "review", "block"];

// ---------------------------------------------------------------- packs

export function PacksList() {
  const nav = useNavigate();
  const { can } = useAuth();
  const q = useQuery({ queryKey: ["packs"], queryFn: () => get<any[]>("/packs") });
  const [form, setForm] = useState({ key: "", name: "", layer: "domain", description: "" });
  const create = useAction(() => post("/packs", { ...form, items: [] }),
    { done: "Pack created", invalidate: [["packs"]], onSuccess: (p) => nav(`/packs/${p.key}`) });
  return (
    <>
      <PageHead title="Rule packs" intro="Packs group pinned rule versions. Baseline packs apply to every project; projects opt in to the rest." />
      <div className="panel" style={{ padding: 0 }}>
        {q.isLoading ? <Loading /> : q.data?.length === 0 ? <Empty>No packs yet.</Empty> : (
          <table>
            <thead><tr><th>Pack</th><th>Layer</th><th>Rules</th><th>Latest</th><th>Approved</th></tr></thead>
            <tbody>
              {q.data?.map((p) => {
                const latest = p.versions[p.versions.length - 1];
                return (
                  <tr key={p.id} className="link" onClick={() => nav(`/packs/${p.key}`)}>
                    <td><Link to={`/packs/${p.key}`}>{p.name}</Link> <span className="muted mono small">{p.key}</span></td>
                    <td>{p.layer}{p.layer === "baseline" && <span className="muted small"> (always on)</span>}</td>
                    <td>{latest?.items.length ?? 0}</td>
                    <td>v{latest?.version} <Stamp state={latest?.state} /></td>
                    <td>{p.approved_version ? `v${p.approved_version}` : <span className="muted">none</span>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
      {can("packs.write") && (
        <form className="panel" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
          <h2>New pack</h2>
          <div className="cols">
            <Field label="Key"><input type="text" value={form.key} onChange={(e) => setForm({ ...form, key: e.target.value.toLowerCase() })} placeholder="security-payments" required /></Field>
            <Field label="Name"><input type="text" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required /></Field>
            <Field label="Layer">
              <select value={form.layer} onChange={(e) => setForm({ ...form, layer: e.target.value })}>{LAYERS.map((l) => <option key={l}>{l}</option>)}</select>
            </Field>
          </div>
          <Field label="Description"><textarea className="prose" rows={2} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} /></Field>
          <ErrorNote error={create.error} />
          <button className="btn primary" disabled={create.isPending}>Create pack</button>
        </form>
      )}
    </>
  );
}

export function PackDetail() {
  const { key, v } = useParams();
  const nav = useNavigate();
  const { can } = useAuth();
  const q = useQuery({ queryKey: ["pack", key], queryFn: () => get(`/packs/${key}`) });
  const rules = useQuery({ queryKey: ["rules", "all"], queryFn: () => get<Paged<any>>("/rules?page_size=100") });
  const [items, setItems] = useState<any[] | null>(null);
  const [pick, setPick] = useState("");
  const inv = [["pack", key], ["packs"]];
  const p = q.data;
  const ver = p ? (v ? p.versions.find((x: any) => x.version === Number(v)) : p.versions[p.versions.length - 1]) : null;
  const save = useAction(() => patch(`/packs/${key}/versions/${ver.version}`, {
    revision: ver.revision, items: (items ?? []).map((i) => ({ rule_id: i.rule_id, version: i.version, enforcement_override: i.enforcement_override || null })),
  }), { done: "Pack draft saved", invalidate: inv, onSuccess: () => setItems(null) });
  const nv = useAction(() => post(`/packs/${key}/versions`, { change_reason: "Revise pack" }),
    { done: "New draft version created", invalidate: inv, onSuccess: (d) => nav(`/packs/${key}/v/${d.versions[d.versions.length - 1].version}`) });
  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorNote error={q.error} />;
  const editable = ver.state === "draft" && can("packs.write");
  const list = items ?? ver.items;
  const hasOpen = p.versions.some((x: any) => x.state === "draft" || x.state === "in_review");
  const candidates = (rules.data?.items ?? []).filter((r) => !list.some((i: any) => i.rule_id === r.public_id));
  return (
    <>
      <PageHead crumbs={<Link to="/packs">Rule packs</Link>} title={p.name}
        intro={<>{p.layer} layer - version {ver.version} <Stamp state={ver.state} /></>}
        actions={can("packs.write") && !hasOpen && <button className="btn" onClick={() => nv.mutate()}>Create new version</button>} />
      <div className="grid-2">
        <div className="panel">
          <h2>Pinned rules</h2>
          <p className="small muted">Overrides can only make a rule stricter. A pack can be submitted only when every pinned rule version is approved.</p>
          <table>
            <thead><tr><th>Rule</th><th>Severity</th><th>Rule mode</th><th>Pack override</th><th></th></tr></thead>
            <tbody>
              {list.map((i: any, idx: number) => (
                <tr key={i.rule_id}>
                  <td><Link to={`/rules/${i.rule_id}/v/${i.version}`} className="mono">{i.rule_id}@{i.version}</Link> {i.name}
                    {i.state && i.state !== "approved" && <> <Stamp state={i.state} /></>}</td>
                  <td><Severity value={i.severity} /></td>
                  <td>{i.mode}</td>
                  <td>
                    <select value={i.enforcement_override ?? ""} disabled={!editable} aria-label="Override" style={{ width: "auto" }}
                      onChange={(e) => setItems(list.map((x: any, j: number) => (j === idx ? { ...x, enforcement_override: e.target.value || null } : x)))}>
                      <option value="">none</option>
                      {MODES.filter((m) => MODES.indexOf(m) >= MODES.indexOf(i.mode)).map((m) => <option key={m}>{m}</option>)}
                    </select>
                  </td>
                  <td>{editable && <button className="btn small" onClick={() => setItems(list.filter((_: any, j: number) => j !== idx))}>Remove</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {editable && (
            <div className="row" style={{ marginTop: 12 }}>
              <select value={pick} onChange={(e) => setPick(e.target.value)} style={{ maxWidth: 420 }} aria-label="Rule to add">
                <option value="">Add a rule version</option>
                {candidates.flatMap((r) => r.versions.map((rv: any) => (
                  <option key={`${r.public_id}@${rv.version}`} value={`${r.public_id}@${rv.version}`}>{r.public_id} v{rv.version} ({rv.state}) {rv.name}</option>
                )))}
              </select>
              <button className="btn small" disabled={!pick} onClick={() => {
                const [rid, rv] = pick.split("@");
                const r = rules.data!.items.find((x) => x.public_id === rid);
                const rvv = r.versions.find((x: any) => x.version === Number(rv));
                setItems([...list, { rule_id: rid, version: Number(rv), name: rvv.name, severity: rvv.severity, state: rvv.state, mode: "", enforcement_override: null }]);
                setPick("");
              }}>Add</button>
              <span style={{ flex: 1 }} />
              <button className="btn primary" disabled={!items || save.isPending} onClick={() => save.mutate()}>Save draft</button>
            </div>
          )}
        </div>
        <div>
          <ReviewBar v={ver} base={`/packs/${key}`} invalidate={inv} editPerm="packs.write" />
          <div className="panel"><h2>Versions</h2>
            <VersionTimeline versions={p.versions} current={ver.version} hrefFor={(n) => `/packs/${key}/v/${n}`} /></div>
        </div>
      </div>
    </>
  );
}

// ---------------------------------------------------------------- agents

export function AgentsPage() {
  const { can } = useAuth();
  const agents = useQuery({ queryKey: ["agents"], queryFn: () => get<any[]>("/agents") });
  const meta = useQuery({ queryKey: ["agents-meta"], queryFn: () => get("/agents/meta") });
  const packs = useQuery({ queryKey: ["packs"], queryFn: () => get<any[]>("/packs") });
  const cols = useQuery({ queryKey: ["collections"], queryFn: () => get<any[]>("/knowledge/collections") });
  const [sel, setSel] = useState<number | null>(null);
  const [draft, setDraft] = useState<any>(null);
  const agent = agents.data?.find((a) => a.role === "security") ?? agents.data?.[0];
  const inv = [["agents"]];
  const ver = agent ? (sel ? agent.versions.find((x: any) => x.version === sel) : agent.versions[agent.versions.length - 1]) : null;
  const save = useAction(() => patch(`/agents/${agent.key}/versions/${ver.version}`, { ...draft, revision: ver.revision }),
    { done: "Agent draft saved", invalidate: inv, onSuccess: () => setDraft(null) });
  const nv = useAction(() => post(`/agents/${agent.key}/versions`, { change_reason: "Revise agent profile" }),
    { done: "New draft version created", invalidate: inv, onSuccess: () => setSel(null) });
  if (agents.isLoading || meta.isLoading) return <Loading />;
  if (!agent) return (
    <>
      <PageHead title="Security Agent" />
      <Empty>No agent profile exists. Load the seed content with <code>uesh-admin seed</code>.</Empty>
    </>
  );
  const editable = ver.state === "draft" && can("agents.write");
  const cur = draft ?? {
    instructions: ver.instructions, pack_keys: ver.pack_keys, collection_keys: ver.collection_keys,
    allowed_tools: ver.allowed_tools, review_stages: ver.review_stages, token_budget: ver.token_budget, model_policy: ver.model_policy,
  };
  const set = (k: string, val: any) => setDraft({ ...cur, [k]: val });
  const toggle = (k: string, item: string) => set(k, cur[k].includes(item) ? cur[k].filter((x: string) => x !== item) : [...cur[k], item]);
  const hasOpen = agent.versions.some((x: any) => x.state === "draft" || x.state === "in_review");
  const m = meta.data;
  return (
    <>
      <PageHead title={agent.name} intro={<>Version {ver.version} <Stamp state={ver.state} /> - the agent runs inside your developers' own coding tool. It reads the published policy and can never change a gate result.</>}
        actions={can("agents.write") && !hasOpen && <button className="btn" onClick={() => nv.mutate()}>Create new version</button>} />
      <div className="grid-2">
        <div>
          <div className="panel">
            <h2>Operating instructions</h2>
            <textarea rows={14} value={cur.instructions} disabled={!editable} onChange={(e) => set("instructions", e.target.value)} aria-label="Instructions" />
          </div>
          <div className="panel">
            <h2>Policy and knowledge</h2>
            <div className="cols">
              <div>
                <h3 style={{ marginBottom: 6 }}>Rule packs</h3>
                {(packs.data ?? []).map((p) => (
                  <label key={p.key} className="check"><input type="checkbox" disabled={!editable} checked={cur.pack_keys.includes(p.key)} onChange={() => toggle("pack_keys", p.key)} /> {p.name}</label>
                ))}
              </div>
              <div>
                <h3 style={{ marginBottom: 6 }}>Knowledge collections</h3>
                {(cols.data ?? []).map((c) => (
                  <label key={c.key} className="check"><input type="checkbox" disabled={!editable} checked={cur.collection_keys.includes(c.key)} onChange={() => toggle("collection_keys", c.key)} /> {c.name}</label>
                ))}
              </div>
              <div>
                <h3 style={{ marginBottom: 6 }}>Review stages</h3>
                {["plan", "implement", "review", "verify"].map((s) => (
                  <label key={s} className="check"><input type="checkbox" disabled={!editable} checked={cur.review_stages.includes(s)} onChange={() => toggle("review_stages", s)} /> {s}</label>
                ))}
              </div>
            </div>
          </div>
          <div className="panel">
            <h2>Permissions</h2>
            <div className="cols">
              <div>
                <h3 style={{ marginBottom: 6 }}>Allowed tools</h3>
                {m.allowed_tools.map((t: string) => (
                  <label key={t} className="check"><input type="checkbox" disabled={!editable} checked={cur.allowed_tools.includes(t)} onChange={() => toggle("allowed_tools", t)} /> {t.replaceAll("_", " ")}</label>
                ))}
              </div>
              <div>
                <h3 style={{ marginBottom: 6 }}>Always prohibited</h3>
                <ul className="small muted" style={{ margin: 0, paddingLeft: 18 }}>{m.prohibited_actions.map((a: string) => <li key={a}>{a.replaceAll("_", " ")}</li>)}</ul>
              </div>
            </div>
          </div>
          <div className="panel">
            <h2>Context budget and model use</h2>
            <div className="cols">
              <Field label="Context tokens (estimate)"><input type="number" disabled={!editable} value={cur.token_budget.max_context_tokens}
                onChange={(e) => set("token_budget", { ...cur.token_budget, max_context_tokens: Number(e.target.value) })} /></Field>
              <Field label="Guide excerpts"><input type="number" disabled={!editable} value={cur.token_budget.max_guide_excerpts}
                onChange={(e) => set("token_budget", { ...cur.token_budget, max_guide_excerpts: Number(e.target.value) })} /></Field>
              <Field label="Excerpt length (chars)"><input type="number" disabled={!editable} value={cur.token_budget.excerpt_chars}
                onChange={(e) => set("token_budget", { ...cur.token_budget, excerpt_chars: Number(e.target.value) })} /></Field>
              <Field label="Model use" hint="Mandatory directives are always included, whatever the budget.">
                <select disabled={!editable} value={cur.model_policy.mode} onChange={(e) => set("model_policy", { ...cur.model_policy, mode: e.target.value })}>
                  <option value="native_agent">Developer's own coding agent</option>
                  <option value="deterministic_only">Deterministic checks only</option>
                  <option value="local_only">Local model only</option>
                  <option value="remote_allowed">Remote model allowed</option>
                </select>
              </Field>
            </div>
          </div>
          {editable && <div className="panel"><button className="btn primary" disabled={!draft || save.isPending} onClick={() => save.mutate()}>Save draft</button></div>}
        </div>
        <div>
          <ReviewBar v={ver} base={`/agents/${agent.key}`} invalidate={inv} editPerm="agents.write" />
          <div className="panel">
            <h2>Versions</h2>
            <ul className="timeline">
              {[...agent.versions].reverse().map((x: any) => (
                <li key={x.version} className={`${x.state} ${x.version === ver.version ? "current" : ""}`}>
                  <button className="btn link" onClick={() => { setSel(x.version); setDraft(null); }}>Version {x.version}</button> <Stamp state={x.state} />
                </li>
              ))}
            </ul>
          </div>
          <div className="panel small">
            <h2>Other specialist agents</h2>
            <p className="muted">Planned for later phases and not configurable yet: {m.roles_planned.map((r: string) => r.replace("_", " ")).join(", ")}.</p>
          </div>
        </div>
      </div>
    </>
  );
}

// ---------------------------------------------------------------- validators

export function ValidatorsPage() {
  const q = useQuery({ queryKey: ["validators"], queryFn: () => get<any[]>("/validators") });
  return (
    <>
      <PageHead title="Validators" intro="The fixed catalog of trusted checks. Admins bind them to rules with typed settings; no command, script or plugin can be added from this panel." />
      {q.isLoading ? <Loading /> : (
        <div className="cols">
          {q.data?.map((v) => (
            <div key={v.key} className="panel">
              <div className="panel-head"><h2>{v.name}</h2><span className="mono small muted">{v.key}</span></div>
              <p className="small">{v.description}</p>
              <dl className="small" style={{ margin: 0 }}>
                <dt className="muted">Tool</dt><dd style={{ margin: "0 0 6px" }}>{v.tool ?? "none (human attestation)"}{v.min_tool_version && ` ${v.min_tool_version} or newer`}</dd>
                <dt className="muted">Languages</dt><dd style={{ margin: "0 0 6px" }}>{v.languages.join(", ") || "any"}</dd>
                <dt className="muted">Settings</dt><dd style={{ margin: "0 0 6px" }}>{Object.keys(v.config_schema.properties ?? {}).join(", ") || "none"}</dd>
                <dt className="muted">Limitations</dt><dd style={{ margin: "0 0 6px" }}>{v.limitations}</dd>
                <dt className="muted">Bound to</dt><dd style={{ margin: 0 }}>{v.bound_rule_versions} rule version(s)</dd>
              </dl>
            </div>
          ))}
        </div>
      )}
    </>
  );
}
