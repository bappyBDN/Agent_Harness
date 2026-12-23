import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { get, patch, post, type Paged } from "../api";
import { useAuth } from "../auth";
import { ApprovalHistory, ReviewBar, useAction, VersionTimeline } from "../lifecycle";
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
          <ReviewBar v={ver} base={`/packs/${key}`} invalidate={inv} author={ver.authored_by} editPerm="packs.write" />
          <ApprovalHistory rows={ver.approvals} />
          <div className="panel"><h2>Versions</h2>
            <VersionTimeline versions={p.versions} current={ver.version} hrefFor={(n) => `/packs/${key}/v/${n}`} /></div>
        </div>
      </div>
    </>
  );
}

// ---------------------------------------------------------------- agents

const ROLE_LABEL: Record<string, string> = {
  security: "Security", backend: "Backend and API", oop: "OOP and design", system_design: "System design",
  database: "Database", frontend: "Frontend", ai_rag: "AI and retrieval",
};
const ROLE_HINT: Record<string, string> = {
  security: "Reviews changes against mandatory security rules and reports the gate as the harness computed it.",
  backend: "Builds and reviews services: typed contracts, timeouts, pagination, idempotency and transactions.",
  oop: "Keeps object-oriented code easy to change and test, applying SOLID with judgement.",
  database: "Designs and reviews schemas, relationships, constraints, transactions (ACID) and migrations.",
};
const roleName = (r: string) => ROLE_LABEL[r] ?? r.replaceAll("_", " ");

export function AgentsList() {
  const nav = useNavigate();
  const { can } = useAuth();
  const q = useQuery({ queryKey: ["agents"], queryFn: () => get<any[]>("/agents") });
  const meta = useQuery({ queryKey: ["agents-meta"], queryFn: () => get("/agents/meta") });
  return (
    <>
      <PageHead title="Agents"
        intro="Each agent is a reviewed profile that runs inside your developers' own coding tool: its instructions, the rule packs it owns and what it may do. Agents read the published policy and can never change a gate result."
        actions={can("agents.write") && <Link className="btn primary" to="/agents/new">New agent</Link>} />
      <div className="panel" style={{ padding: 0 }}>
        {q.isLoading ? <Loading /> : q.error ? <ErrorNote error={q.error} /> : q.data?.length === 0 ? (
          <Empty action={can("agents.write") && <Link className="btn" to="/agents/new">Create an agent</Link>}>
            No agents yet. Load the seed content with <code>uesh-admin seed</code> or create one.
          </Empty>
        ) : (
          <table>
            <thead><tr><th>Agent</th><th>Role</th><th>Packs</th><th>Stages</th><th>Latest</th><th>In releases</th></tr></thead>
            <tbody>
              {q.data?.map((a) => {
                const latest = a.versions[a.versions.length - 1];
                return (
                  <tr key={a.id} className="link" onClick={() => nav(`/agents/${a.key}`)}>
                    <td><Link to={`/agents/${a.key}`}>{a.name}</Link> <span className="muted mono small">{a.key}</span></td>
                    <td>{roleName(a.role)}</td>
                    <td>{latest?.pack_keys.length ?? 0}</td>
                    <td className="small">{latest?.review_stages.join(", ")}</td>
                    <td>v{latest?.version} <Stamp state={latest?.state} /></td>
                    <td>{a.approved_version ? `v${a.approved_version}` : <span className="muted">not yet approved</span>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
      {meta.data && (
        <p className="small muted">Planned for later phases, not configurable yet: {meta.data.roles_planned.map(roleName).join(", ")}.</p>
      )}
    </>
  );
}

const EMPTY_AGENT = {
  key: "", name: "", role: "backend", instructions: "", pack_keys: [] as string[], collection_keys: [] as string[],
  allowed_tools: ["read_files", "read_diff", "run_registered_checks", "write_report"],
  review_stages: ["plan", "review", "verify"],
  token_budget: { max_context_tokens: 6000, max_guide_excerpts: 4, excerpt_chars: 1200 },
  model_policy: { mode: "native_agent", allowed_providers: [], max_cost_usd_per_run: 0 },
};

export function AgentNew() {
  const nav = useNavigate();
  const meta = useQuery({ queryKey: ["agents-meta"], queryFn: () => get("/agents/meta") });
  const [form, setForm] = useState<any>(EMPTY_AGENT);
  const create = useAction(() => post("/agents", { ...form, change_reason: "Initial profile" }),
    { done: "Agent created as a draft", invalidate: [["agents"]], onSuccess: (a) => nav(`/agents/${a.key}`) });
  if (meta.isLoading) return <Loading />;
  return (
    <>
      <PageHead title="New agent" crumbs={<Link to="/agents">Agents</Link>}
        intro="The agent starts as a draft. It reaches projects only after someone else approves it and it is included in a published release." />
      <form onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
        <div className="panel">
          <div className="cols">
            <Field label="Key" hint="Lowercase letters, digits and hyphens. Projects enable agents by key.">
              <input type="text" value={form.key} required pattern="[a-z0-9][a-z0-9\-]{1,63}" placeholder="payments-backend-agent"
                onChange={(e) => setForm({ ...form, key: e.target.value.toLowerCase() })} />
            </Field>
            <Field label="Name"><input type="text" value={form.name} required minLength={2} onChange={(e) => setForm({ ...form, name: e.target.value })} /></Field>
            <Field label="Role" hint={ROLE_HINT[form.role]}>
              <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
                {meta.data.roles_available.map((r: string) => <option key={r} value={r}>{roleName(r)}</option>)}
              </select>
            </Field>
          </div>
        </div>
        <AgentEditor value={form} onChange={setForm} editable meta={meta.data} />
        <div className="panel"><button className="btn primary" disabled={create.isPending}>Create draft agent</button></div>
      </form>
    </>
  );
}

function AgentEditor({ value: cur, onChange, editable, meta }: { value: any; onChange: (v: any) => void; editable: boolean; meta: any }) {
  const packs = useQuery({ queryKey: ["packs"], queryFn: () => get<any[]>("/packs") });
  const cols = useQuery({ queryKey: ["collections"], queryFn: () => get<any[]>("/knowledge/collections") });
  const set = (k: string, val: any) => onChange({ ...cur, [k]: val });
  const toggle = (k: string, item: string) => set(k, cur[k].includes(item) ? cur[k].filter((x: string) => x !== item) : [...cur[k], item]);
  const num = (k: string) => (e: React.ChangeEvent<HTMLInputElement>) => set("token_budget", { ...cur.token_budget, [k]: Number(e.target.value) });
  return (
    <>
      <div className="panel">
        <h2>Operating instructions</h2>
        <textarea rows={14} value={cur.instructions} disabled={!editable} required minLength={20}
          onChange={(e) => set("instructions", e.target.value)} aria-label="Instructions" />
        <p className="small muted">Shown to the coding agent in every project that enables it. Mandatory security directives are added on top and cannot be removed here.</p>
      </div>
      <div className="panel">
        <h2>Policy and knowledge</h2>
        <div className="cols">
          <div>
            <h3 style={{ marginBottom: 6 }}>Rule packs it owns</h3>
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
            {meta.allowed_tools.map((t: string) => (
              <label key={t} className="check"><input type="checkbox" disabled={!editable} checked={cur.allowed_tools.includes(t)} onChange={() => toggle("allowed_tools", t)} /> {t.replaceAll("_", " ")}</label>
            ))}
          </div>
          <div>
            <h3 style={{ marginBottom: 6 }}>Always prohibited</h3>
            <ul className="small muted" style={{ margin: 0, paddingLeft: 18 }}>{meta.prohibited_actions.map((a: string) => <li key={a}>{a.replaceAll("_", " ")}</li>)}</ul>
          </div>
        </div>
      </div>
      <div className="panel">
        <h2>Context budget and model use</h2>
        <div className="cols">
          <Field label="Context tokens (estimate)"><input type="number" min={500} disabled={!editable} value={cur.token_budget.max_context_tokens} onChange={num("max_context_tokens")} /></Field>
          <Field label="Guide excerpts"><input type="number" min={0} disabled={!editable} value={cur.token_budget.max_guide_excerpts} onChange={num("max_guide_excerpts")} /></Field>
          <Field label="Excerpt length (chars)"><input type="number" min={200} disabled={!editable} value={cur.token_budget.excerpt_chars} onChange={num("excerpt_chars")} /></Field>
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
    </>
  );
}

function AgentCoverage({ agentKey, version }: { agentKey: string; version: number }) {
  const q = useQuery({ queryKey: ["agents", agentKey, "coverage", version],
    queryFn: () => get(`/agents/${agentKey}/coverage?version=${version}`) });
  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorNote error={q.error} />;
  const c = q.data;
  const counts = c.rules.reduce((m: Record<string, number>, r: any) => ({ ...m, [r.mode]: (m[r.mode] ?? 0) + 1 }), {});
  return (
    <div className="panel" style={{ padding: 0 }}>
      <div className="panel-head" style={{ padding: "14px 16px 0" }}>
        <h2>Rules this agent owns</h2>
        <span className="small muted">{c.rules.length} rules: {MODES.filter((m) => counts[m]).map((m) => `${counts[m]} ${m}`).join(", ") || "none"}</span>
      </div>
      {c.packs_without_approved_version.length > 0 && (
        <p className="small" style={{ padding: "0 16px", color: "var(--caution)" }}>
          Not counted until approved: {c.packs_without_approved_version.join(", ")}. A release only contains approved pack versions.
        </p>
      )}
      {c.rules.length === 0 ? <Empty>No approved rules reach this agent yet. Choose rule packs and get them approved.</Empty> : (
        <table>
          <thead><tr><th>Rule</th><th>Severity</th><th>Enforcement</th><th>From pack</th></tr></thead>
          <tbody>
            {c.rules.map((r: any) => (
              <tr key={r.rule_id}>
                <td><Link to={`/rules/${r.rule_id}`} className="mono">{r.rule_id}</Link> <span className="small">{r.name}</span></td>
                <td><Severity value={r.severity} /></td>
                <td>{r.enforcement_override ?? r.mode}{r.enforcement_override && <span className="muted small"> (pack override)</span>}</td>
                <td className="small">{r.packs.join(", ")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

export function AgentDetail() {
  const { key = "", v } = useParams();
  const nav = useNavigate();
  const { can } = useAuth();
  const q = useQuery({ queryKey: ["agents", key], queryFn: () => get(`/agents/${key}`) });
  const meta = useQuery({ queryKey: ["agents-meta"], queryFn: () => get("/agents/meta") });
  const [draft, setDraft] = useState<any>(null);
  const inv = [["agents"]];
  const agent = q.data;
  const ver = agent ? (v ? agent.versions.find((x: any) => x.version === Number(v)) : agent.versions[agent.versions.length - 1]) : null;
  const save = useAction(() => patch(`/agents/${key}/versions/${ver.version}`, { ...draft, revision: ver.revision }),
    { done: "Agent draft saved", invalidate: inv, onSuccess: () => setDraft(null) });
  const nv = useAction(() => post(`/agents/${key}/versions`, { change_reason: "Revise agent profile" }),
    { done: "New draft version created", invalidate: inv, onSuccess: (a) => { setDraft(null); nav(`/agents/${key}/v/${a.versions[a.versions.length - 1].version}`); } });
  if (q.isLoading || meta.isLoading) return <Loading />;
  if (q.error) return <ErrorNote error={q.error} />;
  if (!ver) return <Empty>That version does not exist. <Link to={`/agents/${key}`}>Open the latest version</Link></Empty>;
  const editable = ver.state === "draft" && can("agents.write");
  const cur = draft ?? {
    instructions: ver.instructions, pack_keys: ver.pack_keys, collection_keys: ver.collection_keys,
    allowed_tools: ver.allowed_tools, review_stages: ver.review_stages, token_budget: ver.token_budget, model_policy: ver.model_policy,
  };
  const hasOpen = agent.versions.some((x: any) => x.state === "draft" || x.state === "in_review");
  return (
    <>
      <PageHead title={agent.name} crumbs={<Link to="/agents">Agents</Link>}
        intro={<>{roleName(agent.role)} agent <span className="mono small">{agent.key}</span>, version {ver.version} <Stamp state={ver.state} />. {ROLE_HINT[agent.role] ?? ""}</>}
        actions={can("agents.write") && !hasOpen && <button className="btn" onClick={() => nv.mutate()}>Create new version</button>} />
      <div className="grid-2">
        <div>
          <AgentEditor value={cur} onChange={setDraft} editable={editable} meta={meta.data} />
          {editable && <div className="panel"><button className="btn primary" disabled={!draft || save.isPending} onClick={() => save.mutate()}>Save draft</button></div>}
          <AgentCoverage agentKey={key} version={ver.version} />
        </div>
        <div>
          <ReviewBar v={ver} base={`/agents/${key}`} invalidate={inv} author={ver.authored_by} editPerm="agents.write" />
          <ApprovalHistory rows={ver.approvals} />
          <div className="panel">
            <h2>Versions</h2>
            <ul className="timeline">
              {[...agent.versions].reverse().map((x: any) => (
                <li key={x.version} className={`${x.state} ${x.version === ver.version ? "current" : ""}`}>
                  <Link to={`/agents/${key}/v/${x.version}`} onClick={() => setDraft(null)}>Version {x.version}</Link> <Stamp state={x.state} />
                </li>
              ))}
            </ul>
          </div>
          <div className="panel small">
            <h2>Enable it in a project</h2>
            <p className="muted">After a release that contains this agent is published, list it in <code>harness.yaml</code>:</p>
            <pre className="mono small">{`policy:\n  agents: [security-agent, ${agent.key === "security-agent" ? "backend-api-agent" : agent.key}]`}</pre>
            <p className="muted">Then run <code>harness sync</code>, <code>harness adapters install</code> and <code>harness plan --agent {agent.key} --task "..."</code>.</p>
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
