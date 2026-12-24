import { Fragment, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { get, patch, post, qs, type Paged } from "../api";
import { useAuth } from "../auth";
import { ApprovalHistory, useAction } from "../lifecycle";
import { ConfirmButton, Empty, ErrorNote, Field, Hash, isSameUser, Loading, PageHead, Pager, Person, Severity, Stamp, toast, When } from "../ui";

// ---------------------------------------------------------------- overview

export function Overview() {
  const { can } = useAuth();
  const q = useQuery({ queryKey: ["dashboard"], queryFn: () => get("/dashboard"), refetchInterval: 30_000 });
  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorNote error={q.error} />;
  const d = q.data;
  const approved = d.rules.by_state.approved ?? 0;
  const attention: { text: string; to: string; show: boolean }[] = [
    { text: `${d.reviews_pending} rule or document version(s) waiting for review`, to: "/rules?state=in_review", show: d.reviews_pending > 0 },
    { text: `${d.releases.awaiting_review} release candidate(s) waiting for approval`, to: "/releases", show: d.releases.awaiting_review > 0 },
    { text: `${d.exceptions.pending} exception request(s) waiting for a decision`, to: "/exceptions?state=requested", show: d.exceptions.pending > 0 },
    { text: `${d.releases.failed} release(s) failed to publish`, to: "/releases", show: d.releases.failed > 0 },
    { text: `${d.jobs_attention} publish job(s) retrying or failed`, to: "/releases", show: d.jobs_attention > 0 },
    { text: `${d.imports_pending} import preview(s) not yet confirmed`, to: "/knowledge/imports", show: d.imports_pending > 0 },
    { text: `${d.documents.flagged_drafts} unapproved document(s) carry import warnings`, to: "/knowledge?state=draft", show: d.documents.flagged_drafts > 0 },
  ].filter((a) => a.show);
  return (
    <>
      <PageHead title="Overview" intro="What is live, and what needs a decision." />
      <div className="ledger">
        <div>
          <div className="l">Live policy</div>
          <div className="n mono" style={{ fontSize: 20 }}>{d.releases.latest_published ?? "none"}</div>
          <div className="sub">{d.releases.latest_published_at ? <>published <When value={d.releases.latest_published_at} /></> : "nothing published yet"}</div>
        </div>
        <div>
          <div className="l">Approved rules</div>
          <div className="n">{approved}<span className="muted" style={{ fontSize: 15, fontWeight: 400 }}> of {d.rules.total}</span></div>
          <div className="sub">{d.rules.critical_approved} critical approved</div>
        </div>
        <div>
          <div className="l">Knowledge</div>
          <div className="n">{d.documents.total}</div>
          <div className="sub">{d.documents.approved_versions} approved versions</div>
        </div>
        <div>
          <div className="l">Active exceptions</div>
          <div className="n">{d.exceptions.active}</div>
          <div className="sub">all expire within 90 days</div>
        </div>
      </div>
      <div className="grid-2">
        <div className="panel">
          <h2>Needs attention</h2>
          {attention.length === 0 ? <p className="small muted">Nothing is waiting on a decision.</p> : (
            <ul style={{ margin: 0, paddingLeft: 18 }}>{attention.map((a) => <li key={a.text} style={{ marginBottom: 6 }}><Link to={a.to}>{a.text}</Link></li>)}</ul>
          )}
          <h2 style={{ marginTop: 20 }}>Rules by severity</h2>
          <table><tbody>
            {["critical", "high", "medium", "low"].map((s) => (
              <tr key={s}><td><Severity value={s} /></td><td style={{ fontVariantNumeric: "tabular-nums" }}>{d.rules.by_severity[s] ?? 0}</td>
                <td style={{ width: "60%" }}><div style={{ height: 6, background: "var(--rule-2)", borderRadius: 3 }}>
                  <div style={{ height: 6, borderRadius: 3, background: "var(--ink-2)", width: `${d.rules.total ? ((d.rules.by_severity[s] ?? 0) / d.rules.total) * 100 : 0}%` }} /></div></td></tr>
            ))}
          </tbody></table>
          <p className="small muted" style={{ marginTop: 12 }}>Project compliance is not shown: projects keep scan results local unless they opt in to reporting (not available in this phase).</p>
        </div>
        <div className="panel">
          <h2>Recent activity</h2>
          {!can("audit.read") ? <p className="small muted">Your role cannot read the audit log.</p> : d.recent_audit.length === 0 ? <p className="small muted">No activity yet.</p> : (
            <table><tbody>
              {d.recent_audit.map((a: any, i: number) => (
                <tr key={i}><td className="small"><code>{a.action}</code> <span className="muted">{a.entity_id}</span>
                  <div className="muted">{a.actor_email ?? "system"} - <When value={a.occurred_at} /></div></td>
                  <td>{a.outcome !== "success" && <Stamp state={a.outcome} />}</td></tr>
              ))}
            </tbody></table>
          )}
        </div>
      </div>
    </>
  );
}

// ---------------------------------------------------------------- releases

export function ReleasesList() {
  const nav = useNavigate();
  const { can } = useAuth();
  const [page, setPage] = useState(1);
  const q = useQuery({ queryKey: ["releases", page], queryFn: () => get<Paged<any>>(`/releases${qs({ page })}`), refetchInterval: 10_000 });
  const [notes, setNotes] = useState("");
  const create = useAction(() => post("/releases", { notes }), { done: "Release candidate created", invalidate: [["releases"]], onSuccess: (r) => nav(`/releases/${r.id}`) });
  return (
    <>
      <PageHead title="Releases" intro="A release is a signed, immutable snapshot of approved content. Projects pin a release and verify its signature before using it." />
      {can("releases.create") && (
        <div className="panel">
          <h2>Build a release candidate</h2>
          <p className="small muted">Collects the latest approved version of each active pack, its rules, their linked guides, the agent profiles and current exceptions. Validation runs before anything is saved.</p>
          <div className="row">
            <input type="text" placeholder="Release notes" value={notes} onChange={(e) => setNotes(e.target.value)} style={{ maxWidth: 480 }} aria-label="Release notes" />
            <button className="btn primary" disabled={create.isPending} onClick={() => create.mutate()}>Build candidate</button>
          </div>
          <ErrorNote error={create.error} />
        </div>
      )}
      <div className="panel" style={{ padding: 0 }}>
        {q.isLoading ? <Loading /> : q.data?.items.length === 0 ? <Empty>No releases yet.</Empty> : (
          <table>
            <thead><tr><th>Release</th><th>State</th><th>Contents</th><th>Snapshot</th><th>Created</th><th>Published</th></tr></thead>
            <tbody>
              {q.data?.items.map((r) => (
                <tr key={r.id} className="link" onClick={() => nav(`/releases/${r.id}`)}>
                  <td><Link to={`/releases/${r.id}`} className="mono">{r.release_key}</Link>{r.rollback_of && <span className="muted small"> rollback</span>}</td>
                  <td><Stamp state={r.state} /></td>
                  <td className="small">{r.counts.rules} rules, {r.counts.packs} packs, {r.counts.guides} guides</td>
                  <td><Hash value={r.snapshot_hash} /></td>
                  <td className="small muted"><When value={r.created_at} /><div><Person value={r.created_by} /></div></td>
                  <td className="small muted"><When value={r.published_at} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      {q.data && <Pager page={page} total={q.data.total} size={25} onPage={setPage} />}
      <ConnectProject />
    </>
  );
}

/** The one command a developer runs in their project. The key is public; it is what projects trust. */
function ConnectProject() {
  const reg = useQuery({ queryKey: ["registry"], queryFn: () => get("/integrations/registry/status") });
  const d = reg.data;
  if (!d?.release_public_key) return null;
  const remote: string | null = d.registry_remote_url;
  // A real folder, so both commands run exactly as pasted (no placeholders: PowerShell rejects "<...>").
  const local = /Win/i.test(navigator.userAgent) ? "C:\\uesh-policy-registry" : "$HOME/uesh-policy-registry";
  const copyOut = `docker compose cp api:/app/var/policy-registry/. ${local}`;
  const command = `harness setup --source ${remote ?? local} --trusted-key ${d.release_public_key}`;
  const copy = (text: string) => navigator.clipboard.writeText(text).then(() => toast("Copied"), () => toast("Copy failed", "error"));
  return (
    <div className="panel">
      <h2>Connect a project</h2>
      {!d.latest_published && <div className="notice warn">Nothing is published yet. Projects can connect after the first release is published.</div>}
      {!remote && (
        <>
          <p className="small">1. Copy the published releases out of Docker. Run this in the folder with <code>docker-compose.yml</code>, and again after each new release:</p>
          <div className="command"><code>{copyOut}</code><button className="btn" onClick={() => copy(copyOut)}>Copy</button></div>
        </>
      )}
      <p className="small">{remote ? "" : "2. "}In the project folder, install the harness, then run:</p>
      <div className="command"><code>{command}</code><button className="btn" onClick={() => copy(command)}>Copy</button></div>
      <p className="small muted">This creates <code>harness.yaml</code>, verifies the signed release, and installs <code>CLAUDE.md</code>, the Claude Code skill and <code>AGENTS.md</code>. The registry and key are remembered, so later projects only need <code>harness setup</code>.</p>
    </div>
  );
}

export function ReleaseDetail() {
  const { id } = useParams();
  const nav = useNavigate();
  const { can, me } = useAuth();
  const q = useQuery({ queryKey: ["release", id], queryFn: () => get(`/releases/${id}`),
    refetchInterval: (query) => (["publishing"].includes((query.state.data as any)?.state) ? 2000 : false) });
  const reg = useQuery({ queryKey: ["registry"], queryFn: () => get("/integrations/registry/status") });
  const [note, setNote] = useState("");
  const [idem] = useState(() => crypto.randomUUID());
  const inv = [["release", id], ["releases"], ["dashboard"], ["registry"]];
  const review = useAction((decision: string) => post(`/releases/${id}/review`, { decision, snapshot_hash: q.data.snapshot_hash, note }),
    { done: "Release review recorded", invalidate: inv });
  const publish = useAction(() => post(`/releases/${id}/publish`, {}, { "Idempotency-Key": idem }),
    { done: "Publish queued. The worker signs and tags the release.", invalidate: inv });
  const rollback = useAction(() => post(`/releases/${id}/rollback-candidates`, { notes: `Rollback to ${q.data.release_key}` }),
    { done: "Rollback candidate created; it needs approval like any release", invalidate: inv, onSuccess: (r) => nav(`/releases/${r.id}`) });
  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorNote error={q.error} />;
  const r = q.data;
  const mine = isSameUser(r.created_by, me?.user.id);
  return (
    <>
      <PageHead crumbs={<Link to="/releases">Releases</Link>} title={<span className="mono">{r.release_key}</span>}
        intro={<><Stamp state={r.state} /> snapshot <Hash value={r.snapshot_hash} n={20} /></>}
        actions={<>
          {r.state === "approved" && can("releases.publish") && (
            <ConfirmButton className="btn approve" confirm="Sign and publish this snapshot to the registry?" onConfirm={() => publish.mutate()}>Publish</ConfirmButton>
          )}
          {r.state === "failed" && can("releases.publish") && <button className="btn" onClick={() => publish.mutate()}>Retry publish</button>}
          {["published", "superseded"].includes(r.state) && can("releases.create") && (
            <ConfirmButton confirm="Create a new candidate with this release's content?" onConfirm={() => rollback.mutate()}>Roll back to this release</ConfirmButton>
          )}
        </>} />
      {r.last_error && <div className="notice error">Last publish error: {r.last_error}</div>}
      <div className="grid-2">
        <div>
          <div className="panel">
            <h2>Changes from {r.diff.parent ?? "nothing (first release)"}</h2>
            {r.diff.added.length + r.diff.removed.length === 0 ? <p className="small muted">No content changes.</p> : (
              <div className="cols small">
                <div><h3>Added</h3><ul>{r.diff.added.map((x: string) => <li key={x} className="mono">{x}</li>)}</ul></div>
                <div><h3>Removed</h3><ul>{r.diff.removed.map((x: string) => <li key={x} className="mono">{x}</li>)}</ul></div>
              </div>
            )}
          </div>
          <div className="panel">
            <h2>Rules ({r.contents.rules.length})</h2>
            <table><thead><tr><th>Rule</th><th>Severity</th><th>Mode</th><th>Hash</th></tr></thead><tbody>
              {r.contents.rules.map((x: any) => (
                <tr key={x.id}><td><Link className="mono" to={`/rules/${x.id}/v/${x.version}`}>{x.id}@{x.version}</Link> {x.name}</td>
                  <td><Severity value={x.severity} /></td><td>{x.mode}</td><td><Hash value={x.content_hash} /></td></tr>
              ))}
            </tbody></table>
          </div>
          <div className="panel cols small">
            <div><h3>Packs</h3><ul>{r.contents.packs.map((x: any) => <li key={x.key}>{x.key}@{x.version} ({x.layer}, {x.rules} rules)</li>)}</ul></div>
            <div><h3>Guides</h3><ul>{r.contents.guides.map((x: any) => <li key={x.document_id}>{x.document_id}@{x.version} {x.license}</li>)}</ul></div>
            <div><h3>Agents</h3><ul>{r.contents.agents.map((x: any) => <li key={x.key}>{x.key}@{x.version}</li>)}</ul>
              <h3>Exceptions</h3>{r.contents.exceptions.length === 0 ? <span className="muted">none</span> : <ul>{r.contents.exceptions.map((x: any) => <li key={x.id}>{x.id} {x.rule_id}</li>)}</ul>}</div>
          </div>
        </div>
        <div>
          {r.state === "candidate" && (
            <div className="panel">
              <h2>Approve release</h2>
              {can("releases.review") ? (
                <>
                  {mine && <div className="notice warn">You built this candidate. Another reviewer must approve it.</div>}
                  <p className="small muted">You are approving snapshot <Hash value={r.snapshot_hash} n={16} />. If the content changes, approval is refused.</p>
                  <textarea className="prose" rows={3} value={note} onChange={(e) => setNote(e.target.value)} placeholder="Review note" aria-label="Review note" />
                  <div className="row" style={{ marginTop: 8 }}>
                    <button className="btn approve" onClick={() => review.mutate("approved")}>Approve snapshot</button>
                    <button className="btn danger" onClick={() => review.mutate("rejected")}>Reject</button>
                  </div>
                </>
              ) : <p className="small muted">Waiting for a security reviewer.</p>}
            </div>
          )}
          <div className="panel small stack">
            <h2>Provenance</h2>
            <div>Built by <Person value={r.created_by} /> <When value={r.created_at} /></div>
            {r.git_tag && <div>Tag <code>{r.git_tag}</code> at <Hash value={r.git_commit} /></div>}
            {r.manifest_sha256 && <div>Manifest <Hash value={r.manifest_sha256} n={16} /></div>}
            {reg.data?.signing_key_fingerprint && <div>Signing key <Hash value={reg.data.signing_key_fingerprint} n={16} /></div>}
            {r.notes && <div>Notes: {r.notes}</div>}
          </div>
          <ApprovalHistory rows={r.approvals} title="Release decision" />
          {r.jobs.length > 0 && (
            <div className="panel small">
              <h2>Publish jobs</h2>
              {r.jobs.map((j: any) => (
                <div key={j.id} className="stack" style={{ marginBottom: 12 }}>
                  <div><Stamp state={j.state} /> attempt {j.attempts} of {j.max_attempts}{j.state === "queued" && j.attempts > 0 && <> - next try <When value={j.next_attempt_at} /></>}</div>
                  {j.last_error && <div className="notice error">{j.last_error}</div>}
                  {j.log.length > 0 && <pre style={{ margin: 0, whiteSpace: "pre-wrap" }}>{j.log.map((l: any) => typeof l === "string" ? l : `${l.at ?? ""} ${l.msg ?? JSON.stringify(l)}`).join("\n")}</pre>}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </>
  );
}

// ---------------------------------------------------------------- exceptions

export function ExceptionsPage() {
  const { can, me } = useAuth();
  const [sp, setSp] = useSearchParams();
  const state = sp.get("state") ?? "";
  const q = useQuery({ queryKey: ["exceptions", state], queryFn: () => get<Paged<any>>(`/exceptions${qs({ state, page_size: 100 })}`) });
  const rules = useQuery({ queryKey: ["rules", "approved"], queryFn: () => get<Paged<any>>("/rules?page_size=100&state=approved"), enabled: can("exceptions.request") });
  const [form, setForm] = useState({ rule: "", project_key: "", path_globs: "", reason: "", expires_in_days: 30 });
  const [notes, setNotes] = useState<Record<string, string>>({});
  const inv = [["exceptions"], ["dashboard"]];
  const request = useAction(() => {
    const [rule_id, v] = form.rule.split("@");
    return post("/exceptions", { rule_id, rule_version: Number(v), project_key: form.project_key, reason: form.reason,
      expires_in_days: Number(form.expires_in_days), path_globs: form.path_globs.split(",").map((s) => s.trim()).filter(Boolean) });
  }, { done: "Exception requested", invalidate: inv });
  const review = useAction(({ id, decision }: { id: string; decision: string }) => post(`/exceptions/${id}/review`, { decision, note: notes[id] ?? "" }),
    { done: "Exception decision recorded", invalidate: inv });
  const revoke = useAction((id: string) => post(`/exceptions/${id}/revoke`), { done: "Exception revoked", invalidate: inv });
  const waivable = (rules.data?.items ?? []).flatMap((r) => r.versions.filter((v: any) => v.state === "approved").map((v: any) => ({ r, v })));
  return (
    <>
      <PageHead title="Exceptions" intro="A time-limited, path-scoped waiver for one project. Non-waivable rules cannot be excepted. Approved exceptions reach projects only in the next release." />
      <div className="toolbar">
        <select value={state} onChange={(e) => setSp(e.target.value ? { state: e.target.value } : {})} aria-label="State">
          <option value="">All</option><option value="requested">Requested</option><option value="approved">Approved</option>
          <option value="rejected">Rejected</option><option value="revoked">Revoked</option>
        </select>
      </div>
      <div className="panel" style={{ padding: 0 }}>
        {q.isLoading ? <Loading /> : q.data?.items.length === 0 ? <Empty>No exceptions.</Empty> : (
          <div className="table-wrap"><table>
            <thead><tr><th>Exception</th><th>Rule</th><th>Project and paths</th><th>Reason</th><th>State</th><th>Expires</th><th></th></tr></thead>
            <tbody>
              {q.data?.items.map((e) => (
                <tr key={e.id}>
                  <td className="mono">{e.public_id}</td>
                  <td><Link to={`/rules/${e.rule_id}/v/${e.rule_version}`} className="mono">{e.rule_id}@{e.rule_version}</Link> <Severity value={e.severity} /></td>
                  <td>{e.project_key}<div className="small muted mono">{e.path_globs.join(", ") || "all paths"}</div></td>
                  <td className="small" style={{ maxWidth: 280 }}>{e.reason}<div className="muted">requested by <Person value={e.requested_by} /></div>{e.review_note && <div className="muted">review: {e.review_note}</div>}</td>
                  <td><Stamp state={e.expired && e.state === "approved" ? "expired" : e.state} /></td>
                  <td className="small"><When value={e.expires_at} /></td>
                  <td className="small">
                    {e.state === "requested" && can("exceptions.review") && !isSameUser(e.requested_by, me?.user.id) && (
                      <div className="stack">
                        <input type="text" placeholder="Decision note" value={notes[e.id] ?? ""} onChange={(ev) => setNotes({ ...notes, [e.id]: ev.target.value })} aria-label="Decision note" />
                        <div className="row">
                          <button className="btn small approve" disabled={(notes[e.id] ?? "").length < 3} onClick={() => review.mutate({ id: e.id, decision: "approved" })}>Approve</button>
                          <button className="btn small danger" disabled={(notes[e.id] ?? "").length < 3} onClick={() => review.mutate({ id: e.id, decision: "rejected" })}>Reject</button>
                        </div>
                      </div>
                    )}
                    {e.state === "approved" && can("exceptions.review") && <ConfirmButton className="btn small danger" confirm="Revoke?" onConfirm={() => revoke.mutate(e.id)}>Revoke</ConfirmButton>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
      </div>
      {can("exceptions.request") && (
        <form className="panel" onSubmit={(e) => { e.preventDefault(); request.mutate(); }}>
          <h2>Request an exception</h2>
          <div className="cols">
            <Field label="Rule">
              <select value={form.rule} onChange={(e) => setForm({ ...form, rule: e.target.value })} required>
                <option value="">Choose an approved rule</option>
                {waivable.map(({ r, v }) => <option key={`${r.public_id}@${v.version}`} value={`${r.public_id}@${v.version}`}>{r.public_id} v{v.version} {v.name}</option>)}
              </select>
            </Field>
            <Field label="Project key"><input type="text" value={form.project_key} onChange={(e) => setForm({ ...form, project_key: e.target.value })} placeholder="billing-api" required /></Field>
            <Field label="Paths" hint="Comma-separated globs; empty means the whole project."><input type="text" value={form.path_globs} onChange={(e) => setForm({ ...form, path_globs: e.target.value })} placeholder="legacy/**" /></Field>
            <Field label="Expires in (days)"><input type="number" min={1} max={90} value={form.expires_in_days} onChange={(e) => setForm({ ...form, expires_in_days: Number(e.target.value) })} /></Field>
          </div>
          <Field label="Reason" hint="Explain the risk, the compensating control and the plan to remove the exception.">
            <textarea className="prose" rows={3} value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} required minLength={10} />
          </Field>
          <ErrorNote error={request.error} />
          <button className="btn primary" disabled={request.isPending}>Request exception</button>
        </form>
      )}
    </>
  );
}

// ---------------------------------------------------------------- audit

export function AuditPage() {
  const [f, setF] = useState({ action: "", entity_type: "", outcome: "", actor_email: "" });
  const [applied, setApplied] = useState(f);
  const [page, setPage] = useState(1);
  const q = useQuery({ queryKey: ["audit", applied, page], queryFn: () => get<Paged<any>>(`/audit-logs${qs({ ...applied, page, page_size: 50 })}`) });
  const verify = useAction(() => get("/audit-logs/verify"));
  const [open, setOpen] = useState<number | null>(null);
  return (
    <>
      <PageHead title="Audit log" intro="Append-only and hash-chained: every entry includes the hash of the one before it, so edits or deletions are detectable."
        actions={<button className="btn" disabled={verify.isPending} onClick={() => verify.mutate()}>Verify chain</button>} />
      {verify.data && (verify.data.ok
        ? <div className="notice ok">Chain intact across {verify.data.entries} entries; {verify.data.anchors_checked} checkpoints recorded in the release registry match.</div>
        : verify.data.first_broken_id
          ? <div className="notice error">Chain broken at entry {verify.data.first_broken_id}. The log has been altered outside the application.</div>
          : <div className="notice error">The log no longer matches the checkpoints recorded in the release registry: {(verify.data.anchor_problems || []).join("; ")}. It was rewritten outside the application.</div>)}
      <form className="toolbar" onSubmit={(e) => { e.preventDefault(); setPage(1); setApplied(f); }}>
        <input type="text" placeholder="Action prefix, e.g. release." value={f.action} onChange={(e) => setF({ ...f, action: e.target.value })} aria-label="Action" />
        <input type="text" placeholder="Entity type" value={f.entity_type} onChange={(e) => setF({ ...f, entity_type: e.target.value })} aria-label="Entity type" />
        <input type="text" placeholder="Actor email" value={f.actor_email} onChange={(e) => setF({ ...f, actor_email: e.target.value })} aria-label="Actor" />
        <select value={f.outcome} onChange={(e) => setF({ ...f, outcome: e.target.value })} aria-label="Outcome">
          <option value="">Any outcome</option><option value="success">Success</option><option value="denied">Denied</option><option value="failure">Failure</option>
        </select>
        <button className="btn">Filter</button>
      </form>
      <div className="panel" style={{ padding: 0 }}>
        {q.isLoading ? <Loading /> : (
          <div className="table-wrap"><table>
            <thead><tr><th>#</th><th>When</th><th>Actor</th><th>Action</th><th>Entity</th><th>Outcome</th><th>Hash</th></tr></thead>
            <tbody>
              {q.data?.items.map((a) => (
                <Fragment key={a.id}>
                  <tr className="link" onClick={() => setOpen(open === a.id ? null : a.id)}>
                    <td className="muted">{a.id}</td><td className="small"><When value={a.occurred_at} /></td>
                    <td className="small">{a.actor_email ?? "system"}</td><td><code>{a.action}</code></td>
                    <td className="small">{a.entity_type} <span className="mono">{a.entity_id}</span></td>
                    <td>{a.outcome === "success" ? <span className="small muted">ok</span> : <Stamp state={a.outcome} />}</td>
                    <td><Hash value={a.entry_hash} n={10} /></td>
                  </tr>
                  {open === a.id && <tr><td colSpan={7}><pre className="small" style={{ margin: 0, whiteSpace: "pre-wrap" }}>{JSON.stringify({ request_id: a.request_id, details: a.details }, null, 2)}</pre></td></tr>}
                </Fragment>
              ))}
            </tbody>
          </table></div>
        )}
      </div>
      {q.data && <Pager page={page} total={q.data.total} size={50} onPage={setPage} />}
    </>
  );
}

// ---------------------------------------------------------------- users

export function UsersPage() {
  const { me } = useAuth();
  const roles = useQuery({ queryKey: ["roles"], queryFn: () => get<any[]>("/roles") });
  const users = useQuery({ queryKey: ["users"], queryFn: () => get<Paged<any>>("/users?page_size=100") });
  const [form, setForm] = useState({ email: "", display_name: "", password: "", roles: ["rule_author"] as string[] });
  const inv = [["users"]];
  const create = useAction(() => post("/users", form), { done: "User created", invalidate: inv, onSuccess: () => setForm({ email: "", display_name: "", password: "", roles: ["rule_author"] }) });
  const update = useAction(({ id, body }: { id: string; body: any }) => patch(`/users/${id}`, body), { done: "User updated; their sessions were signed out", invalidate: inv });
  const toggleRole = (list: string[], r: string) => (list.includes(r) ? list.filter((x) => x !== r) : [...list, r]);
  return (
    <>
      <PageHead title="Users and roles" intro="Roles are fixed in code. Changing a user's roles or disabling them ends their active sessions." />
      <div className="panel" style={{ padding: 0 }}>
        {users.isLoading ? <Loading /> : (
          <table>
            <thead><tr><th>User</th><th>Roles</th><th>Status</th><th>Last sign-in</th><th></th></tr></thead>
            <tbody>
              {users.data?.items.map((u) => (
                <tr key={u.id}>
                  <td>{u.display_name}<div className="small muted">{u.email}</div></td>
                  <td className="small">
                    {(roles.data ?? []).map((r) => (
                      <label key={r.key} className="check" style={{ marginBottom: 2 }}>
                        <input type="checkbox" checked={u.roles.includes(r.key)} disabled={u.id === me?.user.id && r.key === "owner"}
                          onChange={() => { const next = toggleRole(u.roles, r.key); if (next.length) update.mutate({ id: u.id, body: { roles: next } }); }} /> {r.key.replace("_", " ")}
                      </label>
                    ))}
                  </td>
                  <td><Stamp state={u.status} /></td>
                  <td className="small muted"><When value={u.last_login_at} /></td>
                  <td>{u.id !== me?.user.id && (u.status === "active"
                    ? <ConfirmButton className="btn small danger" confirm="Disable and sign out?" onConfirm={() => update.mutate({ id: u.id, body: { status: "disabled" } })}>Disable</ConfirmButton>
                    : <button className="btn small" onClick={() => update.mutate({ id: u.id, body: { status: "active" } })}>Enable</button>)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      <div className="grid-2">
        <form className="panel" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
          <h2>Add user</h2>
          <div className="cols">
            <Field label="Email"><input type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} required /></Field>
            <Field label="Name"><input type="text" value={form.display_name} onChange={(e) => setForm({ ...form, display_name: e.target.value })} required /></Field>
          </div>
          <Field label="Initial password" hint="12 characters or more. Share it out of band; the user should change it at first sign-in.">
            <input type="password" autoComplete="new-password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} required minLength={12} />
          </Field>
          <div className="row" style={{ marginBottom: 12 }}>
            {(roles.data ?? []).map((r) => (
              <label key={r.key} className="check" style={{ margin: 0 }}><input type="checkbox" checked={form.roles.includes(r.key)} onChange={() => setForm({ ...form, roles: toggleRole(form.roles, r.key) })} /> {r.key.replace("_", " ")}</label>
            ))}
          </div>
          <ErrorNote error={create.error} />
          <button className="btn primary" disabled={create.isPending || form.roles.length === 0}>Add user</button>
        </form>
        <div className="panel small">
          <h2>Roles</h2>
          {(roles.data ?? []).map((r) => <div key={r.key} style={{ marginBottom: 8 }}><b>{r.key.replace("_", " ")}</b><div className="muted">{r.description}</div></div>)}
        </div>
      </div>
    </>
  );
}
