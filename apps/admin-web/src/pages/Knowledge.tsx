import { useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api, get, patch, post, qs, type Paged } from "../api";
import { useAuth } from "../auth";
import { ApprovalHistory, ReviewBar, useAction, VersionTimeline } from "../lifecycle";
import { Empty, ErrorNote, Field, Hash, Loading, Markdown, PageHead, Pager, Person, Stamp, TagInput, When } from "../ui";

const FLAG_TEXT: Record<string, string> = {
  hidden_unicode: "Hidden or bidirectional Unicode characters",
  html_comment: "HTML comments (can hide instructions)",
  active_html: "Script, iframe or event-handler HTML",
  dangerous_url: "javascript:, data: or file: links",
  prompt_injection_phrase: "Text that tries to instruct an AI agent",
  pipe_to_shell: "Download-and-run shell commands",
};

export function Flags({ flags }: { flags: string[] }) {
  if (!flags?.length) return null;
  return (
    <div className="notice warn">
      Imported content flagged for review. It is shown as text and never executed.
      <ul style={{ margin: "6px 0 0" }}>{flags.map((f) => <li key={f}>{FLAG_TEXT[f] ?? f}</li>)}</ul>
    </div>
  );
}

export function KnowledgeList() {
  const nav = useNavigate();
  const { can } = useAuth();
  const [sp, setSp] = useSearchParams();
  const f = Object.fromEntries(sp.entries());
  const page = Number(f.page ?? 1);
  const cols = useQuery({ queryKey: ["collections"], queryFn: () => get("/knowledge/collections") });
  const q = useQuery({ queryKey: ["docs", f], queryFn: () => get<Paged<any>>(`/knowledge/documents${qs({ ...f, page })}`) });
  const [term, setTerm] = useState("");
  const [drafts, setDrafts] = useState(false);
  const search = useAction((t: string) => post("/knowledge/search", { q: t, include_drafts: drafts, limit: 20 }));
  const set = (k: string, v: string) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); n.delete("page"); setSp(n); };
  return (
    <>
      <PageHead title="Knowledge" intro="Versioned guides that rules link to. Only approved versions are published and searchable by projects."
        actions={<>
          {can("imports.write") && <Link className="btn" to="/knowledge/imports">Import</Link>}
          {can("knowledge.write") && <Link className="btn primary" to="/knowledge/new">New document</Link>}
        </>} />
      <div className="panel">
        <form className="row" onSubmit={(e) => { e.preventDefault(); if (term.trim().length >= 2) search.mutate(term); }}>
          <input type="search" value={term} onChange={(e) => setTerm(e.target.value)} placeholder="Search guide text, e.g. parameterised queries"
            style={{ maxWidth: 420 }} aria-label="Search knowledge" />
          <label className="check" style={{ margin: 0 }}><input type="checkbox" checked={drafts} onChange={(e) => setDrafts(e.target.checked)} /> Include drafts</label>
          <button className="btn">Search</button>
        </form>
        {search.data && (
          <div style={{ marginTop: 12 }}>
            {search.data.results.length === 0 ? <p className="small muted">No passages match.</p> : (
              <table>
                <tbody>
                  {search.data.results.map((r: any, i: number) => (
                    <tr key={i}>
                      <td style={{ width: 220 }}><Link to={`/knowledge/${r.document_id}/v/${r.version}`} className="mono">{r.document_id}</Link> v{r.version} <Stamp state={r.state} /></td>
                      <td><b>{r.heading || r.title}</b><div className="muted">{r.excerpt}</div></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}
      </div>
      <div className="toolbar">
        <select value={f.collection ?? ""} onChange={(e) => set("collection", e.target.value)} aria-label="Collection">
          <option value="">All collections</option>
          {(cols.data ?? []).map((c: any) => <option key={c.key} value={c.key}>{c.name}</option>)}
        </select>
        <select value={f.state ?? ""} onChange={(e) => set("state", e.target.value)} aria-label="State">
          <option value="">Any state</option>
          {["draft", "in_review", "approved", "rejected"].map((s) => <option key={s} value={s}>{s.replace("_", " ")}</option>)}
        </select>
      </div>
      <div className="panel" style={{ padding: 0 }}>
        <ErrorNote error={q.error} />
        {q.isLoading ? <Loading /> : q.data?.items.length === 0 ? <Empty>No documents yet. Create one or import Markdown.</Empty> : (
          <div className="table-wrap"><table>
            <thead><tr><th>Document</th><th>Title</th><th>Collection</th><th>License</th><th>Latest</th><th>Approved</th><th>Index</th></tr></thead>
            <tbody>
              {q.data?.items.map((d) => (
                <tr key={d.id} className="link" onClick={() => nav(`/knowledge/${d.public_id}`)}>
                  <td><Link to={`/knowledge/${d.public_id}`} className="mono">{d.public_id}</Link></td>
                  <td>{d.latest?.title} {d.latest?.import_flags?.length > 0 && <Stamp state="WARN" label="flagged" />}</td>
                  <td className="muted">{d.collection}</td>
                  <td className="muted">{d.latest?.license}</td>
                  <td>v{d.latest?.version} <Stamp state={d.latest?.state} /></td>
                  <td>{d.approved_version ? `v${d.approved_version}` : <span className="muted">none</span>}</td>
                  <td className="muted">{d.latest?.index_status}</td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
      </div>
      {q.data && <Pager page={page} total={q.data.total} size={25} onPage={(p) => { const n = new URLSearchParams(sp); n.set("page", String(p)); setSp(n); }} />}
    </>
  );
}

type DocContent = { title: string; content: string; tags: string[]; source_url: string; source_path: string;
  source_commit: string; license: string; attribution: string; confidentiality: string; change_reason?: string };

const EMPTY_DOC: DocContent = { title: "", content: "", tags: [], source_url: "", source_path: "", source_commit: "",
  license: "Apache-2.0", attribution: "", confidentiality: "internal" };

function DocForm({ initial, disabled, onSave, saving, header }: { initial: DocContent; disabled?: boolean;
  onSave?: (d: DocContent) => void; saving?: boolean; header?: React.ReactNode }) {
  const [d, setD] = useState(initial);
  const set = (k: keyof DocContent, v: any) => setD({ ...d, [k]: v });
  const needsAttribution = d.license.toUpperCase().startsWith("CC-BY") && !d.attribution.trim();
  return (
    <form onSubmit={(e) => { e.preventDefault(); onSave?.(d); }}>
      {header}
      <div className="panel">
        <Field label="Title"><input type="text" value={d.title} disabled={disabled} onChange={(e) => set("title", e.target.value)} required /></Field>
        <div className="grid-2">
          <Field label="Content (Markdown)">
            <textarea rows={22} value={d.content} disabled={disabled} onChange={(e) => set("content", e.target.value)} required />
          </Field>
          <div className="panel" style={{ margin: "24px 0 0", maxHeight: 520, overflow: "auto" }}>
            {d.content ? <Markdown text={d.content} /> : <span className="small muted">Preview. Raw HTML is shown as text, never rendered.</span>}
          </div>
        </div>
      </div>
      <div className="panel">
        <h2>Provenance and license</h2>
        <div className="cols">
          <Field label="License" hint="SPDX identifier, e.g. CC-BY-SA-4.0"><input type="text" value={d.license} disabled={disabled} onChange={(e) => set("license", e.target.value)} required /></Field>
          <Field label="Confidentiality">
            <select value={d.confidentiality} disabled={disabled} onChange={(e) => set("confidentiality", e.target.value)}>
              <option value="public">Public</option><option value="internal">Internal</option><option value="restricted">Restricted</option>
            </select>
          </Field>
          <Field label="Tags"><TagInput value={d.tags} disabled={disabled} onChange={(v) => set("tags", v)} /></Field>
        </div>
        <Field label="Attribution" hint={needsAttribution ? "Required for Creative Commons BY licenses." : undefined}>
          <textarea className="prose" rows={2} value={d.attribution} disabled={disabled} onChange={(e) => set("attribution", e.target.value)} />
        </Field>
        <div className="cols">
          <Field label="Source URL"><input type="text" value={d.source_url} disabled={disabled} placeholder="https://" onChange={(e) => set("source_url", e.target.value)} /></Field>
          <Field label="Source path"><input type="text" value={d.source_path} disabled={disabled} onChange={(e) => set("source_path", e.target.value)} /></Field>
          <Field label="Source commit"><input type="text" value={d.source_commit} disabled={disabled} onChange={(e) => set("source_commit", e.target.value)} /></Field>
        </div>
      </div>
      {!disabled && onSave && (
        <div className="panel row">
          <input type="text" placeholder="What changed and why" value={d.change_reason ?? ""} style={{ maxWidth: 480 }} onChange={(e) => set("change_reason", e.target.value)} aria-label="Change reason" />
          <button className="btn primary" disabled={saving || needsAttribution}>Save draft</button>
        </div>
      )}
    </form>
  );
}

export function DocNew() {
  const nav = useNavigate();
  const cols = useQuery({ queryKey: ["collections"], queryFn: () => get("/knowledge/collections") });
  const [id, setId] = useState("KB-");
  const [col, setCol] = useState("security");
  const create = useAction((d: DocContent) => post("/knowledge/documents", { ...d, public_id: id, collection: col }),
    { done: "Draft created", invalidate: [["docs"]], onSuccess: (r) => nav(`/knowledge/${r.public_id}`) });
  return (
    <>
      <PageHead title="New document" crumbs={<Link to="/knowledge">Knowledge</Link>} />
      <ErrorNote error={create.error} />
      <DocForm initial={EMPTY_DOC} saving={create.isPending} onSave={(d) => create.mutate(d)} header={
        <div className="panel cols">
          <Field label="Document ID" hint="Format KB-TOPIC, permanent."><input type="text" value={id} onChange={(e) => setId(e.target.value.toUpperCase())} required /></Field>
          <Field label="Collection">
            <select value={col} onChange={(e) => setCol(e.target.value)}>{(cols.data ?? []).map((c: any) => <option key={c.key} value={c.key}>{c.name}</option>)}</select>
          </Field>
        </div>
      } />
    </>
  );
}

export function DocDetail() {
  const { id, v } = useParams();
  const nav = useNavigate();
  const { can } = useAuth();
  const doc = useQuery({ queryKey: ["doc", id], queryFn: () => get(`/knowledge/documents/${id}`) });
  const vno = v ? Number(v) : doc.data?.latest?.version;
  const det = useQuery({ queryKey: ["doc", id, "v", vno], enabled: !!vno, queryFn: () => get(`/knowledge/documents/${id}/versions/${vno}`) });
  const inv = [["doc", id], ["docs"]];
  const save = useAction((d: DocContent) => patch(`/knowledge/documents/${id}/versions/${vno}`, { ...d, revision: det.data.revision }),
    { done: "Draft saved", invalidate: inv });
  const nv = useAction(() => post(`/knowledge/documents/${id}/versions`, { change_reason: "Revise document", from_version: vno }),
    { done: "New draft version created", invalidate: inv, onSuccess: (d) => nav(`/knowledge/${id}/v/${d.version}`) });
  if (doc.isLoading || det.isLoading) return <Loading />;
  if (doc.error) return <ErrorNote error={doc.error} />;
  const d = det.data;
  const editable = d.state === "draft" && can("knowledge.write");
  const hasOpen = doc.data.versions.some((x: any) => x.state === "draft" || x.state === "in_review");
  return (
    <>
      <PageHead crumbs={<><Link to="/knowledge">Knowledge</Link> / <span className="mono">{id}</span></>}
        title={d.title} intro={<>Version {d.version} <Stamp state={d.state} /> {d.collection} - {d.license}</>}
        actions={can("knowledge.write") && !hasOpen && <button className="btn" onClick={() => nv.mutate()}>Create new version</button>} />
      <Flags flags={d.import_flags} />
      {d.content_withheld && (
        <div className="panel small">
          This guide is restricted. Its text is shown only to people who write or review knowledge.
        </div>
      )}
      <div className="grid-2">
        <DocForm key={`${vno}-${d.revision}`} initial={{ ...EMPTY_DOC, ...Object.fromEntries(Object.keys(EMPTY_DOC).map((k) => [k, d[k] ?? (EMPTY_DOC as any)[k]])) } as DocContent}
          disabled={!editable} saving={save.isPending} onSave={(x) => save.mutate(x)} />
        <div>
          <ReviewBar v={d} base={`/knowledge/documents/${id}`} invalidate={inv} author={d.authored_by} editPerm="knowledge.write" />
          <div className="panel"><h2>Versions</h2>
            <VersionTimeline versions={doc.data.versions} current={vno} hrefFor={(n) => `/knowledge/${id}/v/${n}`} /></div>
          <div className="panel small stack">
            <h2>Index and links</h2>
            <div>{d.chunk_count} indexed passages, text hash <Hash value={d.text_hash} /></div>
            <div>Linked from: {d.linked_rules.length === 0 ? <span className="muted">no rules</span> :
              d.linked_rules.map((r: any) => <span key={`${r.rule_id}${r.version}`}><Link to={`/rules/${r.rule_id}/v/${r.version}`}>{r.rule_id}@{r.version}</Link> </span>)}</div>
            <div>Authored by <Person value={d.authored_by} /></div>
          </div>
          <ApprovalHistory rows={d.approvals} />
        </div>
      </div>
    </>
  );
}

export function Imports() {
  const { can } = useAuth();
  const [sp, setSp] = useSearchParams();
  const sel = sp.get("batch");
  const list = useQuery({ queryKey: ["imports"], queryFn: () => get<Paged<any>>("/imports?page_size=20") });
  const batch = useQuery({ queryKey: ["import", sel], enabled: !!sel, queryFn: () => get(`/imports/${sel}`) });
  const cols = useQuery({ queryKey: ["collections"], queryFn: () => get("/knowledge/collections") });
  const [file, setFile] = useState<File | null>(null);
  const [kind, setKind] = useState("documents");
  const [col, setCol] = useState("security");
  const [skip, setSkip] = useState<number[]>([]);
  const upload = useAction(() => {
    const fd = new FormData();
    fd.append("file", file!); fd.append("kind", kind); fd.append("collection", col);
    return api("/imports", { method: "POST", form: fd });
  }, { done: "Preview ready. Nothing has been imported yet.", invalidate: [["imports"]], onSuccess: (b) => setSp({ batch: b.id }) });
  const confirm = useAction(() => post(`/imports/${sel}/confirm`, { skip }),
    { done: "Imported as drafts for review", invalidate: [["imports"], ["import", sel], ["docs"], ["rules"]] });
  const discard = useAction(() => post(`/imports/${sel}/discard`), { done: "Import discarded", invalidate: [["imports"], ["import", sel]] });
  const b = batch.data;
  return (
    <>
      <PageHead title="Import" crumbs={<Link to="/knowledge">Knowledge</Link>}
        intro="Files are parsed as untrusted data. Embedded instructions and scripts are never executed. Everything imported becomes a draft that still needs review." />
      {can("imports.write") && (
        <div className="panel">
          <div className="cols">
            <Field label="File" hint=".md, .txt, .zip (Markdown only), .json, .csv; rules from .json or .yaml. Max 2 MB.">
              <input type="file" accept=".md,.txt,.zip,.json,.csv,.yaml,.yml" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
            </Field>
            <Field label="Contains">
              <select value={kind} onChange={(e) => setKind(e.target.value)}><option value="documents">Knowledge documents</option><option value="rules">Rules</option></select>
            </Field>
            {kind === "documents" && (
              <Field label="Collection">
                <select value={col} onChange={(e) => setCol(e.target.value)}>{(cols.data ?? []).map((c: any) => <option key={c.key} value={c.key}>{c.name}</option>)}</select>
              </Field>
            )}
          </div>
          <button className="btn primary" disabled={!file || upload.isPending} onClick={() => upload.mutate()}>Preview import</button>
        </div>
      )}
      {b && (
        <div className="panel">
          <div className="panel-head">
            <h2>{b.filename}</h2>
            <Stamp state={b.state} />
          </div>
          <p className="small muted">SHA-256 <Hash value={b.file_sha256} n={16} /> - {b.summary.valid} valid, {b.summary.invalid} invalid, {b.summary.flagged} flagged</p>
          <div className="table-wrap"><table>
            <thead><tr><th>Import</th><th>Item</th><th>Action</th><th>Problems</th></tr></thead>
            <tbody>
              {b.items.map((it: any) => (
                <tr key={it.index}>
                  <td><input type="checkbox" aria-label={`Import ${it.id}`} disabled={b.state !== "previewed" || it.errors.length > 0}
                    checked={it.errors.length === 0 && !skip.includes(it.index)}
                    onChange={(e) => setSkip(e.target.checked ? skip.filter((x) => x !== it.index) : [...skip, it.index])} /></td>
                  <td><span className="mono">{it.id}</span> {it.title}<div className="small muted">{it.origin}</div></td>
                  <td>{it.action}</td>
                  <td className="small">
                    {it.errors.map((e: string, i: number) => <div key={i} style={{ color: "var(--signal)" }}>{e}</div>)}
                    {it.flags.map((f: string) => <div key={f} style={{ color: "var(--caution)" }}>{FLAG_TEXT[f] ?? f}</div>)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table></div>
          {b.state === "previewed" && can("imports.write") && (
            <div className="row" style={{ marginTop: 12 }}>
              <button className="btn primary" disabled={confirm.isPending} onClick={() => confirm.mutate()}>Import selected as drafts</button>
              <button className="btn" onClick={() => discard.mutate()}>Discard</button>
            </div>
          )}
          {b.result && <pre className="small">{JSON.stringify(b.result, null, 2)}</pre>}
        </div>
      )}
      <div className="panel">
        <h2>Recent imports</h2>
        {list.data?.items.length === 0 ? <p className="small muted">No imports yet.</p> : (
          <table><tbody>
            {list.data?.items.map((x) => (
              <tr key={x.id} className="link" onClick={() => { setSkip([]); setSp({ batch: x.id }); }}>
                <td>{x.filename}</td><td>{x.kind}</td><td><Stamp state={x.state} /></td>
                <td className="muted">{x.summary.total} items</td><td className="muted"><When value={x.created_at} /></td>
              </tr>
            ))}
          </tbody></table>
        )}
      </div>
    </>
  );
}
