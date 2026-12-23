import { Component, useEffect, useState, type ErrorInfo, type ReactNode } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { errorText } from "./api";

/** A person as the API returns them: `{id, display_name}`, or null when unknown. Never a plain string. */
export type UserRef = { id: string; display_name: string } | null | undefined;

export function Person({ value, fallback = "unknown" }: { value: UserRef; fallback?: string }) {
  return <>{value?.display_name ?? fallback}</>;
}

/** True when the referenced user is the signed-in user (compares ids, never names). */
export function isSameUser(ref: UserRef, meId: string | undefined): boolean {
  return !!ref && !!meId && ref.id === meId;
}

const STATE_LABEL: Record<string, string> = {
  in_review: "In review",
  draft: "Draft",
  approved: "Approved",
  rejected: "Rejected",
  candidate: "Candidate",
  publishing: "Publishing",
  published: "Published",
  superseded: "Superseded",
  failed: "Failed",
  requested: "Requested",
  revoked: "Revoked",
  previewed: "Preview",
  confirmed: "Imported",
  discarded: "Discarded",
  queued: "Queued",
  running: "Running",
  succeeded: "Succeeded",
  archived: "Archived",
  active: "Active",
  disabled: "Disabled",
  denied: "Denied",
  success: "OK",
  expired: "Expired",
};

export function Stamp({ state, label }: { state: string; label?: string }) {
  return <span className={`stamp ${state}`}>{label ?? STATE_LABEL[state] ?? state}</span>;
}

export function Severity({ value }: { value: string }) {
  return <span className={`sev ${value}`}>{value}</span>;
}

export function Hash({ value, n = 12 }: { value?: string | null; n?: number }) {
  if (!value) return <span className="muted">not hashed</span>;
  return (
    <span className="hash" title={value}>
      {value.slice(0, n)}
    </span>
  );
}

export function When({ value }: { value?: string | null }) {
  if (!value) return <span className="muted">-</span>;
  const d = new Date(value);
  return <time dateTime={value} title={d.toISOString()}>{d.toLocaleString()}</time>;
}

export function Markdown({ text }: { text: string }) {
  // react-markdown never renders raw HTML (no rehype-raw) and strips unsafe URL schemes by default.
  return (
    <div className="md">
      <ReactMarkdown remarkPlugins={[remarkGfm]}>{text}</ReactMarkdown>
    </div>
  );
}

export function ErrorNote({ error }: { error: unknown }) {
  if (!error) return null;
  return <div className="notice error" role="alert">{errorText(error)}</div>;
}

export function Loading() {
  return <div className="empty">Loading...</div>;
}

export function Empty({ children, action }: { children: ReactNode; action?: ReactNode }) {
  return (
    <div className="empty">
      <div>{children}</div>
      {action}
    </div>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
      {hint && <small>{hint}</small>}
    </label>
  );
}

export function PageHead({ title, intro, actions, crumbs }: {
  title: ReactNode; intro?: ReactNode; actions?: ReactNode; crumbs?: ReactNode;
}) {
  return (
    <>
      {crumbs && <div className="crumbs">{crumbs}</div>}
      <div className="page-head">
        <div>
          <h1>{title}</h1>
          {intro && <p>{intro}</p>}
        </div>
        {actions && <div className="row">{actions}</div>}
      </div>
    </>
  );
}

export function Pager({ page, total, size, onPage }: { page: number; total: number; size: number;
  onPage: (p: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / size));
  if (pages <= 1) return <div className="muted small" style={{ marginTop: 12 }}>{total} total</div>;
  return (
    <div className="row small" style={{ marginTop: 12 }}>
      <button className="btn small" disabled={page <= 1} onClick={() => onPage(page - 1)}>Previous</button>
      <span className="muted">Page {page} of {pages} - {total} total</span>
      <button className="btn small" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</button>
    </div>
  );
}

let pushToast: (msg: string, kind?: "ok" | "error") => void = () => {};
export const toast = (msg: string, kind: "ok" | "error" = "ok") => pushToast(msg, kind);

export function Toaster() {
  const [t, setT] = useState<{ msg: string; kind: string } | null>(null);
  useEffect(() => {
    pushToast = (msg, kind = "ok") => setT({ msg, kind });
  }, []);
  useEffect(() => {
    if (!t) return;
    const id = setTimeout(() => setT(null), 4500);
    return () => clearTimeout(id);
  }, [t]);
  return t ? <div className={`toast ${t.kind}`} role="status">{t.msg}</div> : null;
}

export function ConfirmButton({ children, confirm, onConfirm, className = "btn", disabled }: {
  children: ReactNode; confirm: string; onConfirm: () => void; className?: string; disabled?: boolean;
}) {
  const [asking, setAsking] = useState(false);
  if (asking)
    return (
      <span className="row small">
        <span>{confirm}</span>
        <button className={className} onClick={() => { setAsking(false); onConfirm(); }}>Yes, continue</button>
        <button className="btn" onClick={() => setAsking(false)}>Cancel</button>
      </span>
    );
  return <button className={className} disabled={disabled} onClick={() => setAsking(true)}>{children}</button>;
}

export function TagInput({ value, onChange, placeholder, disabled }: {
  value: string[]; onChange: (v: string[]) => void; placeholder?: string; disabled?: boolean;
}) {
  const [text, setText] = useState(value.join(", "));
  useEffect(() => setText(value.join(", ")), [value.join(",")]);
  return (
    <input type="text" value={text} placeholder={placeholder} disabled={disabled}
      onChange={(e) => setText(e.target.value)}
      onBlur={() => onChange(text.split(",").map((s) => s.trim()).filter(Boolean))} />
  );
}

/** Catches render errors in a page so one broken screen shows a message instead of a blank window. */
export class PageErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("page render failed", error, info.componentStack);
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="panel" role="alert">
        <h2>This page could not be displayed</h2>
        <p className="small">Something on this page failed to render. Your data was not changed. The error was:</p>
        <pre className="mono small" style={{ whiteSpace: "pre-wrap" }}>{this.state.error.message}</pre>
        <p className="small">
          <button className="btn" onClick={() => this.setState({ error: null })}>Try again</button>{" "}
          <a className="btn link" href="/">Go to the overview</a>
        </p>
      </div>
    );
  }
}
