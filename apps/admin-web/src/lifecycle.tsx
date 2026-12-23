import { useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { errorText, post } from "./api";
import { useAuth } from "./auth";
import { Hash, Stamp, toast } from "./ui";

/** Wraps a mutation with toast feedback and cache invalidation. */
export function useAction<V = void>(fn: (v: V) => Promise<any>, opts: { done?: string; invalidate?: unknown[][];
  onSuccess?: (data: any) => void } = {}) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSuccess: (data) => {
      if (opts.done) toast(opts.done);
      for (const key of opts.invalidate ?? []) qc.invalidateQueries({ queryKey: key });
      opts.onSuccess?.(data);
    },
    onError: (e) => toast(errorText(e), "error"),
  });
}

type Version = { version: number; state: string; revision: number; content_hash: string | null;
  current_hash?: string | null; review_note?: string | null };

/**
 * Submit / approve / reject for any versioned entity. Approval sends the hash the reviewer saw;
 * the server recomputes it and refuses if the content changed.
 */
export function ReviewBar({ v, base, invalidate, author, editPerm = "rules.write" }: {
  v: Version; base: string; invalidate: unknown[][]; author?: string | null; editPerm?: string;
}) {
  const { can, me } = useAuth();
  const [note, setNote] = useState("");
  const submit = useAction(() => post(`${base}/versions/${v.version}/submit`, { revision: v.revision }),
    { done: `Version ${v.version} submitted for review`, invalidate });
  const review = useAction((decision: "approved" | "rejected") =>
    post(`${base}/versions/${v.version}/review`, { decision, content_hash: v.content_hash, note }),
    { done: "Review recorded", invalidate });
  const ownWork = !!author && !!me && author.includes(me.user.email);
  return (
    <div className="panel">
      <div className="panel-head">
        <h2>Review</h2>
        <Stamp state={v.state} />
      </div>
      <div className="small stack">
        <div>Content hash <Hash value={v.content_hash ?? v.current_hash} n={16} /></div>
        {v.state === "in_review" && v.current_hash && v.content_hash && v.current_hash !== v.content_hash && (
          <div className="notice error">The content changed after submission. Approval will be refused.</div>
        )}
        {v.review_note && <div>Reviewer note: {v.review_note}</div>}
      </div>
      {v.state === "draft" && can(editPerm) && (
        <div style={{ marginTop: 12 }}>
          <p className="small muted">Submitting locks this version. Edits after that need a new version.</p>
          <button className="btn primary" disabled={submit.isPending} onClick={() => submit.mutate()}>Submit for review</button>
        </div>
      )}
      {v.state === "in_review" && can("content.review") && (
        <div style={{ marginTop: 12 }}>
          {ownWork && <div className="notice warn">You authored this version. Another reviewer must approve it.</div>}
          <label className="field">
            <span>Review note</span>
            <textarea className="prose" rows={3} value={note} onChange={(e) => setNote(e.target.value)}
              placeholder="Required when rejecting" />
          </label>
          <div className="row">
            <button className="btn approve" disabled={review.isPending} onClick={() => review.mutate("approved")}>Approve this hash</button>
            <button className="btn danger" disabled={review.isPending || note.trim().length < 3}
              onClick={() => review.mutate("rejected")}>Reject</button>
          </div>
        </div>
      )}
      {v.state === "in_review" && !can("content.review") && (
        <p className="small muted" style={{ marginTop: 12 }}>Waiting for a security reviewer.</p>
      )}
    </div>
  );
}

export function VersionTimeline({ versions, current, hrefFor }: {
  versions: { version: number; state: string; updated_at?: string }[]; current: number; hrefFor: (n: number) => string;
}) {
  return (
    <ul className="timeline">
      {[...versions].reverse().map((v) => (
        <li key={v.version} className={`${v.state} ${v.version === current ? "current" : ""}`}>
          <Link to={hrefFor(v.version)}>Version {v.version}</Link> <Stamp state={v.state} />
        </li>
      ))}
    </ul>
  );
}
