# 3. Blueprint v1.0 weaknesses and how v2.0 resolves them

The v1.0 vision holds: a central control plane, signed and pinned releases, a local harness, deterministic gates,
and a Security Agent that advises but cannot certify. The problems were gaps where two careful engineers would build
different, incompatible things, or where the obvious implementation would quietly break a stated principle.

| # | v1.0 gap | Risk if built as written | v2.0 decision |
|---|---|---|---|
| W1 | "Sign/attest the release" without a scheme, key distribution or verification point | Releases verified by hash only; anyone who can write the registry can change policy | Ed25519 detached signature over `manifest.json`; projects pin public keys in `harness.yaml`; verification on every sync **and every use of the cache** |
| W2 | Publishing relies on a GitHub App, review PRs and branch protection | Phase 1 blocked on hosting choices; protection varies by plan, so "cannot bypass" is not true everywhere | The publisher commits and tags a local registry repository; the optional remote push is configuration. Authenticity comes from the signature, not from branch protection. PR-based publishing is deferred |
| W3 | Gate table has no state for "check ran but nothing was in scope" | Either false PASS (counting it as verified) or false INCOMPLETE (blocking every JS-only rule on a Python repo) | New check status `NO_TARGETS`: does not block, never counts as verification |
| W4 | Rules with no deterministic check have no reported state | Guidance-only rules shown as PASS, which breaks "never report unexecuted checks as passed" | Rule outcome `UNVERIFIED` in reports and CLI; the gate explanation lists them |
| W5 | Exceptions are approved in PostgreSQL, but how they reach a project is undefined | Either exceptions never apply locally or the CLI calls the API (violating "local by default") | Approved, unexpired exceptions are part of the signed release snapshot; the local resolver applies them by project key, path and expiry |
| W6 | Pack layering is "additive" but override semantics are unspecified | A domain pack can downgrade `block` to `warn` | Pack overrides can only make enforcement stricter (`warn < review < block`); the API and the release validator both enforce it |
| W7 | Validator registry lets admins bind tests, but test commands must not come from the panel | Either arbitrary commands in the UI, or tests impossible to configure | Admins bind a `pytest.suite` **suite ID** only. The project's own `harness.yaml` maps the ID to repository-relative paths. A missing suite gives NOT_RUN, so the gate is INCOMPLETE |
| W8 | "Low-trust inferred metadata cannot override mandatory rules" without a mechanism | Auto-detection silently decides applicability | `harness detect` only *suggests* facts and lists what must be confirmed. Missing facts are UNKNOWN; mandatory rules apply conservatively, optional ones are reported as `UNKNOWN_NOT_APPLIED` |
| W9 | Rollback "based on an earlier snapshot" with no way to prove equality | Rollbacks drift from what was approved | `snapshot_hash` covers content only (not key, parent or time), so a rollback candidate carries the same hash as the release it restores and needs fresh approval |
| W10 | Separation of duties is listed as roles but not as rules | A release manager approves their own candidate | Code-enforced: no self-approval of content, releases or exceptions; release creator cannot approve; `allow_self_approval` is refused in prod |
| W11 | Licence obligations of imported knowledge are not modelled | CC BY-SA text redistributed without attribution inside agent files | Every document version stores licence, attribution and source; CC-BY without attribution is rejected at save time and at release validation |
| W12 | Token/cost measurement assumes provider usage data | Native agents (the Phase 1 default) expose none, inviting invented numbers | Phase 1 records only `estimate_chars_div_4`, labelled as an estimate, compared with a full-policy baseline; provider tokens stay "unavailable" |
| W13 | The registry layout ships adapter templates and skills | Template code becomes another trusted input to review | Releases ship only data (rules, packs, agents, guides, exceptions). The CLI renders adapter files locally from that data with managed markers and drift hashes |
| W14 | "Run Semgrep" without saying which rules | Pulling registry rules at gate time adds network access, metrics and an unverified licence | UESH-authored rulesets ship inside the harness package; `--metrics off`; the rule set is bound by name and rule IDs |
| W15 | The LLM review is a step in the Phase 1 agent flow | Tempting to let a model opinion affect the gate | AI review is `NOT_RUN` unless the developer's native agent reviews a local packet; its opinion is advisory and cannot change the deterministic gate |
| W16 | Session/CSRF design left to the implementer | Token-in-localStorage SPA designs are XSS-exfiltratable | Opaque server sessions in an HttpOnly SameSite=Strict cookie scoped to `/api`, a double-submit CSRF token checked against a stored hash, idle and absolute expiry, DB-backed login rate limit |
| W17 | Import "quarantine" is described but not defined | Prompt-injection text silently reaches agents | Import is preview → confirm, creates drafts only, and flags hidden Unicode, HTML comments, active HTML, dangerous URLs, injection phrases and pipe-to-shell for the reviewer |
| W18 | Idempotency of publish is required but not specified | Double-click publishes twice or leaves DB and Git disagreeing | `Idempotency-Key` header scoped to the release; durable job with lease and bounded retries; Git reconciliation (an existing tag is verified, then the job completes) |

## Not changed

The scope table, the Phase 1 exclusions (no offensive testing, no Anti-Agentic Cyber Defense), the stack, the
ownership model (PostgreSQL authors, Git distributes, projects pin) and the acceptance criteria stand as written.
