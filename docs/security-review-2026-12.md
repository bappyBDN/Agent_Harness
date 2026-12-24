# Security review, December 2026

A self-review of the control plane (`src/uesh_api`, compose and nginx) and the local runtime (`src/uesh_cli`,
`src/uesh_core`). Each finding was either confirmed with a test or proof of concept, or follows from the code with
no doubt. **Fixed** means the code changed and a regression test covers it. **Deferred** means it is not fixed yet.

## Control plane

| # | Finding | Status |
|---|---|---|
| 1 | Anyone who edited or imported a draft could approve it alone (self-approval only compared the original author) | Fixed: everyone who edited or confirmed an import counts as a contributor and cannot review that version (`lifecycle._contributed`); imports are authored by the uploader. Tests: `test_audit_fixes.py` |
| 2 | Publishing an older approved candidate silently rolled back a newer release | Fixed: a candidate built on a release that is no longer the newest is refused (`RELEASE_STALE`), both at request time and in the worker. A deliberate rollback uses a rollback candidate |
| 3 | A waiver revoked after the candidate was built was still published | Fixed: refused at publish time |
| 4 | A failed push to the registry remote was never retried, but the release was marked published | Fixed: the crash-recovery path pushes again |
| 5 | YAML anchors and aliases in rule imports expanded exponentially ("billion laughs") | Fixed: refused before parsing |
| 6 | Restricted guides were compiled into signed releases | Fixed: a release that links a restricted guide is refused. Deferred: read access to restricted documents is not yet limited |
| 7 | The internet-facing API container could read the release signing private key | Fixed: the key lives on its own volume, mounted only into `setup` and `worker`; the API reads `release_signing.pub`. Existing installs move the key on the next start |
| 8 | Login throttling was per email and IP only, with no nginx rate limit | Deferred |
| 9 | Imports skipped the field limits the editor applies | Fixed: same limits; over-long audit entity ids and category keys are capped |
| 10 | git error output (which can contain a remote URL) was stored and shown to readers | Fixed: the remote and any `user:token@` are redacted |
| 11 | The audit hash chain does not cover `actor_email`, `ip` and `request_id`, and has no external anchor | Deferred: changing the hash input needs a chain version so existing chains still verify |
| 12 | `%` and `_` acted as wildcards in search filters | Fixed |
| 13 | Compose defaults to `UESH_ENVIRONMENT=dev` (API docs served, production checks skipped); no HSTS from nginx | Deferred: set `UESH_ENVIRONMENT=prod` and serve over TLS for any non-local deployment |
| 14 | Races in last-owner protection and exception numbering; build does not re-check approved hashes; archived rules still ship through packs | Deferred |

## Local runtime (`harness`)

| # | Finding | Status |
|---|---|---|
| 1 | A repository could plant `.harness/cache/registry.git` with git settings that run a command on `harness sync` | Fixed: any file git tracks in `.harness/` makes every command refuse to run. A mirror with any setting beyond what `git clone --bare` writes is deleted and cloned again. `core.fsmonitor` is forced off |
| 2 | In CI the trust root (`policy.trusted_keys`) and scan settings come from the pull request being checked | Deferred: pin the release key in a CI secret and compare. Until then, protect `harness.yaml` and `harness.lock` with CODEOWNERS / required review |
| 3 | A committed `.harness/session.db` faked human-review attestations | Fixed by (1). Note: `harness attest` is self-service by design; in CI, human review should come from the PR approval |
| 4 | A committed guide index served unsigned text as "approved guides" | Fixed by (1) |
| 5 | Files larger than `scan.max_file_bytes` were left out and the gate could still PASS | Fixed: any skipped file makes the gate at least INCOMPLETE |
| 6 | On Windows a scanner or git could be picked up from the project folder | Fixed: `NoDefaultCurrentDirectoryInExePath` is set, and a tool found by a relative path is ignored |
| 7 | `--latest` could move to an older signed release if a tag was re-dated | Fixed: refused when the signed date is older than the release in use. An explicit `--release` still works for deliberate rollbacks |
| 8 | A cloned project's `harness.yaml` overwrote the remembered connection | Fixed: only values typed on the command line are remembered |
| 9 | gitleaks read `.gitleaks.toml`, `.gitleaksignore` and `gitleaks:allow` from the scanned project | Fixed: scanner control files are not staged; `--ignore-gitleaks-allow` and an empty ignore path are passed |
| 10 | semgrep's built-in ignore list skipped `tests/` and similar folders; 1 MB default size cap; per-file timeouts ignored | Fixed |
| 11 | On Linux/macOS, agent files could be written through symlinks to outside the project | Partly fixed: a symlinked `.harness` is refused. Deferred: symlink checks for `AGENTS.md`, `CLAUDE.md`, `.claude/` |
| 12 | The semgrep rule-id filter broke when the install path contained a `uesh` folder | Fixed |
| 13 | Diff text could close the review-packet code fence; file names with line breaks | Fixed |
| 14 | Exponential glob matching in `scan.exclude` | Fixed: wildcard limits, validated on load |
| 15 | pytest evidence: project `addopts` applied; a run with every test skipped passed | Fixed: `-o addopts=`; at least one passed test is required |
| 16 | The cached release's signing key was not compared with `harness.lock` | Fixed |

## Detection benchmark

A FastAPI app with 36 planted flaws covering 33 rules, and a second app written the safe way. Both were run through
`harness check --all` against release `r2026.12.24-4`.

- Planted app: gate BLOCKED. All 33 planted rules were reported. One extra rule (ENG-API-007) was reported for a
  commit inside a loop, which is a real problem.
- Safe app: 0 findings. The gate is INCOMPLETE only because SEC-AUTHZ-001 requires an authorization test suite that
  the project has not declared. That is the intended, honest result.

Limits: 29 of the 65 applicable rules are guidance only, with no deterministic check, and are reported as not
verified. Authorization and tenant isolation (IDOR) need tests, not static checks. Static coverage is mainly Python;
JavaScript and TypeScript have 4 rules.
