# Managing secrets and dependencies

## Rules this guide supports
SEC-SECRET-001 (no hardcoded credentials) and SEC-DEP-001 (locked, reviewed dependencies).

## Keep secrets out of the repository
- Read credentials at runtime from a secret manager or the process environment.
- Commit a `.env.example` with placeholder values only; add `.env` to `.gitignore`.
- Test fixtures use obviously fake values (for example `test-not-a-real-key`).

## If a secret was committed
Deleting the line is not enough: the value stays in history, forks and CI logs.
1. Revoke or rotate the credential at the provider first.
2. Remove it from the code and load it from the environment.
3. Decide with the security owner whether history rewriting is needed.

## Evidence
The `gitleaks.secrets` validator scans files with Gitleaks' default rules and redacts matches in the report.
Pattern scanning has false positives and false negatives; a clean scan is not proof that no secret exists.

## Dependencies
- Commit lockfiles (`requirements.lock`, `package-lock.json`, `poetry.lock`).
- Install from the expected registry only; pin versions for tools used in CI.
- Before adding a dependency, check maintenance activity, licence compatibility and provenance.

## Keep sensitive files out of the repository (SEC-REPO-001, SEC-REPO-002)
Environment files, private keys, SQLite files, dumps and spreadsheet exports do not belong in git. The harness
flags them by name and file signature (`.env.example` and other templates are fine) and checks that
`.gitignore` covers `.env`, `*.sql`, `*.dump`, `*.db` and `*.xlsx`. If one is committed: `git rm --cached`,
add the pattern to `.gitignore`, and rotate whatever it contained.

## History counts (SEC-SECRET-002)
Deleting a secret in a new commit leaves it in every clone. `harness check --all` scans the whole history.
Rotate each secret it finds first; rewriting history afterwards is optional clean-up, not the fix.
