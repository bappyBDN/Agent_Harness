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
