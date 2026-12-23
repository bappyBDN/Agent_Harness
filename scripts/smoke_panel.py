"""Smoke-test a running instance the way the admin panel uses it (cookies + CSRF header, same endpoints).

    python scripts/smoke_panel.py [base_url]

Reads the dev credentials written by scripts/dev_bootstrap.py. Approves the seeded drafts with the reviewer
account, builds a release with the release manager, approves it, publishes it and waits for the worker.
"""

from __future__ import annotations

import sys
import time
import uuid
from pathlib import Path

import httpx

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"
CREDS = {line.split("\t")[0].split("@")[0]: line.split("\t")[1]
         for line in Path("var/dev-credentials.txt").read_text().splitlines() if line and not line.startswith("#")}


class Panel:
    def __init__(self, who: str):
        self.c = httpx.Client(base_url=BASE + "/api/v1", timeout=30)
        r = self.c.post("/auth/login", json={"email": f"{who}@uesh.local", "password": CREDS[who]})
        assert r.status_code == 200, r.text
        assert "httponly" in r.headers.get("set-cookie", "").lower()

    def _h(self, extra=None):
        return {"X-CSRF-Token": self.c.cookies.get("uesh_csrf") or "", **(extra or {})}

    def get(self, p):
        r = self.c.get(p)
        assert r.status_code == 200, (p, r.status_code, r.text[:300])
        return r.json()

    def post(self, p, body=None, ok=(200, 201, 202), headers=None):
        r = self.c.post(p, json=body or {}, headers=self._h(headers))
        assert r.status_code in ok, (p, r.status_code, r.text[:500])
        return r.json() if r.content else None


def main() -> None:
    raw = httpx.Client(base_url=BASE)
    for path in ("/", "/rules", "/releases/abc", "/knowledge/KB-SECRETS"):
        r = raw.get(path)
        assert r.status_code == 200 and '<div id="root">' in r.text, path
        assert "content-security-policy" in r.headers, "CSP missing on SPA"
    asset = next(part.split('"')[0] for part in r.text.split('src="')[1:] if part.startswith("/assets/"))
    assert raw.get(asset).status_code == 200
    print("spa routes, assets and CSP: ok")

    assert raw.post("/api/v1/releases", json={}).status_code == 401
    author, reviewer, releaser = Panel("author"), Panel("reviewer"), Panel("releaser")
    no_csrf = author.c.post("/rules/SEC-SECRET-001/versions/1/submit", json={"revision": 1})
    assert no_csrf.status_code == 403, no_csrf.text
    print("auth, cookie and CSRF enforcement: ok")

    def approve_all(kind: str, items: list, base: str, key: str):
        for it in items:
            v = it["latest"] if "latest" in it else it["versions"][-1]
            if v["state"] == "draft":
                author.post(f"{base}/{it[key]}/versions/{v['version']}/submit", {"revision": v["revision"]})
                v = reviewer.get(f"{base}/{it[key]}")
                v = v["latest"] if "latest" in v else v["versions"][-1]
            if v["state"] == "in_review":
                reviewer.post(f"{base}/{it[key]}/versions/{v['version']}/review",
                              {"decision": "approved", "content_hash": v["content_hash"], "note": "smoke review"})
        print(f"approved {kind}: {len(items)}")

    approve_all("documents", author.get("/knowledge/documents?page_size=100")["items"], "/knowledge/documents", "public_id")
    approve_all("rules", author.get("/rules?page_size=100")["items"], "/rules", "public_id")
    approve_all("packs", author.get("/packs"), "/packs", "key")
    approve_all("agents", author.get("/agents"), "/agents", "key")

    cand = releaser.post("/releases", {"notes": "smoke"})
    own = releaser.c.post(f"/releases/{cand['id']}/review", json={"decision": "approved", "snapshot_hash": cand["snapshot_hash"]},
                          headers=releaser._h())
    assert own.status_code == 403, "release manager must not be able to approve"
    reviewer.post(f"/releases/{cand['id']}/review", {"decision": "approved", "snapshot_hash": cand["snapshot_hash"]})
    job = releaser.post(f"/releases/{cand['id']}/publish", headers={"Idempotency-Key": str(uuid.uuid4())})
    for _ in range(60):
        rel = releaser.get(f"/releases/{cand['id']}")
        if rel["state"] in ("published", "failed"):
            break
        time.sleep(1)
    assert rel["state"] == "published", rel
    print(f"published {rel['release_key']} counts={rel['counts']} tag={rel['git_tag']} job={job['id'][:8]}")
    dash = reviewer.get("/dashboard")
    assert dash["releases"]["latest_published"] == rel["release_key"]
    assert reviewer.get("/audit-logs/verify")["ok"]
    print("dashboard and audit chain: ok")


if __name__ == "__main__":
    main()
