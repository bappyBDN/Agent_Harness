from datetime import datetime, timezone

import pytest

from uesh_core.canonical import content_hash, sha256_text
from uesh_core.release import Snapshot
from uesh_core.schema import GuideArtifact, PackArtifact, RuleArtifact
from uesh_core.signing import generate_keypair


def make_rule(**over) -> RuleArtifact:
    data = {
        "id": "SEC-SECRET-001", "version": 1, "name": "No hardcoded secrets", "category": "security.secrets",
        "severity": "critical", "short_directive": "Never commit live credentials to source control.",
        "enforcement": {"mode": "block", "mandatory": True, "waivable": False},
        "checks": [{"validator": "gitleaks.secrets", "config": {}, "required": True}],
        "guides": [{"document_id": "KB-SECRETS", "version": 1}],
    }
    data.update(over)
    r = RuleArtifact.model_validate(data)
    r.content_hash = content_hash(r.hashable())
    return r


def make_guide() -> GuideArtifact:
    content = "# Secrets\n\nUse a secret manager.\n"
    return GuideArtifact(document_id="KB-SECRETS", version=1, title="Secrets", collection="security",
                         content=content, license="LicenseRef-Internal", content_hash=sha256_text(content))


@pytest.fixture
def keypair():
    from cryptography.hazmat.primitives import serialization

    pem, pub = generate_keypair()
    return serialization.load_pem_private_key(pem, password=None), pub


@pytest.fixture
def snapshot() -> Snapshot:
    rule = make_rule()
    tenant = make_rule(
        id="SEC-TENANT-001", name="Tenant isolation", category="security.authorization", severity="high",
        short_directive="Enforce tenant-scoped authorization on every tenant-owned resource.",
        applies_when={"field": "project.multi_tenant", "operator": "eq", "value": True},
        enforcement={"mode": "warn", "mandatory": False, "waivable": True}, checks=[], guides=[],
    )
    return Snapshot(
        release_key="r-2026.12.23-1", created_at=datetime(2026, 12, 23, tzinfo=timezone.utc),
        rules=[rule, tenant],
        packs=[
            PackArtifact(key="security-baseline", version=1, name="Baseline", layer="baseline",
                         rules=[{"id": "SEC-SECRET-001", "version": 1}]),
            PackArtifact(key="security-saas", version=1, name="SaaS", layer="domain",
                         rules=[{"id": "SEC-TENANT-001", "version": 1}]),
        ],
        guides=[make_guide()],
    )
