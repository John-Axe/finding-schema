from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from finding_schema import Finding, append_jsonl, write_jsonl


def _minimal_kwargs(**overrides):
    kwargs = dict(
        source="dlp-secret-pii-scanner",
        severity="high",
        category="secret",
        title="AWS Secret Access Key",
        description="Detected a likely AWS secret access key.",
    )
    kwargs.update(overrides)
    return kwargs


def test_minimal_finding_fills_defaults():
    finding = Finding(**_minimal_kwargs())
    assert finding.id
    assert finding.timestamp
    assert finding.resource is None
    assert finding.mitre_attack == []
    assert finding.owasp == []
    assert finding.remediation is None
    assert finding.raw == {}


def test_rejects_unknown_severity():
    with pytest.raises(ValidationError):
        Finding(**_minimal_kwargs(severity="catastrophic"))


def test_rejects_unknown_category():
    with pytest.raises(ValidationError):
        Finding(**_minimal_kwargs(category="not-a-real-category"))


def test_rejects_extra_fields():
    with pytest.raises(ValidationError):
        Finding(**_minimal_kwargs(unexpected_field="nope"))


@pytest.mark.parametrize("technique_id", ["T1552.001", "T1078", "T1595.002"])
def test_accepts_valid_mitre_ids(technique_id):
    finding = Finding(**_minimal_kwargs(mitre_attack=[technique_id]))
    assert finding.mitre_attack == [technique_id]


@pytest.mark.parametrize("technique_id", ["1552.001", "T15", "Txxxx", "T1552.abc"])
def test_rejects_invalid_mitre_ids(technique_id):
    with pytest.raises(ValidationError):
        Finding(**_minimal_kwargs(mitre_attack=[technique_id]))


def test_append_and_write_jsonl(tmp_path):
    findings = [
        Finding(**_minimal_kwargs(title="First")),
        Finding(**_minimal_kwargs(title="Second", severity="low", category="pii")),
    ]
    out = tmp_path / "nested" / "findings.jsonl"

    write_jsonl(findings, out)
    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["title"] == "First"
    assert json.loads(lines[1])["category"] == "pii"

    append_jsonl(Finding(**_minimal_kwargs(title="Third")), out)
    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    assert json.loads(lines[2])["title"] == "Third"
