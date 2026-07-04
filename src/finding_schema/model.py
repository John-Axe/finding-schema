"""Canonical Finding model shared across the security-engineering portfolio.

Mirrors schema/finding.schema.json exactly. tests/test_schema_sync.py checks
the two representations don't drift from each other.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

Severity = Literal["critical", "high", "medium", "low", "info"]

Category = Literal[
    "secret",
    "pii",
    "privesc",
    "network-recon",
    "intrusion",
    "firewall",
    "integrity",
    "phishing",
    "vuln",
    "cloud-misconfig",
]

_MITRE_PATTERN = re.compile(r"^T\d{4}(\.\d{3})?$")


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    source: str = Field(min_length=1)
    timestamp: str = Field(default_factory=_utcnow_iso)
    severity: Severity
    category: Category
    title: str = Field(min_length=1)
    description: str
    resource: str | None = None
    mitre_attack: list[str] = Field(default_factory=list)
    owasp: list[str] = Field(default_factory=list)
    remediation: str | None = None
    raw: dict = Field(default_factory=dict)

    @field_validator("mitre_attack")
    @classmethod
    def _validate_mitre(cls, value: list[str]) -> list[str]:
        for technique_id in value:
            if not _MITRE_PATTERN.match(technique_id):
                raise ValueError(f"invalid MITRE ATT&CK technique id: {technique_id!r}")
        return value
