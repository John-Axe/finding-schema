"""Write Finding objects as JSON-lines, the shape Promtail tails into Loki."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from .model import Finding


def append_jsonl(finding: Finding, path: str | Path) -> None:
    """Append a single finding to a .jsonl file, creating parent dirs if needed."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as f:
        f.write(finding.model_dump_json())
        f.write("\n")


def write_jsonl(findings: Iterable[Finding], path: str | Path) -> None:
    """Overwrite a .jsonl file with the given findings, one per line."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding="utf-8") as f:
        for finding in findings:
            f.write(finding.model_dump_json())
            f.write("\n")
