# finding-schema

Canonical shape for a single security finding, shared across every tool in
the [security-engineering portfolio ecosystem](../portfolio-ecosystem/ARCHITECTURE.md).
This is the piece of infrastructure that turns 14 separate repos into one
pipeline: every scanner writes findings in this shape, and one Loki/Grafana
stack (see [`observability-stack`](../observability-stack)) can read all of
them without a bespoke parser per tool.

## What's here

- `schema/finding.schema.json` — the language-agnostic JSON Schema (draft
  2020-12). Read this if you're wiring up a non-Python tool or just want the
  spec.
- `src/finding_schema/` — a pip-installable Python package: a Pydantic
  `Finding` model that mirrors the JSON Schema exactly, plus
  `append_jsonl()` / `write_jsonl()` helpers for writing the `.jsonl` files
  Promtail tails.
- `tests/test_schema_sync.py` — guards against the JSON Schema and the
  Pydantic model drifting apart (checked on every test run, not just at
  release time).

## Install

```bash
pip install -e .          # runtime: just pydantic
pip install -e ".[dev]"   # + pytest, jsonschema for the test suite
pytest
```

## Usage

```python
from finding_schema import Finding, append_jsonl

finding = Finding(
    source="dlp-secret-pii-scanner",
    severity="critical",
    category="secret",
    title="AWS Secret Access Key",
    description="Detected a likely AWS secret access key in source.",
    resource="src/app.py:10",
    mitre_attack=["T1552.001"],
    remediation="Rotate the key and remove it from git history.",
    raw={"rule_id": "aws_secret_key", "redacted": "wJal****EKEY"},
)

append_jsonl(finding, "findings.jsonl")
```

`id` and `timestamp` are filled in automatically if you don't pass them.
`raw` is where source-specific detail lives (a tool's own finer-grained
category, rule_id, enabling_permissions, etc.) — it's never parsed
generically by dashboards, so put whatever's useful there.

## Design choices worth knowing

- **No hard dependency required in every producer repo.** Tools with a
  "zero runtime dependencies" ethos (like `dlp-secret-pii-scanner`) don't
  need to import this package at all — they can hand-construct a dict that
  matches the schema. This package exists for convenience and for anything
  that already uses Pydantic, not as a mandatory coupling point.
- **`category` is deliberately broad**, one per tool/domain (`secret`,
  `pii`, `privesc`, `cloud-misconfig`, ...), not per-technique. Finer detail
  (e.g. iam-privesc-mapper's `self_grant` / `wildcard` / `pass_role`
  sub-categories) belongs in `raw`, not in the shared `category` enum —
  otherwise every tool's internal taxonomy would leak into the shared
  contract and it would grow without bound.
- **Two copies of the JSON Schema on purpose**: one at the repo root for
  non-Python consumers, one bundled inside the package for `pip install`.
  `test_schema_sync.py` keeps them byte-identical.

## Consumers

| Repo | Status |
|---|---|
| `dlp-secret-pii-scanner` | ✅ Emits via `--emit-findings` (dict-based, no new dependency). Verified against real fixture output. |
| `iam-privesc-mapper` | ✅ Emits via `--emit-findings` (dict-based, no new dependency). Verified against all 16 findings from the bundled sample fixture. |
| `aws-auto-remediation` | Planned, concrete design in `portfolio-ecosystem/ARCHITECTURE.md` §6 — runs as a Lambda, so it needs `_log()` nesting a finding dict for CloudWatch, plus a local demo-harness script, not the CLI `--emit-findings` pattern. |
| `detection-as-code` | Re-scoped, not forced — it has no runtime findings today, only rule/coverage metadata. See `portfolio-ecosystem/ARCHITECTURE.md` §6 for the honest now-vs-later plan. |
| `observability-stack` | Promtail tails every producer's `findings.jsonl` and ships it to Loki. Config is syntax-validated but not yet run end-to-end (Docker wasn't available in the build session). |
