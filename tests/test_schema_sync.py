"""Guards against the JSON Schema and the Pydantic model drifting apart.

There are two copies of finding.schema.json on purpose (repo-root, for
non-Python consumers like Promtail docs, and bundled inside the package for
pip installs) -- this file asserts they stay byte-identical, and that the
schema's required/enum values match the Pydantic model's.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import get_args

import jsonschema
import pytest

from finding_schema.model import Finding

REPO_ROOT = Path(__file__).resolve().parent.parent
ROOT_SCHEMA_PATH = REPO_ROOT / "schema" / "finding.schema.json"
PACKAGE_SCHEMA_PATH = REPO_ROOT / "src" / "finding_schema" / "schema" / "finding.schema.json"
FIXTURES = REPO_ROOT / "tests" / "fixtures"


def _load_schema() -> dict:
    return json.loads(ROOT_SCHEMA_PATH.read_text(encoding="utf-8"))


def test_package_schema_copy_matches_repo_root():
    assert ROOT_SCHEMA_PATH.read_text(encoding="utf-8") == PACKAGE_SCHEMA_PATH.read_text(encoding="utf-8")


def test_schema_required_fields_all_exist_on_model():
    schema = _load_schema()
    assert set(schema["required"]) <= set(Finding.model_fields.keys())


def test_construction_required_fields_match_schema_minus_autofilled():
    # id and timestamp are required in the wire format (a stored finding must have
    # them) but auto-filled by the model via default_factory, so they aren't required
    # to *construct* one. Everything else the schema requires must also be required
    # to construct -- that's the real drift check.
    schema = _load_schema()
    autofilled = {"id", "timestamp"}
    expected = set(schema["required"]) - autofilled
    actual = {name for name, field in Finding.model_fields.items() if field.is_required()}
    assert actual == expected
    for name in autofilled:
        assert not Finding.model_fields[name].is_required(), f"{name} should be auto-filled, not required"


def test_schema_severity_enum_matches_model():
    schema = _load_schema()
    assert set(schema["properties"]["severity"]["enum"]) == set(
        get_args(Finding.model_fields["severity"].annotation)
    )


def test_schema_category_enum_matches_model():
    schema = _load_schema()
    assert set(schema["properties"]["category"]["enum"]) == set(
        get_args(Finding.model_fields["category"].annotation)
    )


def test_valid_fixture_passes_jsonschema_validation():
    schema = _load_schema()
    fixture = json.loads((FIXTURES / "valid_dlp_finding.json").read_text(encoding="utf-8"))
    jsonschema.validate(instance=fixture, schema=schema)


def test_valid_fixture_also_parses_as_pydantic_model():
    fixture = json.loads((FIXTURES / "valid_dlp_finding.json").read_text(encoding="utf-8"))
    finding = Finding(**fixture)
    assert finding.title == "AWS Secret Access Key"


def test_invalid_fixture_fails_jsonschema_validation():
    schema = _load_schema()
    fixture = json.loads((FIXTURES / "invalid_finding.json").read_text(encoding="utf-8"))
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(instance=fixture, schema=schema)
