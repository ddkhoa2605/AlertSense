"""Kiểm tra hợp đồng NormalizedAlert (contracts/normalized_alert.json) và ví dụ đi kèm.

Không cần thư viện jsonschema: test tự kiểm các điều kiện chính của hợp đồng.
"""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "contracts" / "normalized_alert.json").read_text(encoding="utf-8"))
EXAMPLE = json.loads(
    (ROOT / "contracts" / "examples" / "normalized_alert.valid.json").read_text(encoding="utf-8")
)

SPLIT_OF = {
    "russellmitchell": "dev",
    "shaw": "dev",
    "santos": "val",
    "fox": "test",
    "harrison": "test",
    "wardbeck": "test",
    "wheeler": "test",
    "wilson": "test",
}


def test_example_has_required_fields():
    for field in SCHEMA["required"]:
        assert field in EXAMPLE, f"thiếu trường bắt buộc: {field}"


def test_example_has_no_unknown_fields():
    assert set(EXAMPLE) <= set(SCHEMA["properties"])
    assert set(EXAMPLE["rule"]) <= set(SCHEMA["properties"]["rule"]["properties"])


def test_example_rule_fields():
    for field in SCHEMA["properties"]["rule"]["required"]:
        assert field in EXAMPLE["rule"]
    assert isinstance(EXAMPLE["rule"]["id"], str)
    assert isinstance(EXAMPLE["rule"]["level"], int)


def test_split_matches_scenario():
    assert SCHEMA["properties"]["scenario"]["enum"] == list(SPLIT_OF)
    assert EXAMPLE["split"] == SPLIT_OF[EXAMPLE["scenario"]]


def test_suricata_signature_only_for_86601():
    if EXAMPLE["rule"]["id"] != "86601":
        assert EXAMPLE["suricata_signature"] is None


def test_untrusted_fields_allowed():
    allowed = set(SCHEMA["properties"]["untrusted_fields"]["items"]["enum"])
    assert set(EXAMPLE["untrusted_fields"]) <= allowed


def test_schema_version_consistent():
    assert EXAMPLE["schema_version"] == SCHEMA["schema_version"]
    # Quy ước nhóm (16/11): schema_version chỉ là số major, ví dụ "1", không dùng "1.0.0"
    assert SCHEMA["schema_version"].isdigit()
    assert SCHEMA["properties"]["schema_version"]["const"] == SCHEMA["schema_version"]


def test_examples_pass_shared_validator():
    """Hợp đồng của B đăng ký trong src/agents/triage/contracts.py, dùng chung validate với hợp đồng A1.1."""
    from src.agents.triage.contracts import validate

    examples = ROOT / "contracts" / "examples"
    assert validate(EXAMPLE, "normalized_alert") == []
    cluster = json.loads((examples / "cluster.valid.json").read_text(encoding="utf-8"))
    assert validate(cluster, "cluster") == []
    assert validate({**cluster, "cluster_id": "cluster-1"}, "cluster") != []
