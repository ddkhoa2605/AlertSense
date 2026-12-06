"""2b.2: policy nháp (LLM soạn) không bao giờ được nạp; policy đang chạy phải có approved_by ở mọi câu hỏi."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from src.agents.triage.policy import POLICIES_DIR, PolicyError, load_policies, load_policy


def _policy_text() -> str:
    return (POLICIES_DIR / "web_scan.yaml").read_text(encoding="utf-8")


def _write(path: Path, policy: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(policy, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return path


def test_draft_policy_not_loaded_until_approved(tmp_path: Path) -> None:
    """File trong policies/drafts/ bị bỏ qua dù hợp lệ và đã có approved_by: chỉ file ở gốc thư mục mới chạy."""
    policy = yaml.safe_load(_policy_text())
    _write(tmp_path / "web_scan.yaml", policy)
    draft = dict(policy, family="draft_family", selectors={"rule_ids": ["99999"]})
    _write(tmp_path / "drafts" / "draft_family.yaml", draft)
    assert set(load_policies(tmp_path)) == {"web_scan"}


def test_draft_provenance_without_approval_rejected(tmp_path: Path) -> None:
    policy = yaml.safe_load(_policy_text())
    for q in policy["questions"]:
        q["provenance"] = "llm_draft"
        q["approved_by"] = None
    with pytest.raises(PolicyError, match="approved_by"):
        load_policy(_write(tmp_path / "web_scan.yaml", policy))


def test_active_policy_without_approval_rejected(tmp_path: Path) -> None:
    policy = yaml.safe_load(_policy_text())
    del policy["questions"][1]["approved_by"]
    with pytest.raises(PolicyError, match=r"q2.*approved_by"):
        load_policy(_write(tmp_path / "web_scan.yaml", policy))
    with pytest.raises(PolicyError, match="approved_by"):
        load_policies(tmp_path)


def test_blank_approval_rejected(tmp_path: Path) -> None:
    policy = yaml.safe_load(_policy_text())
    policy["questions"][0]["approved_by"] = "  "
    with pytest.raises(PolicyError, match="approved_by"):
        load_policy(_write(tmp_path / "web_scan.yaml", policy))


def test_shipped_policies_still_load() -> None:
    assert set(load_policies()) == {"web_scan", "privilege_escalation", "tls_noise", "infra_noise", "recon_scan", "suricata_mixed"}


def test_require_approval_false_loads_a_draft_but_still_validates(tmp_path: Path) -> None:
    """Chỉ để kiểm bản nháp: bỏ kiểm approved_by, giữ nguyên schema và check_policy."""
    policy = yaml.safe_load(_policy_text())
    for q in policy["questions"]:
        q["provenance"], q["approved_by"] = "llm_draft", None
    path = _write(tmp_path / "web_scan.yaml", policy)
    with pytest.raises(PolicyError, match="approved_by"):
        load_policy(path)
    assert load_policy(path, require_approval=False)["family"] == "web_scan"
    bad = yaml.safe_load(_policy_text())
    bad["entailment"].pop()
    with pytest.raises(PolicyError):
        load_policy(_write(tmp_path / "bad.yaml", bad), require_approval=False)


def test_question_extended_to_a_new_rule_is_not_runnable_until_that_rule_is_approved(tmp_path: Path) -> None:
    """R25: câu đã duyệt cho 31101 mà phạm vi hỏi mở rộng ra rule khác thì loader từ chối, nêu rõ rule nào chưa duyệt.
    Dựng từ policy mẫu của hợp đồng (ổn định) chứ không từ policies/web_scan.yaml, để test không đổi theo phiên bản policy đang chạy."""
    example = Path(__file__).resolve().parents[2] / "contracts" / "examples" / "family_policy.valid.yaml"
    policy = yaml.safe_load(example.read_text(encoding="utf-8"))
    assert policy["selectors"]["rule_ids"] == ["31101", "31151"]  # family có 31151 nhưng câu chỉ được duyệt cho 31101
    for q in policy["questions"]:
        assert q["approved_by"] == "khoa"
        q["approved_for_rules"] = ["31101"]
    path = _write(tmp_path / "web_scan.yaml", policy)
    assert load_policy(path, require_approval=False)["family"] == "web_scan"
    with pytest.raises(PolicyError, match=r"31151.*approved_for_rules"):
        load_policy(path)
    for q in policy["questions"]:  # duyệt đủ phạm vi hỏi (rule_ids + 86601 do chữ ký Suricata chọn cụm)
        q["approved_for_rules"] = ["31101", "31151", "86601"]
    assert load_policy(_write(tmp_path / "ok.yaml", policy))["family"] == "web_scan"
