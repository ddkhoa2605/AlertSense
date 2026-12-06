"""B-Relation R1: audit CHỈ ĐỌC trên dev / val. Định nghĩa, waterfall và gate: docs/b_relation_definitions.md.

Đầu vào là `predictions.jsonl` của lượt R0 (chế độ mặc định AIT_ADS_ONLY) cùng đúng cụm và normalized đã sinh ra nó. Không đổi policy,
câu hỏi hay verdict. Nhãn chỉ dùng để đếm trong báo cáo, không vào luật. Dữ liệu lệch với R0 thì dừng, không đếm một phần.

Cột `T2_repo` (what-if, chỉ tls_noise) chỉ xét mirror, miền, resolver ĐÃ KHAI BÁO trong allowlist của baseline R0 mà chưa AUTHORIZED; không tạo
ứng viên từ alert và không cấp quyền gì. Danh sách ứng viên cùng sha256 của allowlist khoá ở `docs/b_relation_t2_lock.json` trước khi audit.
Chưa tính: ghi chú `shared_infra`, ánh xạ host <-> IP (cần nhánh A7).

Dùng:
    python -m src.analysis.relation_audit lock-t2 --out docs/b_relation_t2_lock.json
    python -m src.analysis.relation_audit --split dev --predictions <thư mục R0>/predictions.jsonl \\
        --manifest docs/manifest_ait.json --out result/relation_audit/dev
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
from collections import Counter, defaultdict
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import yaml

from src.agents.triage.entailment import UNRESOLVED, _matches, evaluate
from src.evaluation.harness import LABELS_PATH, check_clusters_file, load_truth
from src.evaluation.manifest import _sha256
from src.tools import allowlist, relation
from src.tools.base import ToolContext, parse_ts
from src.tools.blockers import DNS_TLD_SIGNATURES
from src.tools.related_alerts import _blockers_around_cluster, _resolver_check

FAMILIES = ("tls_noise", "infra_noise", "suricata_mixed")
GATE_FAMILY = "tls_noise"
NE = "NEEDS_EVIDENCE"
SLOT = "related_ip_activity"
BLOCKER_SLOTS = frozenset({SLOT, "blockers_summary"})
TIERS = {1: "T4", 2: "T4", 3: "T4", 4: "T4", 5: "T4", 6: "T4", 7: "T1", 8: "TR", 9: "T3"}
SAMPLE = 30
T2_LOCK = Path("docs/b_relation_t2_lock.json")
GAPS = ((600, "<=10m"), (3600, "<=1h"))


class AuditMismatch(SystemExit):
    """Dữ liệu hoặc bất biến không khớp R0 / định nghĩa: dừng cả lượt."""


def load_policies(directory: Path = Path("policies")) -> dict[str, dict[str, Any]]:
    return {f: yaml.safe_load((directory / f"{f}.yaml").read_text(encoding="utf-8")) for f in FAMILIES}


def cluster_conditions_met(policy: Mapping[str, Any], rule_id: str, slots: Mapping[str, str]) -> bool:
    """Có ít nhất một dòng đóng THẬT của family mà mọi điều kiện không nói về alert chặn đều đạt."""
    for row in policy["entailment"]:
        if row.get("close_suggestion") and all(
            _matches(key, cond, rule_id, slots) for key, cond in row["when"].items() if key not in BLOCKER_SLOTS
        ):
            return True
    return False


def _closes(policy: Mapping[str, Any], rule_id: str, slots: Mapping[str, str]) -> bool:
    return evaluate(policy, rule_id, {k: v for k, v in slots.items() if k in policy["fact_slots"]}).close_suggestion_allowed


def t2_candidates(doc: Mapping[str, Any]) -> dict[str, list[str]]:
    """Mục đã khai báo trong allowlist mà chưa AUTHORIZED. Allowlist chưa có khối khai báo resolver nên tập resolver luôn rỗng."""
    if "resolvers" in doc:
        raise AuditMismatch("allowlist có khối `resolvers` mà T2_repo chưa biết áp dụng: chốt định nghĩa trước khi audit")
    out = {
        section: sorted(str(e["id"]) for e in doc.get(section) or [] if e.get("assurance") != allowlist.AUTHORIZED)
        for section in ("mirrors", "dns_domains")
    }
    return {**out, "resolvers": []}


def t2_lock_document(text: str | None = None) -> dict[str, Any]:
    if text is None:
        text = allowlist.ALLOWLIST_PATH.read_text(encoding="utf-8")  # đọc dạng text: CRLF / LF cho cùng sha256
    return {
        "allowlist": "config/allowlist.yaml",
        "allowlist_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "candidates": t2_candidates(yaml.safe_load(text) or {}),
    }


@contextmanager
def _allowlist_copy(text: str) -> Iterator[None]:
    """Trong khối này mọi nơi đọc allowlist thấy đúng `text`, trên một file tạm; config không đổi."""
    original = allowlist.ALLOWLIST_PATH
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "allowlist.yaml"
        path.write_text(text, encoding="utf-8")
        allowlist.ALLOWLIST_PATH = path
        try:
            yield
        finally:
            allowlist.ALLOWLIST_PATH = original


@contextmanager
def locked_allowlist(lock: Path) -> Iterator[None]:
    """Kiểm allowlist với t2_lock rồi giữ NGUYÊN nội dung đã kiểm cho cả lượt: sửa config giữa chừng không đổi ứng viên."""
    try:
        locked = json.loads(lock.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AuditMismatch(f"không đọc được t2_lock {lock}: tạo và commit bằng lệnh lock-t2 trước khi audit ({exc})") from exc
    text = allowlist.ALLOWLIST_PATH.read_text(encoding="utf-8")
    now = t2_lock_document(text)
    differs = [key for key in ("allowlist_sha256", "candidates") if locked.get(key) != now[key]]
    if differs:
        raise AuditMismatch(f"allowlist hiện tại lệch t2_lock {lock}: {', '.join(differs)}")
    with _allowlist_copy(text):
        yield


def t2_repo_approvals(
    blockers: Sequence[Mapping[str, Any]], params: Mapping[str, str], ctx: ToolContext, policy: Mapping[str, Any],
    rule_id: str, slots: Mapping[str, str],
) -> list[str] | None:  # fmt: skip
    """Các ứng viên mà nếu được duyệt hết thì cụm đóng bằng một dòng đóng HIỆN CÓ; None nếu duyệt hết vẫn không đóng."""
    doc = yaml.safe_load(allowlist.ALLOWLIST_PATH.read_text(encoding="utf-8")) or {}
    candidates = t2_candidates(doc)
    pending = {f"{kind}:{i}" for kind, section in (("mirror", "mirrors"), ("domain", "dns_domains")) for i in candidates[section]}
    for section in ("mirrors", "dns_domains"):
        for entry in doc.get(section) or []:
            entry.update(assurance=allowlist.AUTHORIZED, provenance="WHAT-IF T2_repo, không phải phê duyệt")
    with _allowlist_copy(yaml.safe_dump(doc, allow_unicode=True, sort_keys=False)):
        _, remaining = _blockers_around_cluster(dict(params), ctx)
        kept = {a["doc_id"] for a in remaining}
        used = {f"mirror:{allowlist.allowlisted_mirror(a)}" for a in blockers if a["doc_id"] not in kept}
        if not remaining:
            what_if = {**slots, SLOT: "NONE"}
        else:
            domains, is_resolver = allowlist.approved_dns_domains(), _resolver_check(ctx)
            explained = allowlist.explain_dns_blockers(remaining, is_resolver, domains, DNS_TLD_SIGNATURES)
            if len(explained) != len(remaining):
                return None
            used |= {f"domain:{allowlist.allowlisted_dns(a, is_resolver, domains)}" for a in remaining}
            what_if = {**slots, SLOT: "FOUND", "blockers_summary": "ALL_EXPLAINED"}
    return sorted(used & pending) if _closes(policy, rule_id, what_if) else None


def _blocker_record(own: Sequence[Mapping[str, Any]], a: Mapping[str, Any], name: str, reason: str, activity: str) -> dict:
    mine = relation.roles(a)
    gap = min(abs((parse_ts(a["@timestamp"]) - parse_ts(o["@timestamp"])).total_seconds()) for o in own)
    dns = a.get("suricata_signature") in relation.DNS_SIGNATURES
    return {
        "doc_id": a["doc_id"], "relation": name, "reason": reason, "activity": activity,
        "gap": next((label for limit, label in GAPS if gap <= limit), "<=6h"),
        "has_ip_pair": bool(a.get("src_ip") and a.get("dst_ip")),
        "has_role": mine is not None,
        "flow_comparable": bool(a.get("flow_id")) and any(o.get("flow_id") and o["host"] == a["host"] for o in own),
        "session_comparable": bool(a.get("auth_session")) and any(o.get("auth_session") and o["host"] == a["host"] for o in own),
        "dns": ("complete" if relation.dns_complete(a) else "incomplete") if dns else None,
    }  # fmt: skip


# R1 đo QUAN HỆ giữa blocker và cụm, không đo bao phủ quan sát. Lượt R0 trước coverage gate B (05/12) không có slot `observation_coverage`; coi nó VERIFIED để
# phép "dòng đóng thật của family có khớp không" (dòng 7, prefilter) vẫn trả lời đúng câu hỏi quan hệ như lúc R1 chạy. Số R1 ở docs/b_relation_r1.md vì vậy không đổi.
ASSUMED_SLOTS = {"observation_coverage": "VERIFIED"}


def audit_cluster(prediction: Mapping[str, Any], ctx: ToolContext, policy: Mapping[str, Any]) -> dict[str, Any]:
    """Một cụm NEEDS_EVIDENCE của R0 -> đúng một dòng waterfall."""
    cluster = ctx.store.cluster(prediction["cluster_id"])
    slots = {**prediction["slots"], **ASSUMED_SLOTS}
    rule_id = str(cluster["key"]["rule_id"])
    out: dict[str, Any] = {
        "cluster_id": cluster["cluster_id"], "scenario": cluster["scenario"], "family": prediction["family"],
        "prefilter": cluster_conditions_met(policy, rule_id, slots), "blockers": [],
        "t2_repo": False if prediction["family"] == GATE_FAMILY else None, "t2_repo_approvals": None,
    }  # fmt: skip

    def row(number: int) -> dict[str, Any]:
        return {**out, "row": number, "tier": TIERS[number]}

    if slots.get(SLOT, UNRESOLVED) not in ("FOUND", "NONE"):
        return row(1)
    params = {"cluster_id": cluster["cluster_id"], "from": cluster["first_ts"], "to": cluster["last_ts"], "margin": "6h"}
    try:
        _, blockers = _blockers_around_cluster(params, ctx)
    except ValueError as exc:
        raise AuditMismatch(f"{cluster['cluster_id']}: R0 có {SLOT} = {slots[SLOT]} nhưng truy hồi lỗi: {exc}") from exc
    if (slots[SLOT] == "FOUND") != bool(blockers):
        raise AuditMismatch(f"{cluster['cluster_id']}: R0 ghi {SLOT} = {slots[SLOT]} nhưng audit thấy {len(blockers)} blocker")

    own = ctx.store.alerts_in_cluster(cluster["cluster_id"])
    picture = relation.dns_picture(blockers)
    explained = allowlist.explain_dns_blockers(blockers, _resolver_check(ctx), allowlist.approved_dns_domains(), DNS_TLD_SIGNATURES)
    for a in blockers:
        name, reason, _ = relation.blocker_relation_v1(own, a)
        activity = relation.activity_assessment_v1(a, picture, explained)
        if activity == relation.ATTACK_SIGN and relation.is_background_signature(a):
            raise AuditMismatch(f"{a['doc_id']}: chữ ký nền bị xếp ATTACK_SIGN, bất biến ở docs/b_relation_definitions.md mục 5 sai")
        out["blockers"].append(_blocker_record(own, a, name, reason, activity))

    if not out["prefilter"]:
        return row(2)
    open_ = [b for b in out["blockers"] if b["activity"] != relation.EXPLAINED]
    if prediction["family"] == GATE_FAMILY and blockers:
        out["t2_repo_approvals"] = t2_repo_approvals(blockers, params, ctx, policy, rule_id, slots)
        out["t2_repo"] = out["t2_repo_approvals"] is not None
    activities = {b["activity"] for b in open_}
    relations = {b["relation"] for b in open_}
    if relation.ATTACK_SIGN in activities:
        return row(3)
    if relation.SUSPICIOUS_DNS in activities:
        return row(4)
    if relations & {relation.SAME_FLOW, relation.SAME_SESSION}:
        return row(5)
    if relation.UNRESOLVED in relations or relation.TELEMETRY_MISSING in activities:
        return row(6)
    if not open_:
        closes = _closes(policy, rule_id, {**slots, "blockers_summary": "ALL_EXPLAINED"})
        return {**row(7), "t1_closes_under_current_rows": closes}
    if relations == {relation.NO_DIRECT_LINK} and activities == {relation.BACKGROUND_ACTIVITY}:
        return row(8)
    return row(9)


def summarize(rows: Sequence[Mapping[str, Any]], labels: Mapping[str, str]) -> dict[str, Any]:
    groups: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for r in rows:
        groups[f"{r['scenario']}/{r['family']}"].append(r)
    tables = {}
    for key, members in sorted(groups.items()):
        pairs = [b for r in members for b in r["blockers"]]
        tables[key] = {
            "clusters": len(members),
            "rows": dict(Counter(str(r["row"]) for r in members)),
            "attack_by_row": dict(Counter(str(r["row"]) for r in members if labels.get(r["cluster_id"]) == "MALICIOUS")),
            "benign_by_row": dict(Counter(str(r["row"]) for r in members if labels.get(r["cluster_id"]) == "BENIGN")),
            "prefilter_attacks": sum(1 for r in members if r["prefilter"] and labels.get(r["cluster_id"]) == "MALICIOUS"),
            "relation_x_activity": dict(Counter(f"{b['relation']}|{b['activity']}" for b in pairs)),
            "relation_x_gap": dict(Counter(f"{b['relation']}|{b['gap']}" for b in pairs)),
            "capability": {
                "pairs": len(pairs),
                **{f: sum(1 for b in pairs if b[f]) for f in ("has_ip_pair", "has_role", "flow_comparable", "session_comparable")},
                "dns": dict(Counter(b["dns"] for b in pairs if b["dns"])),
            },
        }
    gate = [r for r in rows if r["family"] == GATE_FAMILY]
    scenarios = sorted({r["scenario"] for r in gate})
    tr = [r for r in gate if r["row"] == 8]
    pairs = [b for r in gate for b in r["blockers"]]
    unresolved = [b for b in pairs if b["relation"] == relation.UNRESOLVED]
    return {
        "by_scenario_family": tables,
        "gate": {
            "N": {s: sum(1 for r in tr if r["scenario"] == s and not r["t2_repo"]) for s in scenarios},
            "TR_total": {s: sum(1 for r in tr if r["scenario"] == s) for s in scenarios},
            "T2_repo": {s: sum(1 for r in gate if r["scenario"] == s and r["t2_repo"]) for s in scenarios},
            "TR_and_T2_repo": {s: sum(1 for r in tr if r["scenario"] == s and r["t2_repo"]) for s in scenarios},
            "unresolved_pairs": len(unresolved), "pairs": len(pairs),
            "unresolved_docs": len({b["doc_id"] for b in unresolved}), "docs": len({b["doc_id"] for b in pairs}),
            "attack_in_TR": sum(1 for r in tr if labels.get(r["cluster_id"]) == "MALICIOUS"),
            "review_sample": sorted((r["cluster_id"] for r in tr), key=lambda c: hashlib.sha256(c.encode()).hexdigest())[:SAMPLE],
        },
    }  # fmt: skip


def check_locked_data(manifest: Path, split: str, scenarios: set[str], norm_dir: Path, clusters: Path) -> None:
    """Normalized, cụm và nhãn phải đúng bản đã khoá cùng R0: đổi tên truy vấn, cổng hay flow vẫn giữ FOUND nhưng đổi phân loại."""
    doc = json.loads(manifest.read_text(encoding="utf-8"))
    locked = {e["scenario"]: e["sha256"] for e in doc["scenarios"] if e["split"] == split}
    cluster_sha, label_sha = _sha256(clusters), _sha256(LABELS_PATH[split])
    for scenario in sorted(scenarios):
        want = locked.get(scenario)
        if want is None:
            raise AuditMismatch(f"manifest {manifest} không có scenario {scenario} của tập {split}")
        if want["labels"] != label_sha:
            raise AuditMismatch(f"{scenario}: nhãn khác manifest {manifest}")
        if want["clusters"] != cluster_sha or want["normalized_content"] != _sha256(norm_dir / f"{scenario}.jsonl.gz", gunzip=True):
            raise AuditMismatch(f"{scenario}: cụm hoặc normalized khác manifest {manifest}")


def lock_t2(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="python -m src.analysis.relation_audit lock-t2")
    ap.add_argument("--out", type=Path, default=T2_LOCK)
    out = ap.parse_args(argv).out
    text = json.dumps(t2_lock_document(), ensure_ascii=False, indent=1) + "\n"
    out.write_text(text, encoding="utf-8", newline="\n")
    print(text, end="")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["lock-t2"]:
        return lock_t2(argv[1:])
    ap = argparse.ArgumentParser(prog="python -m src.analysis.relation_audit", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)  # fmt: skip
    ap.add_argument("--split", required=True, choices=("dev", "val"))
    ap.add_argument("--predictions", required=True, type=Path)
    ap.add_argument("--clusters", type=Path, help="mặc định clusters/<split>.jsonl")
    ap.add_argument("--norm-dir", type=Path, default=Path("data/normalized"))
    ap.add_argument("--manifest", required=True, type=Path, help="manifest đã khoá cùng R0 (src.evaluation.manifest)")
    ap.add_argument("--t2-lock", type=Path, default=T2_LOCK, help="ứng viên T2_repo và sha256 allowlist đã khoá")
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args(argv)
    if any((folder / "context_mode.json").exists() for folder in (a.predictions.parent, a.predictions.parent.parent)):
        raise SystemExit(f"{a.predictions} thuộc lượt what-if; audit chỉ nhận R0 ở chế độ mặc định AIT_ADS_ONLY")
    clusters = a.clusters or Path(f"clusters/{a.split}.jsonl")
    check_clusters_file(clusters, a.split)

    with locked_allowlist(a.t2_lock):
        return _audit(a, clusters)


def _audit(a: argparse.Namespace, clusters: Path) -> int:
    from src.agents.triage.environment import make_cmdb
    from src.tools.store import NormalizedStore

    store = NormalizedStore(a.norm_dir, clusters)
    cmdb = make_cmdb()
    policies = load_policies()
    with a.predictions.open(encoding="utf-8") as f:
        predictions = [json.loads(line) for line in f if line.strip()]
    population = [p for p in predictions if p["label"] == NE and p.get("family") in FAMILIES]
    repeated = [cid for cid, n in Counter(p["cluster_id"] for p in predictions).items() if n > 1]
    if repeated:
        raise AuditMismatch(f"{len(repeated)} cluster_id trùng trong {a.predictions} (ví dụ {repeated[0]})")
    check_locked_data(a.manifest, a.split, {store.cluster(c)["scenario"] for c in store.cluster_ids()}, a.norm_dir, clusters)
    unknown = [p["cluster_id"] for p in population if p["cluster_id"] not in set(store.cluster_ids())]
    if unknown:
        raise AuditMismatch(f"{len(unknown)} cụm trong predictions không có trong {clusters} (ví dụ {unknown[0]})")
    rows = []
    for p in population:
        scenario = store.cluster(p["cluster_id"])["scenario"]
        ctx = ToolContext(store=store, scenario=scenario, split=a.split, cmdb=cmdb)
        rows.append(audit_cluster(p, ctx, policies[p["family"]]))
    truth = load_truth(a.split)
    summary = summarize(rows, {cid: t.label for cid, t in truth.items()})
    summary["population"] = len(population)
    summary["inputs"] = {
        "predictions": _sha256(a.predictions), "manifest": _sha256(a.manifest), "labels": _sha256(LABELS_PATH[a.split]),
        "t2_lock": _sha256(a.t2_lock),
        "policies": {f: _sha256(Path("policies") / f"{f}.yaml") for f in FAMILIES},
    }  # fmt: skip
    a.out.mkdir(parents=True, exist_ok=True)
    with (a.out / "clusters.jsonl").open("w", encoding="utf-8", newline="\n") as f:
        f.writelines(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in rows)
    (a.out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
                                        encoding="utf-8", newline="\n")  # fmt: skip
    print(f"{len(population)} cụm NEEDS_EVIDENCE -> {a.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
