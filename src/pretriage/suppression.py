"""Task 3.3 — Đọc danh sách suppression (config/suppression.yaml, D1.8) và khớp cụm.

Mỗi phần tử của `rules` có dạng (cùng cách chọn với `suppression_candidates` trong docs/families.yaml):

    - id: selinux_permission_check
      rule_ids: ["80730"]
      all_signatures_in: [...]      # tuỳ chọn: MỌI chữ ký Suricata của cụm phải nằm trong danh sách này
      all_signatures_regex: [...]   # tuỳ chọn: MỌI chữ ký phải khớp ít nhất một regex
      why: "lý do + số liệu"

Đọc chặt: khoá lạ (gõ sai tên điều kiện sẽ làm suppression rộng hơn ý muốn), rule 86601 không kèm điều kiện
chữ ký (suppress cả Suricata), regex của 86601 không neo `^`, khoá điều kiện để trống, regex sai, id trùng đều báo
lỗi thay vì bỏ qua.
Cụm khớp được ghi `suppression: AUTO_BENIGN_CANDIDATE` (contracts/cluster.json).

Rào chắn (D1.8 điều kiện 3, task 3.3): cụm chạm IP nghi vấn thì KHÔNG suppress, dù khớp danh sách.
IP nghi vấn = src_ip của cụm thuộc dấu hiệu quét chủ động trong CÙNG kịch bản: rule web_scan (Apache: wpscan, dirb,
nmap) hoặc chữ ký Suricata có "nmap". Cụm "chạm" IP khi src_ip hoặc dst_ip của bất kỳ alert nào trong cụm trùng IP đó.
Không dùng nhãn (L1, labels.csv) hay giờ tấn công: rào chắn phải chạy được trên test và khi vận hành, nên chặn theo
IP suốt kịch bản (chặt hơn điều kiện "trong giờ tấn công").

Rào chắn theo MÁY (review #152, phương án B chốt 28/11): cụm ClamAV / SELinux không có IP nên rào IP không bao giờ chặn.
Máy nghi vấn = `key.host` của cụm quét chủ động KHÔNG phải Suricata (host của 86601 là cảm biến, không phải máy bị quét).
Cụm khớp danh sách trên máy nghi vấn bị giữ lại nếu thời gian của nó giao cửa sổ [lần quét đầu trên máy đó,
lần quét cuối + HOST_GUARD_AFTER]. Ngoài cửa sổ đó (ví dụ ClamAV chạy hằng giờ nhiều ngày trước khi bị quét) vẫn suppress.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Mapping
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

AUTO_BENIGN = "AUTO_BENIGN_CANDIDATE"
SURICATA = "86601"
DEFAULT_PATH = Path("config/suppression.yaml")
_KEYS = {"id", "rule_ids", "all_signatures_in", "all_signatures_regex", "why"}
# Regex chữ ký của 86601 phải neo đầu chuỗi (cho phép cờ như (?i) đứng trước): "TLS" trần khớp cả chữ ký tấn công.
_ANCHORED = re.compile(r"^(\(\?[aiLmsux]+\))?\^")
# Nguồn IP nghi vấn: chép selector của policies/web_scan.yaml. Pre-triage không nạp policy (chạy trước agent), nên
# test_guard_matches_web_scan_policy so hai nơi: policy đổi selector mà quên sửa ở đây thì test đỏ.
GUARD_RULE_IDS = frozenset({"31101", "31151", "31104", "31122", "31516", "30305", "30306"})
GUARD_SIGNATURE_REGEX = re.compile(r"(?i)nmap")
# Phương án B: máy bị quét coi là nghi vấn từ lần quét đầu tới 24 giờ sau lần quét cuối (cùng mốc reopen 24 giờ).
HOST_GUARD_AFTER = timedelta(hours=24)


class SuppressionConfigError(ValueError):
    """config/suppression.yaml sai định dạng."""


def load_rules(path: Path = DEFAULT_PATH) -> list[dict[str, Any]]:
    """Đọc và kiểm danh sách suppression. File có `rules: []` thì trả về [] (không suppress gì)."""
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    rules = data.get("rules")
    if not isinstance(rules, list):
        raise SuppressionConfigError(f"{path}: thiếu khoá 'rules' dạng danh sách")
    errors: list[str] = []
    seen: set[str] = set()
    for i, r in enumerate(rules):
        where = f"{path}: rules[{i}]"
        if not isinstance(r, Mapping):
            errors.append(f"{where}: phải là một mục có id, rule_ids")
            continue
        if extra := sorted(set(r) - _KEYS):
            errors.append(f"{where}: khoá lạ {extra}")
        rid = r.get("id")
        if not isinstance(rid, str) or not rid:
            errors.append(f"{where}: thiếu id")
        elif rid in seen:
            errors.append(f"{where}: id {rid!r} bị trùng")
        else:
            seen.add(rid)
        ids = r.get("rule_ids")
        if not isinstance(ids, list) or not ids or not all(isinstance(x, str) and x for x in ids):
            errors.append(f"{where}: rule_ids phải là danh sách chuỗi, không rỗng (ví dụ [\"80730\"])")
            ids = []
        sigs_in = r.get("all_signatures_in")
        sigs_rx = r.get("all_signatures_regex")
        for name, val in (("all_signatures_in", sigs_in), ("all_signatures_regex", sigs_rx)):
            # Khoá có mặt mà để trống (YAML ra None) cũng là lỗi: match() sẽ không bao giờ khớp mà không ai biết.
            if name in r and (not isinstance(val, list) or not val or not all(isinstance(x, str) for x in val)):
                errors.append(f"{where}: {name} phải là danh sách chuỗi, không rỗng")
        for rx in sigs_rx if isinstance(sigs_rx, list) else []:
            try:
                re.compile(rx)
            except (re.error, TypeError) as exc:
                errors.append(f"{where}: regex {rx!r} sai: {exc}")
                continue
            if SURICATA in ids and not _ANCHORED.match(rx):
                errors.append(f"{where}: regex {rx!r} của rule {SURICATA} phải bắt đầu bằng ^ (vd \"^SURICATA TLS\"), "
                              "regex không neo dễ khớp cả chữ ký tấn công")
        if SURICATA in ids and "all_signatures_in" not in r and "all_signatures_regex" not in r:
            errors.append(f"{where}: rule {SURICATA} phải kèm all_signatures_in hoặc all_signatures_regex, "
                          "không suppress toàn bộ Suricata")
    if errors:
        raise SuppressionConfigError("\n".join(errors))
    return rules


def match(cluster: Mapping[str, Any], rule: Mapping[str, Any]) -> bool:
    """Cụm khớp một mục suppression (giống family_coverage.match_suppression)."""
    if cluster["key"]["rule_id"] not in rule["rule_ids"]:
        return False
    sigs = list(cluster.get("suricata_signatures") or [])
    if "all_signatures_in" in rule:
        if not sigs or not set(sigs) <= set(rule["all_signatures_in"]):
            return False
    if "all_signatures_regex" in rule:
        if not sigs or not all(any(re.search(rx, s) for rx in rule["all_signatures_regex"]) for s in sigs):
            return False
    return True


def matching_rule(cluster: Mapping[str, Any], rules: list[Mapping[str, Any]]) -> str | None:
    """id của mục suppression đầu tiên khớp cụm, None nếu không khớp."""
    return next((r["id"] for r in rules if match(cluster, r)), None)


def is_guard_source(cluster: Mapping[str, Any]) -> bool:
    """Cụm là dấu hiệu quét chủ động: src_ip của nó thành IP nghi vấn."""
    if cluster["key"]["rule_id"] in GUARD_RULE_IDS:
        return True
    return any(GUARD_SIGNATURE_REGEX.search(s) for s in cluster.get("suricata_signatures") or [])


def suspicious_ips(clusters: list[Mapping[str, Any]]) -> set[str]:
    """IP nghi vấn của MỘT kịch bản (không trộn kịch bản: mỗi kịch bản là một testbed riêng)."""
    return {c["key"]["src_ip"] for c in clusters if c["key"]["src_ip"] and is_guard_source(c)}


def _ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def suspicious_host_windows(clusters: list[Mapping[str, Any]]) -> dict[str, tuple[datetime, datetime]]:
    """Máy nghi vấn của MỘT kịch bản -> cửa sổ [lần quét đầu, lần quét cuối + HOST_GUARD_AFTER].

    Chỉ lấy cụm quét KHÔNG phải 86601: host của alert Suricata là cảm biến, không phải máy bị quét."""
    spans: dict[str, list[datetime]] = defaultdict(list)
    for c in clusters:
        host = c["key"].get("host")
        if host and c["key"]["rule_id"] != SURICATA and is_guard_source(c):
            spans[host] += [_ts(c["first_ts"]), _ts(c["last_ts"])]
    return {h: (min(t), max(t) + HOST_GUARD_AFTER) for h, t in spans.items()}


def touches_suspicious_host(cluster: Mapping[str, Any], windows: Mapping[str, tuple[datetime, datetime]]) -> bool:
    """Cụm nằm trên máy nghi vấn và thời gian của nó giao cửa sổ nghi vấn của máy đó."""
    win = windows.get(cluster["key"].get("host") or "")
    if win is None:
        return False
    return _ts(cluster["first_ts"]) <= win[1] and _ts(cluster["last_ts"]) >= win[0]
