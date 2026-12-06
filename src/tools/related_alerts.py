"""Tool `related_alerts` cho demo MVP (Khoa viết; D1.3 trả lại cho Dương sau họp G1 23/11).

Các template, đặc tả trong `src/tools/base.py:DEMO_SPECS`:
- `same_source_scan_alerts`: alert quét / tấn công web của **rule khác** rule của cụm, cùng nguồn, cùng host,
  trong `[from - margin, to + margin)`. Loại rule của cụm vì cụm tự chứa alert quét của chính nó; không loại thì
  mọi cụm, kể cả benign, đều ra FOUND.
- `scan_alerts_before_on_host`: alert quét trên host, mọi nguồn, trong `[before - window, before)`.
- `priv_events_before_on_host`: alert su / sudo / đổi user trên host trong `[before - window, before)`.
- `hosts_touched_by_source`: các host có alert từ cùng src_ip trong `[from - margin, to + margin)`, toàn kịch bản (D1.3c, #141).
- `auth_failures_before_on_host`: alert đăng nhập thất bại trên host trong `[before - window, before)` (D1.3c, #141).

`host_alert_count_in_window` là số alert của host (mọi rule) trong cùng cửa sổ: Admissibility chỉ nhận "không có
X" khi cửa sổ có log (D2). Nếu host không có alert nào trong cửa sổ thì kết quả NONE nhưng không kết luận được.

Định nghĩa "alert quét" ở đây (`WEB_SCAN_RULE_IDS`, chữ ký Nmap của 86601) là bản chép selector của policy
`web_scan` và ảnh hưởng trực tiếp tới verdict: chỉ Khoa (A) sửa. Sau demo đổi sang đọc từ `policies/web_scan.yaml`.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import timedelta
from typing import Any

from src.context_registry import runtime as rt_mod
from src.tools.allowlist import approved_dns_domains, explain_dns_blockers
from src.tools.base import (
    MAX_RECORDS,
    NMAP_SIGNATURE,
    WEB_SCAN_RULE_IDS,
    Hits,
    Record,
    ToolContext,
    parse_ts,
    parse_window,
    register,
)
from src.tools.blockers import DNS_TLD_SIGNATURES
from src.tools.context_gate import coverage_registry, explain_dns, mirror_authorized
from src.tools.coverage import assess, load_registry

SURICATA_RULE = "86601"
PRIV_CHANGE_RULES = frozenset({"5304", "5402", "5403"})
PAM_SESSION_RULES = frozenset({"5501", "5502"})
SU_SUDO_PROCESS = re.compile(r"(?i)^(su|sudo)\b")


def is_scan_alert(alert: Mapping[str, Any]) -> bool:
    rule_id = alert["rule"]["id"]
    if rule_id in WEB_SCAN_RULE_IDS:
        return True
    return rule_id == SURICATA_RULE and bool(NMAP_SIGNATURE.search(alert.get("suricata_signature") or ""))


def _hits(alerts: list[Mapping[str, Any]], matches: list[Mapping[str, Any]], ctx: ToolContext) -> Hits:
    index = ctx.store.index_for(ctx.scenario)
    return Hits(
        [Record(index, a["doc_id"], "rule.id", a["rule"]["id"]) for a in matches],
        total_hits=len(matches),
        host_alert_count_in_window=len(alerts),
    )


@register("related_alerts", "same_source_scan_alerts")
def same_source_scan_alerts(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    margin = parse_window(params["margin"])
    alerts = ctx.store.alerts_on_host(
        ctx.scenario, params["host"], parse_ts(params["from"]) - margin, parse_ts(params["to"]) + margin
    )
    matches = [
        a for a in alerts
        if a.get("src_ip") == params["src_ip"] and is_scan_alert(a) and a["rule"]["id"] != params["rule_id"]
    ]
    return _hits(list(alerts), matches, ctx)


@register("related_alerts", "scan_alerts_before_on_host")
def scan_alerts_before_on_host(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    before = parse_ts(params["before"])
    alerts = ctx.store.alerts_on_host(ctx.scenario, params["host"], before - parse_window(params["window"]), before)
    return _hits(list(alerts), [a for a in alerts if is_scan_alert(a)], ctx)


@register("related_alerts", "priv_events_before_on_host")
def priv_events_before_on_host(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    before = parse_ts(params["before"])
    alerts = ctx.store.alerts_on_host(ctx.scenario, params["host"], before - parse_window(params["window"]), before)
    matches = [
        a for a in alerts
        if a["rule"]["id"] in PRIV_CHANGE_RULES
        or (
            a["rule"]["id"] in PAM_SESSION_RULES
            and isinstance(a.get("process"), str)
            and SU_SUDO_PROCESS.match(a["process"])
        )
    ]
    index = ctx.store.index_for(ctx.scenario)
    records = [
        Record(
            index, a["doc_id"],
            "process" if a["rule"]["id"] in PAM_SESSION_RULES else "rule.id",
            a["process"] if a["rule"]["id"] in PAM_SESSION_RULES else a["rule"]["id"],
        )
        for a in matches
    ]
    return Hits(records, total_hits=len(matches), host_alert_count_in_window=len(alerts))



SURICATA_RULE_ID = "86601"


# --- D1.3c (#141) ---------------------------------------------------------------------------------------------------

AUTH_FAILURE_GROUPS = frozenset({"authentication_failed", "authentication_failures"})


def is_auth_failure(alert: Mapping[str, Any]) -> bool:
    """Alert đăng nhập thất bại theo nhóm của Wazuh, không theo danh sách rule ID cứng (dev không có rule sshd 5710 / 5712 /
    5716 / 5720; trên dữ liệu dev nhóm này khớp 2501, 5503, 5551, 9705, 9751)."""
    return bool(AUTH_FAILURE_GROUPS & set(alert["rule"].get("groups") or []))


@register("related_alerts", "hosts_touched_by_source")
def hosts_touched_by_source(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    """Các host khác nhau có alert (mọi rule) từ cùng `src_ip` trong `[from - margin, to + margin)`, toàn kịch bản.

    Gồm cả alert của chính cụm, nên nguồn có alert thì kết quả luôn có ít nhất host của cụm. Mỗi host một record (alert
    đầu tiên theo thời gian của host đó); `total_hits` và `host_alert_count_in_window` là số alert của nguồn trong cửa sổ.
    Tool chỉ trả dữ kiện: việc đếm "từ 3 host trở lên" (BROAD) là của Fact Extractor.

    Alert Suricata (86601): `host` là CẢM BIẾN ghi nhận luồng, không phải máy bị chạm (docs/data_notes.md). Đếm cảm biến làm
    một nguồn chỉ nói chuyện với 1 máy mà đi qua 3 cảm biến thành BROAD (review #142: dev có nguồn như vậy). Với 86601 lấy
    nên BỎ alert 86601 khỏi phép đếm host (vẫn tính vào `total_hits`). Không thay bằng `dst_ip`: token IP và token host khác
    hệ, cùng một máy sẽ bị đếm hai lần (đo trên dev: mất 6 cụm benign được đóng mà không thêm cụm tấn công nào).
    """
    margin = parse_window(params["margin"])
    alerts = ctx.store.alerts_from_source(
        ctx.scenario, params["src_ip"], parse_ts(params["from"]) - margin, parse_ts(params["to"]) + margin
    )
    counted = [a for a in alerts if str(a["rule"]["id"]) != SURICATA_RULE_ID]  # host của 86601 là cảm biến: bỏ
    first_by_host: dict[str, Mapping[str, Any]] = {}
    for a in counted:  # đã sắp theo thời gian: alert đầu tiên của mỗi host
        first_by_host.setdefault(a["host"], a)
    index = ctx.store.index_for(ctx.scenario)
    # total_hits đếm alert được xét (không gồm 86601), nên nguồn chỉ có alert Suricata ra NONE -> slot UNRESOLVED (không đoán).
    return Hits(
        [Record(index, a["doc_id"], "host", host) for host, a in first_by_host.items()],
        total_hits=len(counted),
        host_alert_count_in_window=len(alerts),
    )


PEER_BROAD = 3  # cùng ngưỡng BROAD_HOST_THRESHOLD của Fact Extractor: đủ ba peer thì phần chưa thu không đổi kết luận


@register("related_alerts", "peer_breadth_by_source")
def peer_breadth_by_source(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    """A2a: nguồn chạm bao nhiêu máy trong `[from - margin, to + margin)`, đếm được cả khi nguồn chỉ có alert Suricata.

    Alert 86601 đóng góp `dst_ip` (host của nó là cảm biến), alert khác đóng góp `host`. Chữ ký giao thức có thể ghi chiều
    trả về, nên alert 86601 có `dst_ip` = nguồn cũng đóng góp `src_ip` của nó; một IP thấy ở cả hai chiều tính một lần. Token IP và token host khác hệ và
    đợt A không hợp nhất, nên một máy có thể bị đếm hai lần: tổng là cận trên, sai lệch chỉ đi về phía BROAD. Mỗi peer một
    record giữ nguyên trường gốc để Verifier đối chiếu được.

    Ném lỗi (slot UNRESOLVED) khi alert 86601 thiếu `dst_ip`, hoặc cửa sổ vượt dữ liệu đã thu mà mới thấy dưới 3 peer: đếm
    thiếu không được coi là nguồn hẹp.
    """
    margin = parse_window(params["margin"])
    lo, hi = parse_ts(params["from"]) - margin, parse_ts(params["to"]) + margin
    source = params["src_ip"]
    outgoing = list(ctx.store.alerts_from_source(ctx.scenario, source, lo, hi))
    returning = [
        a for a in ctx.store.alerts_to_destination(ctx.scenario, source, lo, hi)
        if str(a["rule"]["id"]) == SURICATA_RULE_ID and a.get("src_ip") != source
    ]
    first_by_peer: dict[tuple[str, str], tuple[str, Mapping[str, Any]]] = {}  # (loại token, peer) -> (trường, alert đầu)
    alerts = sorted(outgoing + returning, key=lambda a: (parse_ts(a["@timestamp"]), a["doc_id"]))
    for a in alerts:
        if str(a["rule"]["id"]) != SURICATA_RULE_ID:
            field = "host"
        else:
            field = "dst_ip" if a.get("src_ip") == source else "src_ip"
        if not a.get(field):
            raise ValueError(f"alert {a['doc_id']} thiếu {field}: không đếm được các máy nguồn đã chạm")
        first_by_peer.setdefault(("host" if field == "host" else "ip", a[field]), (field, a))
    data_lo, data_hi = ctx.store.collected_window(ctx.scenario)
    if len(first_by_peer) < PEER_BROAD and (lo < data_lo or hi > data_hi):
        raise ValueError(
            f"cửa sổ [{lo.isoformat()}, {hi.isoformat()}) vượt khoảng dữ liệu đã thu thập "
            f"[{data_lo.isoformat()}, {data_hi.isoformat()}]: không kết luận được nguồn hẹp"
        )
    index = ctx.store.index_for(ctx.scenario)
    return Hits(
        [Record(index, a["doc_id"], field, peer) for (_, peer), (field, a) in first_by_peer.items()],
        total_hits=len(alerts),
        host_alert_count_in_window=len(alerts),
    )


USER_FIELDS = ("user", "src_user", "dst_user")


def _same_user_or_unknown(alert: Mapping[str, Any], user: str) -> bool:
    """Alert thất bại thuộc `user`, hoặc không ghi user nào (không loại trừ được nên tính, theo hướng thận trọng)."""
    names = {alert.get(f) for f in USER_FIELDS} - {None, ""}
    return not names or user in names


@register("related_alerts", "auth_failures_before_on_host")
def auth_failures_before_on_host(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    """Alert đăng nhập thất bại trên host trong `[before - window, before)`, của cùng `user` hoặc không ghi user nào.

    4.4a (30/11): thêm `user`. Bản cũ đếm mọi user, nên thất bại của user A làm chứng cho phiên của user B (review triage §5.2).
    Thất bại không ghi user vẫn tính (không loại trừ được). Không lọc theo nguồn vì PAM không có src_ip. `host_alert_count_in_window`
    là mọi alert của host trong cửa sổ, để cửa sổ không có log ra UNRESOLVED (D2) chứ không phải "không có thất bại".

    Hai giới hạn bên gọi phải biết (Codex review 26/11):
    - Cửa sổ chỉ là `[before - window, before)` theo đúng tham số. Một cụm có thể chứa nhiều phiên (khoảng lặng gom cụm 30 phút), nên
      truyền `cluster.first_ts` bỏ sót thất bại xảy ra giữa hai phiên của cùng cụm hoặc đúng tại `before` (biên trên loại trừ). Dùng kết quả
      NONE để ĐÓNG một cụm chỉ an toàn khi bên gọi phủ cả cụm (kiểm từng phiên, hoặc `before` LỚN HƠN `last_ts` vì biên trên loại trừ, với `window` đủ dài).
    - Alert thiếu `rule.groups` (hoặc rỗng) không phân loại được là thất bại hay không. Nếu không thấy thất bại nào mà cửa sổ có alert như vậy
      thì KHÔNG kết luận "không có thất bại": ném lỗi để `run()` ghi status ERROR (slot UNRESOLVED). Có thất bại rõ ràng thì vẫn trả FOUND.
    """
    before = parse_ts(params["before"])
    alerts = list(ctx.store.alerts_on_host(ctx.scenario, params["host"], before - parse_window(params["window"]), before))
    failures = [a for a in alerts if is_auth_failure(a) and _same_user_or_unknown(a, params["user"])]
    if not failures:
        unclassifiable = sum(1 for a in alerts if not a["rule"].get("groups"))
        if unclassifiable:
            raise ValueError(f"{unclassifiable} / {len(alerts)} alert trong cửa sổ thiếu rule.groups: không kết luận được 'không có thất bại'")
    return _hits(alerts, failures, ctx)


# --- M2b: câu theo NGUỒN và câu chặn đóng quanh cụm (report/question_template_report.md mục 5.3, 5.4) ---------------
#
# Vì sao theo nguồn chứ không theo host: `same_source_scan_alerts` và `scan_alerts_before_on_host` đều khoá theo host của
# cụm. Hai chỗ việc đó hỏng: (a) rule 5706 (quét sshd) — nguồn quét ngang nhiều máy nên 4 / 11 cụm tấn công dev không có
# alert quét nào trên CÙNG host; (b) rule 86601 — `host` của alert Suricata là CẢM BIẾN, nên "trên cùng host" gần như vô
# nghĩa.
#
# Loại alert của chính cụm theo `doc_id`, KHÔNG theo `rule_id` như `same_source_scan_alerts`: cụm 86601 chỉ có chữ ký
# nhiễu TLS và alert quét Nmap của cùng nguồn đều là rule 86601, nên loại theo rule sẽ bỏ mất đúng bằng chứng cần tìm.
#
# Hai định nghĩa khác nhau có chủ ý, theo hướng dùng (report mục 3 điều 5):
#   - `scan_alerts_from_source` HẸP (chỉ alert quét) và chỉ theo `src_ip`: câu để NÂNG TP, nên phải ít báo động thừa.
#   - `suspicious_alerts_around_cluster` RỘNG (mọi alert không thuộc nhiễu đã biết) và theo CẢ HAI phía: câu để CHẶN ĐÓNG.

# Chữ ký "nhiễu đã biết" của rule 86601: bản chép `tls_invalid_only.all_signatures_in` trong docs/families.yaml (ứng viên
# suppression D1.8, Dương KHÔNG duyệt vì trượt điều kiện 3). Đây là chữ ký của chính family tls_noise.
#
# DANH SÁCH NÀY CỐ TÌNH RẤT NGẮN. Mỗi mục thêm vào là một chỗ được phép đóng, nên phải có bằng chứng lành tính KIỂM CHỨNG
# ĐƯỢC, không phải "xuất hiện nhiều nên chắc là nhiễu". Hai mẫu từng được thêm rồi BỎ (Codex review 27/11):
#  - `ET POLICY GNU/Linux APT User-Agent Outbound`: User-Agent giả được, nên alert này không chứng minh đây là cập nhật gói
#    hợp lệ. config/suppression.yaml cũng ghi APT CHƯA được duyệt vì chưa xác nhận đích là mirror hợp lệ.
#  - `ET INFO Observed DNS Query to .<tld> TLD`: truy vấn DNS tới TLD bất kỳ có thể là kênh rút dữ liệu (AIT-ADS có kịch bản
#    dnsteal), nên bỏ qua nó là mở đúng đường mà dnsteal đi.
# Muốn bỏ qua hai nhóm đó thì phải kiểm NỘI DUNG: miền truy vấn hoặc đích HTTP thuộc allowlist đã duyệt.
# 28/11 (R30): APT đã làm theo đúng cách này (APT_SIGNATURE + config/allowlist.yaml: Host header VÀ dst_ip). DNS CHƯA, và
# 29/11 đã thử rồi bỏ (Codex review): allowlist theo TÊN MIỀN một mình không đủ, vì malware gửi thẳng `x.<miền đã duyệt>` tới
# resolver của kẻ tấn công; còn cần resolver đã duyệt (dst_ip) và đủ mọi câu truy vấn của gói (normalize chỉ giữ query[0]).
# Mọi mẫu đều neo cả hai đầu (^...$) để một chữ ký mới dài hơn không lọt vào, ví dụ
# "ET POLICY GNU/Linux APT User-Agent Outbound MALWARE C2".
NOISE_SIGNATURE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^SURICATA TLS invalid handshake message$"),
    re.compile(r"^SURICATA TLS invalid record/traffic$"),
)
# Rule D1.8 đã duyệt suppression (config/suppression.yaml): cập nhật CSDL ClamAV và kiểm quyền SELinux.
NOISE_RULE_IDS = frozenset({"52507", "80730"})
# Chữ ký APT chỉ là nhiễu khi đích được allowlist xác nhận (config/allowlist.yaml, R30): Host header VÀ dst_ip.
APT_SIGNATURE = re.compile(r"^ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management$")



def is_known_noise(alert: Mapping[str, Any]) -> bool:
    """Alert thuộc loại nhiễu đã biết của môi trường này: KHÔNG phải bằng chứng IP đáng ngờ.

    Mặc định an toàn là `False` (đáng ngờ): một rule lạ, hoặc một chữ ký 86601 chưa có trong `NOISE_SIGNATURE_PATTERNS`,
    đều được tính là đáng ngờ và sẽ chặn dòng đóng. Nới danh sách này là nới chỗ được đóng, nên phải có số liệu dev.
    """
    rule_id = alert["rule"]["id"]
    if rule_id in NOISE_RULE_IDS:
        return True
    if rule_id != SURICATA_RULE:
        return False
    signature = alert.get("suricata_signature")
    if not isinstance(signature, str):
        return False
    if APT_SIGNATURE.match(signature):
        return mirror_authorized(alert)
    return any(rx.search(signature) for rx in NOISE_SIGNATURE_PATTERNS)


def _own_docs(params: Mapping[str, str], ctx: ToolContext) -> tuple[list[Mapping[str, Any]], set[str]]:
    own = list(ctx.store.alerts_in_cluster(params["cluster_id"]))
    return own, {a["doc_id"] for a in own}


def _source_hits(alerts: list[Mapping[str, Any]], matches: list[Mapping[str, Any]], ctx: ToolContext) -> Hits:
    """`host_alert_count_in_window` là số alert QUANH cụm (đã loại alert của chính cụm).

    Loại alert của cụm khỏi phép đếm là có chủ ý: nếu tính cả chúng thì một cụm tự làm chứng cho chính nó — NONE sẽ vượt
    Admissibility (D2) dù ngoài cụm không có quan sát nào (Codex review 27/11).

    Record mang rule id và host để analyst thấy IP làm gì ở máy nào; một record cho mỗi cặp (rule, host) phân biệt để một
    IP ồn ào không đẩy 50 record cùng rule vào ledger.
    """
    index = ctx.store.index_for(ctx.scenario)
    seen: set[tuple[str, str]] = set()
    records = []
    for a in matches:
        key = (a["rule"]["id"], a["host"])
        if key in seen:
            continue
        seen.add(key)
        records.append(Record(index, a["doc_id"], "rule.id", a["rule"]["id"]))
    return Hits(records, total_hits=len(matches), host_alert_count_in_window=len(alerts))


@register("related_alerts", "scan_alerts_from_source")
def scan_alerts_from_source(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    """Alert quét / tấn công web từ cùng `src_ip` trên BẤT KỲ host nào trong `[from - margin, to + margin)`, trừ alert của
    chính cụm đang điều tra.

    Quét = `WEB_SCAN_RULE_IDS` hoặc 86601 có chữ ký Nmap (`is_scan_alert`, cùng định nghĩa với `same_source_scan_alerts`).
    Câu này để NÂNG TP nên chỉ theo `src_ip` và chỉ tính alert quét.
    """
    margin = parse_window(params["margin"])
    own, own_ids = _own_docs(params, ctx)
    alerts = [
        a for a in ctx.store.alerts_from_source(
            ctx.scenario, params["src_ip"], parse_ts(params["from"]) - margin, parse_ts(params["to"]) + margin
        )
        if a["doc_id"] not in own_ids
    ]
    return _source_hits(alerts, [a for a in alerts if is_scan_alert(a)], ctx)


def _blockers_around_cluster(
    params: Mapping[str, str], ctx: ToolContext, *, clamp_to_data: bool = False
) -> tuple[list[Mapping[str, Any]], list[Mapping[str, Any]]]:
    """(mọi alert quanh cụm, phần không thuộc nhiễu đã biết = alert CHẶN đóng), theo (timestamp, doc_id). Dùng chung cho
    `suspicious_alerts_around_cluster` (q1) và `blockers_breakdown` (q8) nên hai câu luôn nói về CÙNG một tập alert chặn: cùng cửa sổ,
    cùng kiểm "cửa sổ nằm trong dữ liệu đã thu thập" và "alert của cụm đủ cả hai phía IP", cùng ném lỗi trong cùng điều kiện."""
    margin = parse_window(params["margin"])
    lo, hi = parse_ts(params["from"]) - margin, parse_ts(params["to"]) + margin
    data_lo, data_hi = ctx.store.collected_window(ctx.scenario)
    if clamp_to_data:
        # R43: chỉ để XEM alert chặn trong phần ĐÃ thu thập của cửa sổ. Kết quả này không bao giờ được dùng để kết luận "không có hoạt động đáng ngờ":
        # phần chưa quan sát vẫn có thể chứa bước tấn công (loophole 3 của tls_noise.yaml).
        lo, hi = max(lo, data_lo), min(hi, data_hi + timedelta(microseconds=1))  # biên mở: alert ở đúng data_hi vẫn nằm trong cửa sổ
        if lo >= hi:
            raise ValueError("cửa sổ nằm hoàn toàn ngoài khoảng dữ liệu đã thu thập: không có phần nào quan sát được")
    elif lo < data_lo or hi > data_hi:
        raise ValueError(
            f"cửa sổ [{lo.isoformat()}, {hi.isoformat()}) vượt khoảng dữ liệu đã thu thập "
            f"[{data_lo.isoformat()}, {data_hi.isoformat()}]: không kết luận được là không có hoạt động đáng ngờ"
        )
    own, own_ids = _own_docs(params, ctx)
    # Mỗi alert của cụm phải xác định được CẢ HAI phía. Thiếu một phía thì không biết IP còn lại là ai, nên không thể nói
    # "đã kiểm mọi bên liên quan": một cuộc quét từ phía bị thiếu sẽ không bao giờ vào kết quả (Codex review 27/11).
    incomplete = [a["doc_id"] for a in own if not a.get("src_ip") or not a.get("dst_ip")]
    if incomplete:
        raise ValueError(
            f"{len(incomplete)} / {len(own)} alert của cụm thiếu src_ip hoặc dst_ip (ví dụ {incomplete[0]}): "
            "không xác định được các bên liên quan nên không kết luận được là không có hoạt động đáng ngờ"
        )
    peers = {a[field] for a in own for field in ("src_ip", "dst_ip") if a.get(field)}
    if not peers:
        raise ValueError("cụm không có src_ip hay dst_ip nào: không có IP để tra hoạt động đáng ngờ")
    around: list[Mapping[str, Any]] = []
    seen_docs: set[str] = set()
    for ip in sorted(peers):
        # CẢ HAI CHIỀU: một IP đáng ngờ có thể nằm ở phía ĐÍCH của alert do máy thứ ba gửi tới (ví dụ máy quét A bị hai máy
        # V và W trả lời: alert "W -> A" chỉ thấy được khi tra theo đích). Truy vấn một chiều bỏ lọt đúng alert đó
        # (Codex review 27/11).
        for query in (ctx.store.alerts_from_source, ctx.store.alerts_to_destination):
            for a in query(ctx.scenario, ip, lo, hi):
                if a["doc_id"] in own_ids or a["doc_id"] in seen_docs:
                    continue
                seen_docs.add(a["doc_id"])
                around.append(a)
    around.sort(key=lambda a: (parse_ts(a["@timestamp"]), a["doc_id"]))
    return around, [a for a in around if not is_known_noise(a)]


@register("related_alerts", "suspicious_alerts_around_cluster")
def suspicious_alerts_around_cluster(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    """Alert KHÔNG thuộc nhiễu đã biết, của BẤT KỲ IP nào mà cụm đang điều tra có liên quan (mọi `src_ip` và `dst_ip` của
    alert trong cụm), trên bất kỳ host nào, trong `[first_ts - margin, last_ts + margin)`, trừ alert của chính cụm.

    Ba điểm khác `scan_alerts_from_source`, đều để câu này dùng được cho việc ĐÓNG cụm (Codex review 27/11):

    1. **Cả hai phía và cả hai chiều.** Với Suricata, `src_ip` của cụm có thể là máy đang TRẢ LỜI máy quét
       (docs/label_definitions.md ca 4), nên chỉ hỏi một phía sẽ bỏ lọt chính cuộc quét. Tool tự lấy các IP đối tác từ
       alert của cụm thay vì nhận tham số, rồi tra MỖI IP theo CẢ `src_ip` LẪN `dst_ip`: một IP đáng ngờ có thể chỉ xuất
       hiện ở phía đích của alert do máy thứ ba gửi tới.
    2. **Định nghĩa rộng:** mọi alert không thuộc `is_known_noise`, gồm đăng nhập thất bại, leo thang và rule lạ. Bỏ sót
       một dấu hiệu ở đây nghĩa là đóng nhầm cụm của kẻ tấn công.
    3. **Kiểm cửa sổ có được quan sát đủ.** Cửa sổ vượt ra ngoài khoảng dữ liệu đã thu thập thì "không thấy gì" là do
       thiếu dữ liệu, không phải do IP sạch: ném lỗi để `run()` ghi ERROR và slot thành UNRESOLVED. Trên dev, ±24 giờ làm
       1.507 / 3.715 cụm TLS-only rơi vào trường hợp này, nên policy dùng ±6 giờ (100 cụm).

    `host_alert_count_in_window` đếm alert QUANH cụm, đã loại alert của chính cụm (xem `_source_hits`).
    """
    around, blockers = _blockers_around_cluster(params, ctx)
    return _source_hits(around, blockers, ctx)


@register("related_alerts", "observation_coverage")
def observation_coverage(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    """Coverage gate B: declared + operational + data coverage phủ trọn `[from - margin, to + margin)` cho MỌI nguồn cần thiết (src/tools/coverage.py).

    Nguồn cần thiết là inventory được khai báo cho kịch bản, KHÔNG chỉ cảm biến đã ghi alert của cụm: một IP đối tác có thể chỉ hiện ở nguồn khác, và
    nguồn im lặng không để lại alert nào. Cửa sổ vượt dữ liệu đã thu thập thì NÉM LỖI như `suspicious_alerts_around_cluster` (không dùng dữ liệu chưa
    có để quyết định đóng; kết luận lại khi dữ liệu tới). Thiếu lớp nào cũng NÉM LỖI (slot UNRESOLVED), không trả NONE: "chưa có bằng chứng" không
    phải "không phủ"."""
    margin = parse_window(params["margin"])
    lo, hi = parse_ts(params["from"]) - margin, parse_ts(params["to"]) + margin
    data_lo, data_hi = ctx.store.collected_window(ctx.scenario)
    if lo < data_lo or hi > data_hi:
        raise ValueError(
            f"cửa sổ [{lo.isoformat()}, {hi.isoformat()}) vượt khoảng dữ liệu đã thu thập "
            f"[{data_lo.isoformat()}, {data_hi.isoformat()}]: chưa xác minh được bao phủ"
        )
    own, _ = _own_docs(params, ctx)
    if not own:
        raise ValueError("cụm không có alert nào: không biết cảm biến nào cần phủ")
    first_by_sensor: dict[str, Mapping[str, Any]] = {}
    for a in own:
        first_by_sensor.setdefault(a["host"], a)
    result = assess(coverage_registry(load_registry(rt_mod.coverage_path())), ctx.scenario, set(first_by_sensor), lo, hi)  # what-if: coverage dựng từ phép đo; mặc định None = config/coverage.yaml
    if not result.verified:
        only_declared = bool(result.sources) and all(not m.startswith("declared") for m in result.missing)
        prefix = "chỉ có declared coverage, thiếu bằng chứng" if only_declared else "chưa đủ bao phủ"
        raise ValueError(
            f"{prefix} cho [{lo.isoformat()}, {hi.isoformat()}) (config/coverage.yaml): " + "; ".join(result.missing)
        )
    index = ctx.store.index_for(ctx.scenario)
    return Hits(
        [Record(index, a["doc_id"], "host", host) for host, a in sorted(first_by_sensor.items())],
        total_hits=len(result.sources),
        host_alert_count_in_window=len(own),
    )


def _resolver_check(ctx: ToolContext) -> Any:
    """`is_resolver(ip)` từ CMDB của ngữ cảnh; không có CMDB / hàm / IP không tra được thì None (không biết, KHÔNG phải resolver đã duyệt)."""
    check = getattr(ctx.cmdb, "is_approved_resolver", None)

    def is_resolver(ip: str) -> bool | None:
        if check is None:
            return None
        try:
            return check(ctx.scenario, ip)
        except (ValueError, TypeError):  # IP không phải token đã qua guard, nhiều host cùng IP...: không biết
            return None

    return is_resolver


@register("related_alerts", "blockers_in_observed_window")
def blockers_in_observed_window(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    """Alert CHẶN quanh cụm trong phần ĐÃ THU THẬP của cửa sổ, gom theo LOẠI như `blockers_breakdown`, KHÔNG giải thích DNS (R43).

    Dùng cho cụm MISSING_EVIDENCE vì cửa sổ vượt khoảng dữ liệu: q1 `suspicious_alerts_around_cluster` ném lỗi nên analyst không thấy gì, dù phần
    đã quan sát có thể đã có alert đáng ngờ. Cùng tập alert chặn, cùng kiểm "alert của cụm đủ hai phía IP" và cùng giới hạn 50 loại với `blockers_breakdown`,
    nhưng cửa sổ bị CẮT theo dữ liệu thay vì ném lỗi; ném lỗi khi cả cửa sổ nằm ngoài dữ liệu.

    CHỈ ĐỂ ĐỌC: không bao giờ đóng cụm và không bao giờ thay q1. Không có alert chặn trong phần đã thu cũng KHÔNG nói gì về phần chưa thu; chỉ khi
    phần đã thu có alert nào đó quanh cụm (`host_alert_count_in_window` > 0, Admissibility D2) thì kết quả mới có nghĩa."""
    around, blockers = _blockers_around_cluster(params, ctx, clamp_to_data=True)
    groups: dict[tuple[str, str], Mapping[str, Any]] = {}
    for a in blockers:  # đã sắp theo thời gian: alert đầu tiên của mỗi loại
        signature = a.get("suricata_signature") if a["rule"]["id"] == SURICATA_RULE else None
        key = ("suricata_signature", signature) if isinstance(signature, str) and signature else ("rule.id", a["rule"]["id"])
        groups.setdefault(key, a)
    if len(groups) > MAX_RECORDS:
        raise ValueError(f"{len(groups)} loại alert chặn phân biệt, quá {MAX_RECORDS}: không trả một phần")
    index = ctx.store.index_for(ctx.scenario)
    records = [Record(index, a["doc_id"], field, value) for (field, value), a in sorted(groups.items())]
    return Hits(records, total_hits=len(blockers), host_alert_count_in_window=len(around))


@register("related_alerts", "blockers_breakdown")
def blockers_breakdown(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    """Các alert CHẶN đóng cụm (cùng tập với `suspicious_alerts_around_cluster`), gom theo LOẠI: chữ ký Suricata (86601) hoặc rule id (mọi
    rule khác), MỘT record cho mỗi loại phân biệt (PR-B1, R40). q1 chỉ cho biết "có alert chặn, rule nào" (86601 nào cũng chỉ là "86601");
    câu này cho biết chữ ký cụ thể để analyst và `blocker_class` phân biệt DNS nền với quét / tấn công.

    PR-B2 (R41): alert DNS TLD được GIẢI THÍCH (`explain_dns_blockers`: miền đã duyệt, đủ mọi câu truy vấn, kiểu A / AAAA, hình dạng tên,
    đích là resolver đã duyệt, giới hạn mức cụm) KHÔNG còn xuất hiện như bản ghi chữ ký; thay vào đó là các record `dns_query` (tên được
    hỏi) và `dst_ip` (resolver) của alert đó, để analyst thấy "đã hỏi gì, qua máy nào" và Verifier kiểm từng record với alert thật. Cụm chỉ
    còn record `dns_query` / `dst_ip` thì mọi alert chặn đều đã được giải thích (slot ALL_EXPLAINED). Alert DNS không đủ điều kiện vẫn là
    record chữ ký như B1. Config rỗng (mặc định) thì không alert nào được giải thích: hành vi đúng như B1.

    Không kết luận gì ở đây: phân loại làm ở bộ trích slot `blockers_summary` (tất định) từ giá trị record. NÉM LỖI (không trả một phần) khi
    quá `MAX_RECORDS` record: phân loại trên tập thiếu có thể bỏ sót đúng loại đáng ngờ. Cùng các lỗi của q1.
    """
    around, blockers = _blockers_around_cluster(params, ctx)
    explained = explain_dns(blockers, lambda: explain_dns_blockers(blockers, _resolver_check(ctx), approved_dns_domains(), DNS_TLD_SIGNATURES))
    groups: dict[tuple[str, str], Mapping[str, Any]] = {}
    names: dict[str, Mapping[str, Any]] = {}
    resolvers: dict[str, Mapping[str, Any]] = {}
    for a in blockers:  # đã sắp theo thời gian: alert đầu tiên của mỗi loại
        if a["doc_id"] in explained:
            names.setdefault(a["dns_query"], a)
            resolvers.setdefault(a["dst_ip"], a)
            continue
        signature = a.get("suricata_signature") if a["rule"]["id"] == SURICATA_RULE else None
        key = ("suricata_signature", signature) if isinstance(signature, str) and signature else ("rule.id", a["rule"]["id"])
        groups.setdefault(key, a)
    kinds = len(groups) + len(names) + len(resolvers)
    if kinds > MAX_RECORDS:
        raise ValueError(f"{kinds} record phân biệt, quá {MAX_RECORDS}: không trả một phần vì phân loại trên tập thiếu có thể bỏ sót loại đáng ngờ")
    index = ctx.store.index_for(ctx.scenario)
    keyed = {**groups, **{("dns_query", n): a for n, a in names.items()}, **{("dst_ip", ip): a for ip, a in resolvers.items()}}
    records = [Record(index, a["doc_id"], field, value) for (field, value), a in sorted(keyed.items())]
    # ToolResult đòi total_hits >= số record; một alert đã giải thích sinh hai record (dns_query, dst_ip), nên nâng lên bằng số record nếu ít hơn.
    return Hits(records, total_hits=max(len(blockers), len(records)), host_alert_count_in_window=len(around))


# --- 4.4a (30/11): privilege_escalation v4 ---------------------------------------------------------------------------

SSH_PROCESS = re.compile(r"(?i)^sshd?\b")
SSH_LOGIN_GROUPS = frozenset({"sshd", "authentication_success"})  # cả hai nhóm: 5715 "sshd: authentication success."
SESSION_LOGIN_SLACK = timedelta(seconds=60)  # dev: 5715 cùng giây với 5501 mở phiên (đo 30/11, 9 / 9 phiên sshd)
_EPSILON = timedelta(microseconds=1)  # store.alerts_on_host coi end là biên MỞ


# 31101 = một lỗi HTTP 4xx: tự nó không xác nhận quét (review triage §4.1). Trên dev, IP mà user SSH vào hằng ngày cũng là IP sinh hàng
# nghìn alert 31101, và phiên SSH mới của nó là BENIGN (label_definitions.md ca 7, cl-shaw-2498): tính 31101 thì q9 báo TP nhầm.
WEAK_SCAN_RULE_IDS = frozenset({"31101"})


def is_strong_scan_alert(alert: Mapping[str, Any]) -> bool:
    return is_scan_alert(alert) and alert["rule"]["id"] not in WEAK_SCAN_RULE_IDS


def is_ssh_login_success(alert: Mapping[str, Any]) -> bool:
    return SSH_LOGIN_GROUPS <= set(alert["rule"].get("groups") or [])


@register("related_alerts", "session_origin_scan")
def session_origin_scan(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    """Nguồn của phiên SSH (qua alert sshd đăng nhập thành công) có quét / tấn công web trước hoặc trong phiên không.

    PAM 5501 không có src_ip, nên nguồn phiên lấy từ alert đăng nhập sshd cùng host, cùng user, lệch tối đa 60 giây (gồm cả hai biên).
    Hai bước gói trong một template vì tham số câu hỏi chỉ lấy được từ cụm / alert đại diện, không lấy được từ kết quả câu khác.
    - Cụm không có phiên sshd (phiên su / sudo): ném lỗi, câu này không trả lời được.
    - Một phiên có đăng nhập cùng user từ HAI nguồn khác nhau trong ±60 giây: không biết nguồn nào là của phiên, phiên đó coi như
      không tìm được nguồn (Codex review 4.4a vòng 1, MAJOR 3).
    - Có quét từ nguồn phiên: FOUND. Record gồm alert đăng nhập đã cho ra nguồn đó (field src_ip) VÀ alert quét (field rule.id), để
      bằng chứng nối được phiên -> nguồn -> quét.
    - Không thấy quét mà có phiên không tìm được nguồn: ném lỗi (không biết nguồn đó là ai).
    `host_alert_count_in_window` = số alert của các nguồn phiên trong cửa sổ (gồm chính alert đăng nhập, nên > 0 khi có nguồn).
    """
    own, _ = _own_docs(params, ctx)
    sessions = [a for a in own if a["rule"]["id"] == "5501" and SSH_PROCESS.match(str(a.get("process") or ""))]
    if not sessions:
        raise ValueError("cụm không có phiên PAM 5501 mở bằng sshd: không có nguồn đăng nhập để tra")
    login_of: dict[str, Mapping[str, Any]] = {}  # nguồn -> alert đăng nhập đầu tiên cho ra nguồn đó
    unresolved = 0
    for s in sessions:
        user = s.get("dst_user") or s.get("user")
        t = parse_ts(s["@timestamp"])
        # end của store là biên MỞ: cộng _EPSILON để đăng nhập lệch đúng +60 giây vẫn được tính (Codex review vòng 1, MINOR 5).
        logins = [
            a for a in ctx.store.alerts_on_host(ctx.scenario, s["host"], t - SESSION_LOGIN_SLACK, t + SESSION_LOGIN_SLACK + _EPSILON)
            if is_ssh_login_success(a) and a.get("src_ip") and user and user in {a.get(f) for f in USER_FIELDS}
        ]
        sources = {a["src_ip"] for a in logins}
        if len(sources) == 1:
            login_of.setdefault(next(iter(sources)), logins[0])
        else:
            unresolved += 1  # không có đăng nhập, hoặc nhiều nguồn: không biết nguồn của phiên này
    first = min(parse_ts(a["@timestamp"]) for a in own)
    last = max(parse_ts(a["@timestamp"]) for a in own)
    # Biên trên gồm cả alert đăng nhập (lệch tối đa 60 giây sau phiên), để cửa sổ luôn có ít nhất quan sát đã cho ra nguồn.
    lo, hi = first - parse_window(params["window"]), last + SESSION_LOGIN_SLACK + _EPSILON
    scan_end = last + SESSION_LOGIN_SLACK  # quét: nửa mở như mọi template khác (Codex vòng 2, MINOR 4); chỉ đăng nhập gồm biên
    around: list[Mapping[str, Any]] = []
    seen: set[str] = set()
    scans_of: dict[str, list[Mapping[str, Any]]] = {}
    for ip in sorted(login_of):
        for a in ctx.store.alerts_from_source(ctx.scenario, ip, lo, hi):
            if a["doc_id"] not in seen:
                seen.add(a["doc_id"])
                around.append(a)
                if is_strong_scan_alert(a) and parse_ts(a["@timestamp"]) < scan_end:
                    scans_of.setdefault(ip, []).append(a)
    around.sort(key=lambda a: (parse_ts(a["@timestamp"]), a["doc_id"]))
    scans = sorted((a for group in scans_of.values() for a in group), key=lambda a: (parse_ts(a["@timestamp"]), a["doc_id"]))
    if not scans and unresolved:
        raise ValueError(
            f"{unresolved} / {len(sessions)} phiên sshd không có đúng một nguồn đăng nhập cùng user trong ±60 giây: không biết nguồn"
        )
    if not scans:
        return _source_hits(around, [], ctx)
    # Record theo CẶP (đăng nhập của nguồn, alert quét đầu tiên của nguồn đó), rồi các alert quét còn lại: slot chỉ giữ 2 bằng chứng,
    # nên hai record đầu luôn là một cặp đầy đủ phiên -> nguồn -> quét (Codex vòng 2, MINOR 3).
    index = ctx.store.index_for(ctx.scenario)
    pairs: list[Record] = []
    for ip in sorted(scans_of):
        first_scan = scans_of[ip][0]
        pairs += [Record(index, login_of[ip]["doc_id"], "src_ip", ip), Record(index, first_scan["doc_id"], "rule.id", first_scan["rule"]["id"])]
    paired = {r.doc_id for r in pairs}
    rest = [r for r in _source_hits(around, [a for a in scans if a["doc_id"] not in paired], ctx).records]
    return Hits([*pairs, *rest], total_hits=len(scans_of) + len(scans), host_alert_count_in_window=len(around))


# Nhóm Wazuh của thay đổi tài khoản / hệ thống. Thứ tự = thứ tự ưu tiên khi một alert khớp nhiều nhóm.
CHANGE_GROUPS: tuple[str, ...] = ("adduser", "account_changed", "syscheck", "config_changed")


@register("related_alerts", "host_changes_after_cluster")
def host_changes_after_cluster(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    """Thay đổi tài khoản / hệ thống trên host của cụm trong `[first_ts, last_ts + window)`, trừ alert của chính cụm (4.4a).

    Hậu quả của leo thang đặc quyền (review triage §5.3 q10): thêm user, đổi user, file hệ thống đổi, cài gói. Tool chỉ trả
    nhóm đã khớp; việc phân biệt "đổi tài khoản" với "đổi hệ thống" là của Fact Extractor. Không thấy thay đổi mà cửa sổ có
    alert thiếu rule.groups thì ném lỗi, như auth_failures_before_on_host.
    """
    cluster = ctx.store.cluster(params["cluster_id"])
    own, own_ids = _own_docs(params, ctx)
    lo = parse_ts(cluster["first_ts"])
    hi = parse_ts(cluster["last_ts"]) + parse_window(params["window"])
    alerts = [a for a in ctx.store.alerts_on_host(ctx.scenario, cluster["key"]["host"], lo, hi) if a["doc_id"] not in own_ids]
    index = ctx.store.index_for(ctx.scenario)
    records: list[Record] = []
    seen: set[tuple[str, str]] = set()
    changes = 0
    for a in alerts:
        groups = set(a["rule"].get("groups") or [])
        hit = next((g for g in CHANGE_GROUPS if g in groups), None)
        if hit is None:
            continue
        changes += 1
        key = (a["rule"]["id"], hit)
        if key not in seen:
            seen.add(key)
            records.append(Record(index, a["doc_id"], "rule.groups", hit))
    if not changes:
        unclassifiable = sum(1 for a in alerts if not a["rule"].get("groups"))
        if unclassifiable:
            raise ValueError(f"{unclassifiable} / {len(alerts)} alert trong cửa sổ thiếu rule.groups: không kết luận được 'không có thay đổi'")
    return Hits(records, total_hits=changes, host_alert_count_in_window=len(alerts))


# --- 4.4b (30/11): recon_scan v2 -------------------------------------------------------------------------------------
#
# Ba câu theo NGUỒN của cụm 5706 (sshd ghi IP của client kết nối tới, nên src_ip không mơ hồ chiều). Cùng một khuôn: alert của src_ip
# trong cửa sổ, trừ alert của chính cụm; lọc theo nhóm Wazuh; không thấy gì mà có alert thiếu rule.groups thì ném lỗi (không phân loại
# được nên không kết luận "không có"). `host_alert_count_in_window` = số alert của nguồn trong cửa sổ (đã loại alert của cụm), để nguồn
# không có alert nào ra UNRESOLVED (D2) chứ không phải "không có".

AUTH_SUCCESS_GROUP = "authentication_success"
RECON_GROUP = "recon"


def _source_window(params: Mapping[str, str], ctx: ToolContext, *, after_only: bool) -> list[Mapping[str, Any]]:
    _, own_ids = _own_docs(params, ctx)
    if after_only:
        lo, hi = parse_ts(params["from"]), parse_ts(params["to"]) + parse_window(params["window"])
    else:
        margin = parse_window(params["margin"])
        lo, hi = parse_ts(params["from"]) - margin, parse_ts(params["to"]) + margin
    return [a for a in ctx.store.alerts_from_source(ctx.scenario, params["src_ip"], lo, hi) if a["doc_id"] not in own_ids]


def _classified(alerts: list[Mapping[str, Any]], matches: list[Mapping[str, Any]], what: str, ctx: ToolContext) -> Hits:
    if not matches:
        unclassifiable = sum(1 for a in alerts if not a["rule"].get("groups"))
        if unclassifiable:
            raise ValueError(f"{unclassifiable} / {len(alerts)} alert của nguồn thiếu rule.groups: không kết luận được 'không có {what}'")
    return _source_hits(alerts, matches, ctx)


def is_ssh_activity(alert: Mapping[str, Any]) -> bool:
    groups = set(alert["rule"].get("groups") or [])
    return "sshd" in groups and RECON_GROUP not in groups


@register("related_alerts", "ssh_activity_from_source_after")
def ssh_activity_from_source_after(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    """Sau khi quét, nguồn có trao đổi SSH thật (đăng nhập, thất bại, ngắt phiên...) chứ không chỉ kết nối rồi bỏ (5706) không."""
    alerts = _source_window(params, ctx, after_only=True)
    return _classified(alerts, [a for a in alerts if is_ssh_activity(a)], "hoạt động SSH", ctx)


@register("related_alerts", "auth_failures_from_source")
def auth_failures_from_source(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    """Đăng nhập thất bại từ cùng nguồn trên mọi host quanh cụm (dò mật khẩu đi kèm quét)."""
    alerts = _source_window(params, ctx, after_only=False)
    return _classified(alerts, [a for a in alerts if is_auth_failure(a)], "đăng nhập thất bại", ctx)


@register("related_alerts", "auth_success_from_source_after")
def auth_success_from_source_after(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    """Đăng nhập thành công từ cùng nguồn trên mọi host SAU khi cụm quét bắt đầu."""
    alerts = _source_window(params, ctx, after_only=True)
    matches = [a for a in alerts if AUTH_SUCCESS_GROUP in set(a["rule"].get("groups") or [])]
    return _classified(alerts, matches, "đăng nhập thành công", ctx)


# --- 4.4c (30/11): web_scan v4 ---------------------------------------------------------------------------------------

WEB_ATTACK_SUCCESS_RULE_IDS = frozenset({"31106"})  # "A web attack returned code 200 (success)"


def is_web_followup(alert: Mapping[str, Any]) -> bool:
    return is_ssh_login_success(alert) or alert["rule"]["id"] in WEB_ATTACK_SUCCESS_RULE_IDS


@register("related_alerts", "web_followup_from_source")
def web_followup_from_source(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    """Sau khi dò web, cùng nguồn có đăng nhập sshd thành công hoặc tấn công web thành công (31106) trên bất kỳ host nào không.

    Dùng để CHẶN ĐÓNG cụm 31101, nên kết luận "không có" phải có căn cứ: cửa sổ nằm trong khoảng dữ liệu đã thu thập, host của cụm
    còn ghi log trong cửa sổ (`host_alert_count_in_window`), và alert của nguồn đều phân loại được. Cửa sổ chỉ nhìn SAU first_ts:
    đây là đánh giá hồi cứu (như q1 của tls_noise ±6 giờ), không dùng để chọn priority (C6).
    """
    cluster = ctx.store.cluster(params["cluster_id"])
    _, own_ids = _own_docs(params, ctx)
    lo, hi = parse_ts(params["from"]), parse_ts(params["to"]) + parse_window(params["window"])
    source = [a for a in ctx.store.alerts_from_source(ctx.scenario, params["src_ip"], lo, hi) if a["doc_id"] not in own_ids]
    matches = [a for a in source if is_web_followup(a)]
    # Bằng chứng DƯƠNG đã thu thập luôn được trả (FOUND), kể cả khi cửa sổ vượt khoảng dữ liệu: kiểm phủ dữ liệu chỉ cần trước khi
    # kết luận "không có" (Codex review 4.4c vòng 1, MAJOR 1).
    if not matches:
        data_lo, data_hi = ctx.store.collected_window(ctx.scenario)
        if lo < data_lo or hi > data_hi:
            raise ValueError(
                f"cửa sổ [{lo.isoformat()}, {hi.isoformat()}) vượt khoảng dữ liệu đã thu thập "
                f"[{data_lo.isoformat()}, {data_hi.isoformat()}]: không kết luận được là nguồn không làm gì tiếp"
            )
        unclassifiable = sum(1 for a in source if not a["rule"].get("groups"))
        if unclassifiable:
            raise ValueError(f"{unclassifiable} / {len(source)} alert của nguồn thiếu rule.groups: không kết luận được 'không có hành động tiếp'")
    host_alerts = [a for a in ctx.store.alerts_on_host(ctx.scenario, cluster["key"]["host"], lo, hi) if a["doc_id"] not in own_ids]
    hits = _source_hits(source, matches, ctx)
    return Hits(hits.records, total_hits=hits.total_hits, host_alert_count_in_window=len(host_alerts))


# --- 4.4d (30/11): tls_noise v4 --------------------------------------------------------------------------------------


@register("related_alerts", "same_signature_pair_before")
def same_signature_pair_before(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    """Cùng (src_ip, dst_ip, chữ ký) với một alert của cụm đã xuất hiện trong `window` TRƯỚC first_ts chưa (review §6.3 q7).

    Chỉ để analyst đọc: lỗi lặp lại nhiều ngày không chứng minh lành tính (malware cũng chạy định kỳ, review §6.5).
    Bằng chứng DƯƠNG đã thu thập luôn được trả (FOUND). Chỉ trước khi kết luận "chưa thấy" mới đòi đủ (Codex review 4.4d vòng 1):
    cửa sổ nằm trong khoảng dữ liệu, mọi alert của cụm có đủ src_ip / dst_ip / chữ ký, và không alert nào trước đó của nguồn thiếu dst_ip
    hay chữ ký (alert như vậy có thể chính là cặp cần tìm). `host_alert_count_in_window` = số alert của các src_ip của cụm trong cửa sổ
    (đã loại alert của cụm), để nguồn không có alert nào trước đó ra UNRESOLVED (D2).
    """
    own, own_ids = _own_docs(params, ctx)
    complete = [a for a in own if a.get("src_ip") and a.get("dst_ip") and a.get("suricata_signature")]
    first = min(parse_ts(a["@timestamp"]) for a in own)
    lo, hi = first - parse_window(params["window"]), first
    pairs = {(a["src_ip"], a["dst_ip"], a["suricata_signature"]) for a in complete}
    before: list[Mapping[str, Any]] = []
    for src in sorted({p[0] for p in pairs}):
        before += [a for a in ctx.store.alerts_from_source(ctx.scenario, src, lo, hi) if a["doc_id"] not in own_ids]
    before.sort(key=lambda a: (parse_ts(a["@timestamp"]), a["doc_id"]))
    matches = [a for a in before if (a.get("src_ip"), a.get("dst_ip"), a.get("suricata_signature")) in pairs]
    if not matches:
        incomplete = [a["doc_id"] for a in own if a not in complete]
        if incomplete:
            raise ValueError(f"{len(incomplete)} / {len(own)} alert của cụm thiếu src_ip, dst_ip hoặc chữ ký (ví dụ {incomplete[0]})")
        data_lo, _ = ctx.store.collected_window(ctx.scenario)
        if lo < data_lo:
            raise ValueError(f"cửa sổ bắt đầu {lo.isoformat()} trước dữ liệu đã thu thập ({data_lo.isoformat()}): không biết trước đó có gì")
        unknown = [a["doc_id"] for a in before if not (a.get("dst_ip") and a.get("suricata_signature"))]
        if unknown:
            raise ValueError(f"{len(unknown)} alert trước đó của nguồn thiếu dst_ip hoặc chữ ký (ví dụ {unknown[0]}): không loại trừ được")
    return _source_hits(before, matches, ctx)
