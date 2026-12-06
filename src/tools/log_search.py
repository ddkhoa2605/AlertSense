"""Tool `log_search` trên alert của một cụm (đặc tả: `src/tools/base.py:DEMO_SPECS`).

Template chỉ trả dữ kiện (`Hits`); `run()` của `base.py` lo trạng thái, cắt 50 record, cờ `untrusted`.
Không diễn giải (không trả NMAP / WIDE / SU_SUDO): Fact Extractor của Khoa suy ra giá trị slot từ record.

Các template tìm giá trị phân biệt trả MỘT record cho mỗi giá trị, lấy `doc_id` của alert đầu tiên có giá trị đó,
để `run()` cắt 50 không làm mất loại bằng chứng hiếm (một UA WPScan sau hàng trăm request Nmap).
`host_alert_count_in_window` = số alert của cụm (Admissibility, D2).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from src.tools.allowlist import approved_dns_domains, explain_dns_blockers
from src.tools.base import (
    MAX_RECORDS,
    SCANNER_UA_PATTERN,
    SCANNER_URL_PATTERN,
    Hits,
    Record,
    ToolContext,
    ToolContractError,
    register,
)
from src.tools.blockers import APT_SIGNATURE, DNS_TLD_SIGNATURES, GA_SIGNATURES
from src.tools.context_gate import explain_dns, mirror_authorized, note_alert_hosts
from src.tools.related_alerts import SURICATA_RULE, _resolver_check, is_known_noise

Alert = Mapping[str, Any]
# Thứ tự = thứ tự record: user_agent trước url, để url Nmap (/nmaplowercheck<số>, mỗi request một số) không đẩy
# UA WPScan ra khỏi 50 record đầu.
SIGNATURE_FIELDS = ("user_agent", "url")


def _text(alert: Alert, field: str) -> str | None:
    value = alert.get(field)
    return value if isinstance(value, str) and value.strip() else None


def _first_per_value(
    alerts: Sequence[Alert], index: str, fields: Sequence[str], keep: Callable[[str, str], bool]
) -> tuple[list[Record], int]:
    """Một record cho mỗi (field, value) phân biệt; trả kèm số lần khớp (alert, field).

    Đếm theo (alert, field), không theo alert: một alert có cả UA Nmap lẫn url /nmaplowercheck sinh 2 record, nên
    đếm theo alert sẽ ra total_hits < số record và `run()` báo lỗi lập trình. Với template một field, hai cách đếm
    trùng nhau. Record xếp theo thứ tự `fields` rồi theo thời gian xuất hiện đầu tiên."""
    first: dict[tuple[str, str], Record] = {}
    matches = 0
    for alert in alerts:  # đã sắp theo thời gian
        for field in fields:
            value = _text(alert, field)
            if value is not None and keep(field, value):
                matches += 1
                first.setdefault((field, value), Record(index, alert["doc_id"], field, value))
    records = [r for field in fields for (f, _), r in first.items() if f == field]
    return records, matches


def _cluster_alerts(params: Mapping[str, str], ctx: ToolContext) -> tuple[Sequence[Alert], str]:
    return ctx.store.alerts_in_cluster(params["cluster_id"]), ctx.store.index_for(ctx.scenario)


@register("log_search", "scanner_signature_in_cluster")
def scanner_signature_in_cluster(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    alerts, index = _cluster_alerts(params, ctx)
    patterns = {"user_agent": SCANNER_UA_PATTERN.search, "url": SCANNER_URL_PATTERN.match}
    records, matched = _first_per_value(
        alerts, index, SIGNATURE_FIELDS, lambda field, value: bool(patterns[field](value))
    )
    return Hits(records, total_hits=matched, host_alert_count_in_window=len(alerts))


@register("log_search", "distinct_urls_in_cluster")
def distinct_urls_in_cluster(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    alerts, index = _cluster_alerts(params, ctx)
    records, _ = _first_per_value(alerts, index, ("url",), lambda _field, _value: True)
    # total_hits = số url phân biệt (mặc định len(records)): Fact Extractor đếm url khác nhau để ra WIDE / NARROW.
    return Hits(records, host_alert_count_in_window=len(alerts))


@register("log_search", "session_process")
def session_process(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    alerts, index = _cluster_alerts(params, ctx)
    records, with_process = _first_per_value(alerts, index, ("process",), lambda _field, _value: True)
    return Hits(records, total_hits=with_process, host_alert_count_in_window=len(alerts))


@register("log_search", "alerts_in_cluster_count")
def alerts_in_cluster_count(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    cluster = ctx.store.cluster(params["cluster_id"])
    if cluster["scenario"] != ctx.scenario or cluster["split"] != ctx.split:
        raise ToolContractError("cụm không thuộc scenario / split của ToolContext")
    alerts, index = _cluster_alerts(params, ctx)
    return Hits(
        [Record(index, a["doc_id"], "rule.id", a["rule"]["id"]) for a in alerts],
        total_hits=len(alerts),
        host_alert_count_in_window=len(alerts),
    )


@register("log_search", "alerts_without_signature_in_cluster")
def alerts_without_signature_in_cluster(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    """Alert trong cụm thiếu chữ ký Suricata (M2b, Codex review 27/11).

    Vì sao cần: `select_family` chỉ xét `cluster["suricata_signatures"]`, mà pre-triage đã bỏ chữ ký null khỏi danh sách đó.
    Một cụm gồm một alert "TLS invalid" và một alert chữ ký null vẫn khớp family `tls_noise` và các alert null đó bị loại
    khỏi mọi truy vấn theo cụm, nên cụm sẽ được đóng dù còn dữ kiện chưa biết. Câu này là dữ kiện thuần (đếm alert thiếu
    chữ ký), không mang kiến thức allowlist của family nào.
    """
    alerts, index = _cluster_alerts(params, ctx)
    missing = [a for a in alerts if not a.get("suricata_signature")]
    return Hits(
        [Record(index, a["doc_id"], "rule.id", a["rule"]["id"]) for a in missing],
        total_hits=len(missing),
        host_alert_count_in_window=len(alerts),
    )


SERVICE_ACCOUNT_TYPE = "service_account"


@register("log_search", "service_account_transition_in_cluster")
def service_account_transition_in_cluster(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    """Alert đổi user / sudo của cụm mà người thực hiện (`src_user`) là tài khoản dịch vụ trong CMDB (4.4a, 30/11).

    Không có alert nào mang src_user, hoặc có src_user không tra được mà không thấy tài khoản dịch vụ nào: ném lỗi (ERROR, slot
    UNRESOLVED) vì "không phải tài khoản dịch vụ" khi đó là đoán. Thấy ít nhất một tài khoản dịch vụ thì vẫn FOUND.
    """
    if ctx.cmdb is None:
        raise ToolContractError("log_search/service_account_transition_in_cluster cần ToolContext.cmdb (SimulatedCMDB)")
    alerts, index = _cluster_alerts(params, ctx)
    # Chỉ tính alert biết CẢ người thực hiện lẫn tài khoản đích, và hai tài khoản khác nhau: thiếu đích hoặc đích trùng nguồn thì
    # không phải "đổi sang user khác" (Codex review 4.4a vòng 2, MAJOR 1).
    actors = [a for a in alerts
              if _text(a, "src_user") is not None and _text(a, "dst_user") is not None and a["src_user"] != a["dst_user"]]
    if not actors:
        raise ValueError(f"không alert nào trong {len(alerts)} alert của cụm có src_user và dst_user khác nhau: không biết ai đổi sang ai")
    service: list[Alert] = []
    unknown = 0
    for a in actors:
        profile = ctx.cmdb.asset_lookup(a["src_user"])
        if profile is None:
            unknown += 1
        elif profile.get("account_type") == SERVICE_ACCOUNT_TYPE:
            service.append(a)
    if not service and unknown:
        raise ValueError(f"{unknown} / {len(actors)} src_user không có trong CMDB: không kết luận được là không có tài khoản dịch vụ")
    records, matched = _first_per_value(service, index, ("src_user",), lambda _field, _value: True)
    return Hits(records, total_hits=matched, host_alert_count_in_window=len(alerts))


@register("log_search", "commands_in_cluster")
def commands_in_cluster(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    """Các lệnh sudo phân biệt của cụm (4.4a). command_line do người chạy lệnh gõ, nên record mang cờ untrusted (run())."""
    alerts, index = _cluster_alerts(params, ctx)
    records, with_command = _first_per_value(alerts, index, ("command_line",), lambda _field, _value: True)
    # run() cắt còn MAX_RECORDS: lệnh bị cắt có thể là lệnh nhóm cao nhất, khi đó Fact Extractor phân loại sai mà không biết (Codex
    # review 4.4a vòng 1, MINOR 4). Nhiều lệnh phân biệt hơn mức đó thì không kết luận.
    if len(records) > MAX_RECORDS:
        raise ValueError(f"{len(records)} lệnh phân biệt, quá {MAX_RECORDS}: phân loại trên phần bị cắt sẽ sai")
    return Hits(records, total_hits=with_command, host_alert_count_in_window=len(alerts))


@register("log_search", "all_urls_in_cluster")
def all_urls_in_cluster(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    """Mọi url phân biệt của cụm, chỉ khi biết đủ (4.4c): alert thiếu url hoặc quá MAX_RECORDS url thì ném lỗi (UNRESOLVED)."""
    alerts, index = _cluster_alerts(params, ctx)
    missing = [a["doc_id"] for a in alerts if _text(a, "url") is None]
    if missing:
        raise ValueError(f"{len(missing)} / {len(alerts)} alert của cụm thiếu url (ví dụ {missing[0]}): không biết đủ mọi request")
    records, _ = _first_per_value(alerts, index, ("url",), lambda _field, _value: True)
    if len(records) > MAX_RECORDS:
        raise ValueError(f"{len(records)} url phân biệt, quá {MAX_RECORDS}: phần bị cắt có thể là url lạ")
    note_alert_hosts(alerts)  # cho cổng known_application_behavior biết URL đến từ host nào (không đổi kết quả của tool)
    return Hits(records, host_alert_count_in_window=len(alerts))


@register("log_search", "signatures_in_cluster")
def signatures_in_cluster(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    """Mọi chữ ký Suricata phân biệt của cụm, chỉ khi biết đủ (4.4d): alert thiếu chữ ký hoặc quá MAX_RECORDS chữ ký thì ném lỗi."""
    alerts, index = _cluster_alerts(params, ctx)
    missing = [a["doc_id"] for a in alerts if _text(a, "suricata_signature") is None]
    if missing:
        raise ValueError(f"{len(missing)} / {len(alerts)} alert của cụm thiếu chữ ký (ví dụ {missing[0]}): không biết đủ mọi chữ ký")
    records, _ = _first_per_value(alerts, index, ("suricata_signature",), lambda _field, _value: True)
    if len(records) > MAX_RECORDS:
        raise ValueError(f"{len(records)} chữ ký phân biệt, quá {MAX_RECORDS}: phần bị cắt có thể là chữ ký lạ")
    return Hits(records, host_alert_count_in_window=len(alerts))


def _signature_of(alert: Alert) -> str | None:
    return _text(alert, "suricata_signature") if alert["rule"]["id"] == SURICATA_RULE else None


def _require_signatures(alerts: Sequence[Alert]) -> None:
    """Alert Suricata thiếu chữ ký thì không biết nó có phải DNS / APT hay không: ném lỗi (UNRESOLVED), không coi là "không có"."""
    missing = [a["doc_id"] for a in alerts if a["rule"]["id"] == SURICATA_RULE and _signature_of(a) is None]
    if missing:
        raise ValueError(f"{len(missing)} / {len(alerts)} alert của cụm thiếu chữ ký (ví dụ {missing[0]}): không biết đủ mọi chữ ký")


@register("log_search", "dns_in_cluster_explained")
def dns_in_cluster_explained(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    """Alert DNS (chữ ký DNS TLD hoặc `.ga`) CỦA CHÍNH CỤM, đã giải thích hay chưa (R42, family suricata_mixed).

    Cùng bộ luật R41 với `blockers_breakdown` (miền đã duyệt, đủ mọi câu truy vấn, kiểu A / AAAA, hình dạng tên, đích là resolver nội bộ đã duyệt,
    trần 20 alert chặn và 6 tên phân biệt mỗi mục), nhưng áp cho alert của cụm thay vì alert quanh cụm. Đầu vào của luật là MỌI alert của cụm không
    thuộc `is_known_noise` (không lọc DNS trước rồi mới đếm trần: nếu không thì chia nhỏ theo loại sẽ lách được trần). Chữ ký `.ga` không có đường được
    giải thích. Alert thiếu chữ ký thì ném lỗi.

    Record: `dns_query` và `dst_ip` của mỗi alert DNS ĐÃ giải thích (để analyst và Verifier thấy hỏi gì, qua máy nào), và MỘT record `suricata_signature`
    cho mỗi chữ ký DNS còn alert CHƯA giải thích. Không có alert DNS nào trong cụm thì không có record (NONE)."""
    alerts, index = _cluster_alerts(params, ctx)
    _require_signatures(alerts)
    blockers = [a for a in alerts if not is_known_noise(a)]
    explained = explain_dns(blockers, lambda: explain_dns_blockers(blockers, _resolver_check(ctx), approved_dns_domains(), DNS_TLD_SIGNATURES))
    dns_signatures = DNS_TLD_SIGNATURES | GA_SIGNATURES
    names: dict[str, Alert] = {}
    resolvers: dict[str, Alert] = {}
    unexplained: dict[str, Alert] = {}
    for a in alerts:
        signature = _signature_of(a)
        if signature not in dns_signatures:
            continue
        if a["doc_id"] in explained:
            names.setdefault(a["dns_query"], a)
            resolvers.setdefault(a["dst_ip"], a)
        else:
            unexplained.setdefault(signature, a)
    records = [Record(index, a["doc_id"], "suricata_signature", s) for s, a in sorted(unexplained.items())]
    records += [Record(index, a["doc_id"], "dns_query", n) for n, a in sorted(names.items())]
    records += [Record(index, a["doc_id"], "dst_ip", ip) for ip, a in sorted(resolvers.items())]
    if len(records) > MAX_RECORDS:
        raise ValueError(f"{len(records)} record phân biệt, quá {MAX_RECORDS}: không trả một phần")
    return Hits(records, total_hits=len(records), host_alert_count_in_window=len(alerts))


@register("log_search", "apt_in_cluster_explained")
def apt_in_cluster_explained(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    """Alert APT User-Agent CỦA CHÍNH CỤM, đã được allowlist mirror xác nhận hay chưa (R42, family suricata_mixed).

    Dùng đúng `allowlisted_mirror` (R30): Host header VÀ IP đích cùng một mục allowlist, kho dùng chung (PPA) phải đúng đường dẫn đã duyệt. Chữ ký APT
    chỉ chọn cụm vào family, không chứng minh từng alert là cập nhật gói (User-Agent và Host header do client đặt). Alert thiếu chữ ký thì ném lỗi.

    Record: `http_hostname` của mỗi alert APT ĐÃ xác nhận, và MỘT record `suricata_signature` nếu còn alert APT CHƯA xác nhận. Không có alert APT thì
    không có record (NONE)."""
    alerts, index = _cluster_alerts(params, ctx)
    _require_signatures(alerts)
    hosts: dict[str, Alert] = {}
    unverified: Alert | None = None
    for a in alerts:
        if _signature_of(a) != APT_SIGNATURE:
            continue
        if mirror_authorized(a):
            hosts.setdefault(a["http_hostname"], a)
        elif unverified is None:
            unverified = a
    records = [Record(index, a["doc_id"], "http_hostname", h) for h, a in sorted(hosts.items())]
    if unverified is not None:
        records.insert(0, Record(index, unverified["doc_id"], "suricata_signature", APT_SIGNATURE))
    if len(records) > MAX_RECORDS:
        raise ValueError(f"{len(records)} record phân biệt, quá {MAX_RECORDS}: không trả một phần")
    return Hits(records, total_hits=len(records), host_alert_count_in_window=len(alerts))


@register("log_search", "alerts_not_known_noise_in_cluster")
def alerts_not_known_noise_in_cluster(params: Mapping[str, str], ctx: ToolContext) -> Hits:
    """Alert của chính cụm KHÔNG phải nhiễu đã biết (family infra_noise, 29/11).

    Chữ ký APT chỉ chọn cụm vào family; nó không chứng minh từng alert là cập nhật gói tới kho chính thức (User-Agent và Host header
    do client tự đặt). Câu này kiểm đúng điều đó bằng cùng định nghĩa `is_known_noise` mà câu chặn đóng quanh cụm dùng, nên hai câu
    không bao giờ hiểu "nhiễu" khác nhau. Alert thiếu chữ ký không phải nhiễu (is_known_noise trả False), tức cũng FOUND ở đây.
    """
    alerts, index = _cluster_alerts(params, ctx)
    odd = [a for a in alerts if not is_known_noise(a)]
    return Hits(
        [Record(index, a["doc_id"], "rule.id", a["rule"]["id"]) for a in odd],
        total_hits=len(odd),
        host_alert_count_in_window=len(alerts),
    )
