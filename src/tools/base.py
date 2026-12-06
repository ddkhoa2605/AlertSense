"""Khung tool chỉ đọc (D1.3).

Chia việc:
- `DEMO_SPECS`: các query template được đăng ký cùng kiểu dữ liệu, registry và `run()`.
- `AlertStore` đọc alert và cụm; các hàm thân đăng ký bằng `@register(...)`.

Hợp đồng đầu ra: `contracts/tool_result.json`. Template chỉ trả **dữ kiện** (`Hits`); `run()` lo phần chung:
trạng thái FOUND / NONE / ERROR / TIMEOUT, cắt còn `MAX_RECORDS`, cờ `untrusted`, `query_hash`, đo thời gian.
Template KHÔNG diễn giải (không trả NMAP, WIDE, SSH…): giá trị slot do Fact Extractor của Khoa suy ra.

Cách Investigation (Khoa) gọi:

    ctx = ToolContext(store=store, cmdb=cmdb, scenario="russellmitchell", split="dev")
    result = run("log_search", "scanner_signature_in_cluster", {"cluster_id": "cl-russellmitchell-31"}, ctx)
    # result là dict đúng contracts/tool_result.json
"""

from __future__ import annotations

import contextvars
import hashlib
import json
import re
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Protocol

from src.context_registry.runtime import cluster_scope
from src.observability.trace import trace_tool

MAX_RECORDS = 50
DEFAULT_TIMEOUT_S = 5.0
# Bao gồm các trường untrusted của NormalizedAlert và dns_queries dự kiến trong #180.
UNTRUSTED_FIELDS = frozenset(
    {"full_log", "url", "user_agent", "command_line", "http_hostname", "dns_query", "dns_queries"}
)

Scalar = str | int | float | bool


# --- Kiểu dữ liệu -------------------------------------------------------------------------


@dataclass(frozen=True)
class Record:
    """Một dữ kiện: giá trị `field` của bản ghi `doc_id` trong `index`. `value` không bao giờ None."""

    index: str  # alerts-<split>-<scenario> | cmdb | ti
    doc_id: str
    field: str  # đường dẫn dạng chấm: rule.id, url, process, account_type
    value: Scalar


@dataclass(frozen=True)
class Hits:
    """Thứ một template trả về. `records` có thể dài hơn MAX_RECORDS; `run()` tự cắt."""

    records: Sequence[Record]
    # None = dùng len(records). Đặt khi template đếm được tổng mà không dựng hết record.
    total_hits: int | None = None
    # Số alert (mọi rule) của host trong cửa sổ truy vấn; template theo cụm: số alert của cụm.
    # None với asset_lookup / ti_lookup. Admissibility dựa vào trường này (D2).
    host_alert_count_in_window: int | None = None


class AlertStore(Protocol):
    """Nguồn alert đã qua guard. Bản demo (Quân): đọc file normalized vào bộ nhớ; sau thay bằng OpenSearch."""

    def cluster(self, cluster_id: str) -> Mapping[str, Any]:
        """Bản ghi Cluster (contracts/cluster.json). KeyError nếu không có."""
        ...

    def alerts_in_cluster(self, cluster_id: str) -> Sequence[Mapping[str, Any]]:
        """Các NormalizedAlert thuộc cụm, sắp theo (@timestamp, doc_id)."""
        ...

    def alerts_on_host(
        self, scenario: str, host: str, start: datetime, end: datetime
    ) -> Sequence[Mapping[str, Any]]:
        """NormalizedAlert của `host` trong `scenario`, start <= @timestamp < end, sắp theo (@timestamp, doc_id).
        Lọc theo scenario vì token HOST_ có thể trùng giữa các kịch bản cùng tên máy."""
        ...

    def alerts_from_source(
        self, scenario: str, src_ip: str, start: datetime, end: datetime
    ) -> Sequence[Mapping[str, Any]]:
        """NormalizedAlert có `src_ip` trong `scenario`, start <= @timestamp < end, mọi host, sắp theo (@timestamp, doc_id).
        Alert không có src_ip không bao giờ khớp. Dùng cho hosts_touched_by_source (D1.3c)."""
        ...

    def alerts_to_destination(
        self, scenario: str, dst_ip: str, start: datetime, end: datetime
    ) -> Sequence[Mapping[str, Any]]:
        """NormalizedAlert có `dst_ip` trong `scenario`, start <= @timestamp < end, mọi host, sắp theo (@timestamp, doc_id).

        Chiều ngược của `alerts_from_source`. Cần cho câu chặn đóng: một IP đáng ngờ có thể xuất hiện ở phía ĐÍCH của một
        alert do máy thứ ba gửi tới (M2b, Codex review 27/11), và truy vấn một chiều sẽ bỏ lọt đúng alert đó.
        """
        ...

    def collected_window(self, scenario: str) -> tuple[datetime, datetime]:
        """Khoảng thời gian dữ liệu ĐÃ THU THẬP của kịch bản: (sớm nhất, muộn nhất).

        Khác mọi phương thức trên: đây là dữ kiện về NGUỒN DỮ LIỆU, không phải truy vấn alert. Một câu hỏi chỉ được kết
        luận "không có X trong cửa sổ" khi cửa sổ đó nằm trong khoảng này; ngoài khoảng thì "không thấy" là do thiếu dữ
        liệu (M2b, Codex review 27/11). Bản demo suy ra từ min / max timestamp của kịch bản vì AIT-ADS là bộ dữ liệu
        tĩnh; bản thật nên lấy từ mốc ingest (checkpoint) để không nhầm "chưa có alert" với "chưa thu thập".
        """
        ...

    def index_for(self, scenario: str) -> str:
        """alerts-<split>-<scenario>, cùng quy ước với B1.3 và Verifier."""
        ...


@dataclass(frozen=True)
class ToolContext:
    store: AlertStore
    scenario: str  # kịch bản của cụm đang điều tra
    split: str  # dev | val | test
    cmdb: Any = None  # src.context.SimulatedCMDB, cho asset_lookup


@dataclass(frozen=True)
class TemplateSpec:
    tool: str  # một giá trị của question_template.json#/$defs/tool
    template_id: str
    params: tuple[str, ...]  # đúng bộ khóa tham số, không thừa không thiếu
    summary: str
    records: str  # mỗi record là gì
    window: str  # host_alert_count_in_window tính trên gì


TemplateFn = Callable[[Mapping[str, str], ToolContext], Hits]


class ToolContractError(ValueError):
    """Lỗi lập trình (template không tồn tại, sai bộ tham số): raise, không đổi thành status ERROR."""


# --- Đặc tả query template (tên khớp docs/families.yaml, PR #94) ---------------------------

# Rule "quét / tấn công web" dùng cho related_alerts. Bản sao selector web_scan trong docs/families.yaml;
# 86601 chỉ tính khi chữ ký chứa "nmap" (suricata_signature).
WEB_SCAN_RULE_IDS = frozenset({"31101", "31151", "31104", "31122", "31516", "30305", "30306"})
NMAP_SIGNATURE = re.compile(r"(?i)\bnmap\b")  # chữ ký Suricata ("ET SCAN Possible Nmap User-Agent Observed")
# Cùng mẫu với facts.py: chỉ nhận công cụ quét ghi tên nguyên từ. "unmapped.png", "snmapp-monitor" không phải Nmap.
SCANNER_UA_PATTERN = re.compile(r"(?i)\b(?:nmap|wpscan)\b")
SCANNER_URL_PATTERN = re.compile(r"(?i)^/nmaplowercheck\d*")

DEMO_SPECS: tuple[TemplateSpec, ...] = (
    TemplateSpec(
        tool="log_search",
        template_id="scanner_signature_in_cluster",
        params=("cluster_id",),
        summary=(
            "Alert trong cụm có user_agent khớp SCANNER_UA_PATTERN (`(?i)\\b(?:nmap|wpscan)\\b`) hoặc url khớp "
            "SCANNER_URL_PATTERN (`(?i)^/nmaplowercheck\\d*`). Dùng đúng hai mẫu này, không tự nới thành chuỗi con."
        ),
        records=(
            "MỘT record cho mỗi cặp (field, value) phân biệt, lấy doc_id của alert đầu tiên có cặp đó; "
            "field = user_agent hoặc url, value = chuỗi gốc (untrusted). total_hits = số alert khớp. "
            "Không trả theo thời gian cắt 50: cụm wpscan có thể có 50 alert Nmap đứng trước alert WPScan."
        ),
        window="số alert của cụm",
    ),
    TemplateSpec(
        tool="log_search",
        template_id="distinct_urls_in_cluster",
        params=("cluster_id",),
        summary="Các url khác nhau trong cụm (bỏ null / rỗng).",
        records="một record cho mỗi url phân biệt, lấy alert đầu tiên có url đó; field = url.",
        window="số alert của cụm",
    ),
    TemplateSpec(
        tool="log_search",
        template_id="session_process",
        params=("cluster_id",),
        summary="Tiến trình mở / đóng phiên PAM của các alert trong cụm (5501, 5502).",
        records=(
            "MỘT record cho mỗi giá trị process phân biệt (su, sudo, sshd…), lấy doc_id của alert đầu tiên có "
            "giá trị đó; field = process. total_hits = số alert có process."
        ),
        window="số alert của cụm",
    ),
    TemplateSpec(
        tool="log_search",
        template_id="alerts_in_cluster_count",
        params=("cluster_id",),
        summary="Đếm alert trong cụm.",
        records="mỗi alert một record có field = rule.id; total_hits = số alert của cụm.",
        window="số alert của cụm",
    ),
    TemplateSpec(
        tool="log_search",
        template_id="alerts_without_signature_in_cluster",
        params=("cluster_id",),
        summary=(
            "Alert trong cụm KHÔNG có chữ ký Suricata (suricata_signature null hoặc rỗng). Dùng cho family chọn cụm bằng chữ "
            "ký: `cluster.suricata_signatures` do pre-triage dựng đã BỎ các chữ ký null (src/pretriage/cluster.py), nên một "
            "cụm có alert chưa biết chữ ký vẫn khớp selector. FOUND nghĩa là cụm còn alert chưa giải thích được, không được "
            "đóng. Rule không phải Suricata luôn FOUND (mọi alert đều không có chữ ký), nên chỉ hỏi câu này cho 86601."
        ),
        records="MỘT record cho mỗi alert thiếu chữ ký; field = rule.id. total_hits = số alert thiếu chữ ký.",
        window="số alert của cụm",
    ),
    TemplateSpec(
        tool="log_search",
        template_id="alerts_not_known_noise_in_cluster",
        params=("cluster_id",),
        summary=(
            "Alert của CHÍNH cụm không thuộc nhiễu đã biết (related_alerts.is_known_noise): APT không qua allowlist mirror ĐÃ PHÊ DUYỆT (assurance AUTHORIZED, A4b; R30: Host "
            "header VÀ dst_ip, cộng đường dẫn kho với máy chủ nhiều kho), "
            "chữ ký khác, hoặc thiếu chữ ký. Cần cho family chọn cụm bằng chữ ký APT: chữ ký chỉ CHỌN cụm, còn việc từng alert "
            "của cụm có thật là nhiễu hay không phải kiểm theo nội dung (Host header VÀ dst_ip); suspicious_alerts_around_cluster loại alert của cụm nên không kiểm thay được. FOUND = không đóng."
        ),
        records="MỘT record cho mỗi alert không phải nhiễu đã biết; field = rule.id. total_hits = số alert đó.",
        window="số alert của cụm",
    ),
    TemplateSpec(
        tool="related_alerts",
        template_id="same_source_scan_alerts",
        params=("src_ip", "host", "from", "to", "margin", "rule_id"),
        summary=(
            "Alert quét / tấn công web có rule KHÁC `rule_id` (rule của cụm đang điều tra), cùng src_ip, cùng host, "
            "trong [from - margin, to + margin) (nửa mở: alert đúng `to + margin` không tính). Quét = WEB_SCAN_RULE_IDS hoặc 86601 có chữ ký nmap. "
            "Phải loại rule của cụm, nếu không mọi cụm (kể cả benign) đều tự khớp chính alert của mình."
        ),
        records="field = rule.id; value = rule id của alert khớp.",
        window="mọi alert của host trong [from - margin, to + margin)",
    ),
    TemplateSpec(
        tool="related_alerts",
        template_id="scan_alerts_before_on_host",
        params=("host", "before", "window"),
        summary="Alert quét / tấn công web trên host, mọi nguồn, trong [before - window, before).",
        records="field = rule.id; value = rule id của alert khớp.",
        window="mọi alert của host trong [before - window, before)",
    ),
    TemplateSpec(
        tool="related_alerts",
        template_id="priv_events_before_on_host",
        params=("host", "before", "window"),
        summary="Alert su / sudo / đổi user trên host trong [before - window, before).",
        records="field = rule.id cho su / sudo / đổi user; field = process cho phiên PAM su / sudo.",
        window="mọi alert của host trong [before - window, before)",
    ),
    TemplateSpec(
        tool="related_alerts",
        template_id="hosts_touched_by_source",
        params=("src_ip", "from", "to", "margin"),
        summary=(
            "Các host khác nhau có alert (mọi rule) từ cùng src_ip trong [from - margin, to + margin) (nửa mở như mọi template khác), tính trên toàn "
            "kịch bản. Gồm cả alert của chính cụm đang điều tra, nên kết quả luôn có ít nhất host của cụm. "
            "Dùng để phân biệt một nguồn quét ngang nhiều host với một nguồn chỉ chạm một vài host."
        ),
        records=(
            "MỘT record cho mỗi host phân biệt, lấy doc_id của alert đầu tiên của host đó; field = host, "
            "value = token host (không untrusted). total_hits = số alert của nguồn trong cửa sổ."
        ),
        window="mọi alert của src_ip trong [from - margin, to + margin)",
    ),
    TemplateSpec(
        tool="related_alerts",
        template_id="peer_breadth_by_source",
        params=("src_ip", "from", "to", "margin"),
        summary=(
            "Độ rộng của nguồn trong [from - margin, to + margin), toàn kịch bản: IP đối tác khác nhau của alert Suricata 86601 (cả hai chiều) "
            "(host của chúng là cảm biến) và host khác nhau của mọi alert còn lại. Không hợp nhất hai loại token, nên tổng là CẬN TRÊN. "
            "Lỗi khi alert 86601 nào thiếu dst_ip, hoặc cửa sổ vượt dữ liệu đã thu mà mới thấy dưới 3 peer (A2a)."
        ),
        records=(
            "MỘT record cho mỗi peer phân biệt, lấy doc_id của alert đầu tiên; field = dst_ip hoặc src_ip (alert 86601, theo chiều) hoặc host (alert khác), "
            "value = token (không untrusted). total_hits = số alert được xét trong cửa sổ."
        ),
        window="mọi alert có src_ip = nguồn, cùng alert 86601 có dst_ip = nguồn, trong [from - margin, to + margin)",
    ),
    TemplateSpec(
        tool="related_alerts",
        template_id="auth_failures_before_on_host",
        params=("host", "before", "window", "user"),
        summary=(
            "Alert đăng nhập thất bại trên host trong [before - window, before), của CÙNG `user` (so với user, src_user, dst_user "
            "của alert thất bại) hoặc của alert thất bại không ghi user nào (không loại trừ được nên vẫn tính). "
            "Thất bại = alert có rule.groups chứa `authentication_failed` hoặc `authentication_failures` "
            "(Wazuh: sshd 5710 / 5712 / 5716 / 5720, PAM 5503 / 5551, syslog 2501, Dovecot 9705 / 9751). "
            "4.4a (30/11): thêm `user`; bản cũ đếm mọi user nên thất bại của user A làm chứng cho phiên của user B (review triage §5.2)."
        ),
        records="field = rule.id; value = rule id của alert thất bại.",
        window="mọi alert của host trong [before - window, before)",
    ),
    TemplateSpec(
        tool="related_alerts",
        template_id="scan_alerts_from_source",
        params=("src_ip", "from", "to", "margin", "cluster_id"),
        summary=(
            "Alert quét / tấn công web từ cùng src_ip trên BẤT KỲ host nào trong [from - margin, to + margin) (nửa mở), "
            "trừ alert của chính cụm `cluster_id`. Quét = WEB_SCAN_RULE_IDS hoặc 86601 có chữ ký nmap, cùng định nghĩa "
            "với same_source_scan_alerts. Khác same_source_scan_alerts ở hai điểm: không khoá theo host (nguồn quét ngang "
            "nhiều máy vẫn thấy) và loại theo doc_id của cụm chứ không theo rule_id (cụm 86601 và alert Nmap của cùng "
            "nguồn đều là rule 86601, loại theo rule sẽ bỏ mất đúng bằng chứng cần tìm)."
        ),
        records=(
            "MỘT record cho mỗi cặp (rule.id, host) phân biệt, lấy doc_id của alert đầu tiên có cặp đó; field = rule.id. "
            "total_hits = số alert khớp."
        ),
        window="mọi alert của src_ip trong [from - margin, to + margin)",
    ),
    TemplateSpec(
        tool="related_alerts",
        template_id="observation_coverage",
        params=("from", "to", "margin", "cluster_id"),
        summary=(
            "Coverage gate B (05/12): declared + operational + data coverage (config/coverage.yaml) phủ TRỌN [from - margin, to + margin) cho MỌI nguồn trong "
            "inventory đã khai báo của kịch bản (không chỉ cảm biến đã ghi alert của cụm `cluster_id`), và mọi cảm biến của cụm nằm trong inventory. Mỗi lớp là "
            "mục AUTHORIZED riêng (provenance và evidence bắt buộc); chỉ có declared thì KHÔNG đủ. Dùng để cho phép coi \"không thấy alert khác\" là bằng "
            "chứng: luồng alert không tự chứng minh nguồn còn sống. NÉM LỖI (slot UNRESOLVED) khi thiếu một lớp của một nguồn, khi cụm không có alert nào, "
            "hoặc khi cửa sổ vượt khoảng dữ liệu đã thu thập (không dùng dữ liệu chưa có; kết luận lại khi dữ liệu tới). Bản v0: operational / data là khẳng "
            "định của người phê duyệt, chưa tự đo; chưa kiểm phạm vi mạng của từng nguồn."
        ),
        records=(
            "MỘT record cho mỗi cảm biến phân biệt của cụm, lấy doc_id của alert đầu tiên của cụm do cảm biến đó ghi; field = host, value = cảm biến. "
            "total_hits = số nguồn trong inventory đã được xác minh (có thể nhiều hơn số record: nguồn im lặng không có alert để trích)."
        ),
        window="số alert của cụm",
    ),
    TemplateSpec(
        tool="related_alerts",
        template_id="suspicious_alerts_around_cluster",
        params=("from", "to", "margin", "cluster_id"),
        summary=(
            "Alert KHÔNG thuộc nhiễu đã biết, của BẤT KỲ IP nào cụm `cluster_id` có liên quan (mọi src_ip và dst_ip của alert "
            "trong cụm), trên bất kỳ host nào, trong [from - margin, to + margin) (nửa mở), trừ alert của chính cụm. Nhiễu đã "
            "biết (related_alerts.is_known_noise) CHỈ gồm rule 52507 / 80730 (D1.8 đã duyệt), rule 86601 có chữ ký khớp "
            "NOISE_SIGNATURE_PATTERNS (đúng hai chữ ký TLS invalid), alert APT có Host header VÀ dst_ip (VÀ đường dẫn kho, với "
            "máy chủ nhiều kho như Launchpad) thuộc allowlist mirror ĐÃ PHÊ DUYỆT (AUTHORIZED, A4b; R30). Mọi rule hoặc chữ ký khác đều tính là đáng ngờ, kể cả APT không qua allowlist và MỌI truy vấn DNS. "
            "Đây là câu CHẶN ĐÓNG nên: (a) tra mỗi IP theo CẢ chiều nguồn và chiều đích rồi khử trùng theo doc_id — một IP "
            "đáng ngờ có thể chỉ xuất hiện ở phía đích của alert do máy thứ ba gửi tới; (b) NÉM LỖI khi cửa sổ vượt khoảng dữ "
            "liệu đã thu thập, vì khi đó 'không thấy gì' là do thiếu dữ liệu; (c) NÉM LỖI khi alert nào của cụm thiếu src_ip "
            "hoặc dst_ip, vì khi đó không biết đủ các bên liên quan."
        ),
        records=(
            "MỘT record cho mỗi cặp (rule.id, host) phân biệt, lấy doc_id của alert đầu tiên có cặp đó; field = rule.id. "
            "total_hits = số alert khớp."
        ),
        window="alert của các IP liên quan trong [from - margin, to + margin), ĐÃ LOẠI alert của chính cụm",
    ),
    TemplateSpec(
        tool="related_alerts",
        template_id="blockers_in_observed_window",
        params=("from", "to", "margin", "cluster_id"),
        summary=(
            "Như blockers_breakdown (cùng tập alert chặn, gom theo LOẠI, cùng kiểm alert của cụm đủ hai phía IP và cùng giới hạn 50 loại) nhưng cửa sổ bị CẮT "
            "theo khoảng dữ liệu đã thu thập thay vì NÉM LỖI khi vượt; NÉM LỖI khi cả cửa sổ nằm ngoài dữ liệu. KHÔNG giải thích DNS. CHỈ ĐỂ ĐỌC cho cụm "
            "MISSING_EVIDENCE: không bao giờ đóng cụm, không thay q1; không thấy alert chặn trong phần đã thu không nói gì về phần chưa thu."
        ),
        records=(
            "MỘT record cho mỗi loại phân biệt, lấy doc_id của alert đầu tiên thuộc loại đó; field = suricata_signature hoặc rule.id. "
            "total_hits = số alert chặn trong phần đã thu thập; host_alert_count_in_window = số alert quanh cụm trong phần đã thu thập."
        ),
        window="alert của các IP liên quan trong [from - margin, to + margin) CẮT theo dữ liệu đã thu thập, ĐÃ LOẠI alert của chính cụm",
    ),
    TemplateSpec(
        tool="related_alerts",
        template_id="blockers_breakdown",
        params=("from", "to", "margin", "cluster_id"),
        summary=(
            "Các alert CHẶN việc đóng cụm `cluster_id` (đúng tập alert của suspicious_alerts_around_cluster: không thuộc nhiễu đã biết, của "
            "mọi IP cụm liên quan, cả hai chiều, trong [from - margin, to + margin), trừ alert của cụm) gom theo LOẠI: chữ ký Suricata với "
            "rule 86601, rule id với rule khác. Để phân biệt DNS nền với quét / tấn công khi q1 chỉ nói '86601'. NÉM LỖI như q1 (cửa sổ vượt "
            "dữ liệu, alert của cụm thiếu một phía IP) và NÉM LỖI khi quá 50 record (không trả một phần). Alert DNS TLD được GIẢI THÍCH (miền đã "
            "duyệt trong config/allowlist.yaml, đủ mọi câu truy vấn, kiểu A / AAAA, hình dạng tên, đích là resolver nội bộ đã duyệt, giới hạn "
            "mức cụm; R41) thay bằng record dns_query và dst_ip. Config rỗng thì không alert nào được giải thích."
        ),
        records=(
            "MỘT record cho mỗi loại phân biệt, lấy doc_id của alert đầu tiên thuộc loại đó; field = suricata_signature (value = chữ ký) "
            "hoặc rule.id (value = rule id). Alert DNS đã giải thích: field = dns_query (value = tên được hỏi) và dst_ip (value = resolver). "
            "total_hits = số alert chặn, nâng lên bằng số record nếu ít hơn (alert đã giải thích sinh hai record)."
        ),
        window="alert của các IP liên quan trong [from - margin, to + margin), ĐÃ LOẠI alert của chính cụm",
    ),
    # --- 4.4a (30/11): privilege_escalation v4 -------------------------------------------------------------------------
    TemplateSpec(
        tool="log_search",
        template_id="service_account_transition_in_cluster",
        params=("cluster_id",),
        summary=(
            "Alert đổi user / sudo trong cụm có `src_user` là TÀI KHOẢN DỊCH VỤ theo CMDB giả lập (account_type = service_account, "
            "ví dụ www-data) và `dst_user` có ghi, khác src_user. Là dấu hiệu cho analyst (webshell, docs/label_definitions.md ca 5, 7), "
            "không tự là TP: CMDB gán vai trò theo mẫu tên, không biết shell hay cấu hình PAM. NÉM LỖI khi không alert nào có cả "
            "src_user và dst_user khác nhau, hoặc không thấy tài khoản dịch vụ mà có src_user không tra được trong CMDB."
        ),
        records="MỘT record cho mỗi src_user dịch vụ phân biệt, lấy alert đầu tiên; field = src_user, value = token USER_.",
        window="số alert của cụm",
    ),
    TemplateSpec(
        tool="log_search",
        template_id="commands_in_cluster",
        params=("cluster_id",),
        summary="Các lệnh sudo khác nhau trong cụm (trường command_line, bỏ null / rỗng). Chỉ trả dữ kiện; phân loại lệnh là của Fact Extractor.",
        records=(
            "MỘT record cho mỗi command_line phân biệt, lấy alert đầu tiên; field = command_line (untrusted). total_hits = số alert có lệnh. "
            "NÉM LỖI khi số lệnh phân biệt vượt MAX_RECORDS (phần bị cắt có thể đổi phân loại)."
        ),
        window="số alert của cụm",
    ),
    TemplateSpec(
        tool="related_alerts",
        template_id="session_origin_scan",
        params=("cluster_id", "window"),
        summary=(
            "Nguồn của phiên SSH rồi hoạt động quét của nguồn đó. Với mỗi alert 5501 mở bằng sshd trong cụm, tìm alert sshd đăng "
            "nhập thành công (rule.groups có `sshd` và `authentication_success`, ví dụ 5715) trên cùng host, cùng user, trong ±60 "
            "giây gồm cả hai biên (dev: 5715 cùng giây với 5501); lấy src_ip của các alert đó làm NGUỒN PHIÊN. Rồi tìm alert quét / tấn công web "
            "(is_scan_alert TRỪ 31101: một lỗi 4xx không xác nhận quét) từ các nguồn đó, mọi host, trong [first_ts - window, last_ts + 60 giây). Gói hai bước trong một template vì "
            "tham số câu hỏi không lấy được từ kết quả câu khác. NÉM LỖI khi cụm không có phiên sshd, hoặc không thấy quét mà có "
            "phiên không tìm được nguồn: khi đó không biết nguồn là ai."
        ),
        records=(
            "Khi có quét: với mỗi nguồn phiên có quét, một CẶP record (alert đăng nhập đã cho ra nguồn đó, field = src_ip; alert quét "
            "đầu tiên của nguồn đó, field = rule.id), rồi MỘT record cho mỗi cặp (rule.id, host) của các alert quét còn lại. total_hits = "
            "số nguồn có quét + số alert quét. Quét chỉ tính trước last_ts + 60 giây (nửa mở). Một phiên có đăng nhập từ hai nguồn "
            "khác nhau trong ±60 giây coi như không tìm được nguồn."
        ),
        window="mọi alert của các nguồn phiên trong [first_ts - window, last_ts + 60 giây]",
    ),
    TemplateSpec(
        tool="related_alerts",
        template_id="host_changes_after_cluster",
        params=("cluster_id", "window"),
        summary=(
            "Alert thay đổi tài khoản hoặc hệ thống trên host của cụm trong [first_ts, last_ts + window), trừ alert của chính cụm. "
            "Thay đổi = rule.groups có `adduser` (5901 / 5902 / 5904: thêm nhóm, thêm user, đổi thông tin user), `account_changed`, "
            "`syscheck` (550 / 553 / 554: toàn vẹn file) hoặc `config_changed` (2902 / 2932: cài gói). NÉM LỖI khi không thấy "
            "thay đổi mà cửa sổ có alert thiếu rule.groups (không phân loại được)."
        ),
        records=(
            "MỘT record cho mỗi cặp (rule.id, nhóm thay đổi) phân biệt, lấy alert đầu tiên; field = rule.groups, value = tên nhóm "
            "thay đổi đã khớp. total_hits = số alert thay đổi."
        ),
        window="mọi alert của host trong [first_ts, last_ts + window), ĐÃ LOẠI alert của chính cụm",
    ),
    # --- 4.4b (30/11): recon_scan v2 -------------------------------------------------------------------------------------
    TemplateSpec(
        tool="related_alerts",
        template_id="ssh_activity_from_source_after",
        params=("src_ip", "from", "to", "window", "cluster_id"),
        summary=(
            "Alert sshd KHÁC quét (rule.groups có `sshd` nhưng không có `recon`, tức không phải 5706 / 5701...) từ cùng src_ip, mọi host, trong "
            "[from, to + window) (nửa mở), trừ alert của chính cụm. Trả lời 'sau khi quét, nguồn có trao đổi SSH thật không' "
            "(review triage §8.2 q3). NÉM LỖI khi không thấy alert sshd nào mà cửa sổ có alert của nguồn thiếu rule.groups."
        ),
        records="MỘT record cho mỗi cặp (rule.id, host) phân biệt; field = rule.id. total_hits = số alert khớp.",
        window="mọi alert của src_ip trong [from, to + window), ĐÃ LOẠI alert của chính cụm",
    ),
    TemplateSpec(
        tool="related_alerts",
        template_id="auth_failures_from_source",
        params=("src_ip", "from", "to", "margin", "cluster_id"),
        summary=(
            "Alert đăng nhập thất bại (rule.groups có `authentication_failed` hoặc `authentication_failures`, cùng định nghĩa với "
            "auth_failures_before_on_host) từ cùng src_ip, MỌI host, trong [from - margin, to + margin) (nửa mở), trừ alert của chính cụm. "
            "Khác auth_failures_before_on_host: khoá theo NGUỒN, không theo host (nguồn quét ngang nhiều máy). NÉM LỖI khi không thấy "
            "thất bại mà cửa sổ có alert của nguồn thiếu rule.groups."
        ),
        records="MỘT record cho mỗi cặp (rule.id, host) phân biệt; field = rule.id. total_hits = số alert thất bại.",
        window="mọi alert của src_ip trong [from - margin, to + margin), ĐÃ LOẠI alert của chính cụm",
    ),
    TemplateSpec(
        tool="related_alerts",
        template_id="auth_success_from_source_after",
        params=("src_ip", "from", "to", "window", "cluster_id"),
        summary=(
            "Alert đăng nhập THÀNH CÔNG (rule.groups có `authentication_success`) từ cùng src_ip, mọi host, trong [from, to + window) (nửa "
            "mở), trừ alert của chính cụm. Chỉ xét SAU first_ts của cụm: 'quét rồi đăng nhập được' (review triage §8.2 q6). NÉM LỖI khi "
            "không thấy đăng nhập thành công mà cửa sổ có alert của nguồn thiếu rule.groups."
        ),
        records="MỘT record cho mỗi cặp (rule.id, host) phân biệt; field = rule.id. total_hits = số alert đăng nhập thành công.",
        window="mọi alert của src_ip trong [from, to + window), ĐÃ LOẠI alert của chính cụm",
    ),
    # --- 4.4c (30/11): web_scan v4 -------------------------------------------------------------------------------------------
    TemplateSpec(
        tool="log_search",
        template_id="all_urls_in_cluster",
        params=("cluster_id",),
        summary=(
            "MỌI url phân biệt của cụm, ĐẦY ĐỦ: dùng cho câu kết luận về 'mọi URL' (web_scan q7). Khác distinct_urls_in_cluster ở hai điểm "
            "(Codex review 4.4c vòng 1, MAJOR 4): NÉM LỖI khi có alert của cụm thiếu url (không biết request đó là gì), và khi số url "
            "phân biệt vượt MAX_RECORDS (run() sẽ cắt, phần bị cắt có thể là url lạ)."
        ),
        records="MỘT record cho mỗi url phân biệt, lấy alert đầu tiên; field = url (untrusted). total_hits = số url phân biệt.",
        window="số alert của cụm",
    ),
    TemplateSpec(
        tool="related_alerts",
        template_id="web_followup_from_source",
        params=("src_ip", "from", "to", "window", "cluster_id"),
        summary=(
            "Hành động TIẾP THEO của nguồn sau khi dò web (review triage §4.3 q8): alert từ cùng src_ip, mọi host, trong [from, to + window) "
            "(nửa mở), trừ alert của chính cụm, là đăng nhập sshd thành công (rule.groups có `sshd` và `authentication_success`) hoặc "
            "tấn công web trả về thành công (31106). Câu CHẶN ĐÓNG nên: thấy là trả FOUND ngay (kể cả khi cửa sổ vượt dữ liệu); KHÔNG thấy "
            "thì NÉM LỖI khi cửa sổ vượt khoảng dữ liệu đã thu thập (không thấy gì là do thiếu dữ liệu), hoặc khi alert của nguồn trong "
            "cửa sổ thiếu rule.groups."
        ),
        records="MỘT record cho mỗi cặp (rule.id, host) phân biệt; field = rule.id. total_hits = số alert khớp.",
        window=(
            "mọi alert của HOST của cụm trong [from, to + window), đã loại alert của chính cụm: host còn ghi log sau cụm thì 'nguồn không "
            "làm gì tiếp' mới có nghĩa"
        ),
    ),
    # --- 4.4d (30/11): tls_noise v4 ------------------------------------------------------------------------------------------
    TemplateSpec(
        tool="log_search",
        template_id="signatures_in_cluster",
        params=("cluster_id",),
        summary=(
            "MỌI chữ ký Suricata phân biệt của các alert trong cụm, ĐẦY ĐỦ (review triage §6.3 q4: hiểu chữ ký cụ thể là gì). Bộ chọn family "
            "đọc `cluster.suricata_signatures` do pre-triage dựng; câu này đọc lại TỪNG alert, như lớp phòng thủ thứ hai. NÉM LỖI khi có "
            "alert thiếu chữ ký, hoặc số chữ ký phân biệt vượt MAX_RECORDS (cùng lý do với all_urls_in_cluster)."
        ),
        records="MỘT record cho mỗi chữ ký phân biệt, lấy alert đầu tiên; field = suricata_signature. total_hits = số chữ ký phân biệt.",
        window="số alert của cụm",
    ),
    # --- R42 (family suricata_mixed) -----------------------------------------------------------------------------------------
    TemplateSpec(
        tool="log_search",
        template_id="dns_in_cluster_explained",
        params=("cluster_id",),
        summary=(
            "Alert DNS (chữ ký DNS TLD hoặc `.ga`) CỦA CHÍNH CỤM, đã được giải thích là lành tính hay chưa, theo đúng bộ luật R41 của `blockers_breakdown` "
            "(miền đã duyệt, đủ mọi câu truy vấn, kiểu A / AAAA, hình dạng tên, đích là resolver nội bộ đã duyệt, trần 20 alert chặn và 6 tên phân biệt) "
            "nhưng áp cho alert của cụm. Đầu vào của luật là mọi alert của cụm không thuộc nhiễu đã biết. Chữ ký `.ga` không có đường được giải thích. "
            "NÉM LỖI khi có alert Suricata thiếu chữ ký hoặc quá MAX_RECORDS record."
        ),
        records=(
            "`dns_query` và `dst_ip` của mỗi alert DNS ĐÃ giải thích; MỘT record `suricata_signature` cho mỗi chữ ký DNS còn alert CHƯA giải thích. "
            "Cụm không có alert DNS nào thì không có record (NONE)."
        ),
        window="số alert của cụm",
    ),
    TemplateSpec(
        tool="log_search",
        template_id="apt_in_cluster_explained",
        params=("cluster_id",),
        summary=(
            "Alert APT User-Agent CỦA CHÍNH CỤM, đã được allowlist mirror AUTHORIZED xác nhận hay chưa (`allowlisted_mirror`, A4b / R30: Host header VÀ IP đích cùng một "
            "mục, kho dùng chung đúng đường dẫn). NÉM LỖI khi có alert Suricata thiếu chữ ký."
        ),
        records=(
            "`http_hostname` của mỗi alert APT ĐÃ xác nhận; MỘT record `suricata_signature` nếu còn alert APT CHƯA xác nhận. Cụm không có alert APT thì "
            "không có record (NONE)."
        ),
        window="số alert của cụm",
    ),
    TemplateSpec(
        tool="related_alerts",
        template_id="same_signature_pair_before",
        params=("cluster_id", "window"),
        summary=(
            "Alert TRƯỚC cụm cùng chữ ký, cùng src_ip VÀ cùng dst_ip với một alert của cụm, trong [first_ts - window, first_ts) (nửa mở), "
            "trừ alert của chính cụm (review triage §6.3 q7: lỗi TLS này đã lặp lại với cùng cặp máy chưa). Chỉ nhìn QUÁ KHỨ. Thấy cặp khớp "
            "là FOUND ngay. KHÔNG thấy thì NÉM LỖI khi cửa sổ bắt đầu trước khoảng dữ liệu đã thu thập, khi alert của cụm thiếu src_ip / "
            "dst_ip / chữ ký, hoặc khi alert trước đó của nguồn thiếu dst_ip / chữ ký (có thể chính là cặp cần tìm)."
        ),
        records="MỘT record cho mỗi cặp (rule.id, host) phân biệt của alert trước đó; field = rule.id. total_hits = số alert khớp.",
        window="mọi alert của các src_ip của cụm trong [first_ts - window, first_ts)",
    ),
    TemplateSpec(
        tool="asset_lookup",
        template_id="user_profile",
        params=("user",),
        summary="Hồ sơ tài khoản trong CMDB giả lập (SimulatedCMDB.asset_lookup).",
        records="index = cmdb, doc_id = token USER_; mỗi trường (account_type, privileged, criticality) một record.",
        window="null",
    ),
)

_SPECS: dict[tuple[str, str], TemplateSpec] = {(s.tool, s.template_id): s for s in DEMO_SPECS}
_IMPLS: dict[tuple[str, str], TemplateFn] = {}


def register(tool: str, template_id: str) -> Callable[[TemplateFn], TemplateFn]:
    """Gắn hàm thân cho một template đã có trong DEMO_SPECS."""
    key = (tool, template_id)
    if key not in _SPECS:
        raise ToolContractError(f"{tool}/{template_id} chưa có trong DEMO_SPECS; thêm đặc tả trước")

    def deco(fn: TemplateFn) -> TemplateFn:
        if key in _IMPLS:
            raise ToolContractError(f"{tool}/{template_id} đăng ký hai lần")
        _IMPLS[key] = fn
        return fn

    return deco


def spec(tool: str, template_id: str) -> TemplateSpec:
    try:
        return _SPECS[(tool, template_id)]
    except KeyError:
        raise ToolContractError(f"không có query template {tool}/{template_id}") from None


def missing_implementations() -> list[str]:
    """Template đã đặc tả nhưng chưa có hàm thân (dùng trong test tích hợp)."""
    return [f"{t}/{q}" for (t, q) in _SPECS if (t, q) not in _IMPLS]


# --- Tiện ích dùng chung cho template ---------------------------------------------------------

_WINDOW = re.compile(r"^([1-9][0-9]{0,3})([mh])$")


def parse_window(value: str) -> timedelta:
    """'60m' -> 60 phút, '2h' -> 2 giờ."""
    m = _WINDOW.match(value)
    if not m:
        raise ToolContractError(f"cửa sổ không hợp lệ: {value!r} (dạng 60m, 2h)")
    n = int(m.group(1))
    return timedelta(minutes=n) if m.group(2) == "m" else timedelta(hours=n)


def parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def query_hash(tool: str, template_id: str, params: Mapping[str, Any]) -> str:
    canon = json.dumps({"tool": tool, "template_id": template_id, "params": dict(params)},
                       sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()[:16]


# --- Điểm vào duy nhất ------------------------------------------------------------------------

_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="tool")


def _result(tool: str, template_id: str, params: Mapping[str, str], qhash: str, started: float,
            **fields: Any) -> dict[str, Any]:
    base = {
        "schema_version": "1", "tool": tool, "template_id": template_id, "params": dict(params),
        "status": "NONE", "records": [], "total_hits": 0, "truncated": False,
        "host_alert_count_in_window": None, "query_hash": qhash, "error": None,
    }
    base.update(fields)
    base["latency_ms"] = int((time.monotonic() - started) * 1000)
    return base


def run(tool: str, query_template: str, params: Mapping[str, str], ctx: ToolContext,
        *, timeout_s: float = DEFAULT_TIMEOUT_S) -> dict[str, Any]:
    """Chạy một query template, trả dict đúng contracts/tool_result.json.

    - Sai tên template / sai bộ tham số / template chưa cài: raise ToolContractError (lỗi lập trình).
    - Tham số rỗng: raise. Planner không được gọi tool khi placeholder rỗng (D6), câu hỏi là UNRESOLVED.
    - Template ném exception: status ERROR. Quá timeout_s: status TIMEOUT.
    """
    sp = spec(tool, query_template)
    if set(params) != set(sp.params):
        raise ToolContractError(f"{tool}/{query_template} cần đúng tham số {sp.params}, nhận {tuple(params)}")
    empty = [k for k, v in params.items() if v is None or v == ""]
    if empty:
        raise ToolContractError(f"{tool}/{query_template}: tham số rỗng {empty}; câu hỏi phải là UNRESOLVED")
    fn = _IMPLS.get((tool, query_template))
    if fn is None:
        raise ToolContractError(f"{tool}/{query_template} chưa có hàm thân")

    qhash = query_hash(tool, query_template, params)
    with cluster_scope(params.get("cluster_id")), trace_tool(tool, query={"template_id": query_template, "query_hash": qhash}) as trace:
        result = _execute_tool(fn, tool, query_template, params, ctx, qhash, timeout_s)
        trace.update(output={
            "status": result["status"],
            "total_hits": result["total_hits"],
            "truncated": result["truncated"],
        })
    return result


def _execute_tool(
    fn: TemplateFn,
    tool: str,
    query_template: str,
    params: Mapping[str, str],
    ctx: ToolContext,
    qhash: str,
    timeout_s: float,
) -> dict[str, Any]:
    started = time.monotonic()
    future = _POOL.submit(contextvars.copy_context().run, fn, params, ctx)  # copy_context: cluster hiện tại đi theo sang thread của pool
    try:
        hits = future.result(timeout=timeout_s)
    except FutureTimeout:
        future.cancel()
        return _result(tool, query_template, params, qhash, started,
                       status="TIMEOUT", error=f"vượt {int(timeout_s * 1000)} ms")
    except Exception as exc:  # noqa: BLE001 — lỗi runtime của template thành ERROR, không làm sập pipeline
        return _result(tool, query_template, params, qhash, started,
                       status="ERROR", error=f"{type(exc).__name__}: {exc}"[:300])

    records = [r for r in hits.records if r.value is not None]
    total = hits.total_hits if hits.total_hits is not None else len(records)
    if total < len(records):
        raise ToolContractError(f"{tool}/{query_template}: total_hits ({total}) < số record ({len(records)})")
    if total > 0 and not records:
        raise ToolContractError(f"{tool}/{query_template}: total_hits > 0 nhưng không có record làm bằng chứng")
    kept = records[:MAX_RECORDS]
    return _result(
        tool, query_template, params, qhash, started,
        status="FOUND" if total > 0 else "NONE",
        records=[
            {"index": r.index, "doc_id": r.doc_id, "field": r.field, "value": r.value,
             "untrusted": r.field in UNTRUSTED_FIELDS}
            for r in kept
        ],
        total_hits=total,
        truncated=len(records) > len(kept),  # theo record bị cắt, không theo total_hits (có template gom: 1 record/host)
        host_alert_count_in_window=hits.host_alert_count_in_window,
    )


__all__ = [
    "DEMO_SPECS", "MAX_RECORDS", "NMAP_SIGNATURE", "SCANNER_UA_PATTERN", "SCANNER_URL_PATTERN", "UNTRUSTED_FIELDS",
    "WEB_SCAN_RULE_IDS",
    "AlertStore", "Hits", "Record", "TemplateSpec", "ToolContext", "ToolContractError",
    "missing_implementations", "parse_ts", "parse_window", "query_hash", "register", "run", "spec",
]
