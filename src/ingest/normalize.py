"""Chuẩn hoá một alert AIT-ADS (*_wazuh.json) về hợp đồng NormalizedAlert (contracts/normalized_alert.json).

Quy tắc (đặc tả MVP 6.1, plan mục 3.1, kết quả khảo sát out/inspect_dev.md ngày 15/11):
  - Bỏ bản sao: location /var/log/suricata/fast.log và /var/log/mail.info.
  - Thời gian lấy từ "@timestamp" (trường "timestamp" không có trong AIT-ADS).
  - host: predecoder.hostname nếu có (chỉ ~40% alert có). Nếu không, tra theo agent.ip:
    hostname mà các alert khác cùng agent.ip đã khai báo. Không tra được thì "agent-<ip>".
    agent.name luôn là "wazuh-client" nên không dùng.
  - Alert Suricata (rule 86601) không có predecoder; agent.ip là IP cảm biến gửi log,
    nên host của Suricata là cảm biến, tra theo cùng bảng agent.ip.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import Any

SCHEMA_VERSION = "1"
DUP_LOCATIONS = frozenset({"/var/log/suricata/fast.log", "/var/log/mail.info"})
SURICATA_RULE = "86601"
UNTRUSTED_FIELDS = ["full_log", "url", "user_agent", "command_line", "http_hostname", "dns_query", "dns_queries", "tls_sni"]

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

_IP_PORT = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):\d+$")
_IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _valid_ip(ip: str | None) -> bool:
    """agent.ip có thể bị che (ví dụ "xxx.xxx.xxx.xxx" trong ruf0x) hoặc là "any"."""
    return bool(ip) and (bool(_IPV4.match(ip)) or ":" in ip)


def is_skipped_line(line: str) -> bool:
    """Dòng thống kê của AIT, build_wazuh_table.py cũng bỏ."""
    return "The average number" in line


def is_duplicate(alert: dict) -> bool:
    return alert.get("location", "") in DUP_LOCATIONS


def _get(obj: dict, path: str) -> Any:
    cur: Any = obj
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _first(*values: Any) -> Any:
    for v in values:
        if v not in (None, "", [], {}):
            return v
    return None


def _strip_port(ip: str | None) -> str | None:
    if not ip:
        return None
    m = _IP_PORT.match(ip)
    return m.group(1) if m else ip


# Apache combined log: ... "GET /path HTTP/1.1" 404 512 "referer" "user-agent"
_APACHE_UA = re.compile(r'"[A-Z]+ [^"]*" \d{3} \S+ "[^"]*" "([^"]*)"\s*$')
# su: "Successful su for jhall by www-data" / "(to root) jhall on pts/0"
_SU_FOR_BY = re.compile(r"\bsu(?:\[\d+\])?:.*?\bfor (\S+) by (\S+)")
_SU_TO = re.compile(r"\bsu(?:\[\d+\])?: \(to (\S+)\) (\S+) on ")


_JA3 = re.compile(r"[0-9,\-]{1,4096}")
_PORT = re.compile(r"[0-9]{1,5}")  # str.isdigit nhận cả "²", là thứ int() không đọc được


def _port(value: Any) -> int | None:
    text = str(value) if value not in (None, "") else ""
    return int(text) if _PORT.fullmatch(text) and int(text) <= 65535 else None


def tls_fields(data: dict) -> dict[str, Any]:
    """A1d (R46): cổng, flow và hồ sơ TLS của alert Suricata. Thiếu hoặc sai kiểu thì null, không suy. tls_ja3 là chuỗi thô (không phải hash),
    chỉ nhận chữ số, `,` và `-`: client tự đặt nội dung, nhưng khuôn này không chở được văn bản."""
    text = lambda value: value if isinstance(value, str) and value else None  # noqa: E731
    return {"src_port": _port(data.get("src_port")), "dst_port": _port(data.get("dest_port")),
            "flow_id": str(data["flow_id"]) if data.get("flow_id") not in (None, "") else None,
            "tls_sni": text(_get(data, "tls.sni")), "tls_version": text(_get(data, "tls.version")),
            "tls_ja3": ja3 if isinstance(ja3 := _get(data, "tls.ja3.string"), str) and _JA3.fullmatch(ja3) else None}


def apache_user_agent(alert: dict) -> str | None:
    """UA của log Apache nằm trong chuỗi ngoặc kép cuối full_log (combined log format)."""
    if "apache" not in alert.get("location", "") and "httpd" not in alert.get("location", ""):
        return None
    m = _APACHE_UA.search(alert.get("full_log") or "")
    return m.group(1) if m and m.group(1) not in ("", "-") else None


def actor_and_target(alert: dict) -> tuple[str | None, str | None]:
    """(người thực hiện, tài khoản đích). Ưu tiên đọc thẳng từ log su, vì decoder Wazuh tách
    "www-data" thành srcuser=www, dstuser=data:jhall; còn lại dùng data.srcuser / data.dstuser."""
    data = alert.get("data") or {}
    log = alert.get("full_log") or ""
    m = _SU_FOR_BY.search(log)
    if m:
        return m.group(2), m.group(1)
    m = _SU_TO.search(log)
    if m:
        return m.group(2), m.group(1)
    src, dst = _first(data.get("srcuser")), _first(data.get("dstuser"))
    if src and dst and re.fullmatch(r"[^:\s]+:[^:\s]+", dst):  # www + data:jhall -> www-data, jhall
        prefix, target = dst.split(":", 1)
        return f"{src}-{prefix}", target
    return src, dst


class HostResolver:
    """Học bảng agent.ip -> hostname từ các alert có predecoder.hostname (lượt đọc thứ nhất)."""

    def __init__(self) -> None:
        self._seen: dict[str, Counter] = defaultdict(Counter)
        self.mapping: dict[str, str] = {}
        self.ambiguous: dict[str, dict[str, int]] = {}

    def observe(self, alert: dict) -> None:
        ip = _get(alert, "agent.ip")
        hostname = _get(alert, "predecoder.hostname")
        if _valid_ip(ip) and hostname:
            self._seen[ip][hostname] += 1

    def finalize(self) -> None:
        for ip, counter in self._seen.items():
            self.mapping[ip] = counter.most_common(1)[0][0]
            if len(counter) > 1:
                self.ambiguous[ip] = dict(counter)

    def resolve(self, alert: dict) -> tuple[str, str]:
        """Trả về (host, nguồn): predecoder | agent_ip_map | agent_ip_fallback | unknown."""
        hostname = _get(alert, "predecoder.hostname")
        if hostname:
            return hostname, "predecoder"
        ip = _get(alert, "agent.ip")
        if not _valid_ip(ip):
            return "unknown", "unknown"
        if ip in self.mapping:
            return self.mapping[ip], "agent_ip_map"
        return f"agent-{ip}", "agent_ip_fallback"


# Dovecot (imap-login / pop3-login): user, IP client thật (rip), session và số lần thử nằm trong full_log; decoder Wazuh
# không tách cho 9701 (B1.3b, #126). Không ghi vào src_ip: src_ip là một phần khoá gom cụm, đổi sẽ đổi cluster_id và nhãn.
_DOVECOT = re.compile(r"dovecot: \w+-login: ")
_DOVECOT_USER = re.compile(r"\buser=<([^>]*)>")
_DOVECOT_RIP = re.compile(r"\brip=([0-9a-fA-F.:]+)")
_DOVECOT_SESSION = re.compile(r"\bsession=<([^>]*)>")
_DOVECOT_ATTEMPTS = re.compile(r"\b(\d+) attempts? in \d+ secs")


def dovecot_fields(full_log: str | None) -> dict[str, Any]:
    """Trường của dòng log Dovecot đăng nhập; {} nếu không phải log Dovecot."""
    if not full_log or not _DOVECOT.search(full_log):
        return {}
    pick = lambda rx: (m.group(1) if (m := rx.search(full_log)) else None)  # noqa: E731
    attempts = pick(_DOVECOT_ATTEMPTS)
    return {"user": pick(_DOVECOT_USER) or None, "remote_ip": pick(_DOVECOT_RIP),
            "auth_session": pick(_DOVECOT_SESSION) or None, "auth_attempts": int(attempts) if attempts else None}


# Trần số câu trong một gói DNS (review #189). Dev: mọi gói đúng 1 câu; gói thật hiếm khi quá vài câu. Vượt trần thì
# coi là "không biết đủ" (None), không cắt bớt: tool allowlist (#182) sẽ không coi alert đó là nhiễu.
MAX_DNS_QUERIES = 32


def _nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and value != ""


def _str_or_none(value: object) -> str | None:
    """Câu đầu có kiểu sai thì null: guard và hợp đồng chỉ nhận chuỗi, một gói hỏng không được làm dừng ingest."""
    return value if isinstance(value, str) else None


def dns_queries(data: dict) -> tuple[list[str] | None, list[str] | None]:
    """(rrname, rrtype) của mọi câu, hoặc (None, None): hai phần đầu của `read_dns_queries`."""
    return read_dns_queries(data)[:2]


def read_dns_queries(data: dict) -> tuple[list[str] | None, list[str] | None, str]:
    """B1.3c (#180): mọi câu truy vấn trong gói DNS, giữ thứ tự và bản trùng: (rrname, rrtype).

    Kẻ tấn công có thể đặt miền đã duyệt ở câu đầu và giấu miền rút dữ liệu ở câu sau (R31), nên tool allowlist DNS
    phải thấy đủ mọi câu. Không đủ thông tin thì cả hai là None ("không biết đủ"), không bỏ phần tử hỏng rồi trả list
    ngắn hơn: không có `dns.query`, không phải list, list rỗng, hoặc có phần tử không phải object / thiếu `rrname` /
    `rrname` không phải chuỗi hoặc là chuỗi rỗng. `rrtype` thiếu, không phải chuỗi hoặc rỗng cũng là None. Quá
    `MAX_DNS_QUERIES` câu cũng là None. `dns` có thêm `rrname` / `queries` bên cạnh `query[]` (dạng lai) cũng là None.
    Không chuẩn hoá chữ hoa hay dấu chấm cuối (tool tự làm).

    Hai list luôn cùng độ dài (hợp đồng không tự kiểm được ràng buộc này). `dns_query` (câu đầu) có thể có giá trị trong
    khi `dns_queries` là None (câu đầu hợp lệ, câu sau hỏng): tool phải coi None là "không biết đủ" và KHÔNG quay về
    dùng `dns_query`, nếu không lỗ hổng R31 mở lại.

    Phần tử thứ ba (R48) nói VÌ SAO không có list: ABSENT (không có `dns` / `dns.query`), EMPTY (`query: []`),
    TRUNCATED (quá trần: bỏ cả list, không cắt), MALFORMED (sai kiểu, phần tử hỏng, dạng lai). COMPLETE mới có list.
    """
    dns = _get(data, "dns")
    # Review #189: dạng lai (có `query[]` cùng `rrname` / `queries` ở ngoài, như Suricata đời mới ghi thẳng `dns.rrname`)
    # thì `query[]` không chứng minh được là đủ mọi câu: trả None thay vì bỏ qua câu ở ngoài list.
    if dns is None:
        return None, None, "ABSENT"
    if not isinstance(dns, dict) or "rrname" in dns or "queries" in dns:
        return None, None, "MALFORMED"
    query = dns.get("query")
    if query is None:
        return None, None, "ABSENT"
    if not isinstance(query, list):
        return None, None, "MALFORMED"
    if not query:
        return None, None, "EMPTY"
    if len(query) > MAX_DNS_QUERIES:
        return None, None, "TRUNCATED"
    names, types = [], []
    for q in query:
        if not isinstance(q, dict) or not _nonempty_str(q.get("rrname")) or not _nonempty_str(q.get("rrtype")):
            return None, None, "MALFORMED"
        names.append(q["rrname"])
        types.append(q["rrtype"])
    return names, types, "COMPLETE"


def normalize(alert: dict, scenario: str, resolver: HostResolver,
              split: str | None = None) -> tuple[dict, str]:
    """Chuyển một alert gốc thành NormalizedAlert. Trả về (alert chuẩn hoá, nguồn host).

    Chịu được alert Wazuh thật ngoài AIT-ADS: thời gian lấy "@timestamp" hoặc "timestamp";
    thiếu "id" thì báo lỗi rõ ràng (doc_id là bắt buộc để trích dẫn).
    """
    if not alert.get("id"):
        raise ValueError("alert thiếu trường id (cần cho doc_id)")
    timestamp = alert.get("@timestamp") or alert.get("timestamp")
    if not timestamp:
        raise ValueError("alert thiếu @timestamp / timestamp")
    rule = alert.get("rule", {})
    data = alert.get("data", {}) or {}
    rule_id = str(rule.get("id"))
    host, host_source = resolver.resolve(alert)
    mitre = _get(rule, "mitre.id") or []
    actor, target = actor_and_target(alert)
    dovecot = dovecot_fields(alert.get("full_log"))
    dns_query = (_get(data, "dns.query") or [None])[0] if isinstance(_get(data, "dns.query"), list) else None
    tls = tls_fields(data if rule_id == SURICATA_RULE else {})
    all_queries, all_rrtypes, dns_status = read_dns_queries(data)

    doc = {
        "schema_version": SCHEMA_VERSION,
        "doc_id": str(alert["id"]),
        "scenario": scenario,
        "split": split or SPLIT_OF[scenario],
        "@timestamp": timestamp,
        "rule": {
            "id": rule_id,
            "level": int(rule.get("level", 0)),
            "groups": list(rule.get("groups", [])),
            "mitre": [str(m) for m in mitre],
            "description": rule.get("description", ""),
        },
        "suricata_signature": _get(data, "alert.signature") if rule_id == SURICATA_RULE else None,
        "host": host,
        "location": alert.get("location", ""),
        "src_ip": _strip_port(_first(data.get("srcip"), data.get("src_ip"))),
        "dst_ip": _strip_port(_first(data.get("dstip"), data.get("dest_ip"))),
        # Người thực hiện trước (sudo / su: dst_user gần như luôn là root).
        "user": _first(actor, target, dovecot.get("user")),
        "src_user": actor,
        "dst_user": target,
        "url": _first(data.get("url"), _get(data, "http.url")),
        "user_agent": _first(_get(data, "http.http_user_agent"), apache_user_agent(alert)),
        "process": _get(alert, "predecoder.program_name"),
        "command_line": _first(_get(data, "audit.command"), data.get("command")),
        "full_log": alert.get("full_log"),
        # B1.3b (#126): dữ kiện cho allowlist mirror / DNS (khối TLS) và mail_auth. Không thuộc khoá gom cụm.
        "remote_ip": _strip_port(dovecot.get("remote_ip")),
        "auth_session": dovecot.get("auth_session"),
        "auth_attempts": dovecot.get("auth_attempts"),
        "http_hostname": _get(data, "http.hostname"),
        "dns_query": _str_or_none(dns_query.get("rrname")) if isinstance(dns_query, dict) else None,
        "dns_rrtype": _str_or_none(dns_query.get("rrtype")) if isinstance(dns_query, dict) else None,
        **tls,
        # B1.3c (#180): mọi câu của gói DNS (dns_query / dns_rrtype giữ nguyên = câu đầu để không vỡ code cũ).
        "dns_queries": all_queries,
        "dns_rrtypes": all_rrtypes,
        "dns_queries_status": dns_status,  # R48
        "untrusted_fields": list(UNTRUSTED_FIELDS),
        "injection_suspect": False,
        "pseudonymized": False,
    }
    return doc, host_source
