"""Allowlist mirror / máy chủ cập nhật (config/allowlist.yaml, R30).

Dùng cho `is_known_noise`: alert "ET POLICY GNU/Linux APT User-Agent Outbound" chỉ là nhiễu khi CẢ Host header lẫn đích
(dst_ip) thuộc cùng một mục allowlist. User-Agent và Host header do client tự đặt, nên không bao giờ đủ một mình.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Mapping
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

ALLOWLIST_PATH = Path("config/allowlist.yaml")


class AllowlistError(ValueError):
    """config/allowlist.yaml sai định dạng."""


# A4b: mức bảo đảm của một mục. Chỉ AUTHORIZED (có `provenance`) được loại alert khỏi blocker hay chứng minh "được phép"; OBSERVED / INFERRED chỉ để đọc.
ASSURANCE_LEVELS = ("OBSERVED", "INFERRED", "AUTHORIZED")
AUTHORIZED = "AUTHORIZED"


def _assurance(entry: Mapping[str, Any], where: str) -> str:
    """Thiếu `assurance` coi là INFERRED (chưa ai phê duyệt). Giá trị lạ, hoặc AUTHORIZED mà không có `provenance`, thì ném lỗi."""
    level = entry.get("assurance", "INFERRED")
    if level not in ASSURANCE_LEVELS:
        raise AllowlistError(f"{where}: assurance phải là một trong {ASSURANCE_LEVELS}, không phải {level!r}")
    if level == AUTHORIZED and not str(entry.get("provenance") or "").strip():
        raise AllowlistError(f"{where}: assurance AUTHORIZED bắt buộc có provenance (ai phê duyệt, ở đâu)")
    return level


class _UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader từ chối khóa lặp trong một mapping: mặc định khóa sau đè khóa trước, nên `assurance: INFERRED` rồi `AUTHORIZED` thành được duyệt."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen: set[str] = set()
        for key, _ in node.value:
            if isinstance(key, yaml.ScalarNode):
                if key.value in seen:
                    raise AllowlistError(f"YAML trùng khóa {key.value!r} (dòng {key.start_mark.line + 1})")
                seen.add(key.value)
        return super().construct_mapping(node, deep=deep)


def _load_yaml(text: str) -> Any:
    return yaml.load(text, Loader=_UniqueKeyLoader)  # noqa: S506 - lớp con của SafeLoader


def load_mirrors(
    path: Path = ALLOWLIST_PATH,
) -> tuple[tuple[str, tuple[str, ...], tuple[Any, ...], tuple[str, ...], str], ...]:
    """(id, hostnames, networks, paths, assurance) của mọi mục. Không có file thì rỗng (không có gì được coi là nhiễu).

    `paths` (tuỳ chọn, 29/11): tiền tố đường dẫn kho được phép, kết thúc bằng "/". Bắt buộc với máy chủ phục vụ NHIỀU kho của nhiều
    chủ khác nhau (Launchpad PPA): ở đó Host header + dst_ip chỉ nói "máy chủ của Canonical", còn đường dẫn mới nói "kho của ai"."""
    # Đọc file mỗi lần gọi, đệm theo NỘI DUNG (như `approved_dns_domains`): thu hồi một phê duyệt có hiệu lực ngay. Không đọc được = rỗng.
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return ()
    return _parse_mirrors(text, str(path))


@lru_cache(maxsize=4)
def _parse_mirrors(text: str, path: str) -> tuple[tuple[str, tuple[str, ...], tuple[Any, ...], tuple[str, ...], str], ...]:
    doc = _load_yaml(text) or {}
    out = []
    for i, m in enumerate(doc.get("mirrors") or []):
        hosts, nets = m.get("hostnames"), m.get("networks")
        if not m.get("id") or not hosts or not nets or not m.get("source"):
            raise AllowlistError(f"{path}: mirrors[{i}] cần id, hostnames, networks và source (nguồn công bố dải IP)")
        try:
            networks = tuple(ipaddress.ip_network(n, strict=True) for n in nets)
        except ValueError as exc:
            raise AllowlistError(f"{path}: mirrors[{i}] dải IP sai: {exc}") from exc
        paths = tuple(str(x) for x in (m.get("paths") or ()))
        hostnames = tuple(str(h).lower() for h in hosts)
        shared = [h for h in hostnames if _is_shared_repo_host(h)]
        if shared and not paths:
            # Codex review vòng 3: thiếu / rỗng `paths` trên máy chủ nhiều kho thì mọi PPA (kể cả của kẻ tấn công) thành nhiễu.
            raise AllowlistError(f"{path}: mirrors[{i}] có máy chủ nhiều kho {shared} nên BẮT BUỘC có `paths` không rỗng")
        bad = [x for x in paths if not (x.startswith("/") and x.endswith("/") and len(x) > 2 and _is_plain_path(x))]
        if bad:
            raise AllowlistError(f"{path}: mirrors[{i}] paths phải là tiền tố tuyệt đối kết thúc bằng '/', không '..', '%', '//': {bad}")
        out.append((str(m["id"]), hostnames, networks, paths, _assurance(m, f"{path}: mirrors[{i}]")))
    return tuple(out)


# Máy chủ phục vụ NHIỀU kho của nhiều chủ khác nhau: Host header + dst_ip không nói được kho của ai, nên mục nào chứa chúng phải có
# `paths`. Launchpad PPA là kho người dùng tự đăng gói (Codex review vòng 2, 29/11).
SHARED_REPO_DOMAINS = ("launchpad.net", "launchpadcontent.net")


def _is_shared_repo_host(pattern: str) -> bool:
    name = pattern[2:] if pattern.startswith("*.") else pattern
    return any(name == d or name.endswith("." + d) for d in SHARED_REPO_DOMAINS)


def _is_plain_path(url: str) -> bool:
    """Đường dẫn không có thành phần có thể làm máy chủ hiểu khác chuỗi tiền tố: '..', mã hoá '%', '//' , '\', query / fragment."""
    return url.startswith("/") and not any(tok in url for tok in ("..", "%", "//", "\\", "?", "#"))


def _host_matches(host: str, patterns: tuple[str, ...]) -> bool:
    host = host.lower().rstrip(".").split(":")[0]
    return any(host == p or (p.startswith("*.") and host.endswith(p[1:])) for p in patterns)


def allowlisted_mirror(alert: Mapping[str, Any], path: Path | None = None) -> str | None:
    """id mục allowlist ĐÃ PHÊ DUYỆT (assurance AUTHORIZED, A4b) khớp alert; None nếu không. Đây là hàm duy nhất được dùng để loại blocker."""
    return _mirror_of(alert, path, (AUTHORIZED,))


def matching_mirror(alert: Mapping[str, Any], path: Path | None = None) -> str | None:
    """id mục khớp alert ở BẤT KỲ mức bảo đảm nào. Chỉ để hiển thị / đo: khớp không có nghĩa là được phép."""
    return _mirror_of(alert, path, ASSURANCE_LEVELS)


def _mirror_of(alert: Mapping[str, Any], path: Path | None, levels: tuple[str, ...]) -> str | None:
    """id mục nếu Host header VÀ dst_ip (VÀ, khi mục có `paths`, đường dẫn url) của alert cùng thuộc một mục có mức nằm trong `levels`."""
    host, dst = alert.get("http_hostname"), alert.get("dst_ip")
    if not isinstance(host, str) or not isinstance(dst, str):
        return None
    try:
        ip = ipaddress.ip_address(dst)
    except ValueError:  # token giả danh (NET_...) là IP nội bộ: không bao giờ là mirror công khai
        return None
    url = alert.get("url")
    for mid, hosts, nets, paths, assurance in load_mirrors(path or ALLOWLIST_PATH):
        if assurance not in levels or not (_host_matches(host, hosts) and any(ip in n for n in nets)):
            continue
        if paths and not (isinstance(url, str) and _is_plain_path(url) and any(url.startswith(x) for x in paths)):
            continue
        return mid
    return None


# --- Allowlist DNS (R41, #182) -----------------------------------------------------------------------------------------------------
#
# Alert DNS TLD (`ET INFO Observed DNS Query to .cloud TLD`...) chỉ được GIẢI THÍCH là lành tính khi MỌI điều sau đúng. Không sửa
# `is_known_noise`: alert vẫn là alert chặn ở q1, và việc giải thích được ghi vào ledger bằng q8 (`blockers_breakdown`) để Verifier và
# analyst thấy vì sao cụm được đóng. R31 (29/11) đã bỏ cách allowlist theo tên miền một mình vì hai lỗ hổng, nay được vá:
#   - normalize chỉ giữ câu truy vấn đầu → `dns_queries` giữ MỌI câu (#189); tool KHÔNG quay về `dns_query` khi `dns_queries` là null;
#   - malware gửi `x.<miền đã duyệt>` tới resolver của kẻ tấn công → đích phải là resolver nội bộ đã duyệt (CMDB, #191).
# Còn lại là các giới hạn chống đường hầm DNS (dnsteal): kiểu bản ghi, hình dạng tên, và số tên phân biệt / số alert của cụm.

DNS_ALLOWED_RRTYPES = frozenset({"A", "AAAA"})  # đường hầm DNS hay dùng TXT / NULL / CNAME
# Dev (30/11): tên dài nhất có 5 nhãn trước miền, nhãn dài nhất 25 ký tự; mỗi cụm đủ điều kiện có tối đa 2 tên phân biệt và 6 alert chặn.
# Ngưỡng có biên khoảng 3 lần so với dev; đường hầm DNS tạo hàng chục tên phân biệt. KHÔNG nới theo số val.
MAX_DNS_LABELS = 5  # nhãn TRƯỚC miền đã duyệt
MAX_DNS_LABEL_LEN = 32
MAX_DNS_NAME_LEN = 100
MAX_DNS_NAMES_PER_ENTRY = 6  # tên phân biệt dưới các miền của một mục allowlist trong một cụm
MAX_DNS_BLOCKERS = 20  # tổng alert chặn của cụm (mọi loại)
_DNS_LABEL = re.compile(r"^[a-z0-9-]{1,32}$")
# Hậu tố công cộng phổ biến dạng <nhãn chung>.<mã quốc gia> (co.uk, com.au, org.uk...). KHÔNG phải danh sách PSL đầy đủ (không có PSL offline): chỉ chặn
# kiểu nhầm hay gặp nhất; người duyệt vẫn phải kiểm miền là miền ĐĂNG KÝ của một chủ sở hữu.
_PUBLIC_SUFFIX_HINT = re.compile(r"^(?:com|co|org|net|gov|edu|ac|ne|or|go|mil|mod|nhs)\.[a-z]{2}$")
_DNS_DOMAIN = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

DnsDomains = tuple[tuple[str, tuple[str, ...]], ...]  # ((id mục, (miền đăng ký, ...)), ...)
ResolverCheck = Callable[[str], "bool | None"]  # IP đích -> True nếu là resolver nội bộ đã duyệt; None / False thì không


def _parse_dns_domains(text: str, path: Path) -> DnsDomains:
    """Phân tích nội dung config đã đọc. Mỗi mục `dns_domains` BẮT BUỘC có: `id`; `domains` (miền đăng ký chữ thường, có dấu chấm, không wildcard,
    không phải hậu tố công cộng như `co.uk`); `source` (nguồn công bố CHỦ SỞ HỮU, không phải trang thống kê DNS thứ ba);
    `third_party_subdomains: false` (khẳng định miền không cho bên thứ ba tự tạo / ủy quyền subdomain, bài học PPA ở R30 vòng 2).
    Sai định dạng thì ném AllowlistError."""
    try:
        doc = _load_yaml(text) or {}
    except yaml.YAMLError as exc:
        raise AllowlistError(f"{path}: YAML sai cú pháp: {exc}") from exc
    if not isinstance(doc, dict):
        raise AllowlistError(f"{path}: nội dung phải là một mapping")
    out: list[tuple[str, tuple[str, ...]]] = []
    ids: set[str] = set()
    seen: set[str] = set()
    for i, entry in enumerate(doc.get("dns_domains") or []):
        if not isinstance(entry, dict) or not entry.get("id") or not entry.get("domains") or not entry.get("source"):
            raise AllowlistError(f"{path}: dns_domains[{i}] cần id, domains và source (nguồn công bố chủ sở hữu)")
        if entry.get("third_party_subdomains") is not False:
            raise AllowlistError(f"{path}: dns_domains[{i}] phải khẳng định third_party_subdomains: false (miền không cho bên thứ ba tạo subdomain)")
        if str(entry["id"]) in ids:
            raise AllowlistError(f"{path}: dns_domains[{i}] id trùng: {entry['id']}")
        ids.add(str(entry["id"]))
        domains = tuple(str(d) for d in entry["domains"])
        for d in domains:
            if d != d.lower() or not _DNS_DOMAIN.fullmatch(d) or "*" in d:
                raise AllowlistError(f"{path}: dns_domains[{i}] miền không hợp lệ (chữ thường, có dấu chấm, không wildcard): {d!r}")
            if _PUBLIC_SUFFIX_HINT.fullmatch(d):
                raise AllowlistError(f"{path}: dns_domains[{i}] {d!r} trông như hậu tố công cộng (co.uk, com.au...): phải là miền ĐĂNG KÝ của một chủ sở hữu")
            if d in seen:
                raise AllowlistError(f"{path}: dns_domains[{i}] miền trùng: {d}")
            seen.add(d)
        if _assurance(entry, f"{path}: dns_domains[{i}]") == AUTHORIZED:  # mục chưa phê duyệt vẫn được kiểm định dạng ở trên
            out.append((str(entry["id"]), domains))
    return tuple(out)


def load_dns_domains(path: Path = ALLOWLIST_PATH) -> DnsDomains:
    """Các mục `dns_domains` AUTHORIZED (A4b) của file config. Không có file hoặc không có khối này thì rỗng (không miền nào được duyệt). Không đệm."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return ()
    return _parse_dns_domains(text, path)


@lru_cache(maxsize=4)
def _parse_cached(text: str, path: str) -> DnsDomains:
    return _parse_dns_domains(text, Path(path))


def approved_dns_domains() -> DnsDomains:
    """Miền đã duyệt theo config mặc định (test đổi hàm này để dùng cấu hình riêng).

    Đọc file MỘT lần mỗi lần gọi và đệm theo NỘI DUNG (khóa là chính chuỗi nội dung), không theo đường dẫn hay thời gian sửa: thu hồi một miền
    hay thêm miền mới có hiệu lực ngay lần gọi sau, không phụ thuộc độ phân giải thời gian của hệ tệp, không có khe hở giữa stat và đọc, và
    không đệm lỗi. Không đọc được file (không có, không quyền) thì rỗng = không miền nào được duyệt (fail-closed); YAML hỏng thì ném
    AllowlistError (q8 lỗi, slot UNRESOLVED, tầng HIGH) để lỗi cấu hình không bị che."""
    try:
        text = ALLOWLIST_PATH.read_text(encoding="utf-8")
    except OSError:
        return ()
    return _parse_cached(text, str(ALLOWLIST_PATH))


def _dns_name(q: Any) -> str:
    """Tên chữ thường, bỏ ĐÚNG MỘT dấu chấm cuối (dạng tuyệt đối). `rstrip(".")` sẽ nuốt cả dấu chấm thừa và nhận `a.oath.cloud..`; chuỗi rỗng nếu không phải chuỗi."""
    if not isinstance(q, str):
        return ""
    name = q.lower()
    return name[:-1] if name.endswith(".") else name


def _entry_of(name: str, domains: DnsDomains) -> tuple[str, str] | None:
    for entry_id, entry_domains in domains:
        for d in entry_domains:
            if name == d or name.endswith("." + d):
                return entry_id, d
    return None


def allowlisted_dns(alert: Mapping[str, Any], is_resolver: ResolverCheck, domains: DnsDomains) -> str | None:
    """id mục allowlist nếu alert DNS này ĐƯỢC GIẢI THÍCH; None nếu không. Cần ĐỦ cả năm điều kiện:

    1. `dns_queries` là list không rỗng, `dns_rrtypes` cùng độ dài, và `dns_query` đúng bằng `dns_queries[0]` (null thì không: không quay về
       `dns_query`, R31; lệch nhau là dữ liệu mâu thuẫn, mà q8 lấy `dns_query` làm bằng chứng);
    2. mọi `rrtype` thuộc {A, AAAA};
    3. MỌI tên (chữ thường, bỏ đúng một dấu chấm cuối) bằng một miền đã duyệt hoặc kết thúc bằng `.` + miền, theo ranh giới nhãn
       (`evil-oath.cloud` và `oath.cloud.evil.to` không khớp), và cùng thuộc MỘT mục;
    4. hình dạng: phần trước miền tối đa 5 nhãn, mỗi nhãn 1–32 ký tự [a-z0-9-], cả tên tối đa 100 ký tự;
    5. `dst_ip` là resolver nội bộ đã duyệt (`is_resolver(dst) is True`; None / False / lỗi thì không).
    """
    queries, types = alert.get("dns_queries"), alert.get("dns_rrtypes")
    if not isinstance(queries, list) or not queries or not isinstance(types, list) or len(types) != len(queries):
        return None
    if any(t not in DNS_ALLOWED_RRTYPES for t in types) or alert.get("dns_query") != queries[0] or not isinstance(queries[0], str):
        return None  # dns_query là câu ĐẦU của dns_queries; lệch nhau là dữ liệu mâu thuẫn, và q8 trích chính dns_query làm bằng chứng
    dst = alert.get("dst_ip")
    if not isinstance(dst, str):
        return None
    # `wants_alert`: bộ kiểm có ngữ cảnh (what-if Registry cần điểm quan sát và thời điểm của alert); bộ kiểm CMDB cũ chỉ nhận IP.
    resolver_ok = is_resolver(dst, alert) if getattr(is_resolver, "wants_alert", False) else is_resolver(dst)  # type: ignore[call-arg]
    if resolver_ok is not True:
        return None
    matched: str | None = None
    for q in queries:
        name = _dns_name(q)
        if not name or len(name) > MAX_DNS_NAME_LEN:
            return None
        hit = _entry_of(name, domains)
        if hit is None:
            return None
        entry_id, domain = hit
        # Tách ĐÚNG một dấu chấm ngăn cách; không rstrip, vì rstrip nuốt cả dấu chấm thừa và biến `.oath.cloud` / `a..oath.cloud` (nhãn rỗng) thành tên hợp lệ.
        labels = [] if name == domain else name[: -(len(domain) + 1)].split(".")
        if len(labels) > MAX_DNS_LABELS or any(not _DNS_LABEL.fullmatch(label) for label in labels):
            return None
        if matched is not None and matched != entry_id:
            return None
        matched = entry_id
    return matched


def explain_dns_blockers(
    blockers: list[Mapping[str, Any]], is_resolver: ResolverCheck, domains: DnsDomains, dns_signatures: frozenset[str]
) -> set[str]:
    """doc_id của các alert chặn được giải thích là DNS lành tính. Điều kiện MỨC CỤM: quá `MAX_DNS_BLOCKERS` alert chặn, hoặc quá
    `MAX_DNS_NAMES_PER_ENTRY` tên phân biệt dưới một mục allowlist, thì KHÔNG alert nào được giải thích (đường hầm DNS tạo nhiều tên)."""
    if not domains or not blockers or len(blockers) > MAX_DNS_BLOCKERS:
        return set()
    explained: set[str] = set()
    names: dict[str, set[str]] = {}
    for a in blockers:
        if a["rule"]["id"] != "86601" or a.get("suricata_signature") not in dns_signatures:
            continue
        entry_id = allowlisted_dns(a, is_resolver, domains)
        if entry_id is None:
            continue
        explained.add(a["doc_id"])
        names.setdefault(entry_id, set()).update(_dns_name(q) for q in a["dns_queries"])
    if any(len(v) > MAX_DNS_NAMES_PER_ENTRY for v in names.values()):
        return set()
    return explained
