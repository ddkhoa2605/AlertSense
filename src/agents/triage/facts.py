"""Fact Extractor + Admissibility (MVP 6.8, 6.9) — bộ trích TẤT ĐỊNH, mặc định của demo.

Đầu vào là ledger (EvidenceEntry do code ghi từ ToolResult, D3) và danh sách câu hỏi đã lên kế hoạch; đầu ra là
giá trị từng slot kèm id bằng chứng. Không gọi LLM và không đọc dữ liệu nào ngoài ledger, nên cùng ledger luôn
ra cùng slot. Bộ trích bằng LLM (`llm_facts.py`, chọn bằng `--extractor llm` hoặc `TRIAGE_EXTRACTOR`) chỉ được chọn
giá trị trong `values` của slot và thay cho các hàm trích ở đây; Admissibility giữ nguyên và chạy trước nó.

Admissibility (đặc tả MVP 6.8, D2) — slot là UNRESOLVED khi:
- câu hỏi không chạy được (placeholder rỗng, D6) hoặc không có entry nào trong ledger;
- tool trả ERROR / TIMEOUT, hoặc câu bị SKIPPED_BUDGET: không phải bằng chứng;
- tool trả NONE nhưng `host_alert_count_in_window = 0`: cửa sổ không có log, không kết luận được "không có X";
  (`None` là tool tra bảng như asset_lookup nên "không có trong bảng" là câu trả lời đầy đủ);
- không trích được giá trị hợp lệ (ngoài `values` của slot, hoặc không đủ dữ kiện).

Mỗi slot khác UNRESOLVED mang ít nhất một id bằng chứng (verdict.json bắt buộc), tối đa `MAX_EVIDENCE_PER_SLOT`.

Slot phân loại (không có `value_map`) cần một hàm trích trong `EXTRACTORS`; thiếu hàm là lỗi lập trình nên raise
(test kiểm mọi slot của các policy đang có), không im lặng đoán.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from src.agents.triage.entailment import UNRESOLVED
from src.agents.triage.planner import PlannedQuestion
from src.tools.blockers import (
    APT_SIGNATURE,
    BACKGROUND,
    DNS_TLD_SIGNATURES,
    GA_SIGNATURES,
    PROTOCOL_ANOMALY_SIGNATURES,
    SCAN_BEHAVIORAL_SIGNATURES,
    blocker_class,
)
from src.tools.context_gate import app_url_explained

MAX_EVIDENCE_PER_SLOT = 2
WIDE_URL_THRESHOLD = 4  # families.md mục 3: "chạm từ 4 URL khác nhau trở lên"
BROAD_HOST_THRESHOLD = 3  # report/de_xuat_template_va_entailment.md mục 1.3: cụm benign dev chạm tối đa 2 host

# Slot do code đếm, KHÔNG để LLM chọn giá trị dù chạy `--extractor llm` (Codex review 26/11): một giá trị NARROW sai kèm id hợp lệ vượt
# Verifier (kiểm trích dẫn, không kiểm phép đếm) và mở dòng đóng 31101 cho nguồn quét nhiều host.
# 4.4a (30/11): privileged_command đọc command_line, trường do người gõ lệnh kiểm soát (untrusted). Để LLM chọn giá trị thì một
# lệnh chứa chỉ dẫn injection có thể lái phân loại; phân loại bằng mẫu tất định thì không.
# 4.4c: probe_paths, request_explained đọc url (untrusted); request_explained còn là điều kiện đóng của 31101.
# 4.4d: cluster_signatures là điều kiện đóng của tls_noise.
DETERMINISTIC_ONLY = frozenset({
    "source_host_breadth", "source_peer_breadth", "privileged_command", "probe_paths", "request_explained", "cluster_signatures", "blockers_summary",
    # R42 (suricata_mixed): ba slot đọc chữ ký / nội dung alert của cụm, quyết định việc đóng.
    "cluster_composition", "dns_in_cluster_explained", "apt_in_cluster_explained",
    "observed_blockers",  # R43
    "observation_coverage",  # coverage gate B: LLM không được chọn VERIFIED
})

Entry = Mapping[str, Any]
Extractor = Callable[[Sequence[Entry]], "tuple[str, Sequence[Entry]] | None"]


@dataclass(frozen=True)
class SlotFill:
    value: str
    evidence: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        """Dạng `slot_fill` của contracts/verdict.json."""
        return {"value": self.value, "evidence": list(self.evidence)}


UNRESOLVED_FILL = SlotFill(UNRESOLVED)


# --- Hàm trích cho slot phân loại ----------------------------------------------------------------

# Chặt hơn chuỗi con: "unmapped.png", "snmapp-monitor" không phải Nmap. User-Agent của công cụ có tên nguyên từ
# ("Nmap Scripting Engine", "WPScan v3"); Nmap còn để lại URL /nmaplowercheck<số> khi dò web.
_UA_WPSCAN = re.compile(r"(?i)\bwpscan\b")
_UA_NMAP = re.compile(r"(?i)\bnmap\b")
_URL_NMAP = re.compile(r"(?i)^/nmaplowercheck\d*")
_SU_SUDO = re.compile(r"(?i)^(su|sudo)\b")
_SSH = re.compile(r"(?i)^sshd?\b")


def _found(entries: Sequence[Entry]) -> list[Entry]:
    return [e for e in entries if e["status"] == "FOUND"]


def _field(entry: Entry) -> str:
    return (entry.get("source") or {}).get("field", "")


def _scanner_signature(entries: Sequence[Entry]) -> tuple[str, Sequence[Entry]] | None:
    found = _found(entries)
    if not found:
        return "NONE", entries  # status NONE: không có dấu vết công cụ trong cụm
    wpscan = [e for e in found if _field(e) == "user_agent" and _UA_WPSCAN.search(str(e["value"]))]
    if wpscan:  # WPSCAN thắng NMAP khi cụm có cả hai (cl-russellmitchell-1329 có cả service_scan lẫn wpscan)
        return "WPSCAN", wpscan
    nmap = [
        e for e in found
        if (_field(e) == "user_agent" and _UA_NMAP.search(str(e["value"])))
        or (_field(e) == "url" and _URL_NMAP.match(str(e["value"])))
    ]
    if nmap:
        return "NMAP", nmap
    return None


def _scan_breadth(entries: Sequence[Entry]) -> tuple[str, Sequence[Entry]] | None:
    found = _found(entries)
    if not found:
        return "NARROW", entries
    urls = [e for e in found if _field(e) == "url"]
    if not urls:
        return None
    distinct = {e["value"] for e in urls}
    return ("WIDE" if len(distinct) >= WIDE_URL_THRESHOLD else "NARROW"), urls


def _source_host_breadth(entries: Sequence[Entry]) -> tuple[str, Sequence[Entry]] | None:
    """Nguồn chạm bao nhiêu host khác nhau (related_alerts/hosts_touched_by_source: một record cho mỗi host).

    Chỉ BROAD / NARROW khi có record host; không có thì không đoán (UNRESOLVED), kể cả status NONE: nguồn không có alert nào
    trong kho thì không biết chạm bao nhiêu host, và chỉ được dùng để nâng TP chứ không để đóng."""
    hosts = [e for e in _found(entries) if _field(e) == "host"]
    if not hosts:
        return None
    distinct = {e["value"] for e in hosts}
    return ("BROAD" if len(distinct) >= BROAD_HOST_THRESHOLD else "NARROW"), hosts


def _source_peer_breadth(entries: Sequence[Entry]) -> tuple[str, Sequence[Entry]] | None:
    """A2a (related_alerts/peer_breadth_by_source): một record cho mỗi IP đối tác (`dst_ip`, hoặc `src_ip` của chiều trả về,
    alert 86601) hoặc `host` (alert khác) phân biệt.

    Tổng là cận trên (không hợp nhất IP với tên máy). Không có record thì không đoán: NARROW là điều kiện đóng."""
    peers = [e for e in _found(entries) if _field(e) in ("dst_ip", "src_ip", "host")]
    if not peers:
        return None
    distinct = {("host" if _field(e) == "host" else "ip", e["value"]) for e in peers}
    return ("BROAD" if len(distinct) >= BROAD_HOST_THRESHOLD else "NARROW"), peers


def _session_via(entries: Sequence[Entry]) -> tuple[str, Sequence[Entry]] | None:
    processes = [e for e in _found(entries) if _field(e) == "process"]
    if not processes:
        return None  # không biết tiến trình thì không đoán
    su_sudo = [e for e in processes if _SU_SUDO.match(str(e["value"]))]
    if su_sudo:
        return "SU_SUDO", su_sudo
    ssh = [e for e in processes if _SSH.match(str(e["value"]))]
    if ssh:
        return "SSH", ssh
    return "OTHER", processes


def _actor_class(entries: Sequence[Entry]) -> tuple[str, Sequence[Entry]] | None:
    types = [e for e in _found(entries) if _field(e) == "account_type"]
    if not types:
        return None
    return str(types[0]["value"]).upper(), types[:1]


# --- 4.4a (30/11): lệnh sudo (log_search/commands_in_cluster) ---
# Phân loại theo LỆNH CHẠY (argv[0]) và tham số đã tách bằng shlex, không theo chuỗi con: `stat /etc/shadow` hay
# `echo "... /etc/shadow"` chỉ NHẮC tới tệp, không đọc nó (Codex review 4.4a vòng 1, MAJOR 1). Lệnh không tách được (nháy lệch)
# thì không đoán (UNRESOLVED). Thứ tự = ưu tiên khi cụm có nhiều lệnh. Không giá trị nào tự là TP: quản trị viên hợp lệ cũng đọc
# /etc/shadow, mở shell root, cài gói, sửa tài khoản bằng sudo; CREDENTIAL_ACCESS chỉ có một dòng NEEDS_EVIDENCE có ghi chú.
# Đường dẫn trong command_line đã qua guard: tên tài khoản bị thay bằng token (/root -> /USER_…), nhưng /etc/... giữ nguyên.
CREDENTIAL_FILES = frozenset({"/etc/shadow", "/etc/gshadow", "/etc/security/opasswd"})
_READ_TOOLS = frozenset({"cat", "tac", "less", "more", "head", "tail", "cp", "scp", "rsync", "tar", "grep", "egrep", "fgrep",
                         "awk", "sed", "base64", "xxd", "od", "strings", "nano", "vi", "vim", "view", "dd", "unshadow", "john"})
# Lệnh mà tham số không-phải-tuỳ-chọn ĐẦU TIÊN là mẫu / kịch bản, không phải tệp đọc: `grep -F /etc/shadow /tmp/report` tìm CHUỖI
# "/etc/shadow" trong /tmp/report (Codex review 4.4a vòng 2, MINOR 2). Với mỗi lệnh: tuỳ chọn nhận tham số -> vai của tham số đó
# ("pattern" = mẫu / kịch bản: có rồi thì toán hạng đầu là tệp; "read" = tệp bị đọc; "skip" = giá trị khác). Tuỳ chọn không có trong
# bảng coi là cờ không tham số (Codex vòng 3, MINOR 2: `grep -m 1 ...`, `grep -f /etc/shadow ...`).
_PATTERN_FIRST: dict[str, dict[str, str]] = {
    "grep": {"-e": "pattern", "--regexp": "pattern", "-f": "read", "--file": "read", "-m": "skip", "--max-count": "skip",
             "-A": "skip", "-B": "skip", "-C": "skip", "--context": "skip", "--label": "skip"},
    "sed": {"-e": "pattern", "--expression": "pattern", "-f": "read", "--file": "read", "-l": "skip", "--line-length": "skip"},
    "awk": {"-f": "read", "--file": "read", "-F": "skip", "--field-separator": "skip", "-v": "skip", "--assign": "skip"},
}
_PATTERN_FIRST["egrep"] = _PATTERN_FIRST["fgrep"] = _PATTERN_FIRST["grep"]
# Lệnh chép: tham số cuối là ĐÍCH (ghi), không phải tệp đọc.
_COPY_TOOLS = frozenset({"cp", "scp", "rsync"})
_ACCOUNT_TOOLS = frozenset({"useradd", "adduser", "usermod", "userdel", "deluser", "passwd", "chpasswd", "groupadd", "gpasswd", "visudo"})
_DOWNLOAD_TOOLS = frozenset({"curl", "wget", "nc", "ncat", "netcat", "socat", "tftp"})
_SHELLS = re.compile(r"^(?:sh|bash|dash|zsh|ksh|su|python[0-9.]*|perl|ruby|php)$")
_SEPARATORS = frozenset({";", "|", "||", "&&", "&", "|&"})
_OUTPUT_REDIRECTS = frozenset({">", ">>", ">|", "&>", "&>>"})
_OPERATOR_CHARS = frozenset("<>|;&")


def _unquote(token: str) -> str | None:
    """Bỏ một cặp nháy bao trọn token. Nháy / gạch chéo ngược ở chỗ khác (ghép chuỗi, escape) thì không đoán: None."""
    if len(token) >= 2 and token[0] == token[-1] and token[0] in "'\"":
        inner = token[1:-1]
        return None if ("'" in inner or '"' in inner or "\\" in inner) else inner
    return None if any(ch in token for ch in "'\"\\") else token


def _segments(command: str) -> list[tuple[list[str], list[str]]] | None:
    """Tách lệnh thành các lệnh đơn [(argv, tệp đọc qua `<`)].

    shlex KHÔNG posix + punctuation_chars: `>`, `|`, `;` ngoài nháy thành token toán tử riêng, còn chuỗi trong nháy giữ nguyên CẢ dấu
    nháy, nên `echo ";" cat /etc/shadow` không bị tách thành hai lệnh (Codex vòng 3, MINOR 1) và `cat "/etc/shadow;report"` là một tên
    tệp. None khi không tách được hoặc có dạng không đoán chắc (nháy ghép, escape, toán tử lạ)."""
    try:
        lexer = shlex.shlex(command, posix=False, punctuation_chars=True)
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        return None
    # Hai token chữ DÍNH LIỀN nhau trong chuỗi gốc là một tham số ghép (`"/tmp/"/etc/shadow` = /tmp/etc/shadow) mà shlex không posix tách
    # đôi: không đoán (Codex review 4.4a vòng 4). Toán tử dính liền chữ (`a>b`) thì hợp lệ.
    cursor, prev_word = 0, False
    for raw in tokens:
        at = command.find(raw, cursor)
        if at < 0:
            return None
        word = not set(raw) <= _OPERATOR_CHARS
        if word and prev_word and at == cursor:
            return None
        cursor, prev_word = at + len(raw), word
    out: list[tuple[list[str], list[str]]] = []
    argv: list[str] = []
    inputs: list[str] = []
    pending: str | None = None  # "skip" (đích của chuyển hướng ra) hoặc "read" (nguồn của `<`)
    for raw in tokens:
        is_operator = set(raw) <= _OPERATOR_CHARS
        if pending is not None:
            if is_operator:
                return None
            tok = _unquote(raw)
            if tok is None:
                return None
            if pending == "read":
                inputs.append(tok)
            pending = None
            continue
        if is_operator:
            if raw in _SEPARATORS:
                out.append((argv, inputs))
                argv, inputs = [], []
            elif raw in _OUTPUT_REDIRECTS:
                pending = "skip"  # tệp ĐÍCH của chuyển hướng: ghi, không đọc
            elif raw == "<":
                pending = "read"
            else:
                return None  # toán tử lạ (<<, <>...): không đoán
            continue
        tok = _unquote(raw)
        if tok is None:
            return None
        argv.append(tok)
    if pending is not None:
        return None
    out.append((argv, inputs))
    return [(a, i) for a, i in out if a]


def _read_operands(exe: str, args: list[str]) -> list[str] | None:
    """Các tệp mà lệnh ĐỌC theo tham số; None khi một tuỳ chọn cần tham số mà không có."""
    table = _PATTERN_FIRST.get(exe, {})
    files: list[str] = []
    operands: list[str] = []
    pattern_given = False
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("--") and "=" in a:
            name, value = a.split("=", 1)
            role = table.get(name)
            if role == "read":
                files.append(value)
            pattern_given |= role in ("pattern", "read")
        elif a.startswith("if="):  # dd
            files.append(a[3:])
        elif a.startswith("-") and a != "-":
            role = table.get(a)
            if role is not None:
                if i + 1 >= len(args):
                    return None
                if role == "read":
                    files.append(args[i + 1])
                pattern_given |= role in ("pattern", "read")
                i += 1
        else:
            operands.append(a)
        i += 1
    if exe in _PATTERN_FIRST and not pattern_given:
        operands = operands[1:]
    if exe in _COPY_TOOLS:
        operands = operands[:-1]
    return files + operands


def _simple_class(argv: list[str], inputs: list[str]) -> str | None:
    exe = argv[0].rsplit("/", 1)[-1].lower()
    args = argv[1:]
    if exe in _READ_TOOLS:
        read = _read_operands(exe, args)
        if read is None:
            return None
        if any(f in CREDENTIAL_FILES for f in [*read, *inputs]):
            return "CREDENTIAL_ACCESS"
    if exe in _ACCOUNT_TOOLS:
        return "ACCOUNT_CHANGE"
    if exe in _DOWNLOAD_TOOLS or (exe == "base64" and any(a in ("-d", "--decode") for a in args)):
        return "DOWNLOAD_EXEC"
    if _SHELLS.match(exe):
        return "ROOT_SHELL"
    return "OTHER"


def _command_class(command: str) -> str | None:
    if command.strip().lower() == "list":  # `sudo -l` ghi COMMAND=list
        return "LIST"
    segments = _segments(command)
    if not segments:
        return None
    classes = {_simple_class(argv, inputs) for argv, inputs in segments}
    if None in classes:
        return None
    return next(c for c in _CLASS_ORDER if c in classes)


_CLASS_ORDER = ("CREDENTIAL_ACCESS", "ACCOUNT_CHANGE", "DOWNLOAD_EXEC", "ROOT_SHELL", "LIST", "OTHER")


def _privileged_command(entries: Sequence[Entry]) -> tuple[str, Sequence[Entry]] | None:
    commands = [e for e in _found(entries) if _field(e) == "command_line"]
    if not commands:
        return None  # không có lệnh thì không đoán
    classes = [(_command_class(str(e["value"])), e) for e in commands]
    if any(c is None for c, _ in classes):
        return None  # có lệnh không tách được: không biết nó thuộc nhóm nào, kể cả nhóm ưu tiên cao hơn
    for value in _CLASS_ORDER:
        hits = [e for c, e in classes if c == value]
        if hits:
            return value, hits
    return None


# --- 4.4c (30/11): đường dẫn của cụm web (log_search/distinct_urls_in_cluster) ---
# URL do client gửi (untrusted): phân loại bằng mẫu tất định, không qua LLM (DETERMINISTIC_ONLY). So trên PHẦN ĐƯỜNG DẪN (trước `?`),
# chữ thường.
#
# q6 probe_paths: đường dò tìm mà công cụ quét / dò lỗ hổng gửi tới hầu như mọi máy (danh sách công khai của Nmap http-* scripts, dirb
# common.txt, wpscan; dev có /HNAP1, /sdk, /nmaplowercheck…, /_mem_bin, /msadc, /wp-config-sample.php ở các cụm tấn công). Tệp / thư mục
# ẩn (.git, .env, .htaccess) và /etc/passwd khớp ở BẤT KỲ đâu trong đường dẫn (Codex 4.4c vòng 1: đường dò nằm trong đường xem trước). Một lỗi 4xx ở
# đường như vậy là dấu hiệu, không phải bằng chứng: q6 chỉ có dòng NEEDS_EVIDENCE có ghi chú.
_PROBE_PATHS = re.compile(
    r"(?:^/nmaplowercheck\d*$|^/hnap1$|^/sdk$|^/_mem_bin(?:/|$)|^/msadc(?:/|$)|^/cgi-bin/|^/phpmyadmin|/\.git(?:/|$)|/\.env$"
    r"|/\.ht(?:access|passwd)$|/wp-config|^/server-status$|^/manager/html|^/actuator(?:/|$)|^/boaform|\.\./|%2e%2e|/etc/passwd"
    r"|\.(?:bak|old|orig|swp|sql)$)"
)
# q7 request_explained: lỗi 4xx mà ứng dụng của môi trường này tự sinh khi dùng bình thường. Nextcloud gọi WebDAV lấy ảnh thu nhỏ
# (`/remote.php/dav/files/<user>/<tệp>?…preview=1`) và nhận 404 khi chưa có bản xem trước: dev có 32 / 32 cụm 31101 benign đều chỉ gồm
# loại request này, 0 cụm tấn công nào. Đây là KIẾN THỨC CỦA MÔI TRƯỜNG (ứng dụng nào đang chạy), nên chỉ dùng để SIẾT dòng đóng
# (mọi URL phải khớp), không bao giờ để nới hay tạo TP. URL có `..`, có `%` ở BẤT KỲ đâu (kể cả query), hoặc khớp _PROBE_PATHS thì không
# bao giờ là APP_BEHAVIOR (Codex review 4.4c vòng 1, MAJOR 2 và 3: `/remote.php/dav/files/U/etc/passwd?preview=1`,
# `...?preview=1&target=%2Fetc%2Fpasswd`).
_APP_BEHAVIOR_URLS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^/remote\.php/dav/files/[^/?#%]+/[^?#%]+\?(?:[^#]*&)?preview=1(?:&[^#]*)?$"),
)


def _url_path(url: str) -> str:
    return url.split("?", 1)[0].lower()


def _urls(entries: Sequence[Entry]) -> list[Entry]:
    return [e for e in _found(entries) if _field(e) == "url"]


def _probe_paths(entries: Sequence[Entry]) -> tuple[str, Sequence[Entry]] | None:
    urls = _urls(entries)
    if not urls:
        return None
    probes = [e for e in urls if _PROBE_PATHS.search(_url_path(str(e["value"])))]
    return ("PROBING", probes) if probes else ("NO_PROBE", urls)


def _request_explained(entries: Sequence[Entry]) -> tuple[str, Sequence[Entry]] | None:
    urls = _urls(entries)
    if not urls:
        return None  # không có URL thì không biết request là gì
    def explained(entry: Entry) -> bool:
        url = str(entry["value"])
        if ".." in url or "%" in url or _PROBE_PATHS.search(_url_path(url)):
            return False  # phần an toàn không đổi: không nguồn nào (kể cả Registry) được nới
        legacy = any(p.match(url) for p in _APP_BEHAVIOR_URLS)
        return app_url_explained(url, (entry.get("source") or {}).get("doc_id"), legacy)  # mặc định trả đúng `legacy`

    odd = [e for e in urls if not explained(e)]
    return ("UNEXPLAINED", odd) if odd else ("APP_BEHAVIOR", urls)


# --- 4.4d (30/11): chữ ký của cụm tls_noise (log_search/signatures_in_cluster) ---
# Bản chép CHÍNH XÁC hai chữ ký trong selectors của policies/tls_noise.yaml (chuỗi trơn, không regex). Câu q4 kiểm lại trên TỪNG alert điều
# mà bộ chọn đã kiểm trên danh sách do pre-triage dựng: hai nơi phải khớp nhau (test_tls_v4 ghim).
TLS_NOISE_SIGNATURES = frozenset({"SURICATA TLS invalid handshake message", "SURICATA TLS invalid record/traffic"})


def _cluster_signatures(entries: Sequence[Entry]) -> tuple[str, Sequence[Entry]] | None:
    signatures = [e for e in _found(entries) if _field(e) == "suricata_signature"]
    if not signatures:
        return None
    other = [e for e in signatures if e["value"] not in TLS_NOISE_SIGNATURES]
    return ("OTHER", other) if other else ("TLS_INVALID_ONLY", signatures)


def _host_changes_after(entries: Sequence[Entry]) -> tuple[str, Sequence[Entry]] | None:
    """related_alerts/host_changes_after_cluster: FOUND -> ACCOUNT_CHANGED (nhóm adduser / account_changed) hoặc SYSTEM_CHANGED;
    NONE (đã qua Admissibility: cửa sổ có log) -> NONE."""
    found = _found(entries)
    if not found:
        return "NONE", entries
    groups = [e for e in found if _field(e) == "rule.groups"]
    if not groups:
        return None
    account = [e for e in groups if e["value"] in ("adduser", "account_changed")]
    return ("ACCOUNT_CHANGED", account) if account else ("SYSTEM_CHANGED", groups)


def _blockers_summary(entries: Sequence[Entry]) -> tuple[str, Sequence[Entry]] | None:
    """PR-B1: OTHER_PRESENT nếu có loại alert chặn không thuộc nền đã duyệt (hoặc không biết loại), BACKGROUND_ONLY nếu mọi loại đều là nền.
    PR-B2 (R41): ALL_EXPLAINED nếu KHÔNG còn record chữ ký / rule nào, chỉ còn record `dns_query` / `dst_ip` (mọi alert chặn đã được giải thích
    là DNS lành tính: miền + resolver đã duyệt); alert đã giải thích không còn tính vào phân loại nền.

    Mặc định OTHER_PRESENT (fail-safe): chỉ chữ ký khớp CHÍNH XÁC `BACKGROUND_BLOCKER_SIGNATURES` mới là nền. Chỉ đọc record FOUND; không
    có record nào (NONE / ERROR) thì không kết luận."""
    found = [e for e in entries if e["status"] == "FOUND" and e.get("source")]
    unexplained = [e for e in found if e["source"]["field"] in ("suricata_signature", "rule.id")]
    explained = [e for e in found if e["source"]["field"] in ("dns_query", "dst_ip")]  # alert DNS đã được giải thích (R41)
    if not unexplained and not explained:
        return None
    if not unexplained:
        return "ALL_EXPLAINED", explained
    other = [e for e in unexplained if blocker_class(e["source"]["field"], str(e["value"])) != BACKGROUND]
    return ("OTHER_PRESENT", other) if other else ("BACKGROUND_ONLY", unexplained)


# --- R42 (30/11 - 02/12): family suricata_mixed ---
# Thứ tự ưu tiên khi nhiều lớp cùng có mặt (nặng nhất thắng; ledger vẫn giữ mọi chữ ký): OTHER > SCAN > PROTOCOL_ANOMALY > GA > BACKGROUND_CANDIDATE.
# BACKGROUND_CANDIDATE KHÔNG có nghĩa là nhiễu đã xác minh: chỉ là mọi chữ ký thuộc TLS noise / ba DNS TLD / APT; DNS và APT còn phải được giải thích
# riêng (dns_in_cluster_explained, apt_in_cluster_explained) thì cụm mới đóng được.
COMPOSITION_BY_RANK = ("OTHER", "HAS_SCAN", "HAS_PROTOCOL_ANOMALY", "HAS_GA", "BACKGROUND_CANDIDATE")


def _signature_class(signature: str) -> str:
    if signature in TLS_NOISE_SIGNATURES or signature in DNS_TLD_SIGNATURES or signature == APT_SIGNATURE:
        return "BACKGROUND_CANDIDATE"
    if signature in GA_SIGNATURES:
        return "HAS_GA"
    if signature in PROTOCOL_ANOMALY_SIGNATURES:
        return "HAS_PROTOCOL_ANOMALY"
    if signature in SCAN_BEHAVIORAL_SIGNATURES:
        return "HAS_SCAN"
    return "OTHER"


def _cluster_composition(entries: Sequence[Entry]) -> tuple[str, Sequence[Entry]] | None:
    signatures = [e for e in _found(entries) if _field(e) == "suricata_signature"]
    if not signatures:
        return None
    classes = {id(e): _signature_class(str(e["value"])) for e in signatures}
    top = next(c for c in COMPOSITION_BY_RANK if c in classes.values())
    return top, [e for e in signatures if classes[id(e)] == top]


def _explained_in_cluster(entries: Sequence[Entry]) -> tuple[str, Sequence[Entry]] | None:
    """dns_in_cluster_explained / apt_in_cluster_explained: còn record `suricata_signature` (alert chưa giải thích) thì NOT_ALL_APPROVED; chỉ còn record
    `dns_query` / `dst_ip` / `http_hostname` (đã giải thích) thì ALL_APPROVED; tool NONE (cụm không có alert loại đó, cửa sổ có log: Admissibility
    đã qua ở `_fill_one`) thì NONE_IN_CLUSTER. ERROR / TIMEOUT không bao giờ tới đây (UNRESOLVED)."""
    found = [e for e in _found(entries) if e.get("source")]
    if not found:
        return ("NONE_IN_CLUSTER", entries) if entries and all(e["status"] == "NONE" for e in entries) else None
    unexplained = [e for e in found if _field(e) == "suricata_signature"]
    if unexplained:
        return "NOT_ALL_APPROVED", unexplained
    explained = [e for e in found if _field(e) in ("dns_query", "dst_ip", "http_hostname")]
    return ("ALL_APPROVED", explained) if explained else None


def _observed_blockers(entries: Sequence[Entry]) -> tuple[str, Sequence[Entry]] | None:
    """R43: alert chặn trong phần ĐÃ THU THẬP của cửa sổ (`blockers_in_observed_window`). OTHER_PRESENT nếu có loại không thuộc nền đã duyệt (hoặc không rõ
    loại), BACKGROUND_ONLY nếu mọi loại đều là nền; tool NONE (phần đã thu có alert quanh cụm nhưng không alert nào chặn; Admissibility D2 đã qua ở `_fill_one`)
    thì NONE_OBSERVED. CHỈ ĐỂ ĐỌC: không có dòng entailment nào dùng slot
    này, không giải thích DNS (không có ALL_EXPLAINED) và không bao giờ hạ tầng ưu tiên xuống ROUTINE."""
    found = [e for e in _found(entries) if e.get("source") and _field(e) in ("suricata_signature", "rule.id")]
    if not found:
        return ("NONE_OBSERVED", entries) if entries and all(e["status"] == "NONE" for e in entries) else None
    other = [e for e in found if blocker_class(_field(e), str(e["value"])) != BACKGROUND]
    return ("OTHER_PRESENT", other) if other else ("BACKGROUND_ONLY", found)


EXTRACTORS: dict[str, Extractor] = {
    "scanner_signature": _scanner_signature,
    "scan_breadth": _scan_breadth,
    "source_host_breadth": _source_host_breadth,
    "source_peer_breadth": _source_peer_breadth,
    "session_via": _session_via,
    "actor_class": _actor_class,
    "privileged_command": _privileged_command,
    "host_changes_after": _host_changes_after,
    "probe_paths": _probe_paths,
    "request_explained": _request_explained,
    "cluster_signatures": _cluster_signatures,
    "blockers_summary": _blockers_summary,
    "cluster_composition": _cluster_composition,
    "dns_in_cluster_explained": _explained_in_cluster,
    "apt_in_cluster_explained": _explained_in_cluster,
    "observed_blockers": _observed_blockers,
}

# Slot có câu trả lời YES / NO cho `Verdict.answers`: các giá trị nghĩa là YES. Slot phân loại nhiều giá trị
# (session_via, actor_class) không phải câu hỏi có / không nên không có answer; giá trị của chúng nằm ở fact_slots.
YES_VALUES: dict[str, frozenset[str]] = {
    "scanner_signature": frozenset({"NMAP", "WPSCAN"}),
    "scan_activity_same_source": frozenset({"FOUND"}),
    "scan_breadth": frozenset({"WIDE"}),
    "source_host_breadth": frozenset({"BROAD"}),
    "source_peer_breadth": frozenset({"BROAD"}),
    "auth_failures_before_session": frozenset({"FOUND"}),
    # M2b: hai slot của family tls_noise. Thiếu ở đây thì `build_answers` bỏ qua câu hỏi và verdict.answers không có
    # YES / NO / UNKNOWN cho chính câu quyết định việc đóng (Codex review 27/11).
    "related_ip_activity": frozenset({"FOUND"}),
    "blockers_summary": frozenset({"OTHER_PRESENT"}),  # PR-B1: câu hỏi "có alert chặn KHÔNG thuộc nền đã duyệt không"
    "cluster_unexplained_alerts": frozenset({"FOUND"}),
    "host_recently_attacked": frozenset({"FOUND"}),
    # 29/11: slot quyết định của infra_noise (q4) và recon_scan (q1). Thiếu ở đây thì verdict.answers không có câu trả lời cho chính
    # câu quyết định đóng / TP (Codex review vòng 2, MAJOR 3).
    "cluster_unverified_noise": frozenset({"FOUND"}),
    "scan_activity": frozenset({"FOUND"}),
    # 4.4a (30/11): hai câu có / không mới của privilege_escalation v4.
    "transition_from_service_account": frozenset({"FOUND"}),
    "session_origin_scanned": frozenset({"FOUND"}),
    # 4.4b (30/11): ba câu có / không mới của recon_scan v2.
    "ssh_exchange_after": frozenset({"FOUND"}),
    "auth_failures_from_source": frozenset({"FOUND"}),
    "auth_success_after_scan": frozenset({"FOUND"}),
    # 4.4c (30/11): câu có / không mới của web_scan v4.
    "web_followup": frozenset({"FOUND"}),
    # 4.4d (30/11): câu có / không mới của tls_noise v4.
    "pair_seen_before": frozenset({"SEEN_BEFORE"}),
    # R42: hai câu có / không của suricata_mixed. YES = có alert DNS / APT CHƯA được giải thích trong cụm.
    "dns_in_cluster_explained": frozenset({"NOT_ALL_APPROVED"}),
    "apt_in_cluster_explained": frozenset({"NOT_ALL_APPROVED"}),
    "observed_blockers": frozenset({"OTHER_PRESENT", "BACKGROUND_ONLY"}),  # R43: q9 hỏi "có alert chặn nào trong phần đã thu không" (mọi loại)
}


# --- Điền slot ---------------------------------------------------------------------------------------


def _distinct(entries: Iterable[Entry], limit: int) -> list[Entry]:
    """Tối đa `limit` entry khác nhau về sự kiện: FOUND theo (index, doc_id, field), NONE theo evidence_id."""
    seen: set[tuple[Any, ...]] = set()
    out: list[Entry] = []
    for e in entries:
        s = e.get("source")
        key = (s["index"], s["doc_id"], s["field"]) if s else ("NONE", e["evidence_id"])
        if key not in seen:
            seen.add(key)
            out.append(e)
        if len(out) == limit:
            break
    return out


def _fill_one(
    q: PlannedQuestion, entries: Sequence[Entry], slot: Mapping[str, Any], llm_extractor: Any = None
) -> SlotFill:
    if not q.runnable or not entries:
        return UNRESOLVED_FILL
    statuses = {e["status"] for e in entries}
    if len(statuses) != 1:
        raise ValueError(f"{q.question_id}: ledger có nhiều trạng thái cho một câu hỏi: {sorted(statuses)}")
    status = statuses.pop()
    if status in ("ERROR", "TIMEOUT", "SKIPPED_BUDGET"):
        return UNRESOLVED_FILL
    if status == "NONE" and any(e.get("host_alert_count_in_window") == 0 for e in entries):
        return UNRESOLVED_FILL  # D2: cửa sổ không có log thì "không có X" không có nghĩa

    if q.value_map is not None and status in q.value_map:
        value, support = q.value_map[status], entries
    else:
        extractor = EXTRACTORS.get(q.slot)
        if llm_extractor is not None and status == "FOUND" and q.slot not in DETERMINISTIC_ONLY:
            # LLM chỉ chọn giá trị khi có bằng chứng FOUND; NONE (vắng mặt) luôn do bộ tất định, sau Admissibility ở trên.
            extracted = llm_extractor.extract(q, entries, slot, extractor)
        elif extractor is None:
            raise ValueError(f"slot {q.slot!r} không có value_map cho {status} và không có hàm trích trong EXTRACTORS")
        else:
            extracted = extractor(entries)
        if extracted is None:
            return UNRESOLVED_FILL
        value, support = extracted

    if value not in slot["values"]:
        return UNRESOLVED_FILL
    evidence = tuple(e["evidence_id"] for e in _distinct(support, MAX_EVIDENCE_PER_SLOT))
    return SlotFill(value, evidence) if evidence else UNRESOLVED_FILL


def fill_slots(
    planned: Sequence[PlannedQuestion],
    ledger: Iterable[Entry],
    policy: Mapping[str, Any],
    *,
    llm_extractor: Any = None,
) -> dict[str, SlotFill]:
    """{slot: SlotFill} cho mọi slot có câu hỏi trong `planned`. Slot không được hỏi (không áp cho rule) vắng mặt.

    `llm_extractor` (src/agents/triage/llm_facts.py) thay các hàm trong `EXTRACTORS` cho slot phân loại có bằng chứng
    FOUND; mặc định None là bộ trích tất định, không gọi LLM."""
    by_question: dict[str, list[Entry]] = {}
    for e in ledger:
        by_question.setdefault(e["question_id"], []).append(e)
    fills: dict[str, SlotFill] = {}
    for q in planned:
        if q.slot in fills:
            raise ValueError(f"slot {q.slot!r} có hơn một câu hỏi trong kế hoạch")
        fills[q.slot] = _fill_one(q, by_question.get(q.question_id, []), policy["fact_slots"][q.slot], llm_extractor)
    return fills


def build_answers(planned: Sequence[PlannedQuestion], fills: Mapping[str, SlotFill]) -> list[dict[str, Any]]:
    """`Verdict.answers`: YES / NO / UNKNOWN cho câu hỏi có / không (D3); UNKNOWN khi slot UNRESOLVED."""
    answers: list[dict[str, Any]] = []
    for q in planned:
        yes = YES_VALUES.get(q.slot)
        if yes is None:
            continue
        fill = fills[q.slot]
        if fill.value == UNRESOLVED:
            answers.append({"question_id": q.question_id, "answer": "UNKNOWN", "evidence": []})
        else:
            answers.append(
                {"question_id": q.question_id, "answer": "YES" if fill.value in yes else "NO",
                 "evidence": list(fill.evidence)}
            )
    return answers


def unanswered_required(planned: Sequence[PlannedQuestion], fills: Mapping[str, SlotFill]) -> list[str]:
    return [q.question_id for q in planned if q.required and fills[q.slot].value == UNRESOLVED]
