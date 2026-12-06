"""Phiếu gán nhãn dạng trang HTML (chạy offline) cho người không chuyên bảo mật.

Trang đọc từ phiếu CSV do `sheet` sinh: hiện thẻ cụm bên cạnh câu hỏi dẫn từng bước, tự bấm giờ
(`seconds_spent`), kiểm lỗi theo cùng quy tắc với `check`, và xuất lại đúng định dạng phiếu CSV.
Trang không chứa nhãn L1 hay nhãn người khác: chỉ có các cột thông tin của phiếu.

Phần giải thích chỉ mô tả alert là gì, không nói cụm nào mang nhãn nào.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from src.labeling.schema import (
    CERTAINTY,
    COLUMNS,
    CORE_FILL_COLUMNS,
    FILL_COLUMNS,
    PRIMARY_LABELS,
    PRIORITIES,
    PRIORITY_RANK,
    STEP_PRIORITY,
    TACTICS,
)

TEMPLATE = Path(__file__).with_name("form_template.html")
_DATA_PLACEHOLDER = "/*__FORM_DATA__*/null"

# Mô tả bước tấn công bằng lời thường, kèm tactic MITRE gợi ý (người gán sửa được).
STEP_HELP: dict[str, tuple[str, str]] = {
    "service_scan": ("Quét cổng / dịch vụ (nmap…) để xem máy nào mở dịch vụ gì", "reconnaissance"),
    "dns_scan": ("Dò bản ghi DNS của tổ chức", "reconnaissance"),
    "wpscan": ("Quét lỗ hổng trang WordPress bằng công cụ wpscan", "reconnaissance"),
    "dirb": ("Dò thư mục / file ẩn trên web bằng danh sách từ (dirb): hàng loạt lỗi 404 / 4xx từ một nguồn", "reconnaissance"),
    "online_cracking": ("Dò mật khẩu trực tuyến: thử đăng nhập nhiều lần vào dịch vụ đang chạy", "credential-access"),
    "webshell_cmd": ("Chạy lệnh trên máy chủ web qua webshell đã cài", "execution"),
    "crack_passwords": ("Bẻ mật khẩu (file hash) sau khi đã vào được máy", "credential-access"),
    "attacker_change_user": ("Kẻ tấn công đổi sang tài khoản khác (su, changed UID)", "privilege-escalation"),
    "escalated_sudo": ("Leo thang lên root bằng sudo", "privilege-escalation"),
    "service_stop": ("Dừng dịch vụ trên máy nạn nhân", "impact"),
    "dnsteal": ("Rút dữ liệu ra ngoài qua truy vấn DNS", "exfiltration"),
    "reverse_shell": ("Máy nạn nhân mở kết nối điều khiển ngược về kẻ tấn công", "command-and-control"),
}

# Giải thích thuật ngữ hay gặp trên thẻ. Chỉ nói alert là gì, không nói nhãn.
GLOSSARY: list[tuple[str, str]] = [
    ("Cụm (cluster)", "Nhóm alert cùng rule, cùng host, cùng IP nguồn, cách nhau không quá 30 phút. Nhãn gán cho cả cụm."),
    ("Wazuh rule / rule.level", "Wazuh sinh alert theo rule có mã số. Level chỉ dùng cho routing, KHÔNG dùng để chọn nhãn."),
    ("Suricata (rule 86601)", "Bộ phát hiện xâm nhập mạng. Mọi alert Suricata chung rule 86601, tên chữ ký mới cho biết là gì. "
     "Trường host của alert Suricata là cảm biến mạng, không phải máy bị ảnh hưởng: xem src_ip / dst_ip."),
    ("Chữ ký SURICATA … invalid", "Suricata thấy gói tin sai định dạng giao thức (TLS, SMTP, HTTP). Có thể do phần mềm lỗi "
     "hoặc do công cụ quét gửi gói lạ. Khi cụm là BENIGN thì mặc định chọn BTP (quy tắc C10)."),
    ("ET SCAN … / Nmap", "Chữ ký Suricata cho lưu lượng của công cụ quét, ví dụ nmap."),
    ("Web server 400 error / Multiple 400 errors", "Máy chủ web trả lỗi 4xx. Hàng nghìn lỗi từ một IP trong vài phút thường là công cụ dò."),
    ("sshd: insecure connection attempt (scan)", "Có kết nối SSH bất thường, kiểu công cụ quét chạm vào cổng 22."),
    ("PAM: Login session opened / closed", "Có phiên đăng nhập (hoặc su / sudo) mở / đóng trên máy Linux."),
    ("PAM: User login failed / Multiple failed logins", "Đăng nhập sai mật khẩu, một hoặc nhiều lần."),
    ("User successfully changed UID", "Một tiến trình đổi sang tài khoản khác (ví dụ su sang user khác)."),
    ("sudo / Successful sudo to ROOT", "Một tài khoản chạy lệnh với quyền root."),
    ("Dovecot", "Máy chủ mail (IMAP). Authentication Success là người dùng đăng nhập hộp thư."),
    ("ClamAV database update", "Phần mềm diệt virus tải bản cập nhật mẫu virus."),
    ("IP nội bộ", "10.x.x.x, 172.16–31.x.x, 192.168.x.x là IP trong mạng nội bộ. Token NET_… / HOST_… / USER_… là giá trị đã ẩn danh."),
    ("Khung giờ tấn công", "Chỉ trùng giờ với cuộc tấn công là CHƯA ĐỦ để chọn MALICIOUS: phải thấy nội dung alert khớp hành vi tấn công."),
    ("Host đã bị chiếm (C5)", "Alert thường lệ trên máy từng bị xâm nhập vẫn là BENIGN, trừ khi nội dung khớp kỹ thuật tấn công hoặc "
     "thuộc phiên / chuỗi tiến trình do kẻ tấn công mở. Phiên mới, xác thực bình thường là BENIGN kể cả khi tài khoản "
     "từng bị kẻ tấn công dùng. Ghi \"host từng bị xâm nhập\" vào ghi chú."),
    ("Suricata và IP (ca 4)", "Xét cả src_ip và dst_ip: máy nạn nhân trả lời nmap thì IP kẻ tấn công nằm ở dst_ip. "
     "Cửa sổ 1 giờ trước last_ts (C6) chỉ dùng khi chọn priority, không dùng để loại nhãn chính."),
    ("Priority (C6)", "Chỉ xét alert của cụm và phần 3 của thẻ (1 giờ TRƯỚC last_ts). Bước tấn công xảy ra sau cụm không nâng priority."),
]


def read_sheet_raw(path: Path) -> list[dict[str, str]]:
    """Đọc phiếu nguyên dạng chuỗi (giữ cả cột thông tin) để dựng trang."""
    with path.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        missing = [c for c in ("cluster_id", "card", *CORE_FILL_COLUMNS) if c not in (reader.fieldnames or [])]
        if missing:
            raise ValueError(f"{path}: phiếu thiếu cột {missing}")
        rows = [{c: (r.get(c) or "") for c in COLUMNS} for r in reader]
    if not rows:
        raise ValueError(f"{path}: phiếu trống")
    return rows


def _card_href(card: str, out_dir: Path) -> str:
    if not card:
        return ""
    return Path(os.path.relpath(Path(card).resolve(), out_dir.resolve())).as_posix()


def form_data(sheet: Path, out: Path) -> dict[str, Any]:
    rows = read_sheet_raw(sheet)
    ids = [r["cluster_id"] for r in rows]
    labelers = {r["labeler"] for r in rows if r["labeler"]}
    labeler = labelers.pop() if len(labelers) == 1 else ""
    digest = hashlib.sha1("\n".join([str(sheet), *ids]).encode()).hexdigest()[:12]
    return {
        "labeler": labeler,
        "sheetName": sheet.name,
        "sheetPath": sheet.as_posix(),
        "storageKey": f"alertsense-labeling-{labeler or 'x'}-{digest}",
        "columns": COLUMNS,
        "fillColumns": FILL_COLUMNS,
        "rows": rows,
        "cardHref": {r["cluster_id"]: _card_href(r["card"], out.parent) for r in rows},
        "primaryLabels": list(PRIMARY_LABELS),
        "priorities": list(PRIORITIES),
        "priorityRank": PRIORITY_RANK,
        "stepPriority": STEP_PRIORITY,
        "steps": [
            {"id": s, "priority": p, "help": STEP_HELP.get(s, ("", ""))[0], "tactic": STEP_HELP.get(s, ("", ""))[1]}
            for s, p in STEP_PRIORITY.items()
        ],
        "tactics": list(TACTICS),
        "certainty": list(CERTAINTY),
        "glossary": [{"term": t, "text": x} for t, x in GLOSSARY],
    }


def _embed(data: dict[str, Any]) -> str:
    """JSON an toàn khi nhúng trong <script>: không để chuỗi dữ liệu đóng thẻ script."""
    text = json.dumps(data, ensure_ascii=False)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def write_form(sheet: Path, out: Path) -> Path:
    data = form_data(sheet, out)
    template = TEMPLATE.read_text(encoding="utf-8")
    if _DATA_PLACEHOLDER not in template:
        raise RuntimeError(f"{TEMPLATE}: thiếu chỗ nhúng dữ liệu {_DATA_PLACEHOLDER}")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(template.replace(_DATA_PLACEHOLDER, _embed(data)), encoding="utf-8")
    return out


def default_out(sheet: Path) -> Path:
    return Path("labeling") / f"form_{sheet.stem}.html"
