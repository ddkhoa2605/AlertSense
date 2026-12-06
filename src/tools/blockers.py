"""Phân loại alert CHẶN việc đóng cụm (alert quanh cụm không thuộc nhiễu đã biết) thành NỀN đã duyệt hoặc KHÁC (PR-B1, R40).

Dùng để chia NEEDS_EVIDENCE thành tầng "xem ngay" (HIGH) và "xem theo lô" (ROUTINE) cho analyst. Đây là ƯU TIÊN, không phải kết luận:
tầng chỉ để sắp xếp và lọc, không bao giờ đóng hay ẩn cụm nào, và không đổi verdict.

MẶC ĐỊNH LÀ "KHÁC" (fail-safe): chỉ chữ ký Suricata khớp CHÍNH XÁC một chuỗi trong `BACKGROUND_BLOCKER_SIGNATURES` mới là nền. Rule lạ, chữ ký
mới, alert thiếu chữ ký, alert không phải Suricata (đăng nhập SSH, lỗi web 4xx, leo thang...) đều là "khác" nên đẩy cụm lên tầng cao.
Muốn thêm một chữ ký vào danh sách là hạ mức ưu tiên của mọi cụm có nó, nên cần lý do, số đo dev và duyệt (Khoa), giống `is_known_noise`.

Cố ý KHÔNG đưa vào danh sách (dù đang chặn rất nhiều cụm dev): `ET INFO DNS Query for Suspicious .ga Domain`, `ET INFO Suspicious Domain (*.ga) in
TLS SNI` (chính tên chữ ký nói là đáng ngờ); `SURICATA HTTP unable to match response to request`, `SURICATA HTTP gzip decompression failed`
(D5, 23/11: anomaly tầng HTTP có thể là dấu vết tấn công web thật, không có căn cứ lành tính).
"""

from __future__ import annotations

BACKGROUND = "BACKGROUND"
OTHER = "OTHER"

# Chữ ký DNS TLD: cùng ba chữ ký mà allowlist DNS (R41) xét để GIẢI THÍCH alert chặn (miền + resolver đã duyệt). Chuỗi chính xác.
DNS_TLD_SIGNATURES = frozenset({
    "ET INFO Observed DNS Query to .cloud TLD",
    "ET INFO Observed DNS Query to .biz TLD",
    "ET DNS Query for .to TLD",
})
APT_SIGNATURE = "ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management"

# --- R42 (family suricata_mixed): lớp chữ ký của cụm Suricata ngoài tls_noise / infra_noise. Chuỗi chính xác; chữ ký ngoài các tập này là OTHER. ---
# `.ga`: chính tên chữ ký nói là đáng ngờ, KHÔNG bao giờ là nền và KHÔNG có đường được giải thích (R40, R41).
GA_SIGNATURES = frozenset({"ET INFO DNS Query for Suspicious .ga Domain", "ET INFO Suspicious Domain (*.ga) in TLS SNI"})
# Bất thường giao thức: có thể là dấu vết quét dịch vụ (6 / 6 cụm tấn công 86601 ngoài family trên dev có chữ ký này) hoặc lỗi lành tính; không
# có căn cứ lành tính nên không bao giờ đóng (D5, R40).
PROTOCOL_ANOMALY_SIGNATURES = frozenset({
    "SURICATA HTTP gzip decompression failed",
    "SURICATA HTTP unable to match response to request",
    "SURICATA HTTP invalid response chunk len",
    "SURICATA SMTP no server welcome message",
    "SURICATA SMTP invalid reply",
    "SURICATA TLS invalid SSLv2 header",
    "SURICATA TLS invalid record type",
})
SCAN_BEHAVIORAL_SIGNATURES = frozenset({"ET SCAN Behavioral Unusual Port 445 traffic Potential Scan or Infection"})

# Chuỗi chính xác (không regex): chữ ký dài hơn hay có hậu tố lạ không khớp. Chữ ký APT chỉ chặn khi đích KHÔNG thuộc allowlist mirror (R30),
# tức vẫn là lưu lượng cập nhật gói nhưng chưa xác minh được đích.
BACKGROUND_BLOCKER_SIGNATURES = DNS_TLD_SIGNATURES | {APT_SIGNATURE}


def blocker_class(field: str, value: str) -> str:
    """BACKGROUND nếu `field` là chữ ký Suricata nằm trong danh sách nền đã duyệt; còn lại là OTHER (mặc định, fail-safe)."""
    return BACKGROUND if field == "suricata_signature" and value in BACKGROUND_BLOCKER_SIGNATURES else OTHER
