// Nhãn tiếng Việt cho enum của Investigation Summary (D13). Quy tắc hiển thị bắt buộc:
// - không có nhãn "đã xác minh"; attestation chỉ nói evidence có được tham chiếu trong verdict đã qua kiểm tra hay không;
// - ABSENCE_IN_SCOPE chỉ là "không quan sát thấy … trong phạm vi …", không bao giờ là "không có tấn công";
// - cùng cụm không có nghĩa cùng hoạt động (activity_link chỉ NOT_ASSESSED / WEAK_*).

import type { ActivityLink, Attestation, ClaimType, NeReasonCode, SummaryWarning, UnresolvedReason } from "@/lib/types";

export const NE_REASON_TEXT: Record<NeReasonCode, string> = {
  BLOCKING_EVIDENCE: "Có bằng chứng chặn việc kết luận",
  MISSING_EVIDENCE: "Thiếu bằng chứng cần để kết luận",
  NO_CLOSING_ROW: "Policy không có dòng đóng cụm",
  BUDGET_EXHAUSTED: "Hết ngân sách điều tra",
  VERIFIER_FAIL: "Verifier hạ verdict",
  NO_TEMPLATE: "Không có policy hay template",
  OUT_OF_SCOPE: "Ngoài family, Classifier không kết luận",
};

export const UNRESOLVED_TEXT: Record<UnresolvedReason, string> = {
  UNRESOLVED: "chưa xác định",
  ERROR: "truy vấn lỗi",
  TIMEOUT: "hết giờ",
  SKIPPED_BUDGET: "hết ngân sách",
  REQUIRED_UNANSWERED: "câu bắt buộc chưa trả lời",
  WINDOW_INCOMPLETE: "cửa sổ chưa đủ dữ liệu",
  TRUNCATED: "kết quả bị cắt",
  DNS_COVERAGE_GAP: "DNS thiếu dữ liệu",
  DATA_NOT_AVAILABLE: "thiếu dữ liệu trong snapshot",
};

export const CLAIM_TYPE_TEXT: Record<ClaimType, string> = {
  OBSERVATION: "Quan sát",
  ABSENCE_IN_SCOPE: "Không quan sát thấy trong phạm vi",
  INTERPRETATION: "Diễn giải theo playbook",
};

export const ATTESTATION_TEXT: Record<Attestation, string> = {
  VERDICT_REFERENCED_PASS: "Được tham chiếu trong verdict đã qua kiểm tra",
  NOT_ATTESTED: "Chưa được kiểm chứng riêng",
};

export const ATTESTATION_TITLE: Record<Attestation, string> = {
  VERDICT_REFERENCED_PASS: "Evidence nằm trong verdict mà Verifier cho qua. Verifier kiểm theo verdict, không chứng minh riêng từng nhận định.",
  NOT_ATTESTED: "Evidence không nằm trong verdict đã qua kiểm tra.",
};

export const ACTIVITY_LINK_TEXT: Record<ActivityLink, string> = {
  NOT_ASSESSED: "chưa đánh giá liên hệ",
  WEAK_SAME_HOST_WINDOW: "liên hệ yếu: cùng host trong cửa sổ",
  WEAK_SAME_IP_WINDOW: "liên hệ yếu: cùng IP trong cửa sổ",
};

export const WARNING_TEXT: Record<SummaryWarning, string> = {
  POLICY_VERSION_MISMATCH: "Phiên bản policy builder đọc khác phiên bản đã ra verdict",
  SNAPSHOT_INCOMPLETE: "Snapshot thiếu ledger hoặc routing; phần thiếu nằm ở mục Chưa thể xác định",
  LEDGER_EMPTY: "Ledger của run trống",
  TIMELINE_TRUNCATED: "Timeline đã bị cắt bớt",
  CLAIMS_TRUNCATED: "Danh sách nhận định đã bị cắt bớt",
  UNTRUSTED_FIELDS_OMITTED: "Giá trị trường untrusted không đưa vào tóm tắt; xem raw log",
  PLAYBOOK_UNREVIEWED: "Playbook chưa được review: mọi nhận định để ở mức trung lập",
  PLAYBOOK_MISMATCH: "Playbook không cùng family với policy: không dùng phần diễn giải, mọi nhận định để ở mức trung lập",
  NO_PLAYBOOK: "Không có playbook cho cụm này",
};

/** Nhãn ngắn (2–4 từ) của slot cho trail câu hỏi; câu hỏi đầy đủ lấy từ policy và nằm trong popover. */
export const SLOT_SHORT: Record<string, string> = {
  // privilege_escalation
  session_via: "Cách mở phiên",
  actor_class: "Loại tài khoản",
  host_recently_attacked: "Host bị quét trước",
  auth_failures_before_session: "Đăng nhập lỗi trước",
  transition_from_service_account: "Từ TK dịch vụ",
  privileged_command: "Lệnh sudo",
  session_origin_scanned: "Nguồn phiên bị quét",
  host_changes_after: "Thay đổi sau cụm",
  // recon_scan / web_scan
  scan_activity: "Quét khác cùng nguồn",
  scan_activity_same_source: "Quét khác cùng nguồn",
  ssh_exchange_after: "SSH sau quét",
  source_host_breadth: "Độ rộng nguồn",
  auth_failures_from_source: "Đăng nhập lỗi từ nguồn",
  auth_success_after_scan: "Đăng nhập được sau quét",
  scanner_signature: "Dấu vết công cụ quét",
  scan_breadth: "Số URL bị dò",
  probe_paths: "Đường dò quen",
  request_explained: "Request giải thích được",
  web_followup: "Hoạt động sau tấn công",
  // tls / infra / suricata
  related_ip_activity: "IP liên quan có alert",
  source_peer_breadth: "Số máy nguồn chạm",
  cluster_unexplained_alerts: "Alert chưa rõ",
  cluster_unverified_noise: "Nhiễu chưa xác nhận",
  cluster_signatures: "Chữ ký TLS",
  pair_seen_before: "Đã gặp trước",
  blockers_summary: "Loại alert chặn",
  observed_blockers: "Alert chặn đã thấy",
  cluster_composition: "Thành phần cụm",
  dns_in_cluster_explained: "DNS giải thích được",
  apt_in_cluster_explained: "APT giải thích được",
};

export const slotShort = (slot: string | null | undefined): string =>
  !slot ? "Dữ liệu" : (SLOT_SHORT[slot] ?? slot.replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase()));

/** Giá trị slot dễ đọc; giá trị gốc vẫn hiện dạng mono trong popover. */
export const VALUE_TEXT: Record<string, string> = {
  FOUND: "có",
  NONE: "không quan sát thấy",
  SSH: "qua SSH",
  SU_SUDO: "su / sudo",
  LOCAL_ACCOUNT: "tài khoản cục bộ",
  PRIVILEGED_ADMIN: "quản trị",
  SERVICE_ACCOUNT: "tài khoản dịch vụ",
  MAILBOX_USER: "hộp thư",
  BROAD: "rộng",
  NARROW: "hẹp",
  WIDE: "rộng",
  OTHER: "khác",
  NONE_OBSERVED: "không quan sát thấy",
  BACKGROUND_ONLY: "chỉ nhiễu nền",
  OTHER_PRESENT: "có loại khác",
  ALL_EXPLAINED: "đã giải thích hết",
  ALL_APPROVED: "đã duyệt hết",
  NOT_ALL_APPROVED: "chưa duyệt hết",
  NONE_IN_CLUSTER: "không có trong cụm",
  SEEN_BEFORE: "đã gặp",
  FIRST_SEEN: "lần đầu",
  PROBING: "có dò",
  NO_PROBE: "không dò",
  APP_BEHAVIOR: "hành vi ứng dụng",
  UNEXPLAINED: "chưa giải thích",
  ACCOUNT_CHANGED: "đổi tài khoản",
  SYSTEM_CHANGED: "đổi hệ thống",
  TLS_INVALID_ONLY: "chỉ TLS invalid",
  BACKGROUND_CANDIDATE: "ứng viên nhiễu nền",
  HAS_GA: "có miền .ga",
  HAS_PROTOCOL_ANOMALY: "có bất thường giao thức",
  HAS_SCAN: "có quét",
};
export const valueText = (v: string) => VALUE_TEXT[v] ?? v;

export const TOOL_TEXT: Record<string, string> = {
  log_search: "Tìm trong log",
  asset_lookup: "Tra CMDB",
  related_alerts: "Alert liên quan",
};
