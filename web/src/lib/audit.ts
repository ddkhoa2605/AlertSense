// Mô tả một dòng audit log bằng một câu, chỉ từ các trường API cho phép (src/api/audit/repository.py FIELDS).
// Dùng ở trang Audit log / Nhật ký thay đổi và khối "Thay đổi gần đây" của trang Hệ thống.

import { ACTION_LABEL, RULE_LABEL, STATUS_LABEL } from "./format";
import type { AuditEntry } from "./types";

const str = (v: unknown) => (v === null || v === undefined ? "" : String(v));

/** Một câu mô tả thao tác, chỉ từ các trường API cho phép. */
export function describe(e: AuditEntry, emails: Record<string, string> = {}): { what: string; detail?: string; link?: string } {
  const a = e.after ?? {};
  const b = e.before ?? {};
  switch (e.entity_type) {
    case "routing_decisions":
      return {
        what: `Triage ${str(a.cluster_id)} → ${a.route === "tier2" ? "Tier-2" : "Tier-1"}`,
        detail: RULE_LABEL[str(a.rule_applied)] ?? str(a.rule_applied),
        link: str(a.cluster_id),
      };
    case "feedback":
      return {
        what: `${ACTION_LABEL[str(a.action)] ?? str(a.action)} ${str(a.cluster_id)}${a.human_label ? `: ${str(a.human_label)}${a.human_priority ? ` ${str(a.human_priority)}` : ""}` : ""}`,
        detail: str(a.reason) || undefined,
        link: str(a.cluster_id),
      };
    case "clusters":
      if (e.action === "UPDATE" && "queue_status" in a)
        return { what: `${e.entity_id}: ${STATUS_LABEL[str(b.queue_status)] ?? str(b.queue_status)} → ${STATUS_LABEL[str(a.queue_status)] ?? str(a.queue_status)}`, link: e.entity_id };
      return { what: `${e.entity_id}: ${e.action === "INSERT" ? "ghi cụm vào DB" : e.action}`, link: e.entity_id };
    case "pseudonym_map":
      return { what: `Xem giá trị gốc của ${e.entity_id}` };
    case "policy_versions":
      return { what: e.action === "INSERT" ? `Duyệt policy ${str(a.family)} v${str(a.version)}` : `Policy ${e.entity_id}: ${str(b.status)} → ${str(a.status)}` };
    case "suppression_rules":
      return { what: `Suppression ${str(a.rule_id || b.rule_id || e.entity_id)}: ${e.action === "INSERT" ? "thêm" : `${str(b.status)} → ${str(a.status)}`}` };
    case "users":
      return {
        what: e.action === "INSERT" ? `Tạo tài khoản ${str(a.email)}` : `Sửa tài khoản ${str(a.email || b.email || emails[e.entity_id] || e.entity_id)}`,
        // UPDATE chỉ giữ trường được hiện đã đổi; rỗng nghĩa là đổi mật khẩu hoặc tên hiển thị (API không lộ)
        detail:
          e.action === "UPDATE"
            ? Object.keys(a)
                .map((k) => `${k}: ${str(b[k])} → ${str(a[k])}`)
                .join(", ") || "Đổi mật khẩu hoặc tên hiển thị"
            : `${str(a.role)}${a.active === false ? ", đã khoá" : ""}`,
      };
    default:
      return { what: `${e.action} ${e.entity_type} ${e.entity_id}` };
  }
}
