// Nhãn và quy ước hiển thị của Context Registry (docs/context_registry_api.md). `status` từ API là trạng thái GHI;
// "Hết hạn" tính lúc đọc từ `expires_at`, không phải trạng thái lưu.

import { useEffect, useState } from "react";
import type { ContextItem, ContextKind } from "./types";

export const KIND_LABEL: Record<ContextKind, string> = {
  package_repository: "Kho gói",
  asset_identity: "Danh tính host",
  dns_resolver: "DNS resolver",
  sensor_declaration: "Khai báo cảm biến",
  known_application_behavior: "Hành vi ứng dụng",
};

export const KINDS = Object.keys(KIND_LABEL) as ContextKind[];

type Tone = "muted" | "signal" | "tp" | "ne" | "fp";

export const STATUS_META: Record<string, { label: string; tone: Tone }> = {
  CANDIDATE: { label: "Ứng viên, chưa có hiệu lực", tone: "ne" },
  UNDER_REVIEW: { label: "Chờ duyệt", tone: "signal" },
  APPROVED: { label: "Đã duyệt", tone: "tp" },
  EXPIRED: { label: "Hết hạn", tone: "ne" },
  NEEDS_REVIEW: { label: "Cần duyệt lại", tone: "ne" },
  REVOKED: { label: "Đã thu hồi", tone: "fp" },
  SUPERSEDED: { label: "Đã có bản mới", tone: "fp" },
  REJECTED: { label: "Bị từ chối", tone: "fp" },
};

/** Trạng thái để hiển thị: APPROVED đã quá `expires_at` thành EXPIRED (tính lúc đọc). */
export const displayStatus = (item: ContextItem, now = Date.now()) => (item.status === "APPROVED" && item.expires_at && Date.parse(item.expires_at) <= now ? "EXPIRED" : item.status);

/** Còn dưới 14 ngày là sắp hết hạn (docs/context_registry_api.md, mục trần hiệu lực). */
export const expiresSoon = (item: ContextItem, now = Date.now()) =>
  item.status === "APPROVED" && !!item.expires_at && Date.parse(item.expires_at) > now && Date.parse(item.expires_at) - now < 14 * 864e5;

export const EVENT_LABEL: Record<string, string> = {
  PROPOSED: "Đề xuất",
  SUBMITTED: "Gửi duyệt",
  APPROVED: "Duyệt",
  REJECTED: "Từ chối",
  REVOKED: "Thu hồi",
  INVALIDATED: "Vô hiệu hóa (cấu hình đổi)",
  SUPERSEDED: "Bị thay bằng bản mới",
  EVIDENCE_UPDATED: "Cập nhật bằng chứng",
  EVIDENCE_CORRECTED: "Đánh dấu bằng chứng sai",
  EXPIRY_RECORDED: "Ghi nhận hết hạn",
};

/** Lý do hiệu lực thực từ lõi (`effective_authorization.reasons`) sang câu đọc được; mã gốc vẫn hiện kèm. */
export const REASON_LABEL: Record<string, string> = {
  EXPIRED: "đã quá hạn hiệu lực",
  HOST_OUT_OF_SCOPE: "host không nằm trong phạm vi",
  OBSERVATION_POINT_OUT_OF_SCOPE: "điểm quan sát không nằm trong phạm vi",
  PATH_REQUIRED: "mục giới hạn path, yêu cầu chưa nói path",
  PATH_OUT_OF_SCOPE: "path không nằm trong phạm vi",
  EVIDENCE_CORRECTED: "bằng chứng đã bị đánh dấu sai",
  EVENT_TIME_OUTSIDE_VALIDITY: "thời điểm sự kiện ngoài khoảng hiệu lực địa chỉ",
  EVENT_TIME_NAIVE: "thời điểm sự kiện thiếu múi giờ",
  IDENTITY_UNKNOWN: "chưa xác định được host",
  IDENTITY_AMBIGUOUS: "IP khớp nhiều host",
  NOT_YET_RECORDED: "chưa được ghi tại thời điểm này",
  DEPENDENCY_CYCLE: "phụ thuộc vòng",
};

export const reasonText = (code: string) => {
  if (code.startsWith("STATUS_")) return `trạng thái ${STATUS_META[code.slice(7)]?.label.toLowerCase() ?? code.slice(7)}`;
  if (code.startsWith("DEPENDENCY_NOT_EFFECTIVE:")) return `phụ thuộc ${KIND_LABEL[code.split(":")[1] as ContextKind] ?? code.split(":")[1]} chưa có hiệu lực`;
  return REASON_LABEL[code] ?? code;
};

/** `user:<id>` -> "Bạn" nếu là người đang đăng nhập; hệ thống / extractor giữ nguyên; id dài thì rút gọn. */
export const who = (principal: string | undefined, meId?: string) => {
  if (!principal) return "—";
  const [kind, rest] = principal.includes(":") ? [principal.slice(0, principal.indexOf(":")), principal.slice(principal.indexOf(":") + 1)] : ["user", principal];
  if (kind === "user" && meId && rest === meId.toLowerCase()) return "Bạn";
  if (kind === "user") return rest.length > 12 ? `user:${rest.slice(0, 8)}…` : principal;
  return principal;
};

/** Tóm tắt khẳng định một dòng theo kind; không in cấu hình thô. */
export function claimSummary(item: Pick<ContextItem, "kind" | "claim">): string {
  const c = item.claim as Record<string, unknown>;
  const list = (v: unknown) => (Array.isArray(v) ? v.join(", ") : v ? String(v) : "");
  switch (item.kind) {
    case "package_repository":
      return [list(c.hostnames), list(c.paths)].filter(Boolean).join(" ") + (c.personal_archive ? " (PPA cá nhân)" : "");
    case "asset_identity":
      return [
        c.host_id,
        Array.isArray(c.addresses)
          ? c.addresses
              .map((a: { ip?: string }) => a.ip)
              .filter(Boolean)
              .join(", ")
          : "",
      ]
        .filter(Boolean)
        .join(" · ");
    case "dns_resolver":
      return [c.host_id, c.role, list(c.listens_on)].filter(Boolean).join(" · ");
    case "sensor_declaration":
      return Array.isArray(c.sources) ? c.sources.map((x: { source_id?: string; source_type?: string }) => `${x.source_id} (${x.source_type})`).join(", ") : "";
    case "known_application_behavior": {
      const ep = (c.endpoint ?? {}) as { method?: string; path_pattern?: string };
      return [`${c.application ?? ""} ${c.version ?? ""}`.trim(), ep.method, ep.path_pattern].filter(Boolean).join(" ");
    }
    default:
      return "";
  }
}

const ENV_KEY = "as.context.env";
export const DEFAULT_ENV = process.env.NEXT_PUBLIC_CONTEXT_ENV ?? "synthetic-lab";

/** Môi trường đang xem; API bắt buộc `environment` và chưa có endpoint liệt kê môi trường, nên người dùng nhập và trình duyệt nhớ. */
export function useContextEnv(): [string, (v: string) => void] {
  const [env, setEnv] = useState(DEFAULT_ENV);
  useEffect(() => {
    try {
      const saved = localStorage.getItem(ENV_KEY);
      if (saved) setEnv(saved);
    } catch {}
  }, []);
  const update = (v: string) => {
    setEnv(v);
    try {
      localStorage.setItem(ENV_KEY, v);
    } catch {}
  };
  return [env, update];
}
