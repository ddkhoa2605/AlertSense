import type { TriageConfig } from "./types";

// Nhãn hiển thị cho mã của API (routing rule, tactic, trạng thái). Nguồn: docs/routing.md, src/correlation/tactics.py.

export const RULE_LABEL: Record<string, string> = {
  approval_action: "Hành động chặn / khoá cần duyệt",
  injection_suspect: "Nghi chèn lệnh trong log",
  high_severity: "Severity cao hoặc sự cố nhiều tactic",
  needs_evidence: "Thiếu bằng chứng",
  out_of_family_low_confidence: "Ngoài family, confidence thấp",
  cost_cap: "Hết ngân sách LLM ngày, xem tay",
  close_suggestion: "Gợi ý đóng một click",
  default: "Xem xét bình thường",
};

export const TACTIC_NAME: Record<string, string> = {
  TA0043: "Reconnaissance",
  TA0042: "Resource Development",
  TA0001: "Initial Access",
  TA0002: "Execution",
  TA0003: "Persistence",
  TA0004: "Privilege Escalation",
  TA0005: "Defense Evasion",
  TA0006: "Credential Access",
  TA0007: "Discovery",
  TA0008: "Lateral Movement",
  TA0009: "Collection",
  TA0011: "Command and Control",
  TA0010: "Exfiltration",
  TA0040: "Impact",
};

export const STATUS_LABEL: Record<string, string> = {
  new: "Chờ xử lý",
  in_review: "Đang xem",
  escalated: "Đã chuyển Tier-2",
  closed: "Đã xử lý",
};

/** Tỉ lệ analyst sửa verdict từ mức này trở lên: policy cần chỉnh (tô đỏ ở trang phản hồi và tổng quan). */
export const OVERRIDE_ALERT = 0.2;

export const ACTION_LABEL: Record<string, string> = { accept: "Chấp nhận", override: "Sửa verdict", escalate: "Chuyển Tier-2" };

const pad = (n: number) => String(n).padStart(2, "0");

/** ISO UTC → "24/01 03:57:01" (giờ UTC, như log gốc). */
export function ts(iso: string | null | undefined, withSeconds = true): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const base = `${pad(d.getUTCDate())}/${pad(d.getUTCMonth() + 1)} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
  return withSeconds ? `${base}:${pad(d.getUTCSeconds())}` : base;
}

/** Thời điểm thao tác trên máy người dùng (giờ địa phương). */
export function local(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString("vi-VN", { dateStyle: "short", timeStyle: "short" });
}

/** Giá trị evidence (có thể là chuỗi do kẻ tấn công kiểm soát) → chuỗi ngắn để hiện dạng văn bản thuần. */
export function short(value: unknown, max = 180): string {
  if (value === null || value === undefined) return "—";
  const s = typeof value === "string" ? value : JSON.stringify(value);
  return s.length > max ? `${s.slice(0, max)}…` : s;
}

// --- Fact Extractor (nhánh LLM của Khoa: src/agents/triage/llm_facts.py) ------------------------------------------


const LLM_NOTE = /\s*Slot do LLM trích: ([^.]+)\./;

/** question_id (vd "web_scan#q1") do LLM điền, lấy từ câu pipeline ghi vào cuối verdict.reasoning. */
export function llmQuestions(reasoning: string | null | undefined): Set<string> {
  const m = reasoning?.match(LLM_NOTE);
  return new Set(m ? m[1].split(",").map((x) => x.trim()).filter(Boolean) : []);
}

/** Bỏ câu ghi chú LLM khỏi lý do hiển thị (UI đã đánh dấu từng câu hỏi). */
export const stripLlmNote = (reasoning: string) => reasoning.replace(LLM_NOTE, "");

export const PROVIDER_LABEL: Record<string, string> = { anthropic: "Anthropic", openai: "OpenAI" };

/** Mô tả ngắn bộ điền slot đang dùng. */
export function extractorLabel(c: TriageConfig): string {
  if (c.mode === "deterministic") return "Tất định, không gọi LLM";
  return `${c.mode === "llm-checked" ? "LLM có kiểm chéo" : "LLM"}: ${c.model ?? "?"}`;
}

export function usd(n: number | null | undefined): string {
  if (!n) return "0 USD";
  return `${n.toLocaleString("vi-VN", { maximumSignificantDigits: 3 })} USD`;
}

export function seconds(ms: number | null | undefined): string {
  return ms == null ? "—" : `${(ms / 1000).toLocaleString("vi-VN", { maximumFractionDigits: 1 })} s`;
}
