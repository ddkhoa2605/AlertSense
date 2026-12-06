"use client";

// Danh sách câu hỏi của Investigation Summary (một hàng mỗi câu). Icon theo Ý NGHĨA của slot (không theo tool), màu chỉ
// dành cho slot bảng luật đang chờ (hổ phách); slot đã khớp điều kiện để trung tính, vì khớp chỉ nghĩa giá trị trùng
// điều kiện của dòng luật, không phải đã kiểm chứng (Khoa, #225). "Chờ / khớp" suy thẳng từ bảng entailment của policy. Quy tắc D13: NONE chỉ là
// "không quan sát thấy trong phạm vi", không có nhãn "đã xác minh", không có nút đóng cho NEEDS_EVIDENCE.

import {
  AudioWaveform,
  ChevronRight,
  Crosshair,
  Eye,
  FileQuestion,
  Fingerprint,
  Footprints,
  Globe,
  History,
  ImageIcon,
  KeyRound,
  ListTree,
  LockKeyhole,
  LogIn,
  Network,
  OctagonX,
  Package,
  PieChart,
  Radar,
  Repeat,
  Route,
  ShieldCheck,
  SquareTerminal,
  TriangleAlert,
  UserCog,
  UserRound,
  Waypoints,
  type LucideIcon,
} from "lucide-react";
import { Pop } from "@/components/overlay";
import { cx } from "@/components/ui";
import { ts } from "@/lib/format";
import type { CoverageQuestion, FactSlot, InvestigationSummary, Policy, SummaryClaim, UnresolvedItem } from "@/lib/types";
import { ATTESTATION_TEXT, TOOL_TEXT, UNRESOLVED_TEXT, slotShort, valueText } from "./labels";
import { DocLink } from "./raw-alert";

/* ───────────── Icon theo ý nghĩa slot ─────────────
   Trùng icon là có chủ đích khi hai slot cùng một ý (ví dụ "độ rộng nguồn" ở các family khác nhau). */
const SLOT_ICON: Record<string, LucideIcon> = {
  // privilege_escalation
  session_via: KeyRound,
  actor_class: UserRound,
  host_recently_attacked: Crosshair,
  auth_failures_before_session: LockKeyhole,
  transition_from_service_account: UserCog,
  privileged_command: SquareTerminal,
  session_origin_scanned: Radar,
  host_changes_after: History,
  // recon_scan / web_scan
  scan_activity: Radar,
  scan_activity_same_source: Radar,
  ssh_exchange_after: SquareTerminal,
  source_host_breadth: Waypoints,
  source_peer_breadth: Waypoints,
  auth_failures_from_source: LockKeyhole,
  auth_success_after_scan: LogIn,
  scanner_signature: Fingerprint,
  scan_breadth: ListTree,
  probe_paths: Route,
  request_explained: ImageIcon,
  web_followup: Footprints,
  // tls / infra / suricata
  related_ip_activity: Network,
  cluster_unexplained_alerts: FileQuestion,
  cluster_unverified_noise: AudioWaveform,
  cluster_signatures: ShieldCheck,
  pair_seen_before: Repeat,
  blockers_summary: OctagonX,
  observed_blockers: Eye,
  cluster_composition: PieChart,
  dns_in_cluster_explained: Globe,
  apt_in_cluster_explained: Package,
};

export function SlotIcon({ slot, size = 17 }: { slot: string | null; size?: number }) {
  const I = (slot && SLOT_ICON[slot]) || FileQuestion;
  return <I size={size} aria-hidden />;
}

/* ───────────── Dữ liệu ───────────── */

export type NodeKind = "found" | "none" | "missing" | "notrun";
/** Vai trò của slot so với dòng lành tính gần nhất của policy. */
export type Role = "blocks" | "meets" | "other";

export type TrailNode = {
  q: CoverageQuestion;
  qid: string;
  text: string | null;
  kind: NodeKind;
  value: string | null;
  claims: SummaryClaim[];
  unresolved: UnresolvedItem[];
  role: Role;
  /** Giá trị dòng gợi ý đóng yêu cầu (khi slot thuộc dòng đó). */
  want: string[] | null;
};

export type ClosingRow = { row: number; when: Record<string, string[]>; misses: number };

const qNum = (id: string) => Number(id.split("#").pop()?.replace(/\D/g, "") || 0);

/**
 * Dòng gợi ý đóng (lành tính) gần nhất với giá trị hiện tại: dòng áp cho rule của cụm có ít điều kiện lệch nhất.
 * Chỉ dùng khi policy đang xem đúng phiên bản đã ra verdict; lệch phiên bản thì không suy (trả null).
 */
export function nearestClosingRow(policy: Policy | null, verdictPolicyVersion: number | null, ruleId: string, values: Record<string, string>): ClosingRow | null {
  if (!policy || policy.version !== verdictPolicyVersion) return null;
  let best: ClosingRow | null = null;
  policy.entailment.forEach((r, i) => {
    if (!r.close_suggestion || !r.when) return;
    const limit = r.when.rule_id;
    if (limit && !(Array.isArray(limit) ? limit : [limit]).includes(ruleId)) return;
    const when: Record<string, string[]> = {};
    for (const [k, v] of Object.entries(r.when)) if (k !== "rule_id") when[k] = Array.isArray(v) ? v : [v];
    const misses = Object.entries(when).filter(([k, v]) => !v.includes(values[k] ?? "UNRESOLVED")).length;
    if (!best || misses < best.misses) best = { row: i + 1, when, misses };
  });
  return best;
}

export function buildTrail(
  s: InvestigationSummary,
  policy: Policy | null,
  opts: { factSlots?: Record<string, FactSlot> | null; ruleId?: string } = {},
): { nodes: TrailNode[]; closing: ClosingRow | null } {
  const claims = [...s.evidence_assessment.supports_attack, ...s.evidence_assessment.against_attack, ...s.evidence_assessment.neutral];
  const values: Record<string, string> = {};
  for (const c of claims) if (c.slot && c.slot_value && !values[c.slot]) values[c.slot] = c.slot_value;
  for (const [k, v] of Object.entries(opts.factSlots ?? {})) values[k] = v.value;
  const closing = opts.ruleId ? nearestClosingRow(policy, s.verdict_snapshot.policy_version, opts.ruleId, values) : null;

  const nodes = [...s.coverage.questions]
    .sort((a, b) => qNum(a.question_id) - qNum(b.question_id))
    .map((q): TrailNode => {
      const qid = q.question_id.split("#").pop() ?? q.question_id;
      const unresolved = s.unresolved.filter((u) => u.question_id === q.question_id || (q.slot && u.slot === q.slot));
      const failed = ["ERROR", "TIMEOUT", "SKIPPED_BUDGET", "UNRESOLVED"].includes(q.status);
      const kind: NodeKind = q.status === "NOT_RUN" ? "notrun" : unresolved.length || failed ? "missing" : q.status === "FOUND" ? "found" : "none";
      const value = q.slot ? (values[q.slot] ?? null) : null;
      const want = q.slot && closing ? (closing.when[q.slot] ?? null) : null;
      const role: Role = !want ? "other" : value && want.includes(value) ? "meets" : "blocks";
      return {
        q,
        qid,
        text: q.question_text ?? policy?.questions.find((p) => p.id === qid)?.text ?? null,
        kind,
        value: value === "UNRESOLVED" ? null : value,
        claims: q.slot ? claims.filter((c) => c.slot === q.slot) : [],
        unresolved,
        role,
        want,
      };
    });
  return { nodes, closing };
}

/* ───────────── Màu ───────────── */

const ROLE_RING: Record<Role, string> = {
  blocks: "border-ne bg-ne-soft text-ne",
  // Khớp điều kiện chỉ là giá trị slot trùng điều kiện của dòng luật, không phải đã kiểm chứng: để trung tính (D13)
  meets: "border-ink-2/50 bg-panel text-ink-2",
  other: "border-line-strong bg-panel text-ink-2",
};

export const KIND_TEXT: Record<NodeKind, string> = {
  found: "có kết quả",
  none: "không quan sát thấy",
  missing: "còn thiếu",
  notrun: "chưa chạy",
};

export function ringClass(n: TrailNode) {
  if (n.kind === "notrun") return "border-dashed border-line-strong bg-panel-2 text-muted";
  if (n.kind === "missing" && n.role === "other") return "border-dashed border-ne/60 bg-panel text-ne";
  return ROLE_RING[n.role];
}

export function nodeValue(n: TrailNode): string {
  if (n.kind === "notrun") return "chưa chạy";
  if (n.kind === "missing" && !n.value) return "còn thiếu";
  if (n.value) return valueText(n.value);
  return n.kind === "none" ? "không quan sát thấy" : "có kết quả";
}


/* ───────────── Checklist: một hàng mỗi câu (thay cho trail vòng tròn) ───────────── */

const STATUS: Record<Role | "notrun" | "missing", { dot: string; text: string; label: string }> = {
  blocks: { dot: "bg-ne", text: "text-ne", label: "Chưa khớp" },
  meets: { dot: "bg-ink-2/60", text: "text-ink-2", label: "Khớp điều kiện" },
  other: { dot: "bg-line-strong", text: "text-muted", label: "Tham khảo" },
  missing: { dot: "bg-ne/50", text: "text-ne", label: "Còn thiếu" },
  notrun: { dot: "border border-dashed border-line-strong", text: "text-muted", label: "Chưa chạy" },
};

export function statusOf(n: TrailNode) {
  if (n.kind === "notrun") return STATUS.notrun;
  if (n.role === "other" && n.kind === "missing") return STATUS.missing;
  return STATUS[n.role];
}

export function ConditionRow({ n }: { n: TrailNode }) {
  const st = statusOf(n);
  return (
    <li>
      <NodePop n={n}>
        <button className="group grid w-full grid-cols-[10px_20px_minmax(0,1fr)_auto] items-center gap-3 px-4 sm:grid-cols-[10px_20px_minmax(0,1.2fr)_minmax(0,1fr)_92px_16px] sm:px-5 py-2.5 text-left text-[14px] hover:bg-panel-2 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-signal">
          <span className={cx("h-2.5 w-2.5 rounded-[2px]", st.dot)} aria-hidden />
          <span className="text-muted">
            <SlotIcon slot={n.q.slot} size={17} />
          </span>
          <span className="truncate text-ink">{slotShort(n.q.slot)}</span>
          <span className={cx("hidden truncate sm:block", n.kind === "notrun" ? "text-muted" : "text-ink-2")} title={n.value ?? undefined}>
            {n.kind === "notrun" || (n.kind === "missing" && !n.value) ? "—" : nodeValue(n)}
          </span>
          <span className={cx("text-[13px] font-medium whitespace-nowrap", st.text)}>{st.label}</span>
          <ChevronRight size={16} className="hidden text-muted opacity-0 transition-opacity sm:block group-hover:opacity-100 group-focus-visible:opacity-100" aria-hidden />
        </button>
      </NodePop>
    </li>
  );
}

export function NodePop({ n, children }: { n: TrailNode; children: React.ReactNode }) {
  return (
    <Pop align="end" side="bottom" width="w-[min(440px,92vw)]" trigger={children}>
      <NodeDetail n={n} />
    </Pop>
  );
}

function NodeDetail({ n }: { n: TrailNode }) {
  return (
    <div className="space-y-3">
      <div className="flex items-start gap-2.5">
        <span className={cx("mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-full border-2", ringClass(n))}>
          <SlotIcon slot={n.q.slot} size={15} />
        </span>
        <div className="min-w-0">
          <p className="text-[14px] leading-snug font-medium">{n.text ?? slotShort(n.q.slot)}</p>
          <p className="mt-0.5 text-[13px] text-muted">
            {TOOL_TEXT[n.q.tool] ?? n.q.tool}
            {n.q.required && " · bắt buộc"}
          </p>
        </div>
      </div>

      <div className="rounded-md bg-panel-2 px-3 py-2 text-[13px]">
        <p>
          Kết quả: <span className="font-medium">{nodeValue(n)}</span>
          {n.value && <span className="ml-2 font-mono text-muted">{n.value}</span>}
        </p>
        {n.role !== "other" && n.want && (
          <p className={cx("mt-1", n.role === "blocks" ? "text-ne" : "text-ink-2")}>
            {n.role === "blocks" ? "Bảng luật đang chờ điều này" : "Khớp điều kiện của dòng luật"}: cần {n.want.map(valueText).join(" hoặc ")}.
            {n.role === "meets" && " Khớp điều kiện chưa đủ để đóng."}
          </p>
        )}
      </div>

      {n.unresolved.map((u) => (
        <p key={u.statement_id} className="flex gap-2 text-[13px] leading-relaxed text-ink-2">
          <TriangleAlert size={14} className="mt-0.5 shrink-0 text-ne" aria-hidden />
          <span>
            <span className="font-medium text-ne">{UNRESOLVED_TEXT[u.reason]}.</span> {u.why_it_matters}
          </span>
        </p>
      ))}

      {n.claims.length > 0 && (
        <ul className="space-y-2">
          {n.claims.map((c) => (
            <li key={c.statement_id} className="text-[13px] leading-relaxed">
              <p>{c.text}</p>
              <p className="mt-0.5 text-muted">{ATTESTATION_TEXT[c.attestation]}</p>
              {c.sources.length > 0 && (
                <div className="mt-1 flex flex-wrap gap-x-3 gap-y-1">
                  {c.sources.slice(0, 4).map((src) => (
                    <DocLink key={`${src.evidence_id}-${src.doc_id}-${src.field}`} docId={src.doc_id} index={src.index} evidenceId={src.evidence_id} />
                  ))}
                  {c.sources.length > 4 && <span className="text-muted">+{c.sources.length - 4}</span>}
                </div>
              )}
            </li>
          ))}
        </ul>
      )}

      {(n.q.window_from || n.q.window_to) && (
        <p className="text-[13px] text-muted">
          Phạm vi {ts(n.q.window_from)} – {ts(n.q.window_to)} UTC. Ngoài phạm vi này chưa được kiểm.
        </p>
      )}
    </div>
  );
}
