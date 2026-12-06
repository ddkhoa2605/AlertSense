"use client";

// Trang chủ Tier-2 / Lead: "Cần duyệt". Mọi cụm đang ở hàng đợi Tier-2 chia thành làn theo việc phải làm (phê duyệt
// chặn / khoá, nghiêm trọng, Tier-1 chuyển lên, NE cần xem, NE thường lệ), mỗi làn một thanh màu; bấm làn để lọc bảng.
// Thứ tự làn = thứ tự nên xem. Chỉ đọc: hành động vẫn làm trong trang cụm (quyền và audit do API kiểm).

import { Network, ShieldCheck, SlidersHorizontal } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { NE_REASON_TEXT } from "@/components/summary/labels";
import { PageHeader, num } from "@/components/ui";
import { type LaneDef, LaneStrip, SideCard, SideRow, WorkTable, matchQuery } from "@/components/worklist";
import { api } from "@/lib/api";
import { RULE_LABEL } from "@/lib/format";
import { useSession } from "@/lib/session";
import { useLiveQuery } from "@/lib/use-live-query";
import type { Approval, ClusterSummary, IncidentSummary, NeReasonCode, PolicyReview } from "@/lib/types";

type Lane = "approval" | "severe" | "escalated" | "ne_high" | "ne_routine" | "other";

const LANES: LaneDef<Lane>[] = [
  { id: "approval", label: "Chờ phê duyệt", hint: "chặn IP / khoá tài khoản", color: "var(--sev-critical)", disabled: true },
  { id: "severe", label: "Nghiêm trọng", hint: "level cao, CRITICAL, sự cố nhiều tactic", color: "var(--tp)" },
  { id: "escalated", label: "Tier-1 chuyển lên", hint: "analyst đã escalate", color: "var(--signal)" },
  { id: "ne_high", label: "Chưa kết luận · cần xem", hint: "NE attention HIGH hoặc chưa phân tầng", color: "var(--ne)" },
  { id: "ne_routine", label: "Chưa kết luận · thường lệ", hint: "NE attention ROUTINE", color: "var(--sev-medium)" },
  { id: "other", label: "Khác", hint: "các lý do routing còn lại", color: "var(--chart-rest)" },
];
const LANE = Object.fromEntries(LANES.map((l) => [l.id, l])) as Record<Lane, LaneDef<Lane>>;
const ORDER: Lane[] = LANES.map((l) => l.id);

function laneOf(c: ClusterSummary): Lane {
  const l = c.latest;
  if (l?.rule_applied === "high_severity" || l?.priority === "CRITICAL" || c.incident_tactics.length >= 2) return "severe";
  if (c.decision?.action === "escalate") return "escalated";
  if (l?.label === "NEEDS_EVIDENCE") return l.ne_reason?.attention === "ROUTINE" ? "ne_routine" : "ne_high";
  return "other";
}

function reasonOf(c: ClusterSummary): string {
  const l = c.latest;
  if (!l) return "—";
  if (c.decision?.action === "escalate") return c.decision.reason || "Tier-1 chuyển lên";
  if (l.ne_reason) return NE_REASON_TEXT[l.ne_reason.code as NeReasonCode] ?? l.ne_reason.code;
  return RULE_LABEL[l.rule_applied] ?? l.rule_applied;
}

const ACTION_TEXT: Record<Approval["action_type"], string> = { block_ip: "Chặn IP", lock_account: "Khoá tài khoản", close: "Đóng", escalate: "Escalate" };

export default function ReviewPage() {
  const s = useSession();
  const read = useCallback(() => api.allClusters({ route: "tier2", status: "open", triaged: true }), []);
  const { data, error, updated } = useLiveQuery(read);
  const [approvals, setApprovals] = useState<Approval[] | null>(null);
  const [incidents, setIncidents] = useState<IncidentSummary[] | null>(null);
  const [policies, setPolicies] = useState<PolicyReview[] | null>(null);
  const [lane, setLane] = useState<Lane | "all">("all");
  const [query, setQuery] = useState("");

  useEffect(() => {
    api.approvals("pending").then(setApprovals).catch(() => setApprovals([]));
    api.incidents().then(setIncidents).catch(() => setIncidents([]));
    if (s.can("policy:approve")) api.policyReview().then(setPolicies).catch(() => setPolicies([]));
  }, [s]);

  const items = useMemo(() => data?.items ?? [], [data]);
  const mine = useMemo(() => (approvals ?? []).filter((a) => a.required_tier === "tier2"), [approvals]);
  const counts = useMemo(() => {
    const out = Object.fromEntries(ORDER.map((l) => [l, data ? 0 : undefined])) as Record<Lane, number | undefined>;
    if (data) for (const c of items) out[laneOf(c)] = (out[laneOf(c)] ?? 0) + 1;
    out.approval = approvals ? mine.length : undefined;
    return out;
  }, [data, items, approvals, mine]);
  const total = ORDER.reduce((n, l) => n + (counts[l] ?? 0), 0);

  const rows = useMemo(
    () =>
      items
        .filter((c) => (lane === "all" || laneOf(c) === lane) && matchQuery(c, query))
        .sort((a, b) => ORDER.indexOf(laneOf(a)) - ORDER.indexOf(laneOf(b)) || a.first_ts.localeCompare(b.first_ts)),
    [items, lane, query],
  );
  const suggestions = policies?.reduce((n, p) => n + p.suggestions.length, 0) ?? 0;
  const multi = (incidents ?? []).filter((i) => i.tactics.length >= 2).sort((a, b) => b.tactics.length - a.tactics.length);

  return (
    <div>
      <PageHeader
        title="Cần duyệt"
        sub={
          data ? (
            <>
              <span className="font-semibold text-ink">{num(total)}</span> việc đang chờ Tier-2, xếp theo thứ tự nên xem.
              {updated && <span className="text-muted"> Cập nhật {updated.toLocaleTimeString("vi-VN")}.</span>}
            </>
          ) : (
            "Đang tải hàng đợi Tier-2…"
          )
        }
      />
      {error && <p className="mb-4 rounded-xl border border-tp/30 bg-tp-soft px-4 py-2.5 text-[13px] text-tp">Không tải được hàng đợi: {error}</p>}

      <LaneStrip lanes={LANES} counts={counts} value={lane} onChange={setLane} />

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_340px]">
        <WorkTable
          title={lane === "all" ? "Tất cả việc" : LANE[lane].label}
          rows={rows}
          colorOf={(c) => LANE[laneOf(c)].color}
          laneLabelOf={(c) => LANE[laneOf(c)].label}
          reasonOf={reasonOf}
          reasonHeader="Vì sao vào Tier-2"
          query={query}
          onQuery={setQuery}
          onClear={lane !== "all" ? () => setLane("all") : undefined}
          resetKey={`${lane}|${query}`}
          empty={data ? "Làn này đang trống." : "Đang tải…"}
        />

        <aside className="space-y-4">
          <SideCard icon={<ShieldCheck size={16} aria-hidden />} title="Chờ phê duyệt" count={approvals ? mine.length : undefined} empty="Không có yêu cầu chặn IP / khoá tài khoản nào đang chờ.">
            {mine.slice(0, 5).map((a) => (
              <SideRow key={a.id} href={`/clusters/${encodeURIComponent(a.cluster_id)}`} color="var(--sev-critical)" meta={<span className="font-mono">{a.cluster_id.replace(/^cl-/, "")}</span>}>
                {ACTION_TEXT[a.action_type]} <span className="font-mono text-muted">{a.target}</span>
              </SideRow>
            ))}
          </SideCard>

          <SideCard
            icon={<Network size={16} aria-hidden />}
            title="Sự cố nhiều bước"
            count={incidents ? multi.length : undefined}
            empty="Chưa có sự cố nào có từ 2 tactic."
            more={multi.length > 5 ? { href: "/incidents", label: "Xem mọi sự cố" } : undefined}
          >
            {multi.slice(0, 5).map((i) => (
              <SideRow key={i.incident_id} href={`/incidents/${encodeURIComponent(i.incident_id)}`} color="var(--tp)" meta={`${i.tactics.length} tactic`}>
                <span className="font-mono">{i.incident_id}</span>
              </SideRow>
            ))}
          </SideCard>

          {s.can("policy:approve") && (
            <SideCard
              icon={<SlidersHorizontal size={16} aria-hidden />}
              title="Gợi ý sửa policy"
              count={policies ? suggestions : undefined}
              empty="Chưa có gợi ý nào từ phản hồi analyst."
              more={suggestions ? { href: "/policy", label: "Mở trang duyệt policy" } : undefined}
            >
              {policies
                ?.filter((p) => p.suggestions.length)
                .map((p) => (
                  <SideRow key={p.family} href="/policy" color="var(--signal)" meta={`${p.suggestions.length} gợi ý`}>
                    {p.family}
                  </SideRow>
                ))}
            </SideCard>
          )}
        </aside>
      </div>
    </div>
  );
}
