"use client";

// Trang chủ Tier-1: "Việc của tôi". Làn theo việc Tier-1 làm được: xác nhận gợi ý đóng (một click trong trang cụm),
// xem các cụm Tier-1 còn lại, chạy triage cụm chưa triage; bên phải là việc tôi đã làm hôm nay và cụm tôi đã escalate.
// Tier-1 không duyệt NEEDS_EVIDENCE hay severity cao: những cụm đó nằm ở Tier-2 nên không hiện ở đây.

import { ArrowUpRight, CheckCheck } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { PageHeader, num } from "@/components/ui";
import { type LaneDef, LaneStrip, SideCard, SideRow, WorkTable, matchQuery } from "@/components/worklist";
import { api } from "@/lib/api";
import { RULE_LABEL } from "@/lib/format";
import { useSession } from "@/lib/session";
import { useLiveQuery } from "@/lib/use-live-query";
import type { ClusterSummary } from "@/lib/types";

type Lane = "close" | "review" | "untriaged";

const LANES: LaneDef<Lane>[] = [
  { id: "close", label: "Gợi ý đóng", hint: "bảng luật cho đóng, chỉ cần xác nhận", color: "var(--btp)" },
  { id: "review", label: "Cần xem", hint: "cụm Tier-1 còn lại, xác nhận hoặc sửa", color: "var(--signal)" },
  { id: "untriaged", label: "Chưa triage", hint: "cụm thuộc family, mở hàng đợi để chạy agent", color: "var(--chart-rest)", href: "/queue?view=untriaged" },
];
const LANE = Object.fromEntries(LANES.map((l) => [l.id, l])) as Record<Lane, LaneDef<Lane>>;

// Verdict chạy với policy cũ (API: policy_outdated) không còn được mời đóng: dòng luật đã khớp có thể đã bị gỡ
const laneOf = (c: ClusterSummary): Lane => (c.latest?.close_suggestion && !c.latest.policy_outdated ? "close" : "review");
const reasonOf = (c: ClusterSummary) => {
  const l = c.latest;
  if (!l) return "—";
  if (l.policy_outdated) return `Policy đã đổi từ v${l.policy_version ?? "?"}: cần triage lại`;
  const label = l.label === "BTP" ? "Lành tính (BTP)" : l.label === "FP" ? "Báo nhầm (FP)" : l.label === "TP" ? `Tấn công (TP${l.priority ? ` · ${l.priority}` : ""})` : l.label;
  return `${label} · ${RULE_LABEL[l.rule_applied] ?? l.rule_applied}`;
};

const isToday = (iso: string) => new Date(iso).toDateString() === new Date().toDateString();

export default function MyWorkPage() {
  const s = useSession();
  const read = useCallback(() => api.allClusters({ triaged: true }), []);
  const { data, error, updated } = useLiveQuery(read);
  const [untriaged, setUntriaged] = useState<number | undefined>(undefined);
  const [lane, setLane] = useState<Lane | "all">("all");
  const [query, setQuery] = useState("");

  useEffect(() => {
    // Cùng phạm vi với trang ô này dẫn tới (Hàng đợi, phạm vi "thuộc family"), để hai con số khớp nhau
    api.clusters({ in_family: true, triaged: false, limit: 1 }).then((p) => setUntriaged(p.total)).catch(() => setUntriaged(undefined));
  }, []);

  const items = useMemo(() => data?.items ?? [], [data]);
  const open = useMemo(() => items.filter((c) => c.queue === "tier1" && c.queue_status !== "closed"), [items]);
  const email = s.me?.email;
  const mineToday = useMemo(() => items.filter((c) => c.decision && c.decision.decided_by === email && isToday(c.decision.decided_at)), [items, email]);
  const escalated = useMemo(() => items.filter((c) => c.decision?.action === "escalate" && c.decision.decided_by === email), [items, email]);

  const counts: Record<Lane, number | undefined> = {
    close: data ? open.filter((c) => laneOf(c) === "close").length : undefined,
    review: data ? open.filter((c) => laneOf(c) === "review").length : undefined,
    untriaged,
  };
  const rows = useMemo(
    () =>
      open
        .filter((c) => (lane === "all" || laneOf(c) === lane) && matchQuery(c, query))
        .sort((a, b) => (laneOf(a) === laneOf(b) ? a.first_ts.localeCompare(b.first_ts) : laneOf(a) === "close" ? -1 : 1)),
    [open, lane, query],
  );

  return (
    <div>
      <PageHeader
        title="Việc của tôi"
        sub={
          data ? (
            <>
              <span className="font-semibold text-ink">{num(open.length)}</span> cụm đang ở hàng đợi Tier-1. Hôm nay bạn đã xử lý{" "}
              <span className="font-semibold text-ink">{num(mineToday.length)}</span>.
              {updated && <span className="text-muted"> Cập nhật {updated.toLocaleTimeString("vi-VN")}.</span>}
            </>
          ) : (
            "Đang tải hàng đợi Tier-1…"
          )
        }
      />
      {error && <p className="mb-4 rounded-xl border border-tp/30 bg-tp-soft px-4 py-2.5 text-[13px] text-tp">Không tải được hàng đợi: {error}</p>}

      <LaneStrip lanes={LANES} counts={counts} value={lane} onChange={setLane} />

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_340px]">
        <WorkTable
          title={lane === "all" ? "Hàng đợi Tier-1" : LANE[lane].label}
          rows={rows}
          colorOf={(c) => LANE[laneOf(c)].color}
          laneLabelOf={(c) => LANE[laneOf(c)].label}
          reasonOf={reasonOf}
          reasonHeader="Verdict của agent"
          query={query}
          onQuery={setQuery}
          onClear={lane !== "all" ? () => setLane("all") : undefined}
          resetKey={`${lane}|${query}`}
          empty={data ? "Không còn việc nào ở làn này." : "Đang tải…"}
        />

        <aside className="space-y-4">
          <SideCard icon={<CheckCheck size={16} aria-hidden />} title="Tôi đã xử lý hôm nay" count={data ? mineToday.length : undefined} empty="Chưa xử lý cụm nào hôm nay.">
            {mineToday.slice(0, 6).map((c) => (
              <SideRow
                key={c.cluster_id}
                href={`/clusters/${encodeURIComponent(c.cluster_id)}`}
                color={c.decision?.action === "escalate" ? "var(--signal)" : c.decision?.action === "override" ? "var(--ne)" : "var(--btp)"}
                meta={c.decision?.action === "accept" ? "đã xác nhận" : c.decision?.action === "override" ? "đã sửa" : "đã escalate"}
              >
                <span className="font-mono">{c.cluster_id}</span>
              </SideRow>
            ))}
          </SideCard>

          <SideCard icon={<ArrowUpRight size={16} aria-hidden />} title="Tôi đã chuyển lên Tier-2" count={data ? escalated.length : undefined} empty="Chưa escalate cụm nào.">
            {escalated.slice(0, 6).map((c) => (
              <SideRow key={c.cluster_id} href={`/clusters/${encodeURIComponent(c.cluster_id)}`} color="var(--signal)" meta={c.queue_status === "closed" ? "Tier-2 đã xử lý" : "đang chờ"}>
                <span className="font-mono">{c.cluster_id}</span>
              </SideRow>
            ))}
          </SideCard>
        </aside>
      </div>
    </div>
  );
}
