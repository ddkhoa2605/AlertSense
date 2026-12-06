"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import { TacticChain } from "@/components/tactics";
import { PageHeader, Pagination, Tag, cx, usePaged } from "@/components/ui";
import { api } from "@/lib/api";
import { ts } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { IncidentSummary } from "@/lib/types";

type Filter = "chain" | "all";

export default function IncidentsPage() {
  const s = useSession();
  const router = useRouter();
  const [items, setItems] = useState<IncidentSummary[] | null>(null);
  const [filter, setFilter] = useState<Filter>("chain");

  useEffect(() => {
    api.incidents().then(setItems).catch((err) => {
      s.fail(err);
      setItems([]);
    });
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const chains = useMemo(() => (items ?? []).filter((i) => i.tactics.length >= 2), [items]);
  const rows = filter === "chain" ? chains : items ?? [];
  const pg = usePaged(rows, filter);

  return (
    <>
      <PageHeader
        title="Sự cố"
        sub="Correlation nối các cụm cùng host, IP hoặc user trong 2 giờ thành một sự cố. Sự cố có từ 2 tactic ATT&CK là chuỗi tấn công nhiều bước: mọi cụm trong đó vào hàng đợi Tier-2."
      />

      <div className="mb-4 flex gap-1 border-b border-line" role="tablist">
        {(
          [
            ["chain", "Chuỗi nhiều tactic", chains.length],
            ["all", "Tất cả sự cố", items?.length ?? 0],
          ] as const
        ).map(([key, label, n]) => (
          <button
            key={key}
            role="tab"
            aria-selected={filter === key}
            onClick={() => setFilter(key)}
            className={cx("-mb-px inline-flex items-center gap-2 border-b-2 px-3 py-2.5 text-[14px]", filter === key ? "border-signal font-semibold text-ink" : "border-transparent text-ink-2 hover:text-ink")}
          >
            {label}
            <span className={cx("tabular min-w-6 rounded-md px-1.5 text-center font-mono text-[13px]", filter === key ? "bg-signal text-on-signal" : "bg-panel text-ink-2 ring-1 ring-line")}>{n}</span>
          </button>
        ))}
      </div>

      <div className="overflow-x-auto rounded-xl border border-line bg-panel">
        <table className="w-full min-w-[900px] text-left">
          <thead className="border-b border-line bg-panel-2 text-[13px] font-semibold tracking-[0.05em] text-muted uppercase">
            <tr>
              <th className="px-4 py-2.5 font-medium">Sự cố</th>
              <th className="px-2 py-2.5 font-medium">Chuỗi tactic</th>
              <th className="px-2 py-2.5 font-medium">Thời gian (UTC)</th>
              <th className="px-2 py-2.5 text-right font-medium">Cụm</th>
              <th className="px-4 py-2.5 text-right font-medium">Đã triage</th>
            </tr>
          </thead>
          <tbody>
            {items === null && (
              <tr>
                <td colSpan={5} className="px-4 py-12 text-center text-muted">
                  Đang tải…
                </td>
              </tr>
            )}
            {items !== null && rows.length === 0 && (
              <tr>
                <td colSpan={5} className="px-4 py-12 text-center text-muted">
                  Không có sự cố nào trong nhóm này.
                </td>
              </tr>
            )}
            {pg.slice.map((i) => {
              const total = i.signal_count + i.attached_count;
              return (
                <tr key={i.incident_id} onClick={() => router.push(`/incidents/${i.incident_id}`)} className="cursor-pointer border-b border-line last:border-0 hover:bg-panel-2">
                  <td className="px-4 py-3 align-top">
                    <Link href={`/incidents/${i.incident_id}`} onClick={(e) => e.stopPropagation()} className="font-mono text-[13px] font-medium hover:text-signal">
                      {i.incident_id}
                    </Link>
                    <div className="mt-1 flex flex-wrap gap-1">
                      {i.tactics.length >= 2 && <Tag tone="tp">Tier-2: chuỗi {i.tactics.length} tactic</Tag>}
                      <Tag>{i.hosts.length} host</Tag>
                    </div>
                  </td>
                  <td className="max-w-[420px] px-2 py-3 align-top">
                    <TacticChain tactics={i.tactics} size="sm" />
                  </td>
                  <td className="px-2 py-3 align-top font-mono text-[13px] whitespace-nowrap">
                    {ts(i.first_ts, false)}
                    <div className="text-muted">→ {ts(i.last_ts, false)}</div>
                  </td>
                  <td className="tabular px-2 py-3 text-right align-top text-[13px]">
                    <span className="font-semibold">{total}</span>
                    <div className="text-[13px] text-muted">
                      {i.signal_count} tín hiệu, {i.attached_count} gắn kèm
                    </div>
                  </td>
                  <td className="tabular px-4 py-3 text-right align-top text-[13px]">
                    {i.triaged}/{total}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        <Pagination pg={pg} unit="sự cố" />
      </div>
    </>
  );
}
