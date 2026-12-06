"use client";

import { Frame } from "./frame";
// Timeline của summary. membership (IN_CLUSTER / RETRIEVED_BY_QUERY) tách khỏi activity_link (NOT_ASSESSED / WEAK_*):
// cùng cụm không có nghĩa cùng hoạt động. Mục truy hồi bằng truy vấn vẽ nét đứt.

import { cx } from "@/components/ui";
import { ts } from "@/lib/format";
import type { InvestigationSummary } from "@/lib/types";
import { ACTIVITY_LINK_TEXT } from "./labels";
import { DocLink } from "./raw-alert";

export function SummaryTimeline({ summary, bare }: { summary: InvestigationSummary; bare?: boolean }) {
  const { total, items } = summary.timeline;
  const truncated = total > items.length || summary.warnings.includes("TIMELINE_TRUNCATED");
  return (
    <Frame bare={bare}
      title="Timeline"
      aside={
        <span className="text-[13px] text-muted">
          {truncated ? (
            <span className="text-ne">
              đã cắt {items.length}/{total}
            </span>
          ) : (
            `${items.length} mục`
          )}{" "}
          · cùng cụm không có nghĩa cùng hoạt động
        </span>
      }
    >
      {items.length === 0 ? (
        <p className="px-4 py-4 text-[13px] text-muted">Không có mục nào.</p>
      ) : (
        <ol className="relative space-y-2 px-4 py-3">
          {items.map((t, i) => {
            const retrieved = t.membership === "RETRIEVED_BY_QUERY";
            return (
              <li key={`${t.doc_id}-${t.evidence_id ?? i}`} className="grid grid-cols-[120px_1fr] gap-3">
                <span className="pt-2 font-mono text-[13px] text-ink-2">{ts(t.event_ts)}</span>
                <div className={cx("min-w-0 rounded-md px-3 py-2", retrieved ? "border border-dashed border-line-strong bg-panel" : "border border-line bg-panel-2")}>
                  <p className="text-[13px]">{t.label}</p>
                  <div className="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[13px]">
                    <DocLink docId={t.doc_id} />
                    {t.evidence_id && <span className="rounded-[4px] bg-signal-soft px-1.5 font-mono text-signal">{t.evidence_id}</span>}
                    <span className="text-muted">{retrieved ? "truy hồi bằng truy vấn" : "thành viên cụm"}</span>
                    <span className={cx("rounded-[4px] px-1.5", t.activity_link === "NOT_ASSESSED" ? "bg-panel-2 text-muted ring-1 ring-line" : "border border-dashed border-line-strong text-ink-2")} title={t.activity_link}>
                      {ACTIVITY_LINK_TEXT[t.activity_link]}
                    </span>
                    {t.retrieved_at && <span className="font-mono text-muted">lấy lúc {ts(t.retrieved_at)}</span>}
                  </div>
                </div>
              </li>
            );
          })}
        </ol>
      )}
    </Frame>
  );
}
