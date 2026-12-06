"use client";

// Độ phủ câu hỏi của summary, dạng danh sách (không tràn ngang trong sheet). query_complete chỉ nói truy vấn chạy xong
// trên dữ liệu hiện có, không nói đủ telemetry (telemetry_available luôn UNKNOWN ở v1).

import { Scissors } from "lucide-react";
import { Tip } from "@/components/overlay";
import { cx, num } from "@/components/ui";
import { ts } from "@/lib/format";
import type { InvestigationSummary } from "@/lib/types";
import { TOOL_TEXT, slotShort } from "./labels";
import { KIND_TEXT, SlotIcon, type TrailNode, ringClass } from "./trail";

export function CoverageList({ nodes, dns }: { nodes: TrailNode[]; dns: InvestigationSummary["coverage"]["dns_queries_status"] }) {
  return (
    <div className="space-y-3 px-5">
      <ul className="space-y-2">
        {nodes.map((n) => {
          return (
            <li key={n.q.question_id} className="flex gap-3 rounded-xl border border-line px-3.5 py-3">
              <span className={cx("flex h-9 w-9 shrink-0 items-center justify-center rounded-full border-2", ringClass(n))}>
                <SlotIcon slot={n.q.slot} size={16} />
              </span>
              <div className="min-w-0 flex-1 text-[13px]">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                  <span className="font-medium">{slotShort(n.q.slot)}</span>
                  <span className="whitespace-nowrap text-muted">· {KIND_TEXT[n.kind]}</span>
                  {n.q.required && <span className="rounded-[4px] bg-panel-2 px-1.5 whitespace-nowrap text-muted ring-1 ring-line">bắt buộc</span>}
                  {n.q.truncated && (
                    <Tip label="Kết quả truy vấn bị cắt bớt">
                      <Scissors size={14} className="text-ne" aria-label="bị cắt" />
                    </Tip>
                  )}
                </div>
                {n.text && <p className="mt-1 leading-relaxed text-ink-2">{n.text}</p>}
                <p className="mt-1 text-muted">
                  {TOOL_TEXT[n.q.tool] ?? n.q.tool}
                  {(n.q.window_from || n.q.window_to) && ` · ${ts(n.q.window_from)} – ${ts(n.q.window_to)} UTC`}
                  {n.q.error_code && <span className="font-mono"> · {n.q.error_code}</span>}
                </p>
              </div>
            </li>
          );
        })}
      </ul>
      {dns && (
        <p className="text-[13px] text-ink-2">
          DNS:{" "}
          {Object.entries(dns)
            .filter(([, n]) => n > 0)
            .map(([key, n]) => `${key} ${num(n)}`)
            .join(" · ") || "không có"}
        </p>
      )}
      <p className="text-[13px] text-muted">Câu đã chạy nghĩa là truy vấn chạy hết trên dữ liệu hiện có của snapshot, không có nghĩa hệ thống có đủ telemetry.</p>
    </div>
  );
}
