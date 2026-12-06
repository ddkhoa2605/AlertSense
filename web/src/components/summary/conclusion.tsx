"use client";

// Tải Investigation Summary của cụm và chip attention. Chỉ đọc: không có nút hay gợi ý đóng cụm.

import { useEffect, useState } from "react";
import { cx } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import type { Attention, InvestigationSummary } from "@/lib/types";

export type SummaryState =
  | { status: "loading" }
  | { status: "ready"; summary: InvestigationSummary }
  | { status: "missing" }
  | { status: "error"; message: string };

/** Tải summary của cụm; đổi runId (triage lại) thì tải lại. 404 → "missing" (cụm chưa triage), không phải lỗi. */
export function useInvestigationSummary(clusterId: string, runId: string | null): SummaryState {
  const [state, setState] = useState<SummaryState>({ status: "loading" });
  useEffect(() => {
    if (!runId) {
      setState({ status: "missing" });
      return;
    }
    let live = true;
    setState({ status: "loading" });
    api
      .investigationSummary(clusterId)
      .then((summary) => live && setState(summary ? { status: "ready", summary } : { status: "missing" }))
      .catch((err) => live && setState({ status: "error", message: err instanceof ApiError ? err.message : "Không tải được tóm tắt điều tra" }));
    return () => {
      live = false;
    };
  }, [clusterId, runId]);
  return state;
}

const ATTENTION: Record<Attention, { text: string; title: string; tone: string }> = {
  HIGH: { text: "Cần xem ngay", title: "attention HIGH: xem ngay. Chỉ để sắp xếp, không đổi verdict.", tone: "bg-ne-soft text-ne ring-1 ring-ne/40 ring-inset" },
  ROUTINE: { text: "Xem theo lô", title: "attention ROUTINE: mọi alert chặn thuộc nhóm nền đã duyệt. Chỉ để sắp xếp, không đổi verdict.", tone: "bg-panel-2 text-muted ring-1 ring-line ring-inset" },
};

export function AttentionChip({ attention }: { attention: Attention | null }) {
  if (!attention)
    return (
      // verdict.json: vắng mặt = chưa phân tầng, coi như HIGH (không được trông nhẹ hơn ROUTINE)
      <span className={cx("rounded-[5px] px-1.5 py-px font-mono text-[13px]", ATTENTION.HIGH.tone)} title="Chưa phân tầng attention: coi như HIGH (xem ngay). Chỉ để sắp xếp, không đổi verdict.">
        chưa phân tầng · coi như HIGH
      </span>
    );
  const a = ATTENTION[attention];
  return (
    <span className={cx("rounded-[5px] px-1.5 py-px font-mono text-[13px]", a.tone)} title={a.title}>
      {attention} · {a.text}
    </span>
  );
}
