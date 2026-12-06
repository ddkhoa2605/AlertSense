"use client";

import { useEffect, useState } from "react";
import type { TriageConfig } from "@/lib/types";

// Các bước pipeline thật (src/agents/triage/pipeline.py). API trả kết quả một lần khi xong, nên UI không biết bước nào
// đang chạy: chỉ hiện thời gian đã trôi và mức ước tính theo chế độ điền slot, không giả lập bước đã xong.
const STEPS = [
  "Lập câu hỏi theo family của rule",
  "Gọi tool lấy bằng chứng, ghi ledger",
  "Điền slot từ bằng chứng",
  "Bảng luật ra verdict, Verifier kiểm trích dẫn",
  "Routing vào hàng đợi, lưu Postgres",
];

export function TriageProgress({ config }: { config: TriageConfig | null }) {
  const [elapsed, setElapsed] = useState(0);
  useEffect(() => {
    const start = Date.now();
    const t = setInterval(() => setElapsed(Date.now() - start), 200);
    return () => clearInterval(t);
  }, []);
  const llm = config && config.mode !== "deterministic";
  const estimate = llm ? 25_000 : 2_000;
  const share = Math.min(0.95, elapsed / estimate);

  return (
    <section className="rounded-xl border border-signal/40 bg-panel p-4" role="status" aria-live="polite">
      <div className="flex items-baseline justify-between gap-3">
        <h2 className="text-[14px] font-semibold">Agent đang điều tra</h2>
        <span className="tabular font-mono text-[13px]">{(elapsed / 1000).toFixed(1).replace(".", ",")} s</span>
      </div>
      <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-line">
        <div className="h-full rounded-full bg-signal transition-[width] duration-200" style={{ width: `${Math.max(3, share * 100)}%` }} />
      </div>
      <p className="mt-2 text-[13px] text-muted">
        {llm ? `Điền slot bằng ${config?.model}: thường khoảng 20–30 giây mỗi cụm.` : "Điền slot tất định: thường dưới vài giây."} Thanh tiến độ là ước tính theo thời gian.
      </p>
      <ol className="mt-3 space-y-1.5 text-[13px] text-ink-2">
        {STEPS.map((s, i) => (
          <li key={s} className="flex gap-2">
            <span className="w-4 shrink-0 text-right font-mono text-[13px] text-muted">{i + 1}</span>
            {s}
          </li>
        ))}
      </ol>
    </section>
  );
}
