"use client";

import { useEffect, useState } from "react";
import { PageHeader, Section, Tag, cx, pct } from "@/components/ui";
import { api } from "@/lib/api";
import { useSession } from "@/lib/session";
import { extractorLabel, usd, OVERRIDE_ALERT } from "@/lib/format";
import type { FeedbackStat, TriageConfig } from "@/lib/types";

export default function FeedbackPage() {
  const s = useSession();
  const [rows, setRows] = useState<FeedbackStat[] | null>(null);
  const [config, setConfig] = useState<TriageConfig | null>(null);

  useEffect(() => {
    api.triageConfig().then(setConfig).catch(() => setConfig(null));
    api.feedbackStats().then(setRows).catch((err) => {
      s.fail(err);
      setRows([]);
    });
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const total = (rows ?? []).reduce((n, r) => n + r.accept + r.override, 0);
  const overrides = (rows ?? []).reduce((n, r) => n + r.override, 0);

  return (
    <>
      <PageHeader
        title="Phản hồi analyst"
        sub="Mỗi lần chấp nhận, sửa verdict hay chuyển Tier-2 được lưu làm feedback kèm dòng luật đã khớp. Override rate cao ở một rule cho biết policy nào cần chỉnh (MVP 6.11)."
      />
      <div className="mb-5 grid gap-px overflow-hidden rounded-xl border border-line bg-line sm:grid-cols-3">
        <Stat label="Quyết định cuối" value={total} />
        <Stat label="Sửa verdict" value={overrides} />
        <Stat label="Override rate chung" value={total ? pct(overrides / total) : "—"} />
      </div>
      {config && (
        <Section title="Bộ điền slot" className="mb-5" aside={<span className="text-[13px] text-muted">Từ lúc khởi động máy chủ</span>}>
          <div className="grid gap-px bg-line sm:grid-cols-4">
            <Stat label="Chế độ" value={<span className="text-[17px]">{extractorLabel(config)}</span>} />
            <Stat label="Lời gọi LLM" value={config.llm_calls} />
            <Stat label="Chi phí" value={<span className="text-[20px]">{usd(config.cost_usd)}</span>} />
            <Stat label="Lệch bộ tất định" value={config.mode === "deterministic" ? "—" : config.disagreements} />
          </div>
          {config.mode === "llm" && (
            <p className="border-t border-line px-4 py-3 text-[13px] text-ne">Chế độ llm tin giá trị LLM chọn. Khuyên dùng llm-checked: lệch bộ tất định thì slot UNRESOLVED (docs/fact_extractor_llm.md).</p>
          )}
        </Section>
      )}

      <Section title="Theo family và rule">
        {rows === null ? (
          <p className="px-4 py-6 text-muted">Đang tải…</p>
        ) : rows.length === 0 ? (
          <p className="px-4 py-6 text-muted">Chưa có quyết định nào. Feedback xuất hiện sau khi analyst chấp nhận hoặc sửa verdict trong hàng đợi.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] text-left text-[13px]">
              <thead className="border-b border-line bg-panel-2 text-[13px] font-semibold tracking-[0.05em] text-muted uppercase">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Family</th>
                  <th className="px-2 py-2.5 font-medium">Rule</th>
                  <th className="px-2 py-2.5 text-right font-medium">Chấp nhận</th>
                  <th className="px-2 py-2.5 text-right font-medium">Sửa</th>
                  <th className="px-2 py-2.5 text-right font-medium">Chuyển Tier-2</th>
                  <th className="px-4 py-2.5 text-right font-medium">Override rate</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={`${r.family}-${r.rule_id}`} className="border-b border-line last:border-0">
                    <td className="px-4 py-2.5">{r.family ? <Tag>{r.family}</Tag> : <Tag tone="signal">ngoài family</Tag>}</td>
                    <td className="px-2 py-2.5 font-mono">{r.rule_id}</td>
                    <td className="tabular px-2 py-2.5 text-right">{r.accept}</td>
                    <td className="tabular px-2 py-2.5 text-right">{r.override}</td>
                    <td className="tabular px-2 py-2.5 text-right">{r.escalate}</td>
                    <td className={cx("tabular px-4 py-2.5 text-right font-semibold", (r.override_rate ?? 0) >= OVERRIDE_ALERT && "text-tp")}>{r.override_rate === null ? "—" : pct(r.override_rate)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>
    </>
  );
}

function Stat({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="bg-panel px-5 py-4">
      <div className="eyebrow">{label}</div>
      <div className="tabular mt-1 text-[28px] font-semibold tracking-[-0.03em]">{value}</div>
    </div>
  );
}
