"use client";

// Admin (suppression:manage): quyết định suppression đã duyệt (config/suppression.yaml, qua /admin/suppression) và số
// cụm mỗi quyết định đóng thẳng. Cụm cùng rule nhưng chạm dấu hiệu kẻ tấn công bị rào chắn giữ lại và vẫn qua pipeline.

import { BellOff } from "lucide-react";
import { Notice, Share, useAdmin } from "@/components/admin";
import { PageHeader, Section, StatStrip, num } from "@/components/ui";
import { SideCard } from "@/components/worklist";
import { api } from "@/lib/api";

export default function SuppressionPage() {
  const s = useAdmin(api.adminSuppression);
  const alerts = s?.rules.reduce((n, r) => n + r.suppressed_alerts, 0) ?? 0;
  const held = s?.rules.reduce((n, r) => n + r.held_clusters, 0) ?? 0;
  const max = Math.max(1, ...(s?.rules.map((r) => r.suppressed_clusters) ?? [0]));

  return (
    <div>
      <PageHeader title="Suppression" sub="Rule nhiễu đã được duyệt đóng thẳng, không qua agent. Mỗi quyết định ghi lý do và bằng chứng trên dữ liệu dev." />

      {s && s.rules.length === 0 && <Notice tone="info">Chưa có quyết định suppression nào: mọi cụm đều qua pipeline.</Notice>}

      <StatStrip
        items={[
          {
            label: "Quyết định đã duyệt",
            value: s ? num(s.rules.length) : "…",
          },
          { label: "Cụm đóng thẳng", value: s ? num(s.total_suppressed) : "…" },
          { label: "Alert không phải xem", value: s ? num(alerts) : "…" },
          {
            label: "Bị rào chắn giữ lại",
            value: s ? num(held) : "…",
            note: "cùng rule, vẫn qua pipeline",
          },
        ]}
      />

      <div className="mt-5 grid gap-5 xl:grid-cols-[minmax(0,1fr)_380px]">
        <Section title="Quyết định suppression" className="min-w-0 self-start">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[680px] text-left text-[13px]">
              <thead className="text-muted">
                <tr className="border-b border-line">
                  <th className="py-2.5 pl-4 font-normal">Quyết định</th>
                  <th className="py-2.5 pr-3 font-normal">Rule</th>
                  <th className="py-2.5 pr-3 font-normal">Lý do</th>
                  <th className="w-24 py-2.5 pr-3 text-right font-normal">Cụm</th>
                  <th className="w-20 py-2.5 pr-3 text-right font-normal">Giữ lại</th>
                  <th className="w-28 py-2.5 pr-4 font-normal">
                    <span className="sr-only">Tỉ lệ</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {s?.rules.map((r) => (
                  <tr key={r.id} className="border-b border-line/70 align-top last:border-0">
                    <td className="py-2.5 pr-4 pl-4 font-mono whitespace-nowrap">{r.id}</td>
                    <td className="py-2.5 pr-3 font-mono text-ink-2">{r.rule_ids.join(", ")}</td>
                    <td className="max-w-[44ch] py-2.5 pr-3 leading-snug text-ink-2">{r.why}</td>
                    <td className="py-2.5 pr-3 text-right tabular-nums">
                      {num(r.suppressed_clusters)}
                      <div className="whitespace-nowrap text-muted">{num(r.suppressed_alerts)} alert</div>
                    </td>
                    <td className={r.held_clusters ? "py-2.5 pr-3 text-right text-ne tabular-nums" : "py-2.5 pr-3 text-right text-muted tabular-nums"}>{num(r.held_clusters)}</td>
                    <td className="py-3.5 pr-4">
                      <Share value={r.suppressed_clusters / max} color="var(--btp)" />
                    </td>
                  </tr>
                ))}
                {s === undefined && (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-muted">
                      Đang tải…
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </Section>

        <aside className="space-y-4">
          <SideCard icon={<BellOff size={16} aria-hidden />} title="Thêm hay gỡ một rule" count={3} empty="">
            <ol className="list-decimal space-y-1.5 py-2 pr-4 pl-8 text-[13px] leading-snug text-ink-2">
              <li>Đo trên dev: mọi cụm của rule là BENIGN, không trùng máy / IP kẻ tấn công trong giờ tấn công.</li>
              <li>
                Sửa <span className="font-mono">{s?.source ?? "config/suppression.yaml"}</span> qua PR, ghi lý do vào <span className="font-mono">why</span>.
              </li>
              <li>Tier-2 duyệt PR, chạy lại pre-triage để đánh dấu cụm.</li>
            </ol>
          </SideCard>
        </aside>
      </div>
    </div>
  );
}
