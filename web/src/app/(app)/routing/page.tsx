"use client";

// Admin (routing:configure): ngưỡng và thứ tự quy tắc routing đang chạy (src/routing/engine.py, qua /admin/routing),
// cụm rơi vào từng quy tắc. Chỉ xem: đổi ngưỡng vẫn qua PR vì phải chạy lại eval trước khi áp.

import { Route } from "lucide-react";
import { Notice, Share, useAdmin } from "@/components/admin";
import { PageHeader, Section, StatStrip, num, pct } from "@/components/ui";
import { SideCard } from "@/components/worklist";
import { api } from "@/lib/api";
import { RULE_LABEL } from "@/lib/format";

const THRESHOLD: Record<string, { label: string; show: (v: number) => string }> = {
  tier2_min_rule_level: {
    label: "Rule level vào thẳng Tier-2",
    show: (v) => `≥ ${v}`,
  },
  min_incident_tactics: {
    label: "Sự cố có từ chừng này tactic vào Tier-2",
    show: (v) => `≥ ${v}`,
  },
  out_of_family_min_confidence: {
    label: "Ngoài family, confidence dưới mức này vào Tier-2",
    show: (v) => `< ${String(v).replace(".", ",")}`,
  },
  close_max_rule_level: {
    label: "Chỉ gợi ý đóng khi rule level",
    show: (v) => `< ${v}`,
  },
};

const ROUTE_COLOR = { tier1: "var(--signal)", tier2: "var(--ne)" } as const;

export default function RoutingPage() {
  const r = useAdmin(api.adminRouting);
  const max = Math.max(1, ...(r?.rules.map((x) => x.clusters) ?? [0]));

  return (
    <div>
      <PageHeader title="Routing" sub="Mỗi cụm sau triage đi qua các quy tắc theo thứ tự dưới đây; khớp quy tắc đầu tiên thì dừng và vào hàng đợi của quy tắc đó." />

      {!!r?.stale_thresholds && (
        <Notice>
          <b>{num(r.stale_thresholds)} cụm</b> được định tuyến bằng bộ ngưỡng khác bộ đang chạy. Hàng đợi của chúng không tự đổi: cần triage lại để áp ngưỡng mới.
        </Notice>
      )}

      <StatStrip
        items={[
          { label: "Cụm đã định tuyến", value: r ? num(r.routed) : "…" },
          {
            label: "Vào Tier-1",
            value: r ? num(r.by_route.tier1 ?? 0) : "…",
            bar: r?.routed ? (r.by_route.tier1 ?? 0) / r.routed : undefined,
          },
          {
            label: "Vào Tier-2",
            value: r ? num(r.by_route.tier2 ?? 0) : "…",
            tone: "ne",
            bar: r?.routed ? (r.by_route.tier2 ?? 0) / r.routed : undefined,
          },
          {
            label: "Lệch ngưỡng",
            value: r ? num(r.stale_thresholds) : "…",
            tone: r?.stale_thresholds ? "ne" : undefined,
            note: "cụm định tuyến bằng ngưỡng cũ",
          },
        ]}
      />

      <div className="mt-5 grid gap-5 xl:grid-cols-[minmax(0,1fr)_380px]">
        <Section title="Thứ tự quy tắc" aside={<span className="text-[13px] text-muted">số cụm theo lần triage gần nhất</span>} className="min-w-0 self-start">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[620px] text-left text-[13px]">
              <thead className="text-muted">
                <tr className="border-b border-line">
                  <th className="w-10 py-2.5 pl-4 font-normal">#</th>
                  <th className="py-2.5 pr-3 font-normal">Quy tắc</th>
                  <th className="w-24 py-2.5 pr-3 font-normal">Hàng đợi</th>
                  <th className="w-20 py-2.5 pr-3 text-right font-normal">Cụm</th>
                  <th className="w-40 py-2.5 pr-4 font-normal">
                    <span className="sr-only">Tỉ lệ</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {r?.rules.map((x) => (
                  <tr key={x.rule} className="border-b border-line/70 last:border-0">
                    <td className="py-2.5 pl-4 text-muted tabular-nums">{x.order}</td>
                    <td className="py-2.5 pr-3">
                      <div>{RULE_LABEL[x.rule] ?? x.rule}</div>
                      <div className="font-mono text-[13px] text-muted">{x.rule}</div>
                    </td>
                    <td className="py-2.5 pr-3">
                      <span className="inline-flex items-center gap-1.5">
                        <span className="h-2.5 w-2.5 rounded-[2px]" style={{ background: ROUTE_COLOR[x.route] }} aria-hidden />
                        {x.route === "tier2" ? "Tier-2" : "Tier-1"}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 text-right tabular-nums">{num(x.clusters)}</td>
                    <td className="py-2.5 pr-4" title={r.routed ? pct(x.clusters / r.routed) : undefined}>
                      <Share value={x.clusters / max} color={ROUTE_COLOR[x.route]} />
                    </td>
                  </tr>
                ))}
                {r === undefined && (
                  <tr>
                    <td colSpan={5} className="px-4 py-8 text-center text-muted">
                      Đang tải…
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </Section>

        <aside className="space-y-4">
          <SideCard icon={<Route size={16} aria-hidden />} title="Ngưỡng đang chạy" count={r ? Object.keys(r.thresholds).length : undefined} empty="">
            <dl className="px-4 py-1 text-[13px]">
              {r &&
                Object.entries(r.thresholds).map(([k, v]) => (
                  <div key={k} className="flex justify-between gap-3 border-b border-line/70 py-2 last:border-0">
                    <dt className="text-ink-2">{THRESHOLD[k]?.label ?? k}</dt>
                    <dd className="shrink-0 font-mono">{THRESHOLD[k]?.show(v) ?? v}</dd>
                  </div>
                ))}
            </dl>
            <p className="border-t border-line px-4 py-2.5 text-[13px] text-muted">
              Đổi ngưỡng: sửa <span className="font-mono">RoutingThresholds</span> trong <span className="font-mono">src/routing/engine.py</span> qua PR, chạy lại eval rồi mới áp.
            </p>
          </SideCard>
        </aside>
      </div>
    </div>
  );
}
