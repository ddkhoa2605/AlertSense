"use client";

import { Card, NumTable, familyName } from "@/components/charts";
import { num, pct } from "@/components/ui";
import type { CoveragePathName, CoverageReport } from "@/lib/types";

// Thẻ Độ phủ (2b.4): cấu hình đang chạy đưa bao nhiêu cụm vào một đường điều tra. Không dùng nhãn, không phải độ chính xác.
// Thứ tự xét như harness: suppression (đã qua rào chắn, đóng thẳng) > family > template > none.
// Màu theo kết cục của đường: family = điều tra theo policy, suppression = ứng viên tự đóng (BTP),
// template = điều tra theo template, none = agent trả NEEDS_EVIDENCE và đưa lên Tier-2.

const PATH_NAME: Record<CoveragePathName, string> = {
  family: "Policy family",
  suppression: "Suppression",
  template: "Template",
  none: "Chưa có đường",
};
const PATH_COLOR: Record<CoveragePathName, string> = {
  family: "var(--signal)",
  suppression: "var(--btp)",
  template: "var(--chart-2)",
  none: "var(--ne)",
};
const GAP_ROWS = 5;

function targetName(path: CoveragePathName, target: string | null) {
  if (path === "family") return familyName(target);
  if (path === "none") return "—";
  return target ?? "—";
}

function StackBar({ label, parts, total }: { label: string; parts: { path: CoveragePathName; value: number }[]; total: number }) {
  return (
    <div>
      <div className="flex items-baseline justify-between text-[13px] text-muted">
        <span>{label}</span>
        <span className="tabular">{num(total)}</span>
      </div>
      <div
        className="mt-1 flex h-3 overflow-hidden rounded-[4px] bg-panel-2"
        role="img"
        aria-label={`${label}: ${parts.map((p) => `${PATH_NAME[p.path]} ${p.value}`).join(", ")}`}
      >
        {parts.map((p) =>
          p.value > 0 ? (
            <div
              key={p.path}
              title={`${PATH_NAME[p.path]}: ${num(p.value)} (${pct(p.value / total)})`}
              style={{ width: `${(p.value / total) * 100}%`, background: PATH_COLOR[p.path], minWidth: 2 }}
            />
          ) : null,
        )}
      </div>
    </div>
  );
}

export function CoverageCard({ c, className }: { c: CoverageReport; className?: string }) {
  const by = Object.fromEntries(c.paths.map((p) => [p.path, p])) as Record<CoveragePathName, CoverageReport["paths"][number]>;
  const covered = (k: "clusters" | "alerts") => c.total[k] - (by.none?.[k] ?? 0);
  // Khoảng trống tính theo phần `none` của từng rule: rule tách đường (86601) chỉ góp số cụm chưa có đường.
  // API bản cũ chưa có by_path: lấy đường của nhiều cụm nhất như trước, để trang không hỏng khi web lên trước API.
  const split = (r: CoverageReport["rules"][number]) => r.by_path ?? [{ path: r.path, target: r.target, clusters: r.clusters, alerts: r.alerts }];
  const gaps = c.rules
    .flatMap((r) => split(r).filter((p) => p.path === "none").map((p) => ({ ...r, clusters: p.clusters, alerts: p.alerts })))
    .sort((a, b) => b.alerts - a.alerts);
  const order: CoveragePathName[] = ["suppression", "family", "template", "none"];

  return (
    <Card
      className={className}
      title="Độ phủ"
      sub="Cụm có đường điều tra theo policy, suppression và template đang chạy"
      table={
        <NumTable
          head={["Rule", "Đường", "Đích", "Cụm", "Alert"]}
          rows={c.rules.flatMap((r) =>
            split(r).map((p) => [`${r.rule_id} ${r.description}`, PATH_NAME[p.path] + (r.mixed_paths ? " *" : ""), targetName(p.path, p.target), p.clusters, p.alerts]),
          )}
        />
      }
    >
      {c.total.clusters === 0 ? (
        <p className="text-[13px] text-ink-2">Chưa có cụm nào trong dữ liệu đã nạp.</p>
      ) : (
        <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)]">
          <div>
            <div className="grid grid-cols-3 gap-3">
              <Big value={pct(covered("clusters") / c.total.clusters, 0)} label="Cụm có đường" tone="var(--signal)" />
              <Big value={pct(c.total.alerts ? covered("alerts") / c.total.alerts : 0, 0)} label="Alert có đường" />
              <Big value={num(gaps.length)} label={`/ ${num(c.total.rules)} rule chưa có`} />
            </div>
            <div className="mt-5 space-y-3">
              <StackBar label="Cụm" total={c.total.clusters} parts={order.map((p) => ({ path: p, value: by[p]?.clusters ?? 0 }))} />
              <StackBar label="Alert" total={c.total.alerts} parts={order.map((p) => ({ path: p, value: by[p]?.alerts ?? 0 }))} />
            </div>
            <ul className="mt-4 grid grid-cols-2 gap-x-4 gap-y-1.5 text-[13px] text-ink-2">
              {order.map((p) => (
                <li key={p} className="flex items-center gap-1.5">
                  <span className="h-2.5 w-2.5 shrink-0 rounded-[3px]" style={{ background: PATH_COLOR[p] }} aria-hidden />
                  <span className="truncate">{PATH_NAME[p]}</span>
                  <span className="tabular ml-auto text-muted">{num(by[p]?.clusters ?? 0)} cụm</span>
                </li>
              ))}
            </ul>
            <p className="mt-3 text-[13px] text-muted">
              {c.families.length} family ({c.families.map(familyName).join(", ") || "chưa có"}), {c.templates.length} template, {c.suppression_rules.length} quyết định suppression đã duyệt
              {c.suppression_held > 0 && <>, {num(c.suppression_held)} cụm bị rào chắn giữ lại</>}.
            </p>
          </div>

          <div className="min-w-0">
            <div className="text-[13px] font-medium">Rule chưa có đường điều tra</div>
            <p className="mt-0.5 text-[13px] text-muted">Agent trả NEEDS_EVIDENCE và đưa cụm lên Tier-2. Viết policy hoặc template cho các rule này.</p>
            {gaps.length === 0 ? (
              <p className="mt-3 text-[13px] text-ink-2">Mọi rule đều có đường điều tra.</p>
            ) : (
              <ol className="mt-3 divide-y divide-line border-y border-line">
                {gaps.slice(0, GAP_ROWS).map((r) => (
                  <li key={r.rule_id} className="flex items-baseline gap-3 py-2 text-[13px]">
                    <span className="w-12 shrink-0 font-mono text-[13px] text-muted">{r.rule_id}</span>
                    <span className="min-w-0 flex-1 truncate" title={r.description}>
                      {r.description || "—"}
                      {r.mixed_paths && <span className="text-muted"> (một phần)</span>}
                    </span>
                    <span className="tabular shrink-0 text-[13px] text-muted">{num(r.clusters)} cụm</span>
                    <span className="tabular w-16 shrink-0 text-right font-medium">{num(r.alerts)}</span>
                  </li>
                ))}
              </ol>
            )}
            {gaps.length > GAP_ROWS && <p className="mt-2 text-[13px] text-muted">Còn {gaps.length - GAP_ROWS} rule, xem ở bảng số liệu.</p>}
          </div>
        </div>
      )}
    </Card>
  );
}

function Big({ value, label, tone }: { value: React.ReactNode; label: React.ReactNode; tone?: string }) {
  return (
    <div className="min-w-0">
      <div className="tabular font-display text-[26px] leading-none font-semibold tracking-[-0.02em]" style={tone ? { color: tone } : undefined}>
        {value}
      </div>
      <div className="mt-1.5 truncate text-[13px] text-muted">{label}</div>
    </div>
  );
}
