"use client";

import { ChevronRight } from "lucide-react";
import { cx } from "./ui";

// Khung chung cho biểu đồ của trang tổng quan: tiêu đề nói câu hỏi, dòng phụ nói đơn vị và khoảng thời gian,
// và luôn có bảng số đi kèm (người đọc màn hình, hoặc ai cần con số chính xác thay vì ước lượng từ cột).

export const FAMILY_NAME: Record<string, string> = {
  web_scan: "Quét web",
  privilege_escalation: "Leo thang đặc quyền",
  out_of_family: "Ngoài family",
};
export const familyName = (f: string | null | undefined) => (f ? (FAMILY_NAME[f] ?? f) : "Ngoài family");

/** Màu series theo family: thứ tự cố định để cùng family luôn cùng màu ở mọi biểu đồ. */
export function seriesColor(series: string, families: string[]): string {
  if (series === "out_of_family") return "var(--chart-rest)";
  const i = families.indexOf(series);
  return i === 0 ? "var(--chart-1)" : i === 1 ? "var(--chart-2)" : "var(--ink-2)";
}

export const BANDS = ["critical", "high", "medium", "low"] as const;
export const BAND_NAME = { low: "Low", medium: "Medium", high: "High", critical: "Critical" } as const;
export const BAND_LEVELS = { low: "0–6", medium: "7–11", high: "12–14", critical: "15" } as const;
export const bandColor = (b: keyof typeof BAND_NAME) => `var(--sev-${b})`;
export const levelBand = (level: number): keyof typeof BAND_NAME => (level >= 15 ? "critical" : level >= 12 ? "high" : level >= 7 ? "medium" : "low");


/** 12.400 → "12,4k"; dưới 1.000 giữ nguyên. Trục và nhãn ngắn; bảng dùng số đầy đủ. */
export function compact(n: number): string {
  if (Math.abs(n) < 1000) return String(n);
  const k = n / 1000;
  return `${k.toLocaleString("vi-VN", { maximumFractionDigits: k < 10 ? 1 : 0 })}k`;
}

export const AXIS_TICK = { fill: "var(--muted)", fontSize: 13, fontFamily: "var(--font-sans)" } as const;

export function Card({
  title,
  sub,
  aside,
  children,
  table,
  className,
}: {
  title: string;
  sub?: React.ReactNode;
  aside?: React.ReactNode;
  children: React.ReactNode;
  table?: React.ReactNode;
  className?: string;
}) {
  return (
    <section className={cx("flex min-w-0 flex-col rounded-xl border border-line bg-panel", className)}>
      <header className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2 px-5 pt-4">
        <div className="min-w-0">
          <h2 className="text-[15px] font-semibold tracking-[-0.005em]">{title}</h2>
          {sub && <p className="mt-0.5 text-[13px] text-muted">{sub}</p>}
        </div>
        {aside}
      </header>
      <div className="flex-1 px-5 pt-3 pb-4">{children}</div>
      {table && (
        <details className="group border-t border-line">
          <summary className="flex cursor-pointer list-none items-center gap-1.5 px-5 py-2.5 text-[13px] text-ink-2 select-none hover:text-ink [&::-webkit-details-marker]:hidden">
            <ChevronRight size={14} className="transition-transform group-open:rotate-90" aria-hidden />
            Xem dạng bảng
          </summary>
          <div className="max-h-72 overflow-auto px-5 pb-4">{table}</div>
        </details>
      )}
    </section>
  );
}

/** Bảng số gọn cho phần "Xem dạng bảng": cột số căn phải, chữ số đều. */
export function NumTable({ head, rows }: { head: string[]; rows: (string | number)[][] }) {
  return (
    <table className="w-full text-[13px]">
      <thead className="sticky top-0 bg-panel text-muted">
        <tr>
          {head.map((h, i) => (
            <th key={h} className={cx("py-1.5 font-medium", i > 0 ? "pl-3 text-right" : "text-left")}>
              {h}
            </th>
          ))}
        </tr>
      </thead>
      <tbody className="tabular">
        {rows.map((r, ri) => (
          <tr key={ri} className="border-t border-line">
            {r.map((c, i) => (
              <td key={i} className={cx("py-1.5", i > 0 ? "pl-3 text-right" : "text-left")}>
                {typeof c === "number" ? c.toLocaleString("vi-VN") : c}
              </td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** Khung tooltip dùng chung cho Recharts (nền panel, viền, chữ số đều). */
export function TipBox({ title, rows, total }: { title: string; rows: { label: string; value: number; color?: string }[]; total?: number }) {
  return (
    <div className="min-w-44 rounded-md border border-line-strong bg-panel px-3 py-2 text-[13px] shadow-[0_8px_24px_-12px_rgba(0,0,0,0.35)]">
      <div className="mb-1 font-medium text-ink">{title}</div>
      {rows.map((r) => (
        <div key={r.label} className="flex items-center justify-between gap-4 text-ink-2">
          <span className="flex items-center gap-1.5">
            {r.color && <span className="h-2 w-2 rounded-[2px]" style={{ background: r.color }} aria-hidden />}
            {r.label}
          </span>
          <span className="tabular text-ink">{r.value.toLocaleString("vi-VN")}</span>
        </div>
      ))}
      {total !== undefined && (
        <div className="mt-1 flex justify-between border-t border-line pt-1 text-ink">
          <span>Tổng</span>
          <span className="tabular font-medium">{total.toLocaleString("vi-VN")}</span>
        </div>
      )}
    </div>
  );
}

export function Legend({ items }: { items: { label: string; color: string; value?: number }[] }) {
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1 text-[13px] text-ink-2">
      {items.map((it) => (
        <li key={it.label} className="flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-[3px]" style={{ background: it.color }} aria-hidden />
          {it.label}
          {it.value !== undefined && <span className="tabular text-muted">{it.value.toLocaleString("vi-VN")}</span>}
        </li>
      ))}
    </ul>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={cx("animate-pulse rounded-md bg-line/70", className)} aria-hidden />;
}
