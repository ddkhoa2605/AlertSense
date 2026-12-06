"use client";

// Mảnh dùng chung cho trang chủ theo vai (Tier-1 "Việc của tôi", Tier-2 "Cần duyệt", Admin "Hệ thống"):
// dải làn (thanh màu + số lớn, bấm để lọc), bảng việc cột cố định, thẻ phụ bên phải. Màu làn là ô vuông nhỏ 2px.

import { ChevronRight, Search } from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { FamilyTip } from "@/components/family";
import { Pagination, cx, num, usePaged } from "@/components/ui";
import { ts } from "@/lib/format";
import { clusterHref, saveWorklist } from "@/lib/worklist-nav";
import type { ClusterSummary } from "@/lib/types";

export type LaneDef<L extends string> = { id: L; label: string; hint: string; color: string; href?: string; disabled?: boolean };

export function LaneStrip<L extends string>({
  lanes,
  counts,
  value,
  onChange,
  loading,
}: {
  lanes: LaneDef<L>[];
  counts: Record<L, number | undefined>;
  value: L | "all";
  onChange: (v: L | "all") => void;
  loading?: boolean;
}) {
  // Số cột khớp số làn để không còn ô trống: 3 → 3, 4 → 4, 5 → 5, 6 → 3 rồi 6 trên màn rộng.
  const cols = { 3: "md:grid-cols-3", 4: "md:grid-cols-4", 5: "md:grid-cols-5" }[lanes.length] ?? "md:grid-cols-3 xl:grid-cols-6";
  return (
    <div role="radiogroup" aria-label="Lọc theo làn" className={cx("mb-5 grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-line bg-line max-md:[&>*:last-child:nth-child(odd)]:col-span-2", cols)}>
      {lanes.map((l) => {
        const on = value === l.id;
        const n = counts[l.id];
        const body = (
          <>
            <span className="w-[3px] shrink-0 rounded-[2px]" style={{ background: l.color, opacity: n ? 1 : 0.35 }} aria-hidden />
            <span className="min-w-0">
              <span className={cx("block text-[28px] leading-none font-semibold tabular-nums", !n && "text-muted")}>{n === undefined || loading ? "…" : num(n)}</span>
              <span className="mt-1.5 flex items-center gap-1 text-[13px] font-medium text-ink">
                {l.label}
                {l.href && <ChevronRight size={14} className="text-muted" aria-hidden />}
              </span>
              <span className="hidden text-[13px] leading-snug text-muted sm:block">{l.hint}</span>
            </span>
          </>
        );
        const cls = cx(
          "group flex gap-3 bg-panel px-3 py-3 text-left sm:px-4 sm:py-3.5 transition-colors hover:bg-panel-2 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-signal disabled:cursor-default disabled:hover:bg-panel",
          on && "bg-panel-2",
        );
        return l.href ? (
          <Link key={l.id} href={l.href} className={cls}>
            {body}
          </Link>
        ) : (
          <button key={l.id} role="radio" aria-checked={on} disabled={l.disabled} onClick={() => onChange(on ? "all" : l.id)} className={cls}>
            {body}
          </button>
        );
      })}
    </div>
  );
}

export function WorkTable({
  title,
  rows,
  colorOf,
  laneLabelOf,
  reasonOf,
  reasonHeader,
  query,
  onQuery,
  onClear,
  resetKey,
  empty,
}: {
  title: string;
  rows: ClusterSummary[];
  colorOf: (c: ClusterSummary) => string;
  laneLabelOf: (c: ClusterSummary) => string;
  reasonOf: (c: ClusterSummary) => string;
  reasonHeader: string;
  query: string;
  onQuery: (q: string) => void;
  onClear?: () => void;
  resetKey: string;
  empty: string;
}) {
  const router = useRouter();
  const pathname = usePathname();
  const pg = usePaged(rows, resetKey, 25);
  // Lưu đúng danh sách đang lọc (mọi trang) để trang cụm có "cụm tiếp theo"
  const remember = () => saveWorklist({ ids: rows.map((r) => r.cluster_id), from: pathname, label: title });
  const open = (id: string) => {
    remember();
    router.push(clusterHref(id));
  };
  return (
    <section className="min-w-0 rounded-xl border border-line bg-panel">
      <header className="flex flex-wrap items-center gap-3 border-b border-line px-4 py-3">
        <h2 className="text-[15px] font-semibold">{title}</h2>
        <span className="text-[13px] text-muted">{num(rows.length)} cụm</span>
        {onClear && (
          <button onClick={onClear} className="text-[13px] text-signal hover:underline">
            Bỏ lọc
          </button>
        )}
        <label className="ml-auto flex h-9 w-full items-center gap-2 rounded-md border border-line bg-panel-2 px-2.5 text-[13px] sm:w-64">
          <Search size={15} className="text-muted" aria-hidden />
          <input value={query} onChange={(e) => onQuery(e.target.value)} placeholder="Tìm cụm, host, IP, family" className="min-w-0 flex-1 bg-transparent outline-none placeholder:text-muted" />
        </label>
      </header>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[760px] text-left text-[13px]">
          <thead className="text-muted">
            <tr className="border-b border-line">
              <th className="w-8 py-2.5 pl-4 font-normal" aria-label="Làn" />
              <th className="py-2.5 pr-3 font-normal">Cụm</th>
              <th className="py-2.5 pr-3 font-normal">Family</th>
              <th className="py-2.5 pr-3 font-normal">{reasonHeader}</th>
              <th className="py-2.5 pr-3 font-normal">Host</th>
              <th className="py-2.5 pr-3 text-right font-normal">Alert</th>
              <th className="py-2.5 pr-3 font-normal">Bắt đầu (UTC)</th>
              <th className="w-8" aria-label="Mở" />
            </tr>
          </thead>
          <tbody>
            {pg.slice.map((c) => (
              <tr
                key={c.cluster_id}
                tabIndex={0}
                onClick={() => open(c.cluster_id)}
                onKeyDown={(e) => {
                  // j / ↓ và k / ↑ chuyển hàng, Enter mở cụm: dọn hàng đợi không cần chuột
                  const row = e.currentTarget;
                  if (e.key === "Enter") open(c.cluster_id);
                  else if (e.key === "j" || e.key === "ArrowDown") (row.nextElementSibling as HTMLElement | null)?.focus();
                  else if (e.key === "k" || e.key === "ArrowUp") (row.previousElementSibling as HTMLElement | null)?.focus();
                  else return;
                  e.preventDefault();
                }}
                className="group cursor-pointer border-b border-line/70 last:border-0 hover:bg-panel-2 focus:bg-signal-soft focus:outline-none"
              >
                <td className="py-2.5 pl-4">
                  <span className="block h-2.5 w-2.5 rounded-[2px]" style={{ background: colorOf(c) }} title={laneLabelOf(c)} />
                </td>
                <td className="py-2.5 pr-3">
                  <Link
                    href={clusterHref(c.cluster_id)}
                    onClick={(e) => {
                      e.stopPropagation();
                      remember();
                    }}
                    className="font-mono whitespace-nowrap text-ink hover:text-signal">
                    {c.cluster_id}
                  </Link>
                </td>
                <td className="py-2.5 pr-3 text-ink-2">
                  <FamilyTip family={c.family}>{c.family ?? <span className="text-muted">ngoài family</span>}</FamilyTip>
                </td>
                <td className="max-w-[280px] truncate py-2.5 pr-3" title={reasonOf(c)}>
                  {reasonOf(c)}
                </td>
                <td className="max-w-[170px] truncate py-2.5 pr-3 font-mono text-ink-2" title={c.host}>
                  {c.host}
                </td>
                <td className="py-2.5 pr-3 text-right tabular-nums">{num(c.alert_count)}</td>
                <td className="py-2.5 pr-3 whitespace-nowrap text-ink-2 tabular-nums">{ts(c.first_ts, false)}</td>
                <td className="pr-3 text-muted">
                  <ChevronRight size={16} className="opacity-0 transition-opacity group-hover:opacity-100" aria-hidden />
                </td>
              </tr>
            ))}
            {!rows.length && (
              <tr>
                <td colSpan={8} className="px-4 py-10 text-center text-muted">
                  {query ? "Không có cụm nào khớp ô tìm." : empty}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line">
        <p className="hidden px-4 py-3 text-[13px] text-muted md:block">
          Phím tắt: <kbd className="rounded-[4px] border border-line px-1 font-mono">j</kbd> / <kbd className="rounded-[4px] border border-line px-1 font-mono">k</kbd> chuyển hàng,{" "}
          <kbd className="rounded-[4px] border border-line px-1 font-mono">Enter</kbd> mở, <kbd className="rounded-[4px] border border-line px-1 font-mono">⌘K</kbd> tìm nhanh
        </p>
        <div className="min-w-0 flex-1 [&>div]:border-t-0">
          <Pagination pg={pg} unit="cụm" />
        </div>
      </div>
    </section>
  );
}

export const matchQuery = (c: ClusterSummary, query: string) => {
  const q = query.trim().toLowerCase();
  return !q || [c.cluster_id, c.host, c.src_ip ?? "", c.family ?? "", c.rule_id].some((v) => v.toLowerCase().includes(q));
};

export function SideCard({
  icon,
  title,
  count,
  empty,
  more,
  children,
}: {
  icon: React.ReactNode;
  title: string;
  count: number | undefined;
  empty: string;
  more?: { href: string; label: string };
  children?: React.ReactNode;
}) {
  return (
    <section className="rounded-xl border border-line bg-panel">
      <header className="flex items-center gap-2 border-b border-line px-4 py-3">
        <span className="text-muted">{icon}</span>
        <h2 className="text-[14px] font-semibold">{title}</h2>
        <span className="ml-auto text-[13px] text-muted tabular-nums">{count === undefined ? "…" : num(count)}</span>
      </header>
      {count === 0 ? <p className="px-4 py-3 text-[13px] text-muted">{empty}</p> : <div className="py-1">{children}</div>}
      {more && (
        <Link href={more.href} className="block border-t border-line px-4 py-2.5 text-[13px] text-signal hover:underline">
          {more.label}
        </Link>
      )}
    </section>
  );
}

export function SideRow({ href, color, children, meta }: { href: string; color: string; children: React.ReactNode; meta?: React.ReactNode }) {
  return (
    <Link href={href} className="flex items-center gap-2 px-4 py-2 text-[13px] hover:bg-panel-2">
      <span className="h-2.5 w-2.5 shrink-0 rounded-[2px]" style={{ background: color }} aria-hidden />
      <span className="min-w-0 flex-1 truncate">{children}</span>
      {meta && <span className="shrink-0 text-muted">{meta}</span>}
    </Link>
  );
}
