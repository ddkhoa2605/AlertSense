"use client";

import clsx from "clsx";
import { ChevronLeft, ChevronRight, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { Label, PriorityLevel } from "@/lib/types";

export const cx = clsx;

/* ───────────── Verdict ───────────── */

export type VerdictLike = Label | "INVESTIGATING";

const VERDICT_STYLE: Record<VerdictLike, string> = {
  TP: "bg-tp-soft text-tp border-tp/30",
  FP: "bg-fp-soft text-fp border-fp/30",
  BTP: "bg-btp-soft text-btp border-btp/25",
  NEEDS_EVIDENCE: "bg-ne-soft text-ne border-ne/40 border-dashed",
  INVESTIGATING: "bg-run-soft text-run border-run/30",
};

export const VERDICT_LABEL: Record<Label, string> = {
  TP: "TP — tấn công thật",
  FP: "FP — rule bắt nhầm",
  BTP: "BTP — hành vi được phép",
  NEEDS_EVIDENCE: "Cần thêm bằng chứng",
};

export function VerdictBadge({ v, size = "sm", step }: { v: VerdictLike; size?: "sm" | "lg"; step?: string }) {
  return (
    <span
      className={cx(
        "inline-flex items-center gap-1.5 rounded-[5px] border font-mono font-medium whitespace-nowrap",
        size === "sm" ? "px-1.5 py-px text-[13px]" : "px-2.5 py-1 text-[15px]",
        VERDICT_STYLE[v],
      )}
      title={v === "INVESTIGATING" ? "Agent đang điều tra" : VERDICT_LABEL[v]}
    >
      {v === "INVESTIGATING" && <span className="pulse-dot h-1.5 w-1.5 rounded-full bg-run" aria-hidden />}
      {v}
      {step && <span className="font-normal opacity-80">{step}</span>}
    </span>
  );
}

const PRIORITY_BARS: Record<PriorityLevel, number> = { CRITICAL: 3, HIGH: 2, LOW: 1 };
export const PRIORITY_RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, LOW: 2 };

export function Priority({ p }: { p: PriorityLevel | null | undefined }) {
  if (!p) return <span className="font-mono text-[13px] text-muted">—</span>;
  const bars = PRIORITY_BARS[p];
  return (
    <span className={cx("inline-flex items-center gap-1.5 font-mono text-[13px]", p === "CRITICAL" && "font-semibold text-tp")} aria-label={`Priority ${p}`}>
      <span className="flex items-end gap-[2px]" aria-hidden>
        {[1, 2, 3].map((i) => (
          <span key={i} className={cx("w-[3px] rounded-[1px]", i <= bars ? (p === "CRITICAL" ? "bg-tp" : "bg-ink") : "bg-line-strong")} style={{ height: 4 + i * 3 }} />
        ))}
      </span>
      {p}
    </span>
  );
}

/* ───────────── Controls ───────────── */

export function Button({
  variant = "default",
  size = "md",
  className,
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "default" | "primary" | "danger" | "ghost" | "ok"; size?: "sm" | "md" }) {
  return (
    <button
      {...props}
      className={cx(
        "inline-flex items-center justify-center gap-1.5 border font-medium whitespace-nowrap transition-colors disabled:cursor-not-allowed disabled:opacity-45",
        size === "md" ? "h-9 rounded-xl px-3.5 text-[13px]" : "h-7 rounded-md px-2.5 text-[13px]",
        variant === "default" && "border-line-strong bg-panel text-ink hover:bg-panel-2",
        (variant === "primary" || variant === "ok") && "border-signal bg-signal text-on-signal hover:opacity-90",
        variant === "danger" && "border-ink bg-panel text-ink hover:bg-panel-2",
        variant === "ghost" && "border-transparent bg-transparent text-muted hover:bg-panel-2 hover:text-ink",
        className,
      )}
    />
  );
}

export function Segmented<T extends string>({ value, options, onChange, label }: { value: T; options: { value: T; label: React.ReactNode }[]; onChange: (v: T) => void; label: string }) {
  return (
    <div role="radiogroup" aria-label={label} className="inline-flex rounded-md border border-line bg-panel-2 p-0.5">
      {options.map((o) => (
        <button
          key={o.value}
          role="radio"
          aria-checked={value === o.value}
          onClick={() => onChange(o.value)}
          className={cx(
            "h-7 rounded-[5px] px-2.5 text-[13px] transition-colors",
            value === o.value ? "bg-panel text-ink ring-1 ring-line-strong" : "text-muted hover:text-ink",
          )}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

/* ───────────── Layout ───────────── */

export function Section({ title, aside, children, className }: { title?: React.ReactNode; aside?: React.ReactNode; children: React.ReactNode; className?: string }) {
  return (
    <section className={cx("rounded-xl border border-line bg-panel", className)}>
      {title && (
        <header className="flex min-h-12 items-center justify-between gap-3 border-b border-line px-4 py-2.5">
          <h2 className="text-[14px] font-semibold">{title}</h2>
          {aside}
        </header>
      )}
      {children}
    </section>
  );
}

export function PageHeader({ title, sub, aside }: { title: string; sub?: React.ReactNode; aside?: React.ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-[26px] font-semibold tracking-[-0.02em]">{title}</h1>
        {sub && <p className="mt-1.5 max-w-[78ch] text-[14.5px] leading-relaxed text-ink-2">{sub}</p>}
      </div>
      {aside}
    </div>
  );
}

/** Row of headline numbers separated by hairlines. Optional mini bar shows a share (0–1). */
export function StatStrip({
  items,
}: {
  items: { label: string; value: React.ReactNode; note?: React.ReactNode; tone?: "ne" | "signal"; bar?: number; icon?: React.ReactNode }[];
}) {
  return (
    <div className="grid overflow-hidden rounded-xl border border-line bg-panel sm:grid-cols-2 xl:grid-cols-4">
      {items.map((it, i) => (
        <div key={i} className={cx("px-5 py-4", i > 0 && "border-t border-line sm:border-t-0", i % 2 === 1 && "sm:border-l", i >= 2 && "sm:border-t xl:border-t-0", i > 0 && "xl:border-l")}>
          <div className="flex items-center justify-between gap-2">
            <span className="eyebrow">{it.label}</span>
            {it.icon && <span className={cx("flex h-7 w-7 items-center justify-center rounded-md", it.tone === "ne" ? "bg-ne-soft text-ne" : "bg-signal-soft text-signal")}>{it.icon}</span>}
          </div>
          <div className={cx("tabular mt-1 text-[30px] leading-tight font-semibold tracking-[-0.03em]", it.tone === "ne" && "text-ne", it.tone === "signal" && "text-signal")}>{it.value}</div>
          {it.bar !== undefined && (
            <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-line">
              <div className={cx("h-full rounded-full", it.tone === "ne" ? "bg-ne" : "bg-signal")} style={{ width: `${Math.max(2, Math.min(100, it.bar * 100))}%` }} />
            </div>
          )}
          {it.note && <div className="mt-1.5 text-[13px] text-muted">{it.note}</div>}
        </div>
      ))}
    </div>
  );
}

/* ───────────── Pagination ───────────── */

export const PAGE_SIZE = 15;

/** Slice a list into pages; resets to page 1 whenever `resetKey` changes. */
export function usePaged<T>(items: T[], resetKey: unknown, size = PAGE_SIZE) {
  const [page, setPage] = useState(1);
  useEffect(() => setPage(1), [resetKey]);
  const pages = Math.max(1, Math.ceil(items.length / size));
  const p = Math.min(page, pages);
  return {
    page: p,
    pages,
    setPage,
    size,
    total: items.length,
    slice: items.slice((p - 1) * size, p * size),
    from: items.length ? (p - 1) * size + 1 : 0,
    to: Math.min(p * size, items.length),
  };
}

function pageList(page: number, pages: number): (number | "…")[] {
  if (pages <= 7) return Array.from({ length: pages }, (_, i) => i + 1);
  const out: (number | "…")[] = [1];
  const lo = Math.max(2, page - 1);
  const hi = Math.min(pages - 1, page + 1);
  if (lo > 2) out.push("…");
  for (let i = lo; i <= hi; i++) out.push(i);
  if (hi < pages - 1) out.push("…");
  out.push(pages);
  return out;
}

export function Pagination({ pg, unit = "dòng" }: { pg: ReturnType<typeof usePaged<unknown>>; unit?: string }) {
  if (pg.total === 0) return null;
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line px-4 py-3 text-[13px]">
      <span className="text-muted">
        Hiển thị{" "}
        <span className="tabular font-semibold text-ink">
          {pg.from}–{pg.to}
        </span>{" "}
        trên <span className="tabular font-semibold text-ink">{pg.total}</span> {unit}
      </span>
      {pg.pages > 1 && (
        <nav className="flex items-center gap-1" aria-label="Phân trang">
          <button
            onClick={() => pg.setPage(pg.page - 1)}
            disabled={pg.page === 1}
            className="flex h-8 w-8 items-center justify-center rounded-md border border-line text-ink-2 hover:bg-panel-2 disabled:opacity-40"
            aria-label="Trang trước"
          >
            <ChevronLeft size={15} />
          </button>
          {pageList(pg.page, pg.pages).map((n, i) =>
            n === "…" ? (
              <span key={`e${i}`} className="w-6 text-center text-muted">
                …
              </span>
            ) : (
              <button
                key={n}
                onClick={() => pg.setPage(n)}
                aria-current={n === pg.page ? "page" : undefined}
                className={cx(
                  "tabular h-8 min-w-8 rounded-md border px-2 font-medium",
                  n === pg.page ? "border-signal bg-signal text-on-signal" : "border-line text-ink-2 hover:bg-panel-2",
                )}
              >
                {n}
              </button>
            ),
          )}
          <button
            onClick={() => pg.setPage(pg.page + 1)}
            disabled={pg.page === pg.pages}
            className="flex h-8 w-8 items-center justify-center rounded-md border border-line text-ink-2 hover:bg-panel-2 disabled:opacity-40"
            aria-label="Trang sau"
          >
            <ChevronRight size={15} />
          </button>
        </nav>
      )}
    </div>
  );
}

/* ───────────── Overlays ───────────── */

export function Modal({ open, onClose, title, children }: { open: boolean; onClose: () => void; title: string; children: React.ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);
  return (
    <dialog
      ref={ref}
      onClose={onClose}
      onClick={(e) => e.target === ref.current && onClose()}
      className="m-auto w-[min(520px,92vw)] rounded-xl border border-line-strong bg-panel p-0 text-ink backdrop:bg-black/40"
    >
      <div className="flex items-center justify-between border-b border-line px-5 py-3.5">
        <h3 className="font-semibold">{title}</h3>
        <button onClick={onClose} className="rounded-md p-1 text-muted hover:bg-panel-2 hover:text-ink" aria-label="Đóng hộp thoại">
          <X size={16} />
        </button>
      </div>
      <div className="p-5">{children}</div>
    </dialog>
  );
}

/** Right-side drawer for raw events. Closes on Esc, backdrop click or the close button. */
export function Drawer({ open, onClose, title, sub, children }: { open: boolean; onClose: () => void; title: React.ReactNode; sub?: React.ReactNode; children: React.ReactNode }) {
  useEffect(() => {
    if (!open) return;
    const k = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50" role="dialog" aria-modal="true">
      <div className="absolute inset-0 bg-black/30" onClick={onClose} />
      <aside className="rise-in absolute top-0 right-0 flex h-full w-[min(640px,100vw)] flex-col border-l border-line-strong bg-panel">
        <header className="flex items-start justify-between gap-3 border-b border-line px-5 py-4">
          <div className="min-w-0">
            <h3 className="font-semibold">{title}</h3>
            {sub && <div className="mt-0.5 text-[13px] text-muted">{sub}</div>}
          </div>
          <button onClick={onClose} className="rounded-md p-1 text-muted hover:bg-panel-2 hover:text-ink" aria-label="Đóng (Esc)">
            <X size={16} />
          </button>
        </header>
        <div className="min-h-0 flex-1 overflow-auto">{children}</div>
      </aside>
    </div>
  );
}

/** Minimal dropdown menu: button + popover, closes on outside click and Esc. */
export function Menu({ trigger, children, align = "right", label }: { trigger: (open: boolean) => React.ReactNode; children: (close: () => void) => React.ReactNode; align?: "left" | "right"; label: string }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const click = (e: MouseEvent) => ref.current && !ref.current.contains(e.target as Node) && setOpen(false);
    const key = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    document.addEventListener("mousedown", click);
    window.addEventListener("keydown", key);
    return () => {
      document.removeEventListener("mousedown", click);
      window.removeEventListener("keydown", key);
    };
  }, [open]);
  return (
    <div ref={ref} className="relative">
      <button onClick={() => setOpen((o) => !o)} aria-haspopup="menu" aria-expanded={open} aria-label={label} className="block rounded-xl">
        {trigger(open)}
      </button>
      {open && (
        <div role="menu" className={cx("rise-in absolute top-[calc(100%+6px)] z-40 w-64 rounded-xl border border-line-strong bg-panel p-1.5", align === "right" ? "right-0" : "left-0")}>
          {children(() => setOpen(false))}
        </div>
      )}
    </div>
  );
}

export function MenuItem({ children, onClick, active, icon }: { children: React.ReactNode; onClick: () => void; active?: boolean; icon?: React.ReactNode }) {
  return (
    <button
      role="menuitem"
      onClick={onClick}
      className={cx("flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-left text-[13px] hover:bg-panel-2", active ? "text-ink" : "text-ink/85")}
    >
      {icon && <span className="text-muted">{icon}</span>}
      <span className="flex-1">{children}</span>
    </button>
  );
}

export function Avatar({ name, size = 32 }: { name: string; size?: number }) {
  const initials = name
    .split(" ")
    .map((p) => p[0])
    .slice(-2)
    .join("")
    .toUpperCase();
  return (
    <span
      className="inline-flex shrink-0 items-center justify-center rounded-full border border-line-strong bg-panel-2 font-medium text-ink"
      style={{ width: size, height: size, fontSize: size * 0.38 }}
      aria-hidden
    >
      {initials}
    </span>
  );
}

export function Tag({ children, tone = "muted", title }: { children: React.ReactNode; tone?: "muted" | "signal" | "tp" | "ne" | "fp"; title?: string }) {
  return (
    <span
      title={title}
      className={cx(
        "inline-flex items-center gap-1 rounded-[5px] px-1.5 py-px text-[13px] whitespace-nowrap",
        tone === "muted" && "bg-panel-2 text-muted ring-1 ring-line ring-inset",
        tone === "signal" && "bg-signal-soft text-signal",
        // Tags are not verdicts: "tp" = emphasised neutral, "fp" = plain neutral. Amber stays for missing evidence.
        tone === "tp" && "bg-panel text-ink font-medium ring-1 ring-line-strong ring-inset",
        tone === "ne" && "bg-ne-soft text-ne",
        tone === "fp" && "bg-panel-2 text-muted ring-1 ring-line ring-inset",
      )}
    >
      {children}
    </span>
  );
}

export const pct = (n: number, d = 1) => `${(n * 100).toFixed(d).replace(".", ",")}%`;
export const num = (n: number) => n.toLocaleString("vi-VN");
