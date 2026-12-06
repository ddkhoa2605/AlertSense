"use client";

// Nhảy nhanh ⌘K / Ctrl+K: gõ mã cụm, host, IP (token giả danh), family hoặc mã sự cố để mở thẳng; hoặc chọn trang theo
// vai. Danh sách cụm (đã triage) và sự cố tải một lần khi mở lần đầu; cụm chưa triage vẫn mở được bằng mã đầy đủ.
// Chỉ điều hướng, không thao tác gì.

import { CornerDownLeft, FileSearch, Network, Search } from "lucide-react";
import { Dialog } from "radix-ui";
import { useRouter } from "next/navigation";
import { useEffect, useMemo, useRef, useState } from "react";
import { cx } from "@/components/ui";
import { api } from "@/lib/api";
import { useSession } from "@/lib/session";
import type { ClusterSummary, IncidentSummary } from "@/lib/types";

export type PageLink = { href: string; label: string; icon: React.ComponentType<{ size?: number; className?: string }> };

type Item = { key: string; href: string; title: React.ReactNode; meta?: string; icon: React.ReactNode; group: string };

export function CommandPalette({ pages }: { pages: PageLink[] }) {
  const s = useSession();
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const [sel, setSel] = useState(0);
  const [clusters, setClusters] = useState<ClusterSummary[] | null>(null);
  const [incidents, setIncidents] = useState<IncidentSummary[] | null>(null);
  const listRef = useRef<HTMLUListElement>(null);
  const canQueue = s.can("queue:read");

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen((o) => !o);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (!open || !canQueue) return;
    if (!clusters) api.allClusters({ triaged: true }).then((p) => setClusters(p.items)).catch(() => setClusters([]));
    if (!incidents) api.incidents().then(setIncidents).catch(() => setIncidents([]));
  }, [open, canQueue, clusters, incidents]);

  const items = useMemo<Item[]>(() => {
    const t = q.trim().toLowerCase();
    const out: Item[] = [];
    const pageHits = pages.filter((p) => !t || p.label.toLowerCase().includes(t));
    for (const p of pageHits) out.push({ key: `p:${p.href}`, href: p.href, title: p.label, icon: <p.icon size={16} />, group: "Trang" });
    if (!t) return out;
    if (/^cl-[a-z]+-\d+$/.test(t) && !clusters?.some((c) => c.cluster_id === t))
      out.push({ key: `x:${t}`, href: `/clusters/${t}`, title: <span className="font-mono">{t}</span>, meta: "mở theo mã", icon: <FileSearch size={16} />, group: "Cụm" });
    const hits = (clusters ?? [])
      .filter((c) => [c.cluster_id, c.host, c.src_ip ?? "", c.family ?? "", `rule ${c.rule_id}`].some((v) => v.toLowerCase().includes(t)))
      .slice(0, 8);
    for (const c of hits)
      out.push({
        key: `c:${c.cluster_id}`,
        href: `/clusters/${encodeURIComponent(c.cluster_id)}`,
        title: <span className="font-mono">{c.cluster_id}</span>,
        meta: [c.family ?? "ngoài family", c.latest?.label, c.host].filter(Boolean).join(" · "),
        icon: <FileSearch size={16} />,
        group: "Cụm",
      });
    for (const i of (incidents ?? []).filter((i) => i.incident_id.toLowerCase().includes(t) || i.hosts.some((h) => h.toLowerCase().includes(t))).slice(0, 5))
      out.push({ key: `i:${i.incident_id}`, href: `/incidents/${encodeURIComponent(i.incident_id)}`, title: <span className="font-mono">{i.incident_id}</span>, meta: `${i.tactics.length} tactic · ${i.hosts.length} host`, icon: <Network size={16} />, group: "Sự cố" });
    return out;
  }, [q, pages, clusters, incidents]);

  useEffect(() => setSel(0), [q]);
  useEffect(() => {
    listRef.current?.querySelector(`[data-i="${sel}"]`)?.scrollIntoView({ block: "nearest" });
  }, [sel]);

  const go = (it: Item | undefined) => {
    if (!it) return;
    setOpen(false);
    setQ("");
    router.push(it.href);
  };

  return (
    <>
      <button onClick={() => setOpen(true)} className="grid h-9 w-9 place-items-center rounded-md border border-line text-muted hover:text-ink md:hidden" aria-label="Nhảy nhanh">
        <Search size={16} aria-hidden />
      </button>
      <button
        onClick={() => setOpen(true)}
        className="hidden h-9 w-64 items-center gap-2 rounded-md border border-line bg-panel-2 px-2.5 text-[13px] text-muted hover:border-line-strong hover:text-ink md:flex"
        aria-label="Nhảy nhanh"
      >
        <Search size={15} aria-hidden />
        <span className="flex-1 text-left">Tìm cụm, host, sự cố…</span>
        <kbd className="rounded-[4px] border border-line bg-panel px-1.5 font-mono text-[13px]">⌘K</kbd>
      </button>
      <Dialog.Root open={open} onOpenChange={setOpen}>
        <Dialog.Portal>
          <Dialog.Overlay className="anim-fade fixed inset-0 z-50 bg-black/30" />
          <Dialog.Content
            className="anim-pop fixed top-[12vh] left-1/2 z-50 w-[min(620px,94vw)] -translate-x-1/2 overflow-hidden rounded-xl border border-line-strong bg-panel shadow-xl focus:outline-none"
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setSel((i) => Math.min(i + 1, items.length - 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setSel((i) => Math.max(i - 1, 0));
              } else if (e.key === "Enter") {
                e.preventDefault();
                go(items[sel]);
              }
            }}
          >
            <Dialog.Title className="sr-only">Nhảy nhanh</Dialog.Title>
            <Dialog.Description className="sr-only">Gõ để tìm cụm, host, IP, family hoặc sự cố; Enter để mở.</Dialog.Description>
            <label className="flex items-center gap-2.5 border-b border-line px-4">
              <Search size={17} className="text-muted" aria-hidden />
              <input
                autoFocus
                value={q}
                onChange={(e) => setQ(e.target.value)}
                placeholder={canQueue ? "Mã cụm, host, IP, family, mã sự cố…" : "Tên trang…"}
                className="h-13 min-w-0 flex-1 bg-transparent py-3.5 text-[15px] placeholder:text-muted"
                // Bỏ vòng focus chung (:focus-visible trong globals.css thắng class Tailwind): ô duy nhất trong modal, con trỏ đã đủ
                style={{ outline: "none" }}
                aria-label="Tìm"
              />
            </label>
            <ul ref={listRef} role="listbox" aria-label="Kết quả" className="max-h-[56vh] overflow-y-auto py-1.5">
              {items.map((it, i) => (
                <li key={it.key}>
                  {(i === 0 || items[i - 1].group !== it.group) && <p className="px-4 pt-2 pb-1 text-[13px] text-muted">{it.group}</p>}
                  <button
                    data-i={i}
                    role="option"
                    aria-selected={i === sel}
                    onMouseMove={() => setSel(i)}
                    onClick={() => go(it)}
                    className={cx("flex w-full items-center gap-3 px-4 py-2 text-left text-[14px]", i === sel && "bg-panel-2")}
                  >
                    <span className="text-muted">{it.icon}</span>
                    <span className="min-w-0 flex-1 truncate">{it.title}</span>
                    {it.meta && <span className="max-w-[45%] truncate text-[13px] text-muted">{it.meta}</span>}
                    {i === sel && <CornerDownLeft size={14} className="text-muted" aria-hidden />}
                  </button>
                </li>
              ))}
              {!items.length && <li className="px-4 py-6 text-center text-[13px] text-muted">{clusters === null && canQueue && q ? "Đang tải danh sách cụm…" : "Không có kết quả."}</li>}
            </ul>
            <p className="flex gap-4 border-t border-line px-4 py-2 text-[13px] text-muted">
              <span>↑ ↓ chọn</span>
              <span>Enter mở</span>
              <span>Esc đóng</span>
            </p>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </>
  );
}
