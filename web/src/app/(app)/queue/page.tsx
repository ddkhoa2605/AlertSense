"use client";

import { AlertTriangle, Check, Cpu, FlaskConical, Play, RefreshCw, Search, Sparkles, X } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useLiveQuery } from "@/lib/use-live-query";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Button, PageHeader, Pagination, Priority, PRIORITY_RANK, Segmented, Tag, VerdictBadge, cx, num, pct, usePaged } from "@/components/ui";
import { AttentionChip } from "@/components/summary/conclusion";
import { api } from "@/lib/api";
import { RULE_LABEL, extractorLabel, usd } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { ClusterSummary, Label, TriageConfig } from "@/lib/types";

type Filter = "tier1" | "tier2" | "untriaged" | "done" | "all";
/** Phạm vi hàng đợi: cụm thuộc family (verdict theo bảng luật), ngoài family (template + Classifier), ứng viên tự đóng. */
type Scope = "family" | "other" | "suppressed";

const SCOPE_QUERY: Record<Scope, { in_family?: boolean; suppressed?: boolean }> = {
  family: { in_family: true },
  other: { in_family: false, suppressed: false },
  suppressed: { suppressed: true },
};

const SCOPE_SUB: Record<Scope, string> = {
  family: "Cụm thuộc family có policy, sắp theo priority. Verdict do bảng luật quyết định; mở một cụm để xem câu hỏi, bằng chứng và dòng luật đã khớp.",
  other: "Cụm của rule ngoài family. Agent hỏi theo template đã duyệt của rule rồi Classifier cho verdict tham khảo; không cụm nào được gợi ý đóng.",
  suppressed: "Cụm khớp danh sách suppression đã duyệt (ClamAV, SELinux). Pre-triage đánh dấu là ứng viên tự đóng; vẫn hiển thị để Tier-1 kiểm lại khi cần.",
};

const isOpen = (c: ClusterSummary) => c.latest !== null && c.queue_status !== "closed";

export default function QueuePage() {
  const s = useSession();
  const router = useRouter();
  const [scope, setScope] = useState<Scope>("family");
  // Lật đủ trang: chỉ lấy 500 cụm đầu thì tab "Chưa triage" ra 0 và đếm Tier-1 sai (cụm đã triage đứng đầu)
  const readQueue = useCallback(async () => api.allClusters(SCOPE_QUERY[scope]), [scope]);
  const { data: page, refresh: load, error, updated } = useLiveQuery(readQueue);
  const items = page?.items ?? null;
  const [filter, setFilter] = useState<Filter | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [bulk, setBulk] = useState<{ done: number; total: number } | null>(null);
  const [config, setConfig] = useState<TriageConfig | null>(null);
  const canTriage = s.can("verdict:review");
  const canHigh = s.can("verdict:review_high");

  useEffect(() => {
    api.triageConfig().then(setConfig).catch(() => setConfig(null));
    const asked = new URLSearchParams(window.location.search).get("view") as Filter | null;
    if (asked && ["tier1", "tier2", "untriaged", "done", "all"].includes(asked)) setFilter(asked);
  }, []);

  const all = useMemo(() => items ?? [], [items]);
  const lists: Record<Filter, ClusterSummary[]> = useMemo(
    () => ({
      tier1: all.filter((c) => isOpen(c) && c.queue === "tier1"),
      tier2: all.filter((c) => isOpen(c) && c.queue === "tier2"),
      untriaged: all.filter((c) => c.latest === null),
      done: all.filter((c) => c.queue_status === "closed"),
      all,
    }),
    [all],
  );
  const active = filter ?? "all";
  const [query, setQuery] = useState("");
  const [family, setFamily] = useState<string>("");
  const families = useMemo(() => Array.from(new Set(all.map((c) => c.family).filter(Boolean))) as string[], [all]);
  const match = useCallback(
    (c: ClusterSummary) => {
      if (family && c.family !== family) return false;
      const q = query.trim().toLowerCase();
      if (!q) return true;
      return [c.cluster_id, `rule ${c.rule_id}`, c.rule_id, c.host, c.src_ip ?? "", c.incident_id ?? "", c.latest?.label ?? ""].some((v) => v.toLowerCase().includes(q));
    },
    [query, family],
  );
  const rows = useMemo(
    () =>
      [...lists[active].filter(match)].sort(
        (a, b) =>
          (PRIORITY_RANK[a.latest?.priority ?? ""] ?? 9) - (PRIORITY_RANK[b.latest?.priority ?? ""] ?? 9) ||
          Number(b.latest?.label === "NEEDS_EVIDENCE") - Number(a.latest?.label === "NEEDS_EVIDENCE") ||
          // trong NEEDS_EVIDENCE: ROUTINE xuống sau; attention null coi như HIGH (verdict.json)
          Number(a.latest?.ne_reason?.attention === "ROUTINE") - Number(b.latest?.ne_reason?.attention === "ROUTINE") ||
          b.last_ts.localeCompare(a.last_ts) ||
          a.cluster_id.localeCompare(b.cluster_id, undefined, { numeric: true }),
      ),
    [lists, active, match],
  );
  const pg = usePaged(rows, `${active}|${query}|${family}`);

  const canDecide = (c: ClusterSummary) => c.queue === "tier1" || canHigh;
  // Verdict chạy với policy cũ: không mời đóng một click, phải triage lại (dòng luật đã khớp có thể đã bị gỡ)
  const outdated = (c: ClusterSummary) => isOpen(c) && !!c.latest?.policy_outdated;
  const oneClick = (c: ClusterSummary) => isOpen(c) && c.latest!.close_suggestion && !c.latest!.policy_outdated && c.queue === "tier1" && canDecide(c);

  const triage = async (c: ClusterSummary) => {
    setBusy(c.cluster_id);
    try {
      const out = await api.triage(c.cluster_id);
      const llm = out.verdict.model ? `, LLM ${usd(out.verdict.cost_usd)}` : "";
      s.toast(`${c.cluster_id}: ${out.verdict.label}${out.verdict.priority ? ` ${out.verdict.priority}` : ""} → ${out.routing.route === "tier2" ? "Tier-2" : "Tier-1"}${llm}`);
      await load();
    } catch (err) {
      s.fail(err);
    } finally {
      setBusy(null);
    }
  };

  const close = async (c: ClusterSummary) => {
    setBusy(c.cluster_id);
    try {
      await api.decide(c.cluster_id, { run_id: c.latest!.run_id, action: "accept" });
      s.toast(`Đã đóng ${c.cluster_id} với verdict ${c.latest!.label}`);
      await load();
    } catch (err) {
      s.fail(err);
    } finally {
      setBusy(null);
    }
  };

  const triageAll = async () => {
    const todo = lists.untriaged;
    setBulk({ done: 0, total: todo.length });
    let completed = 0;
    for (let i = 0; i < todo.length; i++) {
      try {
        await api.triage(todo[i].cluster_id);
      } catch (err) {
        s.fail(err);
        break;
      }
      completed++;
      setBulk({ done: completed, total: todo.length });
    }
    await load();
    api.triageConfig().then(setConfig).catch(() => undefined);
    setBulk(null);
    if (completed) s.toast(`Đã lưu ${completed}/${todo.length} kết quả triage`);
  };

  const tabs: { key: Filter; label: string }[] = [
    { key: "tier1", label: "Hàng đợi Tier-1" },
    { key: "tier2", label: "Hàng đợi Tier-2" },
    { key: "untriaged", label: "Chưa triage" },
    { key: "done", label: "Đã xử lý" },
    { key: "all", label: "Tất cả" },
  ];

  return (
    <>
      <PageHeader
        title="Hàng đợi cảnh báo"
        sub={SCOPE_SUB[scope]}
        aside={
          <div className="flex flex-wrap items-center gap-2">
            {config && (
              <span
                className="inline-flex h-9 items-center gap-1.5 rounded-xl border border-line px-3 text-[13px] text-ink-2"
                title={config.mode === "deterministic" ? "Slot điền bằng code (regex, đếm), không gọi LLM. Bật LLM bằng TRIAGE_EXTRACTOR trên máy chủ." : `Slot phân loại do ${config.model} chọn từ bằng chứng${config.mode === "llm-checked" ? "; lệch bộ tất định thì slot UNRESOLVED" : ""}. Verdict vẫn do bảng luật quyết định.`}
              >
                {config.mode === "deterministic" ? <Cpu size={13} className="text-muted" /> : <Sparkles size={13} className="text-signal" />}
                Điền slot: {extractorLabel(config)}
              </span>
            )}
            {updated && <small className="text-muted" title="Tự cập nhật mỗi 2 giây khi tab hiển thị">Cập nhật {updated.toLocaleTimeString("vi-VN")}</small>}
            <Button onClick={() => load()} title="Hàng đợi tự cập nhật mỗi 2 giây khi mở tab">
              <RefreshCw size={14} /> Tải lại
            </Button>
            {canTriage && scope === "family" && lists.untriaged.length > 0 && (
              <Button variant="primary" onClick={triageAll} disabled={bulk !== null}>
                <Play size={14} /> {bulk ? `Đang triage ${bulk.done}/${bulk.total}` : `Triage ${lists.untriaged.length} cụm chưa chạy`}
              </Button>
            )}
          </div>
        }
      />

      {error && <p role="alert" className="text-sm text-ink-2">Cập nhật hàng đợi thất bại: {error}</p>}
      {items === null ? (
        <p className="py-16 text-center text-muted">{error ? "Đang chờ kết nối lại…" : "Đang tải hàng đợi…"}</p>
      ) : (
        <>
          <Overview all={all} open={[...lists.tier1, ...lists.tier2]} done={lists.done} oneClick={all.filter(oneClick).length} tier2={lists.tier2.length} untriaged={lists.untriaged.length} />

          <div className="mt-7 flex flex-wrap items-center gap-2">
            <Segmented
              label="Phạm vi hàng đợi"
              value={scope}
              onChange={(v) => {
                setScope(v);
                setFamily("");
              }}
              options={[
                { value: "family", label: "Thuộc family" },
                { value: "other", label: "Ngoài family" },
                { value: "suppressed", label: "Ứng viên tự đóng" },
              ]}
            />
            <label className="relative min-w-[260px] flex-1 sm:max-w-[420px]">
              <span className="sr-only">Tìm cụm</span>
              <Search size={15} className="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-muted" aria-hidden />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Tìm theo mã cụm, rule, host, IP, sự cố"
                className="h-9 w-full rounded-md border border-line-strong bg-panel pr-8 pl-9 text-[13.5px]"
              />
              {query && (
                <button onClick={() => setQuery("")} className="absolute top-1/2 right-1.5 flex h-6 w-6 -translate-y-1/2 items-center justify-center rounded-[4px] text-muted hover:bg-panel-2" aria-label="Xoá tìm kiếm">
                  <X size={13} />
                </button>
              )}
            </label>
            {page && page.total > page.items.length && (
              <span className="text-[13px] text-muted">
                Đang hiện {num(page.items.length)} / {num(page.total)} cụm đầu tiên; tìm theo rule hoặc host để thu hẹp.
              </span>
            )}
            {scope === "family" && <select value={family} onChange={(e) => setFamily(e.target.value)} className="h-9 rounded-md border border-line-strong bg-panel px-2.5 text-[13.5px]" aria-label="Lọc theo family">
              <option value="">Mọi family</option>
              {families.map((f) => (
                <option key={f} value={f}>
                  {f}
                </option>
              ))}
            </select>}
          </div>

          <div className="mt-4 mb-4 flex gap-1 overflow-x-auto border-b border-line" role="tablist">
            {tabs.map((t) => (
              <button
                key={t.key}
                role="tab"
                aria-selected={active === t.key}
                onClick={() => setFilter(t.key)}
                className={cx("-mb-px inline-flex shrink-0 items-center gap-2 border-b-2 px-3 py-2.5 text-[14px]", active === t.key ? "border-signal font-semibold text-ink" : "border-transparent text-ink-2 hover:text-ink")}
              >
                {t.label}
                <span className={cx("tabular min-w-6 rounded-md px-1.5 text-center font-mono text-[13px] font-medium", active === t.key ? "bg-signal text-on-signal" : "bg-panel text-ink-2 ring-1 ring-line")}>{num(lists[t.key].filter(match).length)}</span>
              </button>
            ))}
          </div>

          <div className="overflow-x-auto rounded-xl border border-line bg-panel">
            <table className="w-full min-w-[980px] text-left">
              <thead className="border-b border-line bg-panel-2 text-[13px] font-semibold tracking-[0.05em] text-muted uppercase">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Priority</th>
                  <th className="px-2 py-2.5 font-medium">Verdict</th>
                  <th className="px-2 py-2.5 font-medium">Cụm · rule</th>
                  <th className="px-2 py-2.5 font-medium">Host · nguồn</th>
                  <th className="px-2 py-2.5 text-right font-medium">Alert</th>
                  <th className="px-2 py-2.5 font-medium">Routing</th>
                  <th className="px-4 py-2.5 text-right font-medium">Thao tác</th>
                </tr>
              </thead>
              <tbody>
                {rows.length === 0 && (
                  <tr>
                    <td colSpan={7} className="px-4 py-12 text-center text-muted">
                      {query || family ? "Không có cụm khớp bộ lọc." : active === "untriaged" ? "Mọi cụm đã được triage." : active === "done" ? "Chưa có cụm nào được xử lý." : "Hàng đợi trống."}
                    </td>
                  </tr>
                )}
                {pg.slice.map((c) => (
                  <tr key={c.cluster_id} onClick={() => router.push(`/clusters/${c.cluster_id}`)} className={cx("cursor-pointer border-b border-line last:border-0 hover:bg-panel-2", c.queue_status === "closed" && "opacity-70")}>
                    <td className="px-4 py-3 align-top">
                      <Priority p={c.decision?.priority ?? c.latest?.priority} />
                    </td>
                    <td className="px-2 py-3 align-top">
                      {c.latest ? <VerdictBadge v={(c.decision?.label ?? c.latest.label) as Label} /> : <span className="text-[13px] text-muted">chưa triage</span>}
                      {c.decision?.action === "override" && <div className="mt-1 text-[13px] text-muted">agent: {c.latest?.label}</div>}
                      {!c.decision && c.latest?.ne_reason && (
                        <div className="mt-1 flex flex-wrap items-center gap-1">
                          <span className="rounded-[5px] bg-panel-2 px-1.5 py-px font-mono text-[13px] text-muted ring-1 ring-line ring-inset">{c.latest.ne_reason.code}</span>
                          <AttentionChip attention={c.latest.ne_reason.attention} />
                        </div>
                      )}
                    </td>
                    <td className="max-w-[360px] px-2 py-3 align-top">
                      <Link href={`/clusters/${c.cluster_id}`} onClick={(e) => e.stopPropagation()} className="font-mono text-[13px] font-medium hover:text-signal">
                        {c.cluster_id}
                      </Link>
                      <span className="ml-2 font-mono text-[13px] text-muted">rule {c.rule_id}</span>
                      <div className="mt-1 flex flex-wrap gap-1">
                        {c.family && <Tag>{c.family}</Tag>}
                        {c.incident_id && (
                          <Tag tone={c.incident_tactics.length >= 2 ? "tp" : "fp"} title={`Sự cố ${c.incident_id}: ${c.incident_tactics.length} tactic`}>
                            {c.incident_id} · {c.incident_tactics.length} tactic
                          </Tag>
                        )}
                        {c.suppression && <Tag tone="fp" title={c.suppression}>Ứng viên tự đóng</Tag>}
                      </div>
                    </td>
                    <td className="px-2 py-3 align-top font-mono text-[13px]">
                      <div>{c.host}</div>
                      <div className="text-muted">{c.src_ip ?? "—"}</div>
                    </td>
                    <td className="tabular px-2 py-3 text-right align-top text-[14px] font-semibold">{num(c.alert_count)}</td>
                    <td className="px-2 py-3 align-top text-[13px]">
                      {c.latest ? (
                        <>
                          {c.queue === "tier2" ? <Tag tone="signal">Tier-2</Tag> : <Tag>Tier-1</Tag>}
                          <div className="mt-1 text-muted">{c.queue_status === "escalated" ? "Tier-1 đã chuyển lên" : RULE_LABEL[c.latest.rule_applied] ?? c.latest.rule_applied}</div>
                        </>
                      ) : (
                        <span className="text-muted">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-right align-top" onClick={(e) => e.stopPropagation()}>
                      {!c.latest ? (
                        canTriage ? (
                          <Button size="sm" onClick={() => triage(c)} disabled={busy === c.cluster_id || bulk !== null}>
                            <Play size={13} /> {busy === c.cluster_id ? "Đang chạy…" : "Triage"}
                          </Button>
                        ) : (
                          <span className="text-[13px] text-muted">—</span>
                        )
                      ) : outdated(c) && canTriage ? (
                        <Button size="sm" onClick={() => triage(c)} disabled={busy === c.cluster_id || bulk !== null} title={`Verdict chạy với policy v${c.latest.policy_version ?? "?"}, bản hiện hành đã khác`}>
                          <Play size={13} /> {busy === c.cluster_id ? "Đang chạy…" : "Triage lại"}
                        </Button>
                      ) : oneClick(c) ? (
                        <Button variant="ok" onClick={() => close(c)} disabled={busy === c.cluster_id} title="Chấp nhận verdict và đóng cụm (ghi feedback + audit)">
                          <Check size={14} /> Đóng {c.latest.label}
                        </Button>
                      ) : c.queue_status === "closed" ? (
                        <span className="text-[13px] text-muted">Đã xử lý</span>
                      ) : c.latest.label === "NEEDS_EVIDENCE" ? (
                        <span className="inline-flex items-center gap-1 text-[13px] text-ne">
                          <FlaskConical size={13} /> Thiếu dữ liệu
                        </span>
                      ) : !canDecide(c) ? (
                        <span className="inline-flex items-center gap-1 text-[13px] text-muted">
                          <AlertTriangle size={13} /> Chỉ Tier-2
                        </span>
                      ) : (
                        <Link href={`/clusters/${c.cluster_id}`} className="text-[13px] text-signal hover:underline">
                          Xem điều tra
                        </Link>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <Pagination pg={pg} unit="cụm" />
          </div>
        </>
      )}
    </>
  );
}

const VERDICT_ORDER: { v: Label; label: string; bar: string; dot: string }[] = [
  { v: "TP", label: "True positive", bar: "bg-tp", dot: "bg-tp" },
  { v: "NEEDS_EVIDENCE", label: "Cần bằng chứng", bar: "bg-ne", dot: "bg-ne" },
  { v: "BTP", label: "Benign TP", bar: "bg-btp", dot: "bg-btp" },
  { v: "FP", label: "False positive", bar: "bg-fp", dot: "bg-fp" },
];

function Overview({ all, open, done, oneClick, tier2, untriaged }: { all: ClusterSummary[]; open: ClusterSummary[]; done: ClusterSummary[]; oneClick: number; tier2: number; untriaged: number }) {
  const overrides = done.filter((c) => c.decision?.action === "override").length;
  const total = Math.max(1, open.length);
  const counts = VERDICT_ORDER.map((o) => ({ ...o, n: open.filter((c) => c.latest?.label === o.v).length }));
  const alerts = open.reduce((n, c) => n + c.alert_count, 0);

  return (
    <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.3fr)]">
      <section className="rounded-xl border border-line bg-panel p-5">
        <div className="eyebrow">Cần người review</div>
        <div className="mt-1 flex items-end gap-3">
          <span className="tabular text-[52px] leading-none font-semibold tracking-[-0.04em] text-signal">{open.length}</span>
          <span className="pb-1.5 text-[14px] text-ink-2">
            cụm đang mở · gom từ <span className="tabular font-semibold text-ink">{num(alerts)}</span> alert
          </span>
        </div>
        <p className="mt-2 text-[13px] text-ink-2">
          Đã xử lý <span className="tabular font-semibold text-ink">{done.length}</span> cụm, trong đó analyst sửa verdict <span className="tabular font-semibold text-ink">{overrides}</span> lần ({pct(overrides / Math.max(1, done.length))}).
        </p>
        <div className="mt-5 grid grid-cols-3 divide-x divide-line rounded-xl border border-line">
          <Mini label="Đóng một click" value={oneClick} share={oneClick / total} />
          <Mini label="Chờ Tier-2" value={tier2} share={tier2 / total} />
          <Mini label="Chưa triage" value={untriaged} share={untriaged / Math.max(1, all.length)} />
        </div>
      </section>

      <section className="rounded-xl border border-line bg-panel p-5">
        <div className="flex items-baseline justify-between gap-3">
          <div className="eyebrow">Phân bố verdict · đang mở</div>
          <span className="tabular text-[13px] text-ink-2">{open.length} cụm</span>
        </div>
        {open.length === 0 ? (
          <p className="mt-6 text-[13.5px] text-muted">Chưa có cụm nào đang mở. Bấm Triage để agent điều tra các cụm.</p>
        ) : (
          <div className="mt-3 flex h-9 gap-1" role="img" aria-label={counts.map((c) => `${c.label} ${c.n}`).join(", ")}>
            {counts
              .filter((c) => c.n > 0)
              .map((c) => (
                <div key={c.v} className={cx("flex items-center justify-end rounded-md px-2 text-[13px] font-semibold text-white dark:text-[#0b1120]", c.bar)} style={{ flexGrow: c.n, flexBasis: 0, minWidth: 28 }}>
                  {c.n}
                </div>
              ))}
          </div>
        )}
        <div className="mt-4 grid grid-cols-2 gap-3 xl:grid-cols-4">
          {counts.map((c) => (
            <div key={c.v} className="rounded-xl border border-line px-3 py-2.5">
              <div className="flex items-center gap-1.5 text-[13px] text-ink-2">
                <span className={cx("h-2 w-2 rounded-full", c.dot)} aria-hidden />
                {c.label}
              </div>
              <div className="mt-0.5 flex items-baseline gap-1.5">
                <span className="tabular text-[22px] font-semibold tracking-[-0.02em]">{c.n}</span>
                <span className="tabular text-[13px] text-muted">{pct(c.n / total, 0)}</span>
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}

function Mini({ label, value, share }: { label: string; value: React.ReactNode; share: number }) {
  return (
    <div className="px-3.5 py-3">
      <div className="text-[13px] text-ink-2">{label}</div>
      <div className="tabular mt-0.5 text-[24px] font-semibold tracking-[-0.02em]">{value}</div>
      <div className="mt-1.5 h-1 overflow-hidden rounded-full bg-line">
        <div className="h-full rounded-full bg-signal" style={{ width: `${Math.max(3, share * 100)}%` }} />
      </div>
    </div>
  );
}
