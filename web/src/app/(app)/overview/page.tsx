"use client";

import { ArrowRight, Bell, Bot, Boxes, ClipboardCheck, RefreshCw, UserCheck } from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, LabelList, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { AXIS_TICK, BANDS, BAND_LEVELS, BAND_NAME, Card, Legend, NumTable, Skeleton, TipBox, bandColor, compact, familyName, levelBand, seriesColor } from "@/components/charts";
import { CoverageCard } from "@/components/coverage-card";
import { TacticChain } from "@/components/tactics";
import { Button, PageHeader, Segmented, cx, num, pct } from "@/components/ui";
import { useLiveQuery } from "@/lib/use-live-query";
import { api } from "@/lib/api";
import { OVERRIDE_ALERT, TACTIC_NAME, extractorLabel, ts, usd } from "@/lib/format";
import type { CoverageReport, IncidentSummary, Label, Overview, TriageConfig } from "@/lib/types";

// Quy ước màu (docs/ui): xanh dương = số lượng; đỏ chỉ cho TP và tỉ lệ sửa vượt ngưỡng; màu verdict luôn kèm chữ.
// Số đứng đầu mỗi khối, biểu đồ chỉ để xác nhận; mọi thanh in số. Không donut / pie, không biểu đồ hai trục.

const pad = (n: number) => String(n).padStart(2, "0");
const day = (iso: string) => {
  const d = new Date(iso);
  return `${pad(d.getUTCDate())}/${pad(d.getUTCMonth() + 1)}`;
};

export default function OverviewPage() {
  const [scenario, setScenario] = useState<string>("all");
  const [scenarios, setScenarios] = useState<string[]>([]);
  const readOverview = useCallback(async () => {
    const only = scenario === "all" ? undefined : scenario;
    const [overview, incidents, config, coverage] = await Promise.all([
      api.overview(only),
      api.incidents().catch(() => [] as IncidentSummary[]),
      api.triageConfig().catch(() => null),
      api.coverage(only).catch(() => null as CoverageReport | null),
    ]);
    return { overview, incidents, config, coverage, scenario };
  }, [scenario]);
  const { data: snapshot, error, updated, loading, refresh } = useLiveQuery(readOverview);
  const data = snapshot?.overview;
  const config = snapshot?.config ?? null;
  const incidents = snapshot?.incidents;
  const coverage = snapshot?.coverage ?? null;
  useEffect(() => {
    if (snapshot?.scenario === "all") setScenarios(snapshot.overview.scenarios.map(w => w.scenario));
  }, [snapshot]);

  const chains = useMemo(
    () => (incidents ?? []).filter((i) => i.tactics.length >= 2 && (scenario === "all" || i.scenario === scenario)).slice(0, 5),
    [incidents, scenario],
  );

  return (
    <>
      <PageHeader
        title="Tổng quan"
        aside={
          <div className="flex flex-wrap items-center gap-2">
            {data?.window.first_ts && (
              <span className="inline-flex h-9 items-center rounded-xl border border-line bg-panel px-3 font-mono text-[13px] text-ink-2" title="Cửa sổ thời gian của dữ liệu (UTC)">
                {day(data.window.first_ts)} – {day(data.window.last_ts!)}/{new Date(data.window.last_ts!).getUTCFullYear()}
              </span>
            )}
            {scenarios.length > 1 && (
              <Segmented label="Kịch bản" value={scenario} onChange={setScenario} options={[{ value: "all", label: "Tất cả" }, ...scenarios.map((x) => ({ value: x, label: x }))]} />
            )}
            {updated && <small className="text-muted" title="Tự cập nhật mỗi 2 giây khi tab hiển thị">Cập nhật {updated.toLocaleTimeString("vi-VN")}</small>}
            <Button onClick={() => refresh()} disabled={loading} title={updated ? `Cập nhật lúc ${updated.toLocaleTimeString("vi-VN")}` : undefined}>
              <RefreshCw size={14} className={cx(loading && "animate-spin")} />
              Làm mới
            </Button>
          </div>
        }
      />

      {error && data && <p role="alert" className="text-sm text-ink-2">Cập nhật tổng quan thất bại: {error}</p>}
      {error && !data ? (
        <div className="rounded-xl border border-line-strong bg-panel px-5 py-4 text-[14px]" role="alert">
          <div className="font-medium">Không tải được số liệu</div>
          <p className="mt-1 text-ink-2">{error}</p>
          <Button className="mt-3" onClick={() => refresh()}>
            <RefreshCw size={14} /> Thử lại
          </Button>
        </div>
      ) : !data ? (
        <Loading />
      ) : (
        <div className={cx("space-y-5 transition-opacity", loading && "opacity-60")} aria-busy={loading}>
          {error && (
            <p className="rounded-md border border-line-strong bg-panel px-3 py-2 text-[13px]" role="alert">
              Làm mới lỗi ({error}), đang hiện số liệu trước.
            </p>
          )}
          <Funnel d={data} />

          <div className="grid gap-5 xl:grid-cols-3">
            <Timeline d={data} className="xl:col-span-2" />
            <Severity d={data} />
          </div>

          <div className="grid gap-5 lg:grid-cols-2 xl:grid-cols-3">
            <Verdicts d={data} />
            <QueueCard d={data} config={config} />
            <Tactics d={data} className="lg:col-span-2 xl:col-span-1" />
          </div>

          {coverage && <CoverageCard c={coverage} />}

          <div className="grid gap-5 xl:grid-cols-2">
            <TopRules d={data} />
            <TopHosts d={data} />
          </div>

          <Chains items={chains} total={data.volume.chain_incidents} />
        </div>
      )}
    </>
  );
}

/* ───────────── Số lớn đầu khối ───────────── */

function Big({ value, label, tone, size = "md" }: { value: React.ReactNode; label: React.ReactNode; tone?: string; size?: "md" | "lg" }) {
  return (
    <div className="min-w-0">
      <div className={cx("tabular font-display leading-none font-semibold tracking-[-0.02em]", size === "lg" ? "text-[34px]" : "text-[26px]")} style={tone ? { color: tone } : undefined}>
        {value}
      </div>
      <div className="mt-1.5 truncate text-[13px] text-muted">{label}</div>
    </div>
  );
}

/* ───────────── Phễu: alert thô → việc của analyst ───────────── */

function Funnel({ d }: { d: Overview }) {
  const waiting = d.queue.tier1_open + d.queue.tier2_open;
  const steps = [
    { icon: Bell, value: d.volume.alerts, label: "Alert", note: `${d.volume.rules} rule · ${d.volume.hosts} host` },
    { icon: Boxes, value: d.volume.clusters, label: "Cụm", note: d.volume.clusters ? `~${Math.round(d.volume.alerts / d.volume.clusters)} alert / cụm` : "—" },
    { icon: ClipboardCheck, value: d.coverage.in_family_clusters, label: "Có policy", note: d.volume.alerts ? `${pct(d.coverage.in_family_alerts / d.volume.alerts)} alert` : "—" },
    { icon: Bot, value: d.triage.triaged, label: "Agent đã điều tra", note: `${num(d.triage.untriaged_in_family)} chưa chạy` },
    { icon: UserCheck, value: waiting, label: "Chờ analyst", note: `T1 ${num(d.queue.tier1_open)} · T2 ${num(d.queue.tier2_open)}`, href: d.queue.tier2_open ? "/queue?view=tier2" : "/queue?view=tier1" },
  ];
  return (
    <section aria-label="Từ alert tới việc của analyst" className="overflow-hidden rounded-xl border border-line bg-panel">
      <ol className="grid sm:grid-cols-2 lg:grid-cols-5">
        {steps.map((st, i) => {
          const body = (
            <div className="flex items-start gap-3">
              <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-signal-soft text-signal">
                <st.icon size={18} aria-hidden />
              </span>
              <div className="min-w-0">
                <div className="tabular font-display text-[28px] leading-none font-semibold tracking-[-0.02em]">{num(st.value)}</div>
                <div className="mt-1.5 text-[13px] font-medium">{st.label}</div>
                <div className="text-[13px] text-muted">{st.note}</div>
              </div>
            </div>
          );
          return (
            <li key={st.label} className={cx("relative border-line px-5 py-4", i > 0 && "border-t sm:border-t-0", i % 2 === 1 && "sm:border-l", i >= 2 && "sm:border-t lg:border-t-0", i > 0 && "lg:border-l")}>
              {i > 0 && (
                <span className="absolute top-1/2 -left-[9px] z-10 hidden h-[18px] w-[18px] -translate-y-1/2 items-center justify-center rounded-full border border-line bg-panel text-muted lg:flex" aria-hidden>
                  <ArrowRight size={11} />
                </span>
              )}
              {st.href ? (
                <Link href={st.href} className="-m-2 block rounded-lg p-2 hover:bg-panel-2" aria-label={`${st.label}: ${st.value}. Mở hàng đợi`}>
                  {body}
                </Link>
              ) : (
                body
              )}
            </li>
          );
        })}
      </ol>
    </section>
  );
}

/* ───────────── Alert theo thời gian ───────────── */

type Split = "level" | "family";

function Timeline({ d, className }: { d: Overview; className?: string }) {
  const [split, setSplit] = useState<Split>("level");
  const families = d.coverage.families;
  // Vẽ từ dưới lên: mức nặng nằm sát trục để luôn thấy; family có policy nằm dưới "ngoài family".
  const keys: string[] = split === "level" ? [...BANDS].filter((b) => d.severity.find((x) => x.band === b)!.alerts > 0) : d.timeline.series;
  const color = (k: string) => (split === "level" ? bandColor(k as (typeof BANDS)[number]) : seriesColor(k, families));
  const name = (k: string) => (split === "level" ? BAND_NAME[k as (typeof BANDS)[number]] : familyName(k));
  const rows = useMemo(() => d.timeline.points.map((p) => ({ ts: p.ts, ...(split === "level" ? (p.levels ?? {}) : p.counts) })), [d, split]);
  const ticks = useMemo(() => d.timeline.points.filter((p) => p.ts.endsWith("T00:00:00Z")).map((p) => p.ts), [d]);
  const bucketMs = d.window.bucket_hours * 3600_000;
  const starts = d.scenario
    ? []
    : d.scenarios.slice(1).map((w) => ({ scenario: w.scenario, ts: new Date(Math.floor(Date.parse(w.first_ts) / bucketMs) * bucketMs).toISOString().replace(".000Z", "Z") }));
  const total = (p: { counts: Record<string, number> }) => Object.values(p.counts).reduce((a, b) => a + b, 0);
  const peak = d.timeline.points.reduce((best, p) => (total(p) > best.v ? { ts: p.ts, v: total(p) } : best), { ts: "", v: 0 });
  const active = d.timeline.points.filter((p) => total(p) > 0).length;
  const range = (iso: string) => `${ts(iso, false)}–${ts(new Date(Date.parse(iso) + bucketMs).toISOString(), false).slice(6)}`;

  return (
    <Card
      className={className}
      title="Alert theo thời gian"
      sub={`Khối ${d.window.bucket_hours} giờ, UTC`}
      aside={
        <Segmented
          label="Chia theo"
          value={split}
          onChange={setSplit}
          options={[
            { value: "level", label: "Level" },
            { value: "family", label: "Family" },
          ]}
        />
      }
      table={
        <NumTable
          head={["Khối (UTC)", ...keys.map(name), "Tổng"]}
          rows={d.timeline.points.map((p) => {
            const src = split === "level" ? (p.levels ?? {}) : p.counts;
            return [range(p.ts), ...keys.map((k) => (src as Record<string, number>)[k] ?? 0), total(p)];
          })}
        />
      }
    >
      <div className="grid grid-cols-3 gap-4">
        <Big value={num(d.volume.alerts)} label="Tổng alert" size="lg" tone="var(--signal)" />
        <Big value={num(peak.v)} label={peak.ts ? `Đỉnh ${range(peak.ts)}` : "Đỉnh"} />
        <Big value={num(active ? Math.round(d.volume.alerts / active) : 0)} label="Trung bình / khối có alert" />
      </div>
      <div className="mt-4">
        <Legend items={[...keys].reverse().map((k) => ({ label: name(k), color: color(k) }))} />
      </div>
      <div className="mt-2 h-[240px]" role="img" aria-label={`Biểu đồ vùng chồng: alert mỗi ${d.window.bucket_hours} giờ, đỉnh ${peak.v}`}>
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={rows} margin={{ top: 16, right: 8, bottom: 0, left: -8 }}>
            <defs>
              {keys.map((k) => (
                <linearGradient key={k} id={`g-${k}`} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={color(k)} stopOpacity={0.85} />
                  <stop offset="100%" stopColor={color(k)} stopOpacity={0.35} />
                </linearGradient>
              ))}
            </defs>
            <CartesianGrid vertical={false} stroke="var(--chart-grid)" />
            <XAxis dataKey="ts" ticks={ticks} tickFormatter={day} tick={AXIS_TICK} tickLine={false} axisLine={{ stroke: "var(--line-strong)" }} interval={0} />
            <YAxis tickFormatter={compact} tick={AXIS_TICK} tickLine={false} axisLine={false} width={44} allowDecimals={false} />
            <Tooltip
              cursor={{ stroke: "var(--muted)", strokeDasharray: "3 3" }}
              content={({ active: on, payload, label }) => {
                if (!on || !payload?.length) return null;
                const row = payload[0].payload as Record<string, number>;
                return <TipBox title={`${range(String(label))} UTC`} rows={[...keys].reverse().map((k) => ({ label: name(k), value: Number(row[k] ?? 0), color: color(k) }))} total={keys.reduce((a, k) => a + Number(row[k] ?? 0), 0)} />;
              }}
            />
            {starts.map((st) => (
              <ReferenceLine key={st.scenario} x={st.ts} stroke="var(--muted)" strokeDasharray="3 3" label={{ value: st.scenario, position: "insideTopLeft", fill: "var(--muted)", fontSize: 13 }} />
            ))}
            {peak.ts && <ReferenceLine x={peak.ts} stroke="transparent" label={{ value: compact(peak.v), position: "top", fill: "var(--ink)", fontSize: 13, fontWeight: 600 }} />}
            {keys.map((k) => (
              <Area key={k} type="monotone" dataKey={k} stackId="a" stroke={color(k)} strokeWidth={1.5} fill={`url(#g-${k})`} isAnimationActive={false} />
            ))}
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </Card>
  );
}

/* ───────────── Level Wazuh + sự cố ───────────── */

function Severity({ d }: { d: Overview }) {
  const total = d.severity.reduce((a, b) => a + b.alerts, 0) || 1;
  const by = Object.fromEntries(d.severity.map((b) => [b.band, b.alerts])) as Record<(typeof BANDS)[number], number>;
  return (
    <Card title="Level Wazuh" sub="Do rule gán, trước khi agent điều tra" table={<NumTable head={["Mức", "Level", "Alert"]} rows={BANDS.map((b) => [BAND_NAME[b], BAND_LEVELS[b], by[b] ?? 0])} />}>
      <div className="grid grid-cols-2 gap-x-4 gap-y-4">
        {BANDS.map((b) => (
          <Big key={b} value={num(by[b] ?? 0)} label={`${BAND_NAME[b]} · level ${BAND_LEVELS[b]}`} tone={by[b] ? bandColor(b) : "var(--muted)"} />
        ))}
      </div>
      <div className="mt-4 flex h-2.5 overflow-hidden rounded-[3px] bg-panel-2" role="img" aria-label={BANDS.map((b) => `${BAND_NAME[b]} ${by[b] ?? 0}`).join(", ")}>
        {BANDS.map((b) => (by[b] ? <span key={b} style={{ width: `${Math.max(0.6, (by[b] / total) * 100)}%`, background: bandColor(b) }} /> : null))}
      </div>

      <div className="mt-5 grid grid-cols-2 gap-4 border-t border-line pt-4">
        <Big value={num(d.volume.incidents)} label="Sự cố" />
        <Big value={num(d.volume.chain_incidents)} label="Chuỗi ≥ 2 tactic" />
      </div>
      <Link href="/incidents" className="mt-3 inline-flex items-center gap-1 text-[13px] font-medium text-signal hover:underline">
        Xem sự cố <ArrowRight size={13} aria-hidden />
      </Link>
    </Card>
  );
}

/* ───────────── Verdict của agent ───────────── */

const VERDICTS: { key: Label; color: string }[] = [
  { key: "TP", color: "var(--tp)" },
  { key: "NEEDS_EVIDENCE", color: "var(--ne)" },
  { key: "BTP", color: "var(--btp)" },
  { key: "FP", color: "var(--fp)" },
];

function Verdicts({ d }: { d: Overview }) {
  const t = d.triage;
  const rows = VERDICTS.map((v) => ({ ...v, value: t.labels[v.key] ?? 0 }));
  const max = Math.max(1, ...rows.map((r) => r.value));
  const pr = t.priorities;
  return (
    <Card
      title="Verdict của agent"
      sub="Lần chạy gần nhất mỗi cụm"
      table={t.triaged ? <NumTable head={["Verdict", "Cụm", "Tỉ lệ"]} rows={rows.map((r) => [r.key, r.value, pct(r.value / t.triaged)])} /> : undefined}
    >
      {t.triaged === 0 ? (
        <Empty text={`Chưa điều tra cụm nào; ${num(t.untriaged_in_family)} cụm có policy đang chờ.`} href="/queue?view=untriaged" cta="Mở hàng đợi" />
      ) : (
        <>
          <div className="grid grid-cols-3 gap-3">
            <Big value={num(t.triaged)} label="Đã điều tra" tone="var(--signal)" />
            <Big value={num(t.labels.TP ?? 0)} label="TP" tone={t.labels.TP ? "var(--tp)" : undefined} />
            <Big value={num(pr.CRITICAL ?? 0)} label="CRITICAL" tone={pr.CRITICAL ? "var(--tp)" : undefined} />
          </div>
          <ul className="mt-4 space-y-2">
            {rows.map((r) => (
              <li key={r.key} className="grid grid-cols-[124px_1fr_40px] items-center gap-2 text-[13px]">
                <span className="font-mono font-medium" style={{ color: r.color }}>
                  {r.key}
                </span>
                <span className="h-2.5 rounded-[3px] bg-panel-2">
                  {r.value > 0 && <span className="block h-full rounded-[3px]" style={{ width: `${(r.value / max) * 100}%`, background: r.color }} />}
                </span>
                <span className="tabular text-right font-medium">{num(r.value)}</span>
              </li>
            ))}
          </ul>
          <div className="mt-3 flex gap-4 border-t border-line pt-3 text-[13px] text-muted">
            <span>
              HIGH <b className="tabular text-ink">{num(pr.HIGH ?? 0)}</b>
            </span>
            <span>
              LOW <b className="tabular text-ink">{num(pr.LOW ?? 0)}</b>
            </span>
            {t.verifier_fail > 0 && (
              <span className="text-ne">
                Verifier fail <b className="tabular">{num(t.verifier_fail)}</b>
              </span>
            )}
          </div>
        </>
      )}
    </Card>
  );
}

/* ───────────── Hàng đợi và quyết định ───────────── */

function QueueCard({ d, config }: { d: Overview; config: TriageConfig | null }) {
  const q = d.queue;
  const dec = d.decisions;
  const decided = dec.accept + dec.override + dec.escalate;
  const rate = decided ? dec.override / decided : 0;
  const over = decided > 0 && rate >= OVERRIDE_ALERT;
  const rows = [
    { label: "Chờ Tier-1", value: q.tier1_open, href: "/queue?view=tier1" },
    { label: "Chờ Tier-2", value: q.tier2_open, href: "/queue?view=tier2" },
    { label: "Gợi ý đóng", value: q.close_suggestions, href: "/queue?view=tier1" },
    { label: "Đã xử lý", value: q.closed, href: "/queue?view=done" },
  ];
  const max = Math.max(1, ...rows.map((r) => r.value));
  return (
    <Card title="Hàng đợi" sub="Cụm đã điều tra">
      <div className="grid grid-cols-2 gap-3">
        <Big value={num(q.tier1_open + q.tier2_open)} label="Đang chờ" tone="var(--signal)" />
        <Big value={decided ? pct(rate) : "—"} label={`Tỉ lệ sửa verdict, càng thấp càng tốt (ngưỡng ${pct(OVERRIDE_ALERT, 0)})`} tone={over ? "var(--tp)" : undefined} />
      </div>
      <ul className="mt-4 space-y-1">
        {rows.map((r) => (
          <li key={r.label}>
            <Link href={r.href} className="-mx-2 grid grid-cols-[96px_1fr_36px] items-center gap-2 rounded-md px-2 py-1 text-[13px] hover:bg-panel-2">
              <span className="text-ink-2">{r.label}</span>
              <span className="h-2.5 rounded-[3px] bg-panel-2">{r.value > 0 && <span className="block h-full rounded-[3px] bg-signal" style={{ width: `${(r.value / max) * 100}%` }} />}</span>
              <span className="tabular text-right font-medium">{num(r.value)}</span>
            </Link>
          </li>
        ))}
      </ul>
      <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1 border-t border-line pt-3 text-[13px] text-muted">
        <span>
          Chấp nhận <b className="tabular text-ink">{num(dec.accept)}</b>
        </span>
        <span>
          Sửa <b className={cx("tabular", over ? "text-tp" : "text-ink")}>{num(dec.override)}</b>
        </span>
        <span>
          Chuyển T2 <b className="tabular text-ink">{num(dec.escalate)}</b>
        </span>
      </div>
      {config && (
        <div className="mt-2 text-[13px] text-muted">
          {extractorLabel(config)}
          {config.mode !== "deterministic" && ` · ${num(config.llm_calls)} lần gọi · ${usd(config.cost_usd)}`}
        </div>
      )}
    </Card>
  );
}

/* ───────────── Tactic ATT&CK ───────────── */

function Tactics({ d, className }: { d: Overview; className?: string }) {
  const rows = d.tactics.map((t) => ({ ...t, name: TACTIC_NAME[t.tactic] ?? t.tactic }));
  const top = rows.reduce((a, b) => (b.incidents > (a?.incidents ?? -1) ? b : a), rows[0]);
  return (
    <Card
      className={className}
      title="Tactic ATT&CK"
      sub="Số sự cố, theo kill-chain"
      table={rows.length ? <NumTable head={["Tactic", "Mã", "Sự cố"]} rows={rows.map((r) => [r.name, r.tactic, r.incidents])} /> : undefined}
    >
      {rows.length === 0 ? (
        <Empty text="Chưa có sự cố trong khoảng này." />
      ) : (
        <>
          <div className="grid grid-cols-2 gap-3">
            <Big value={num(rows.length)} label="Tactic xuất hiện" tone="var(--signal)" />
            <Big value={num(top.incidents)} label={`Nhiều nhất: ${top.name}`} />
          </div>
          <div className="mt-3" style={{ height: rows.length * 30 + 8 }} role="img" aria-label={rows.map((r) => `${r.name} ${r.incidents}`).join(", ")}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={rows} layout="vertical" margin={{ top: 0, right: 32, bottom: 0, left: 0 }} barCategoryGap={6}>
                <XAxis type="number" hide allowDecimals={false} />
                <YAxis type="category" dataKey="name" tick={{ ...AXIS_TICK, fill: "var(--ink-2)", fontSize: 13 }} tickLine={false} axisLine={false} width={132} />
                <Tooltip cursor={{ fill: "var(--signal-soft)", opacity: 0.6 }} content={({ active, payload }) => (active && payload?.length ? <TipBox title={`${payload[0].payload.name} (${payload[0].payload.tactic})`} rows={[{ label: "Sự cố", value: Number(payload[0].value) }]} /> : null)} />
                <Bar dataKey="incidents" fill="var(--signal)" radius={[0, 3, 3, 0]} isAnimationActive={false}>
                  <LabelList dataKey="incidents" position="right" fill="var(--ink)" fontSize={13} />
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </>
      )}
    </Card>
  );
}

/* ───────────── Rule và host nhiều alert nhất ───────────── */

function TopRules({ d }: { d: Overview }) {
  const max = Math.max(1, ...d.top_rules.map((r) => r.alerts));
  const topShare = d.volume.alerts ? (d.volume.alerts - d.other_rules_alerts) / d.volume.alerts : 0;
  return (
    <Card
      title="Rule bắn nhiều nhất"
      sub="Màu theo level Wazuh"
      table={<NumTable head={["Rule", "Family", "Level", "Cụm", "Alert"]} rows={d.top_rules.map((r) => [`${r.rule_id} ${r.description}`, familyName(r.family), r.level, r.clusters, r.alerts])} />}
    >
      <div className="grid grid-cols-2 gap-3">
        <Big value={pct(topShare, 0)} label={`Alert thuộc top ${d.top_rules.length} rule`} tone="var(--signal)" />
        <Big value={num(d.volume.rules)} label="Rule đã bắn" />
      </div>
      <ol className="mt-4 space-y-2.5">
        {d.top_rules.map((r) => {
          const band = levelBand(r.level);
          return (
            <li key={r.rule_id}>
              <div className="flex items-baseline justify-between gap-3 text-[13px]">
                <span className="flex min-w-0 items-baseline gap-2">
                  <span className="shrink-0 font-mono text-[13px] text-muted">{r.rule_id}</span>
                  <span className="truncate" title={r.description}>
                    {r.description || "—"}
                  </span>
                </span>
                <span className="tabular shrink-0 font-medium">{num(r.alerts)}</span>
              </div>
              <div className="mt-1 flex items-center gap-2">
                <div className="h-2 flex-1 rounded-[3px] bg-panel-2">
                  <div className="h-full rounded-[3px]" style={{ width: `${Math.max(0.5, (r.alerts / max) * 100)}%`, background: bandColor(band) }} />
                </div>
                <span className="w-[150px] shrink-0 truncate text-right text-[13px] text-muted">
                  L{r.level} · {r.family ? familyName(r.family) : `${num(r.clusters)} cụm`}
                </span>
              </div>
            </li>
          );
        })}
      </ol>
    </Card>
  );
}

function TopHosts({ d }: { d: Overview }) {
  const rows = d.top_hosts;
  const topShare = d.volume.alerts && rows[0] ? rows[0].alerts / d.volume.alerts : 0;
  return (
    <Card title="Host nhận nhiều alert nhất" sub="Token giả danh" table={<NumTable head={["Host", "Cụm", "Alert"]} rows={rows.map((h) => [h.host, h.clusters, h.alerts])} />}>
      <div className="grid grid-cols-2 gap-3">
        <Big value={pct(topShare, 0)} label="Alert dồn vào host đầu" tone="var(--signal)" />
        <Big value={num(d.volume.hosts)} label="Host có alert" />
      </div>
      <div className="mt-3" style={{ height: rows.length * 30 + 8 }} role="img" aria-label={rows.map((h) => `${h.host} ${h.alerts}`).join(", ")}>
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={rows} layout="vertical" margin={{ top: 0, right: 48, bottom: 0, left: 0 }} barCategoryGap={6}>
            <XAxis type="number" hide />
            <YAxis
              type="category"
              dataKey="host"
              tick={{ ...AXIS_TICK, fill: "var(--ink-2)", fontFamily: "var(--font-mono)", fontSize: 13 }}
              tickFormatter={(h: string) => (h.length > 13 ? `${h.slice(0, 12)}…` : h)}
              tickLine={false}
              axisLine={false}
              width={112}
            />
            <Tooltip
              cursor={{ fill: "var(--signal-soft)", opacity: 0.6 }}
              content={({ active, payload }) =>
                active && payload?.length ? (
                  <TipBox
                    title={payload[0].payload.host}
                    rows={[
                      { label: "Alert", value: payload[0].payload.alerts },
                      { label: "Cụm", value: payload[0].payload.clusters },
                    ]}
                  />
                ) : null
              }
            />
            <Bar dataKey="alerts" radius={[0, 3, 3, 0]} isAnimationActive={false}>
              {rows.map((h, i) => (
                <Cell key={h.host} fill="var(--signal)" fillOpacity={1 - i * 0.07} />
              ))}
              <LabelList dataKey="alerts" position="right" fill="var(--ink)" fontSize={13} formatter={(v: unknown) => compact(Number(v))} />
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
    </Card>
  );
}

/* ───────────── Chuỗi tấn công nhiều bước ───────────── */

function Chains({ items, total }: { items: IncidentSummary[]; total: number }) {
  return (
    <Card
      title="Chuỗi tấn công nhiều bước"
      sub="≥ 2 tactic, vào Tier-2"
      aside={
        total > items.length ? (
          <Link href="/incidents" className="text-[13px] font-medium text-signal hover:underline">
            Xem cả {num(total)}
          </Link>
        ) : undefined
      }
    >
      {items.length === 0 ? (
        <Empty text="Không có chuỗi nhiều tactic." />
      ) : (
        <ul className="-mx-5 divide-y divide-line border-t border-line">
          {items.map((i) => (
            <li key={i.incident_id}>
              <Link href={`/incidents/${encodeURIComponent(i.incident_id)}`} className="grid gap-x-4 gap-y-1.5 px-5 py-3 hover:bg-panel-2 md:grid-cols-[180px_1fr_auto] md:items-center">
                <span>
                  <span className="block font-mono text-[13px] font-medium">{i.incident_id}</span>
                  <span className="text-[13px] text-muted">
                    {ts(i.first_ts, false)} – {ts(i.last_ts, false)}
                  </span>
                </span>
                <TacticChain tactics={i.tactics} />
                <span className="tabular text-[13px] text-ink-2 md:text-right">
                  {num(i.signal_count + i.attached_count)} cụm · {num(i.triaged)} đã điều tra
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

/* ───────────── Trạng thái phụ ───────────── */

function Empty({ text, href, cta }: { text: string; href?: string; cta?: string }) {
  return (
    <div className="flex h-full min-h-[120px] flex-col items-start justify-center rounded-lg border border-dashed border-line-strong px-4 py-4 text-[13px] text-ink-2">
      {text}
      {href && cta && (
        <Link href={href} className="mt-2 inline-flex items-center gap-1 font-medium text-signal hover:underline">
          {cta} <ArrowRight size={13} aria-hidden />
        </Link>
      )}
    </div>
  );
}

function Loading() {
  return (
    <div className="space-y-5" aria-busy aria-label="Đang tải số liệu">
      <div className="grid gap-px overflow-hidden rounded-xl border border-line bg-line sm:grid-cols-2 lg:grid-cols-5">
        {Array.from({ length: 5 }).map((_, i) => (
          <div key={i} className="bg-panel px-5 py-4">
            <Skeleton className="h-7 w-24" />
            <Skeleton className="mt-3 h-3.5 w-28" />
          </div>
        ))}
      </div>
      <div className="grid gap-5 xl:grid-cols-3">
        <div className="rounded-xl border border-line bg-panel p-5 xl:col-span-2">
          <Skeleton className="h-4 w-40" />
          <Skeleton className="mt-6 h-[240px] w-full" />
        </div>
        <div className="rounded-xl border border-line bg-panel p-5">
          <Skeleton className="h-4 w-36" />
          <Skeleton className="mt-6 h-[240px] w-full" />
        </div>
      </div>
    </div>
  );
}
