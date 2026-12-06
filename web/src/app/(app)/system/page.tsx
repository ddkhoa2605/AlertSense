"use client";

// Trang chủ Admin: "Hệ thống". Admin không đọc hàng đợi (không có queue:read), nên trang chỉ dùng /health và /admin/*:
// số đếm, cấu hình, tài khoản, thay đổi cấu hình gần đây. Bố cục: một câu tóm tắt + việc nên làm trước, ba thẻ số,
// danh sách việc cần làm có tiến độ, tài khoản, dữ liệu đã nạp, thay đổi gần đây.

import { ChevronRight, Circle, CircleCheck, LifeBuoy, ListChecks, UserPlus } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";
import { useAdmin, uptime } from "@/components/admin";
import { Avatar, Section, Tag, cx, num } from "@/components/ui";
import { api } from "@/lib/api";
import { describe } from "@/lib/audit";
import { local, ts, usd } from "@/lib/format";
import { ROLE_LABEL } from "@/lib/session";
import type { AdminPolicies, AdminRouting, AdminSystem, Role } from "@/lib/types";

const GRADES = ["A", "B", "C", "D", "E"] as const;
const MODE_LABEL = { deterministic: "bộ điền slot tất định", llm: "LLM", "llm-checked": "LLM có kiểm chéo" } as const;
const ROLE_TONE: Record<Role, "signal" | "ne" | "muted"> = { tier1: "signal", tier2: "ne", admin: "muted" };
const AUDIT_TAG: Record<string, { label: string; tone: "signal" | "ne" | "fp" }> = {
  users: { label: "Tài khoản", tone: "signal" },
  policy_versions: { label: "Policy", tone: "ne" },
  suppression_rules: { label: "Suppression", tone: "fp" },
};

const btn = "inline-flex h-9 items-center gap-1.5 rounded-xl border px-3.5 text-[13px] font-medium whitespace-nowrap transition-colors";
const btnPrimary = cx(btn, "border-signal bg-signal text-on-signal hover:opacity-90");
const btnDefault = cx(btn, "border-line-strong bg-panel text-ink hover:bg-panel-2");

type Todo = { id: string; title: string; sub: string; done: boolean | undefined; href: string; action: string };

/** Việc admin phải giữ cho đúng. Chưa tải xong thì done = undefined. */
function todos(sys: AdminSystem | null | undefined, pol: AdminPolicies | null | undefined, rt: AdminRouting | null | undefined): Todo[] {
  const roles = sys?.users.by_role ?? {};
  const missing = (["tier1", "tier2", "admin"] as Role[]).filter((r) => !roles[r]);
  const llm = sys?.extractor.mode !== "deterministic";
  return [
    {
      id: "outdated",
      title: "Triage lại cụm chạy policy cũ",
      sub: pol ? (pol.outdated_total ? `${num(pol.outdated_total)} cụm không còn được mời đóng một click: báo Tier-2` : "Mọi verdict đều chạy bản policy hiện tại") : "…",
      done: pol ? pol.outdated_total === 0 : undefined,
      href: "/policies",
      action: "Xem",
    },
    {
      id: "roles",
      title: "Đủ người cho từng vai",
      sub: sys ? (missing.length ? `Thiếu ${missing.map((r) => ROLE_LABEL[r]).join(", ")}` : `${num(sys.users.active)} tài khoản đang hoạt động`) : "…",
      done: sys ? missing.length === 0 : undefined,
      href: "/users",
      action: "Tạo tài khoản",
    },
    {
      id: "data",
      title: "Nạp dữ liệu và gom cụm",
      sub: sys ? `${num(sys.data.clusters)} cụm từ ${sys.data.scenarios.length} kịch bản` : "…",
      done: sys ? sys.data.clusters > 0 : undefined,
      href: "/system#data",
      action: "Xem",
    },
    {
      id: "routing",
      title: "Routing dùng ngưỡng hiện tại",
      sub: rt ? (rt.stale_thresholds ? `${num(rt.stale_thresholds)} cụm định tuyến bằng ngưỡng cũ` : "Không cụm nào lệch ngưỡng") : "…",
      done: rt ? rt.stale_thresholds === 0 : undefined,
      href: "/routing",
      action: "Xem",
    },
    {
      id: "budget",
      title: "Chi phí LLM trong trần ngày",
      sub: sys
        ? sys.budget.capped
          ? "Đã chạm trần: triage chạy tất định tới 00:00"
          : `Đã dùng ${usd(sys.budget.spent_today_usd)}${sys.budget.limit_usd ? ` / ${usd(sys.budget.limit_usd)}` : ""}`
        : "…",
      done: sys ? !sys.budget.capped : undefined,
      href: "/system",
      action: "Xem",
    },
    {
      id: "llm",
      title: "Gọi LLM không lỗi",
      sub: sys ? (llm ? `${num(sys.extractor.failed_calls)} / ${num(sys.extractor.llm_calls)} lần lỗi từ lúc khởi động` : "Đang chạy tất định, không gọi LLM") : "…",
      done: sys ? sys.extractor.failed_calls === 0 : undefined,
      href: "/system",
      action: "Xem",
    },
  ];
}

export default function SystemPage() {
  const sys = useAdmin(api.adminSystem);
  const pol = useAdmin(api.adminPolicies);
  const rt = useAdmin(api.adminRouting);
  const sup = useAdmin(api.adminSuppression);
  const users = useAdmin(api.users);
  const changes = useAdmin(() => api.adminAudit({ limit: 5 }));
  const [health, setHealth] = useState<{ status: string; env: string } | null | undefined>(undefined);

  useEffect(() => {
    const check = () => api.health().then(setHealth);
    void check();
    const t = window.setInterval(check, 15000);
    return () => window.clearInterval(t);
  }, []);

  const list = todos(sys, pol, rt);
  const loaded = list.every((t) => t.done !== undefined);
  const open = list.filter((t) => t.done === false);
  const pctDone = Math.round((list.filter((t) => t.done).length / list.length) * 100);
  const grade = loaded ? Math.min(open.length, 4) : undefined;
  const first = open[0];
  const up = health?.status === "ok";
  const emails = Object.fromEntries((users ?? []).map((u) => [u.id, u.email]));
  const untriaged = pol ? pol.policies.reduce((n, p) => n + p.in_family_clusters - p.triaged, 0) : undefined;

  return (
    <div className="space-y-5">
      {/* Một câu tóm tắt và việc nên làm trước */}
      <section className="rounded-xl border border-signal/15 bg-signal-soft px-6 py-7 md:px-8">
        <h1 className="max-w-[34ch] text-[26px] leading-tight font-semibold tracking-[-0.02em] md:text-[30px]">
          {sys ? `AlertSense đang theo dõi ${num(sys.data.clusters)} cụm cảnh báo, ${num(sys.data.triaged)} cụm đã được triage` : "Đang đọc trạng thái hệ thống…"}
        </h1>
        <div className="mt-5 flex flex-wrap gap-2.5">
          {first ? (
            <Link href={first.href} className={btnPrimary}>
              <ListChecks size={15} aria-hidden /> {first.title}
            </Link>
          ) : (
            loaded && (
              <Link href="/routing" className={btnPrimary}>
                <ListChecks size={15} aria-hidden /> Xem routing
              </Link>
            )
          )}
          <Link href="/users" className={btnDefault}>
            <UserPlus size={15} aria-hidden /> Quản lý tài khoản
          </Link>
        </div>
        <p className="mt-4 inline-flex flex-wrap items-center gap-2 text-[13px] text-ink-2">
          <span className={cx("h-2.5 w-2.5 rounded-[2px]", health === undefined ? "bg-line-strong" : up ? "bg-fp" : "bg-tp")} aria-hidden />
          {health === undefined
            ? "Đang kiểm tra API…"
            : up
              ? `API đang chạy (${health?.env})${sys ? `, đã chạy ${uptime(sys.uptime_seconds)}` : ""}.`
              : "Không gọi được API: kiểm tra server và tunnel."}
          {sys?.data.last_triage_at && <span className="text-muted">Lần triage gần nhất {local(sys.data.last_triage_at)}.</span>}
        </p>
      </section>

      {/* Ba thẻ số */}
      <div className="grid gap-5 lg:grid-cols-2 xl:grid-cols-[1fr_1fr_1.7fr]">
        <Card title="Mức sẵn sàng">
          <div className="mt-3 flex gap-2">
            {GRADES.map((g, i) => (
              <span
                key={g}
                className={cx(
                  "flex h-9 w-9 items-center justify-center rounded-full border text-[14px] font-semibold",
                  grade === i ? (i === 0 ? "border-fp bg-fp text-panel" : "border-ne bg-ne text-panel") : "border-line text-line-strong",
                )}
                aria-current={grade === i ? "true" : undefined}
              >
                {g}
              </span>
            ))}
          </div>
          <a href="#todo" className="mt-4 inline-flex items-center gap-1 text-[13px] text-ink-2 hover:text-signal">
            {loaded ? (open.length ? `Còn ${open.length} việc cần làm` : "Mọi việc đều ổn") : "Đang kiểm tra…"} <ChevronRight size={14} aria-hidden />
          </a>
        </Card>

        <Card title="Chi phí LLM hôm nay">
          <div className="mt-1 text-[30px] leading-tight font-semibold tracking-[-0.03em] tabular-nums">{sys ? usd(sys.budget.spent_today_usd) : "…"}</div>
          <Meter value={sys?.budget.limit_usd ? sys.budget.spent_today_usd / sys.budget.limit_usd : 0} tone={sys?.budget.capped ? "ne" : "signal"} />
          <p className="mt-2 text-[13px] text-muted">{sys ? `${sys.budget.limit_usd ? `Trần ${usd(sys.budget.limit_usd)} mỗi ngày` : "Không đặt trần"}, ${MODE_LABEL[sys.extractor.mode]}` : "…"}</p>
        </Card>

        <Card title="Cụm theo đường đi" className="lg:col-span-2 xl:col-span-1">
          <div className="mt-3 grid grid-cols-2 gap-y-4 sm:grid-cols-4">
            {[
              { label: "Tier-2", value: rt?.by_route.tier2, color: "var(--ne)", href: "/routing" },
              { label: "Tier-1", value: rt?.by_route.tier1, color: "var(--signal)", href: "/routing" },
              { label: "Đóng thẳng", value: sup?.total_suppressed, color: "var(--btp)", href: "/suppression" },
              { label: "Chưa triage", value: untriaged, color: "var(--chart-rest)", href: "/policies" },
            ].map((x) => (
              <Link key={x.label} href={x.href} className="group flex gap-3">
                <span className="w-[3px] shrink-0 rounded-[2px]" style={{ background: x.color }} aria-hidden />
                <span>
                  <span className="block text-[26px] leading-tight font-semibold tracking-[-0.02em] tabular-nums group-hover:text-signal">{x.value === undefined ? "…" : num(x.value)}</span>
                  <span className="text-[13px] text-muted">{x.label}</span>
                </span>
              </Link>
            ))}
          </div>
        </Card>
      </div>

      {/* Việc cần làm + tài khoản */}
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
        <section id="todo" className="scroll-mt-20 self-start rounded-xl border border-line bg-panel">
          <header className="px-5 pt-4">
            <div className="flex items-center gap-2">
              <h2 className="text-[16px] font-semibold">Việc cần làm</h2>
              {loaded && open.length > 0 && <span className="rounded-md bg-ne px-1.5 text-[13px] font-semibold text-panel tabular-nums">{open.length}</span>}
              <span className="ml-auto text-[13px] text-muted">
                <b className="font-semibold text-ink">{loaded ? `${pctDone}%` : "…"}</b> đã ổn
              </span>
            </div>
            <div className="mt-3 mb-1 h-1.5 overflow-hidden rounded-[2px] bg-line">
              <div className="h-full rounded-[2px] bg-signal transition-[width]" style={{ width: `${loaded ? pctDone : 0}%` }} />
            </div>
          </header>
          <ul className="mt-2">
            {[...list]
              .sort((a, b) => Number(a.done !== false) - Number(b.done !== false))
              .map((t) => (
                <li key={t.id} className="flex items-center gap-3.5 border-t border-line px-5 py-3.5">
                  {t.done ? (
                    <CircleCheck size={20} className="shrink-0 text-fp" aria-label="đã ổn" />
                  ) : (
                    <Circle size={20} className={cx("shrink-0", t.done === false ? "text-ne" : "text-line-strong")} aria-label={t.done === false ? "cần làm" : "đang kiểm tra"} />
                  )}
                  <div className="min-w-0 flex-1">
                    <div className="text-[14px] font-medium">{t.title}</div>
                    <div className={cx("text-[13px]", t.done === false ? "text-ne" : "text-muted")}>{t.sub}</div>
                  </div>
                  {t.done === false && (
                    <Link href={t.href} className={cx(btnPrimary, "h-8")}>
                      {t.action}
                    </Link>
                  )}
                </li>
              ))}
          </ul>
        </section>

        <div className="space-y-5">
          <Section
            title={
              <span className="inline-flex items-center gap-2">
                Tài khoản <span className="rounded-md bg-signal px-1.5 text-[13px] font-semibold text-on-signal tabular-nums">{users ? users.length : "…"}</span>
              </span>
            }
            aside={
              <Link href="/users" className={cx(btnPrimary, "h-8")}>
                <UserPlus size={14} aria-hidden /> Tạo tài khoản
              </Link>
            }
          >
            <ul>
              {(users ?? []).slice(0, 5).map((u) => (
                <li key={u.id} className="flex items-center gap-3 border-b border-line/70 px-4 py-2.5 last:border-0">
                  <Avatar name={u.display_name} size={30} />
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-[13px] font-medium">{u.display_name}</div>
                    <div className="truncate text-[13px] text-muted">{u.email}</div>
                  </div>
                  {u.active ? <Tag tone={ROLE_TONE[u.role]}>{ROLE_LABEL[u.role]}</Tag> : <Tag>Đã khoá</Tag>}
                </li>
              ))}
              {users === undefined && <li className="px-4 py-6 text-center text-[13px] text-muted">Đang tải…</li>}
            </ul>
          </Section>

          <section className="flex gap-3.5 rounded-xl border border-ne/30 bg-ne-soft px-5 py-4">
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-[2px] bg-ne text-panel" aria-hidden>
              <LifeBuoy size={16} />
            </span>
            <div className="text-[13px] leading-relaxed">
              <div className="text-[14px] font-semibold">API hoặc tunnel không phản hồi?</div>
              <p className="mt-0.5 text-ink-2">
                Trên máy chủ, chạy <span className="font-mono">alertsense-run.sh status</span> để xem Postgres, API và tunnel; <span className="font-mono">logs api</span> để đọc lỗi.
              </p>
            </div>
          </section>
        </div>
      </div>

      {/* Dữ liệu đã nạp + thay đổi gần đây */}
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)]">
        <Section title="Dữ liệu đã nạp" className="min-w-0 self-start">
          <div id="data" className="scroll-mt-20 overflow-x-auto">
            <table className="w-full min-w-[420px] text-left text-[13px]">
              <thead className="text-muted">
                <tr className="border-b border-line">
                  <th className="py-2.5 pl-4 font-normal">Kịch bản</th>
                  <th className="py-2.5 pr-3 text-right font-normal">Cụm</th>
                  <th className="py-2.5 pr-4 pl-3 font-normal">Khoảng thời gian (UTC)</th>
                </tr>
              </thead>
              <tbody>
                {sys?.data.scenarios.map((s) => (
                  <tr key={s.scenario} className="border-b border-line/70 last:border-0">
                    <td className="py-2.5 pl-4">
                      <span className="font-mono">{s.scenario}</span> <span className="text-muted">{s.split}</span>
                    </td>
                    <td className="py-2.5 pr-3 text-right tabular-nums">{num(s.clusters)}</td>
                    <td className="py-2.5 pr-4 pl-3 text-ink-2 tabular-nums">
                      {ts(s.first_ts, false)} → {ts(s.last_ts, false)}
                    </td>
                  </tr>
                ))}
                {sys === undefined && (
                  <tr>
                    <td colSpan={3} className="px-4 py-6 text-center text-muted">
                      Đang tải…
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </Section>

        <Section
          title="Thay đổi gần đây"
          className="min-w-0 self-start"
          aside={
            <Link href="/audit" className="inline-flex items-center gap-0.5 text-[13px] text-ink-2 hover:text-signal">
              Xem tất cả <ChevronRight size={14} aria-hidden />
            </Link>
          }
        >
          <ul>
            {(changes?.items ?? []).map((e) => {
              const d = describe(e, emails);
              const tag = AUDIT_TAG[e.entity_type];
              return (
                <li key={e.id} className="flex items-center gap-3 border-b border-line/70 px-4 py-2.5 text-[13px] last:border-0">
                  <span className="w-24 shrink-0">{tag ? <Tag tone={tag.tone}>{tag.label}</Tag> : <Tag>{e.entity_type}</Tag>}</span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate">{d.what}</span>
                    {d.detail && <span className="block truncate text-muted">{d.detail}</span>}
                  </span>
                  <span className="shrink-0 text-right text-muted">
                    <span className="block">{local(e.ts)}</span>
                    <span className="block">{e.actor ?? "hệ thống"}</span>
                  </span>
                </li>
              );
            })}
            {changes === undefined && <li className="px-4 py-6 text-center text-[13px] text-muted">Đang tải…</li>}
            {changes && !changes.items.length && <li className="px-4 py-6 text-center text-[13px] text-muted">Chưa có thay đổi nào.</li>}
          </ul>
        </Section>
      </div>
    </div>
  );
}

function Card({ title, className, children }: { title: string; className?: string; children: React.ReactNode }) {
  return (
    <section className={cx("rounded-xl border border-line bg-panel px-5 py-4", className)}>
      <h2 className="text-[15px] font-semibold">{title}</h2>
      {children}
    </section>
  );
}

/** Thanh cột mảnh: phần đã dùng tô màu, phần còn lại nhạt. Chiều cao cột chỉ để trang trí, không phải dữ liệu. */
function Meter({ value, tone }: { value: number; tone: "signal" | "ne" }) {
  const n = 36;
  const filled = Math.round(Math.max(0, Math.min(1, value)) * n);
  return (
    <div className="mt-3 flex h-7 items-end gap-[3px]" role="meter" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(value * 100)} aria-label="Tỉ lệ ngân sách đã dùng">
      {Array.from({ length: n }, (_, i) => (
        <span key={i} className={cx("w-[3px] rounded-[1px]", i < filled ? (tone === "ne" ? "bg-ne" : "bg-signal") : "bg-line")} style={{ height: `${35 + ((i * 37) % 65)}%` }} />
      ))}
    </div>
  );
}
