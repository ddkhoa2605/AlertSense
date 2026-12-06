"use client";

import { ArrowLeft, ArrowUpRight, Check, ChevronDown, ChevronLeft, ChevronRight, Eye, FileWarning, Gauge, Lock, PencilLine, Play, ShieldAlert, Sparkles } from "lucide-react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import { Button, Modal, Priority, Section, Tag, VERDICT_LABEL, VerdictBadge, cx, num } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { ACTION_LABEL, RULE_LABEL, STATUS_LABEL, llmQuestions, local, seconds, stripLlmNote, ts, usd } from "@/lib/format";
import { useSession } from "@/lib/session";
import { AlertsSection } from "@/components/alerts-section";
import { TacticChain } from "@/components/tactics";
import { TriageProgress } from "@/components/triage-progress";
import { BlastRadiusPanel, BudgetNotice, ConfidenceMeter, EvidenceCard, StatusChip, TemplateInvestigation } from "@/components/investigation";
import { SummaryBrief } from "@/components/summary/brief";
import { useInvestigationSummary } from "@/components/summary/conclusion";
import { RawAlertProvider } from "@/components/summary/raw-alert";
import { FamilyTip } from "@/components/family";
import { type WorklistNav, clusterHref, useWorklistNav } from "@/lib/worklist-nav";
import type { ClusterDetail, Decision, InvestigationSummary, EntailmentRow, Evidence, HumanLabel, Label, Policy, PriorityLevel, TriageConfig } from "@/lib/types";

export default function ClusterPage() {
  const { id } = useParams<{ id: string }>();
  const s = useSession();
  const [c, setC] = useState<ClusterDetail | null>(null);
  const [notFound, setNotFound] = useState(false);
  const [policy, setPolicy] = useState<Policy | null>(null);
  const [ledger, setLedger] = useState<Evidence[]>([]);
  const [running, setRunning] = useState(false);
  const [config, setConfig] = useState<TriageConfig | null>(null);
  const summaryState = useInvestigationSummary(id, c?.latest?.run_id ?? null);
  const summary = summaryState.status === "ready" ? summaryState.summary : null;
  const nav = useWorklistNav(id);
  const router = useRouter();

  // n / p: cụm tiếp theo / trước trong danh sách đang xem
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!isPlainKey(e) || !nav) return;
      const to = e.key === "n" ? nav.next : e.key === "p" ? nav.prev : null;
      if (!to) return;
      e.preventDefault();
      router.push(clusterHref(to));
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [nav, router]);

  useEffect(() => {
    api.triageConfig().then(setConfig).catch(() => setConfig(null));
  }, []);

  const load = useCallback(async () => {
    try {
      const detail = await api.cluster(id);
      setC(detail);
      if (detail.family) api.policy(detail.family).then(setPolicy).catch(() => setPolicy(null));
      if (detail.latest) setLedger(await api.ledger(detail.latest.run_id));
      else setLedger([]);
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) setNotFound(true);
      else s.fail(err);
    }
  }, [id, s]);

  useEffect(() => {
    load();
  }, [load]);

  const triage = async () => {
    setRunning(true);
    try {
      const out = await api.triage(id);
      const llm = out.verdict.model ? `, LLM ${out.verdict.model} ${usd(out.verdict.cost_usd)}` : "";
      s.toast(`Triage xong: ${out.verdict.label}${out.verdict.priority ? ` ${out.verdict.priority}` : ""}, ${out.ledger.length} bằng chứng${llm}`);
      await load();
    } catch (err) {
      s.fail(err);
    } finally {
      setRunning(false);
    }
  };

  if (notFound)
    return (
      <div className="py-20 text-center text-muted">
        Không có cụm {id}.{" "}
        <Link href="/queue" className="text-signal hover:underline">
          Quay lại hàng đợi
        </Link>
      </div>
    );
  if (!c) return <p className="py-20 text-center text-muted">Đang tải…</p>;

  const v = c.verdict;
  // Có summary (hoặc đang tải) thì gập chuỗi điều tra và bảng luật ngay từ đầu, để trang không nhảy bố cục khi summary về
  const compact = !!summary || summaryState.status === "loading";
  return (
    <RawAlertProvider clusterId={c.cluster_id} ledger={ledger}>
      <ListNav nav={nav} />

      <div className="mb-5 flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="font-mono text-[22px] font-semibold">{c.cluster_id}</h1>
            <Priority p={c.decision?.priority ?? v?.priority} />
            <FamilyTip family={c.family}>
              <Tag>{c.family ?? "Ngoài family"}</Tag>
            </FamilyTip>
            {c.suppression && <Tag tone="fp" title="Pre-triage khớp danh sách suppression đã duyệt (config/suppression.yaml)">Ứng viên tự đóng</Tag>}
            {c.latest && <Tag tone={c.queue_status === "closed" ? "fp" : "signal"}>{STATUS_LABEL[c.queue_status]}</Tag>}
          </div>
          <p className="mt-1 font-mono text-[13px] text-muted">
            rule {c.rule_id} · kịch bản {c.scenario} · tập {c.split}
          </p>
        </div>
        {s.can("verdict:review") && c.queue_status !== "closed" && (
          <Button onClick={triage} disabled={running} variant={c.latest ? "default" : "primary"}>
            <Play size={14} /> {running ? "Agent đang điều tra…" : c.latest ? "Triage lại" : "Chạy triage"}
          </Button>
        )}
      </div>

      <dl className="mb-6 grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-line bg-line text-[13px] md:grid-cols-3 xl:grid-cols-6">
        <Meta k="Host" v={c.host} />
        <Meta k="IP nguồn" v={c.src_ip ?? "—"} />
        <Meta k="Số alert trong cụm" v={num(c.alert_count)} />
        <Meta k="Bắt đầu (UTC)" v={ts(c.first_ts)} />
        <Meta k="Kết thúc (UTC)" v={ts(c.last_ts)} />
        <Meta k="Chữ ký Suricata" v={c.cluster.suricata_signatures?.length ? c.cluster.suricata_signatures.join(", ") : "—"} />
      </dl>

      {c.incident_id && <IncidentStrip id={c.incident_id} tactics={c.incident_tactics} />}

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_360px]">
        <div className="min-w-0 space-y-5">
          {running && <TriageProgress config={config} />}
          {!c.latest ? (
            <Section title="Chưa triage">
              <p className="max-w-[75ch] px-4 py-4 text-[13.5px] text-muted">
                {c.suppression
                  ? "Cụm khớp danh sách suppression đã duyệt nên pre-triage đánh dấu là ứng viên tự đóng. Vẫn chạy triage được nếu cần kiểm lại."
                  : c.family
                    ? "Agent chưa điều tra cụm này. Chạy triage để sinh câu hỏi theo family, gọi tool lấy bằng chứng và ra verdict."
                    : "Rule này không thuộc family nào. Chạy triage để hỏi theo template đã duyệt của rule; chưa có template thì agent không kết luận và chuyển cụm cho analyst."}
              </p>
            </Section>
          ) : (
            <>
              {summary ? (
                <SummaryBrief summary={summary} policy={policy} factSlots={v?.fact_slots} ruleId={c.rule_id} />
              ) : summaryState.status === "loading" ? (
                <SummarySkeleton />
              ) : (
                summaryState.status === "error" && (
                  <p className="rounded-xl border border-line bg-panel px-4 py-2.5 text-[13px] text-muted">Không tải được tóm tắt điều tra ({summaryState.message}).</p>
                )
              )}
              {v?.path === "out_of_family" ? (
                <TemplateInvestigation verdict={v} ledger={ledger} ruleId={c.rule_id} />
              ) : (
                compact ? (
                <Collapsed title="Chuỗi điều tra đầy đủ" meta={`${ledger.length} bằng chứng trong ledger`}>
                  <Investigation policy={policy} verdict={v} ledger={ledger} family={c.family} ruleId={c.rule_id} embedded />
                </Collapsed>
              ) : (
                <Investigation policy={policy} verdict={v} ledger={ledger} family={c.family} ruleId={c.rule_id} />
              )
              )}
              {policy && v && (compact ? (
                <Collapsed
                  title={`Bảng luật ${policy.family} v${policy.version}`}
                  meta={
                    v.policy_version != null && v.policy_version !== policy.version
                      ? `verdict chạy với v${v.policy_version}${v.matched_row ? `, dòng R${v.matched_row}` : ""}`
                      : v.matched_row
                        ? `khớp dòng R${v.matched_row}`
                        : undefined
                  }
                >
                  <EntailmentTable policy={policy} matched={v.matched_row} verdictPolicyVersion={v.policy_version} embedded />
                </Collapsed>
              ) : (
                <EntailmentTable policy={policy} matched={v.matched_row} verdictPolicyVersion={v.policy_version} />
              ))}
            </>
          )}
          <AlertsSection clusterId={c.cluster_id} representative={c.cluster.representative_doc_id} />
        </div>

        <aside className="space-y-4 xl:sticky xl:top-20 xl:self-start">
          {v && <VerdictPanel c={c} policy={policy} summary={summary} />}
          {c.latest && <DecisionPanel c={c} policy={policy} onDone={load} next={nav?.next ?? null} />}
          <BlastRadiusPanel clusterId={c.cluster_id} />
          <PiiPanel host={c.host} />
        </aside>
      </div>
    </RawAlertProvider>
  );
}

/** Phím đơn không kèm Ctrl/⌘/Alt, không gõ trong ô nhập, không có hộp thoại đang mở. */
function isPlainKey(e: KeyboardEvent) {
  if (e.metaKey || e.ctrlKey || e.altKey) return false;
  const t = e.target as HTMLElement | null;
  if (t && (t.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(t.tagName))) return false;
  return !document.querySelector("dialog[open], [role=dialog]");
}

function Kbd({ k }: { k: string }) {
  return <kbd className="ml-1 hidden rounded-[4px] border border-current/30 px-1 font-mono text-[13px] leading-tight opacity-70 md:inline">{k}</kbd>;
}

/** Thanh trên cùng: quay lại danh sách đang xem, vị trí k / N và nút trước / sau. Mở từ chỗ khác thì chỉ có "Hàng đợi". */
function ListNav({ nav }: { nav: WorklistNav | null }) {
  if (!nav)
    return (
      <Link href="/queue" className="mb-4 inline-flex items-center gap-1.5 text-[13px] text-muted hover:text-ink">
        <ArrowLeft size={14} /> Hàng đợi
      </Link>
    );
  const step = (to: string | null, label: string, icon: React.ReactNode, key: string) =>
    to ? (
      <Link href={clusterHref(to)} aria-label={label} title={`${label} (${key})`} className="grid h-8 w-8 place-items-center rounded-md border border-line text-ink-2 hover:bg-panel-2 hover:text-ink">
        {icon}
      </Link>
    ) : (
      <span aria-hidden className="grid h-8 w-8 place-items-center rounded-md border border-line text-line-strong">
        {icon}
      </span>
    );
  return (
    <div className="mb-4 flex items-center gap-3">
      <Link href={nav.from} className="inline-flex min-w-0 items-center gap-1.5 text-[13px] text-muted hover:text-ink">
        <ArrowLeft size={14} className="shrink-0" /> <span className="truncate">{nav.label}</span>
      </Link>
      <span className="ml-auto text-[13px] text-muted tabular-nums">
        {nav.index + 1} / {num(nav.total)}
      </span>
      <div className="flex gap-1">
        {step(nav.prev, "Cụm trước", <ChevronLeft size={16} />, "p")}
        {step(nav.next, "Cụm tiếp theo", <ChevronRight size={16} />, "n")}
      </div>
    </div>
  );
}

/** Lý do escalate chọn nhanh; Tier-2 đọc ở cột "Vì sao vào Tier-2". */
const ESCALATE_REASONS = ["Nhiều máy bị chạm", "IP lạ / kết nối ra ngoài", "Tài khoản đặc quyền", "Agent thiếu bằng chứng", "Không chắc là lành tính"];

/** Khung giữ chỗ cho khối tóm tắt khi đang tải (cùng chiều cao gần đúng), tránh nhảy bố cục. */
function SummarySkeleton() {
  return (
    <section className="rounded-xl border border-line bg-panel" aria-busy="true" aria-label="Đang tải tóm tắt điều tra">
      <div className="flex gap-3 px-5 py-4">
        <span className="h-10 w-10 shrink-0 animate-pulse rounded-[2px] bg-panel-2" />
        <div className="flex-1 space-y-2">
          <span className="block h-5 w-40 animate-pulse rounded-md bg-panel-2" />
          <span className="block h-4 w-3/4 animate-pulse rounded-md bg-panel-2" />
        </div>
      </div>
      <div className="space-y-3 border-t border-line px-5 py-4">
        {[0, 1, 2, 3].map((i) => (
          <span key={i} className="block h-4 animate-pulse rounded-md bg-panel-2" style={{ width: `${88 - i * 12}%` }} />
        ))}
      </div>
    </section>
  );
}

function Collapsed({ title, meta, children }: { title: string; meta?: string; children: React.ReactNode }) {
  return (
    <details className="group rounded-xl border border-line bg-panel">
      <summary className="flex cursor-pointer list-none items-center gap-2.5 rounded-xl px-4 py-3 hover:bg-panel-2 [&::-webkit-details-marker]:hidden">
        <ChevronDown size={16} className="-rotate-90 text-muted transition-transform group-open:rotate-0" aria-hidden />
        <span className="text-[14px] font-semibold">{title}</span>
        {meta && <span className="text-[13px] text-muted">{meta}</span>}
      </summary>
      {children}
    </details>
  );
}

function Meta({ k, v }: { k: string; v: string }) {
  return (
    <div className="bg-panel px-3.5 py-2.5">
      <dt className="text-[13px] text-muted">{k}</dt>
      <dd className="mt-0.5 truncate font-mono text-[13px]" title={v}>
        {v}
      </dd>
    </div>
  );
}

function IncidentStrip({ id, tactics }: { id: string; tactics: string[] }) {
  const multi = tactics.length >= 2;
  return (
    <section className={cx("mb-5 rounded-xl border p-4", multi ? "border-tp/30 bg-tp-soft/40" : "border-line bg-panel")}>
      <div className="flex flex-wrap items-center justify-between gap-2 text-[13px]">
        <span>
          <span className="font-semibold">Sự cố {id}</span>
          <span className="ml-2 text-muted">{multi ? `chuỗi ${tactics.length} tactic ATT&CK: routing đưa Tier-2 (quy tắc 2)` : "một tactic, chưa phải chuỗi nhiều bước"}</span>
        </span>
        <Link href={`/incidents/${id}`} className="inline-flex items-center gap-1 text-signal hover:underline">
          Xem sự cố <ArrowUpRight size={13} />
        </Link>
      </div>
      <div className="mt-2.5">
        <TacticChain tactics={tactics} />
      </div>
    </section>
  );
}

function Investigation({ policy, verdict, ledger, family, ruleId, embedded }: { policy: Policy | null; verdict: ClusterDetail["verdict"]; ledger: Evidence[]; family: string | null; ruleId: string; embedded?: boolean }) {
  const byQuestion = (qid: string) => ledger.filter((e) => e.question_id === qid || e.question_id === `${family}#${qid}`);
  // Chỉ câu hỏi áp cho rule của cụm: câu của rule khác không được hỏi nên không phải "thiếu bằng chứng".
  const questions = (policy?.questions ?? []).filter((q) => !q.applies_to_rule_ids || q.applies_to_rule_ids.includes(ruleId));
  const used = new Set(questions.flatMap((q) => byQuestion(q.id).map((e) => e.evidence_id)));
  const byLlm = llmQuestions(verdict?.reasoning);
  const isLlm = (qid: string) => byLlm.has(qid) || byLlm.has(`${family}#${qid}`);
  const orphan = ledger.filter((e) => !used.has(e.evidence_id));

  return (
    <Section className={embedded ? "rounded-none border-0 border-t" : undefined} title={embedded ? undefined : "Chuỗi điều tra"} aside={<span className="text-[13px] text-muted">Bấm từng bước để xem bằng chứng, ledger {ledger.length}</span>}>
      <BudgetNotice ledger={ledger} />
      <ol className="divide-y divide-line">
        {questions.map((q, i) => {
          const slot = verdict?.fact_slots?.[q.slot];
          const value = slot?.value ?? "UNRESOLVED";
          const resolved = value !== "UNRESOLVED";
          return (
            <li key={q.id}>
              <details className="group">
              <summary className="grid cursor-pointer list-none grid-cols-[28px_1fr_16px] items-start gap-3 px-4 py-3 hover:bg-panel-2 [&::-webkit-details-marker]:hidden">
              <span className={cx("mt-0.5 flex h-6 w-6 items-center justify-center rounded-full font-mono text-[13px] font-medium", resolved ? "bg-signal-soft text-signal" : "bg-ne-soft text-ne")}>{i + 1}</span>
              <div className="min-w-0">
                <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
                  <p className="font-medium">
                    {q.text}
                    {q.required && <span className="ml-1.5 text-[13px] font-normal text-muted">bắt buộc</span>}
                  </p>
                  <span className="flex flex-wrap items-center gap-2 font-mono text-[13px]">
                    {isLlm(q.id) && (
                      <span className="inline-flex items-center gap-1 rounded-[4px] bg-signal-soft px-1.5 font-sans text-[13px] text-signal" title="Giá trị do LLM chọn từ bằng chứng của câu này; code kiểm lại giá trị và id bằng chứng">
                        <Sparkles size={11} aria-hidden /> LLM
                      </span>
                    )}
                    <span className="rounded-[4px] bg-panel-2 px-1.5 ring-1 ring-line">
                      <span className="text-muted">{q.slot} = </span>
                      <span className={cx("font-medium", resolved ? "text-ink" : "text-ne")}>{value}</span>
                    </span>
                  </span>
                </div>
                <div className="mt-1 flex flex-wrap gap-1.5 font-mono text-[13px] text-muted">
                  {byQuestion(q.id).length === 0 ? "không có bằng chứng" : byQuestion(q.id).map((e) => (
                    <span key={e.evidence_id}>
                      {e.evidence_id} <StatusChip status={e.status} />
                    </span>
                  ))}
                </div>
              </div>
              <ChevronDown size={16} className="mt-1 text-muted transition-transform group-open:rotate-180" aria-hidden />
              </summary>
                <div className="space-y-2 px-4 pb-4 pl-[56px]">
                  {byQuestion(q.id).map((e) => (
                    <EvidenceCard key={e.evidence_id} e={e} />
                  ))}
                </div>
              </details>
            </li>
          );
        })}
        {orphan.map((e) => (
          <li key={e.evidence_id} className="px-4 py-3">
            <EvidenceCard e={e} />
          </li>
        ))}
      </ol>
    </Section>
  );
}

function rowText(r: EntailmentRow): string {
  if (r.otherwise) return "còn lại";
  return Object.entries(r.when ?? {})
    .map(([k, v]) => (Array.isArray(v) ? `${k} ∈ {${v.join(", ")}}` : `${k} = ${v}`))
    .join(" ∧ ");
}

function EntailmentTable({ policy, matched: matchedRow, verdictPolicyVersion, embedded }: { policy: Policy; matched: number | null; verdictPolicyVersion: number | null; embedded?: boolean }) {
  // Số dòng chỉ có nghĩa trong đúng phiên bản policy đã ra verdict; verdict cũ không tô dòng của bảng mới.
  const stale = matchedRow !== null && verdictPolicyVersion !== null && verdictPolicyVersion !== policy.version;
  const matched = stale ? null : matchedRow;
  const aside = stale
    ? `Verdict theo v${verdictPolicyVersion} (dòng R${matchedRow}); bảng đang hiện v${policy.version}. Triage lại để khớp bảng mới`
    : "Code thuần, dòng khớp đầu tiên quyết định verdict";
  return (
    <Section className={embedded ? "rounded-none border-0 border-t" : undefined} title={embedded ? undefined : `Bảng luật ${policy.family} v${policy.version}`} aside={<span className={cx("text-[13px]", stale ? "text-ne" : "text-muted")}>{aside}</span>}>
      {embedded && <p className={cx("px-4 pt-2.5 text-[13px]", stale ? "text-ne" : "text-muted")}>{aside}</p>}
      <div className="overflow-x-auto">
        <table className="w-full min-w-[620px] text-left text-[13px]">
          <tbody>
            {policy.entailment.map((r, i) => {
              const n = i + 1;
              const isMatch = matched === n;
              const skipped = matched !== null && n < matched;
              const label = (r.verdict ?? r.otherwise) as Label;
              return (
                <tr key={n} className={cx("border-b border-line last:border-0", isMatch && "bg-signal-soft/50", !isMatch && !skipped && "opacity-50")}>
                  <td className={cx("w-12 px-4 py-2.5 font-mono", isMatch && "font-semibold text-signal")}>R{n}</td>
                  <td className="px-2 py-2.5 font-mono text-[13px]">
                    {rowText(r)}
                    {r.note && <div className="mt-0.5 font-sans text-[13px] text-muted">{r.note}</div>}
                  </td>
                  <td className="px-2 py-2.5">
                    <VerdictBadge v={label} />
                  </td>
                  <td className="px-2 py-2.5">
                    <Priority p={r.priority} />
                  </td>
                  <td className="px-4 py-2.5 text-right text-[13px] text-muted">{isMatch ? "khớp" : skipped ? "không khớp" : r.close_suggestion ? "cho phép đóng" : ""}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </Section>
  );
}

const VERDICT_TONE: Record<Label, { box: string; stamp: string }> = {
  TP: { box: "border-tp/35 bg-tp-soft/70", stamp: "text-tp border-tp" },
  FP: { box: "border-fp/35 bg-fp-soft/80", stamp: "text-fp border-fp" },
  BTP: { box: "border-btp/35 bg-btp-soft/80", stamp: "text-btp border-btp" },
  NEEDS_EVIDENCE: { box: "border-ne/40 bg-ne-soft/70", stamp: "text-ne border-ne" },
};

function VerdictPanel({ c, policy, summary }: { c: ClusterDetail; policy: Policy | null; summary: InvestigationSummary | null }) {
  const v = c.verdict!;
  const tone = VERDICT_TONE[v.label];
  const missing = v.label === "NEEDS_EVIDENCE" || v.unanswered_required.length > 0;
  const slots = Object.entries(v.fact_slots ?? {});
  const unresolved = slots.filter(([, f]) => f.value === "UNRESOLVED").map(([k]) => k);
  const row = v.matched_row && policy?.version === v.policy_version ? policy.entailment[v.matched_row - 1] : undefined;
  const meaning = VERDICT_LABEL[v.label].split("— ").pop();
  return (
    <section className="overflow-hidden rounded-xl border border-line bg-panel">
      <div className={cx("border-b px-4 py-3.5", tone.box)}>
        <div className="text-[13px] text-ink-2">{v.path === "family" ? "Verdict theo bảng luật" : "Verdict tham khảo"}</div>
        <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1">
          <span key={v.run_id} className={cx("stamp-in inline-block rounded-md border-2 bg-panel px-2.5 py-0.5 font-mono text-[20px] font-semibold", tone.stamp)}>
            {v.label}
          </span>
          <span className="text-[13.5px] font-medium">{meaning}</span>
          {v.priority && <Priority p={v.priority} />}
        </div>
        {v.downgraded_from && !summary && <div className="mt-1.5 text-[13px] text-ne">Verifier hạ từ {v.downgraded_from}</div>}
      </div>

      {c.routing?.rule_applied === "cost_cap" && (
        <div className="flex gap-2.5 border-b border-line bg-ne-soft/50 px-4 py-3 text-[13px]">
          <Gauge size={15} className="mt-0.5 shrink-0 text-ne" aria-hidden />
          <p>
            <span className="font-medium text-ne">Đã hết ngân sách LLM trong ngày.</span> Lần triage này không gọi LLM: slot do bộ trích tất định điền, nên cụm về Tier-1 để xem tay và không được gợi ý đóng.
          </p>
        </div>
      )}

      {v.path === "out_of_family" && (
        <div className="space-y-3 border-b border-line px-4 py-3">
          {v.label !== "NEEDS_EVIDENCE" && v.confidence !== null && (
            <ConfidenceMeter confidence={v.confidence} threshold={c.routing?.thresholds.out_of_family_min_confidence ?? 0.7} />
          )}
          <p className="flex gap-2 text-[13px] text-ink-2">
            <Lock size={13} className="mt-0.5 shrink-0 text-muted" aria-hidden />
            <span>Không gợi ý đóng. Rule ngoài family chỉ có verdict tham khảo từ Classifier; analyst quyết định cụm này.</span>
          </p>
        </div>
      )}

      <div className="px-4 py-3">
        {slots.length > 0 ? (
          <>
            <ul className="space-y-1 font-mono text-[13px]">
              {slots.map(([k, f]) => (
                <li key={k} className="flex justify-between gap-3">
                  <span className="text-muted">{k}</span>
                  <span className={cx("font-medium", f.value === "UNRESOLVED" ? "text-ne" : "text-ink")}>{f.value}</span>
                </li>
              ))}
            </ul>
            {v.matched_row && (
              <p className="mt-2.5 text-[13px] leading-relaxed">
                <span className="font-mono font-semibold text-signal">R{v.matched_row}</span>
                <span className="text-muted"> · {v.family} v{v.policy_version}</span>
                {row?.note && <span className="block text-ink-2">{row.note}</span>}
              </p>
            )}
          </>
        ) : (
          <p className="text-[13px] leading-relaxed whitespace-pre-line">{stripLlmNote(v.reasoning).replace(/\. /g, ".\n")}</p>
        )}

        {!summary && missing && (
          // D13: có summary thì phần còn thiếu đã nằm ở thẻ "Tóm tắt điều tra" (Vì sao chưa kết luận), không lặp ở đây
          // docs/routing.md Q13: hiện dữ liệu còn thiếu theo verdict.label, không theo rule_applied
          <div className="mt-3 rounded-lg border border-ne/40 bg-ne-soft/60 p-3">
            <div className="flex items-center gap-1.5 text-[13px] font-medium text-ne">
              <FileWarning size={14} /> Dữ liệu còn thiếu
            </div>
            <ul className="mt-1.5 list-disc space-y-1 pl-4 font-mono text-[13px]">
              {[...v.unanswered_required.map((q) => `câu ${q} chưa có câu trả lời`), ...unresolved.map((k) => `slot ${k} = UNRESOLVED`)].map((m) => (
                <li key={m}>{m}</li>
              ))}
              {v.unanswered_required.length === 0 && unresolved.length === 0 && <li>không dòng luật nào khớp với các slot đã điền</li>}
            </ul>
          </div>
        )}

        <dl className="mt-3 space-y-1.5 border-t border-line pt-3 text-[13px]">
          <Row k="Trích dẫn" v={`${v.evidence_refs.length} · Verifier ${v.verifier}`} tone={v.verifier === "fail" ? "text-ne" : undefined} />
          <Row k="Đề xuất" v={`${v.recommended_action.type} · ${v.recommended_action.requires_approval === "tier2" ? "Tier-2" : "Tier-1"} duyệt`} />
          {c.routing && (
            <Row k={c.queue === "tier2" ? "Tier-2" : "Tier-1"} v={c.queue_status === "escalated" ? "Tier-1 đã chuyển lên" : (RULE_LABEL[c.routing.rule_applied] ?? c.routing.rule_applied)} />
          )}
        </dl>
        <details className="group mt-2">
          <summary className="flex cursor-pointer list-none items-center gap-1 text-[13px] text-muted hover:text-ink [&::-webkit-details-marker]:hidden">
            <ChevronDown size={13} className="transition-transform group-open:rotate-180" aria-hidden /> Chi tiết run
          </summary>
          <dl className="mt-2 space-y-1.5 text-[13px]">
            <Row k="Điền slot" v={v.model ? `LLM ${v.model}` : "Tất định"} />
            {v.model && <Row k="Chi phí LLM" v={usd(v.cost_usd)} />}
            <Row k="Thời gian" v={seconds(v.latency_ms)} />
            {c.routing && <Row k="Routing" v={c.routing.rule_applied} />}
            <Row k="Run" v={v.run_id} />
          </dl>
        </details>
      </div>
    </section>
  );
}

function Row({ k, v, tone }: { k: string; v: string; tone?: string }) {
  return (
    <div className="flex justify-between gap-3">
      <dt className="shrink-0 text-muted">{k}</dt>
      <dd className={cx("truncate text-right font-mono", tone)} title={v}>
        {v}
      </dd>
    </div>
  );
}

function DecisionPanel({ c, policy, onDone, next }: { c: ClusterDetail; policy: Policy | null; onDone: () => Promise<void>; next: string | null }) {
  const s = useSession();
  const router = useRouter();
  const [picked, setPicked] = useState<string[]>([]);
  const [history, setHistory] = useState<Decision[]>([]);
  useEffect(() => {
    // API cũ chưa có endpoint này: lỗi thì chỉ hiện quyết định gần nhất như trước
    api.clusterDecisions(c.cluster_id).then(setHistory).catch(() => setHistory([]));
  }, [c.cluster_id, c.decision?.decided_at]);
  const v = c.verdict!;
  const [modal, setModal] = useState<null | "accept" | "override" | "escalate">(null);
  const [label, setLabel] = useState<HumanLabel>(v.label === "TP" ? "BTP" : "TP");
  const [priority, setPriority] = useState<PriorityLevel>("HIGH");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);

  const closed = c.queue_status === "closed";
  const locked = c.queue === "tier2" && !s.can("verdict:review_high");
  const canAct = s.can("verdict:review") && !locked;
  // Verdict chạy với bảng luật cũ: dòng đã khớp có thể đã bị sửa / gỡ, nên không cho chấp nhận cho tới khi triage lại
  const stale = !!policy && v.policy_version != null && v.matched_row != null && policy.version !== v.policy_version;
  const oneClick = c.latest!.close_suggestion && c.queue === "tier1" && !stale;
  const acceptable = !stale && v.label !== "NEEDS_EVIDENCE" && !(v.label === "TP" && !v.priority);
  const sameAsAgent = label === v.label && (label !== "TP" || priority === v.priority);

  const reset = () => {
    setModal(null);
    setReason("");
    setPicked([]);
  };
  const send = async (body: Parameters<typeof api.decide>[1], msg: string) => {
    setBusy(true);
    try {
      await api.decide(c.cluster_id, body);
      reset();
      // Có danh sách đang xem thì sang luôn cụm tiếp theo, đỡ phải quay lại bảng
      if (next) {
        s.toast(`${msg}. Đang mở cụm tiếp theo.`);
        router.push(clusterHref(next));
        return;
      }
      s.toast(msg);
      await onDone();
    } catch (err) {
      s.fail(err);
    } finally {
      setBusy(false);
    }
  };
  const run_id = c.latest!.run_id;
  const canEscalate = c.queue === "tier1" && s.can("escalate");

  // a: chấp nhận (luôn qua hộp xác nhận, kể cả gợi ý đóng một click), s: sửa verdict, e: escalate
  useEffect(() => {
    if (closed || !canAct) return;
    const onKey = (e: KeyboardEvent) => {
      if (!isPlainKey(e)) return;
      const m = e.key === "a" && (oneClick || acceptable) ? "accept" : e.key === "s" ? "override" : e.key === "e" && canEscalate ? "escalate" : null;
      if (!m) return;
      e.preventDefault();
      setModal(m);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [closed, canAct, oneClick, acceptable, canEscalate]);

  return (
    <section className="rounded-xl border border-line bg-panel p-4">
      <h2 className="text-[14px] font-semibold">Quyết định</h2>
      {closed || c.decision ? (
        c.decision && (
          <div className="mt-2 text-[13px]">
            <div className="flex items-center gap-2">
              {ACTION_LABEL[c.decision.action]}
              {c.decision.label && <VerdictBadge v={c.decision.label} />}
              {c.decision.priority && <Priority p={c.decision.priority} />}
            </div>
            <div className="mt-1 text-[13px] text-muted">
              {c.decision.decided_by} · {local(c.decision.decided_at)}
            </div>
            {c.decision.reason && <p className="mt-2 rounded-md bg-panel-2 px-3 py-2 text-[13px]">{c.decision.reason}</p>}
          </div>
        )
      ) : null}
      {history.length > 1 && <DecisionHistory items={history.slice(1)} />}

      {!closed && (
        <>
          {locked && <p className="mt-2 text-[13px] text-muted">Cụm thuộc hàng đợi Tier-2. Tier-1 chỉ xem được bằng chứng.</p>}
          {canAct && stale && (
            <p className="mt-2 flex gap-2 rounded-md border border-ne/30 bg-ne-soft px-3 py-2 text-[13px] text-ne">
              <FileWarning size={15} className="mt-0.5 shrink-0" aria-hidden />
              <span>
                Verdict chạy với bảng luật v{v.policy_version}, bản hiện hành là v{policy!.version}. Bấm <b>Triage lại</b> trước khi chấp nhận.
              </span>
            </p>
          )}
          {canAct && (
            <div className="mt-3 flex flex-col gap-2">
              {oneClick ? (
                <Button variant="ok" className="py-2" disabled={busy} onClick={() => send({ run_id, action: "accept" }, `Đã đóng ${c.cluster_id} với verdict ${v.label}`)}>
                  <Check size={15} /> Đóng {v.label} theo R{v.matched_row}
                  <Kbd k="a" />
                </Button>
              ) : (
                acceptable && (
                  <Button variant="primary" className="py-2" onClick={() => setModal("accept")}>
                    <Check size={15} /> Chấp nhận {v.label}
                    <Kbd k="a" />
                  </Button>
                )
              )}
              <Button onClick={() => setModal("override")}>
                <PencilLine size={14} /> Sửa verdict
                <Kbd k="s" />
              </Button>
              {canEscalate && (
                <Button onClick={() => setModal("escalate")}>
                  <ArrowUpRight size={14} /> Chuyển lên Tier-2
                  <Kbd k="e" />
                </Button>
              )}
            </div>
          )}
        </>
      )}

      <Modal open={modal === "accept"} onClose={reset} title={oneClick ? `Đóng ${v.label} theo R${v.matched_row}` : `Chấp nhận verdict ${v.label}`}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            send({ run_id, action: "accept", reason: reason.trim() || undefined }, `Đã chấp nhận ${v.label} cho ${c.cluster_id}`);
          }}
        >
          <p className="text-[13.5px] text-muted">
            {v.matched_row
              ? `Cụm được đóng với verdict của agent. Quyết định lưu làm feedback kèm dòng luật R${v.matched_row} và ghi audit.`
              : "Cụm được đóng với verdict tham khảo của Classifier. Quyết định lưu làm feedback và ghi audit."}
          </p>
          <label className="mt-3 block text-[13px]">
            Ghi chú (không bắt buộc)
            <textarea value={reason} onChange={(e) => setReason(e.target.value)} rows={3} className="mt-1 w-full rounded-md border border-line-strong bg-panel-2 px-3 py-2 text-[13.5px]" />
          </label>
          <div className="mt-4 flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={reset}>
              Hủy
            </Button>
            <Button type="submit" variant="primary" disabled={busy}>
              Chấp nhận và đóng
            </Button>
          </div>
        </form>
      </Modal>

      <Modal open={modal === "override"} onClose={reset} title="Sửa verdict">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (!reason.trim() || sameAsAgent) return;
            send({ run_id, action: "override", label, priority: label === "TP" ? priority : undefined, reason: reason.trim() }, `Đã sửa ${c.cluster_id}: ${v.label} → ${label}. Phản hồi được lưu cho policy.`);
          }}
        >
          <fieldset>
            <legend className="text-[13px] text-muted">Verdict đúng</legend>
            <div className="mt-2 grid grid-cols-3 gap-2">
              {(["TP", "FP", "BTP"] as HumanLabel[]).map((l) => (
                <label key={l} className={cx("cursor-pointer rounded-md border p-2.5 text-center", label === l ? "border-signal bg-signal-soft/40" : "border-line")}>
                  <input type="radio" className="sr-only" checked={label === l} onChange={() => setLabel(l)} />
                  <VerdictBadge v={l} />
                  <div className="mt-1 text-[13px] text-muted">{VERDICT_LABEL[l].split(" — ")[1]}</div>
                </label>
              ))}
            </div>
          </fieldset>
          {label === "TP" && (
            <fieldset className="mt-3">
              <legend className="text-[13px] text-muted">Priority</legend>
              <div className="mt-2 flex gap-2">
                {(["CRITICAL", "HIGH", "LOW"] as PriorityLevel[]).map((p) => (
                  <label key={p} className={cx("cursor-pointer rounded-md border px-3 py-1.5", priority === p ? "border-signal bg-signal-soft/40" : "border-line")}>
                    <input type="radio" className="sr-only" checked={priority === p} onChange={() => setPriority(p)} />
                    <Priority p={p} />
                  </label>
                ))}
              </div>
            </fieldset>
          )}
          <label className="mt-4 block text-[13px]">
            Lý do <span className="text-muted">*</span>
            <textarea required value={reason} onChange={(e) => setReason(e.target.value)} rows={3} placeholder="Ví dụ: IP nguồn là máy quét lỗ hổng nội bộ đã đăng ký" className="mt-1 w-full rounded-md border border-line-strong bg-panel-2 px-3 py-2 text-[13.5px]" />
          </label>
          <p className="mt-2 text-[13px] text-muted">Lý do và dòng luật đã khớp được lưu làm feedback để Lead xem xét sửa policy.</p>
          {sameAsAgent && <p className="mt-2 text-[13px] text-ne">Giống verdict của agent: dùng Chấp nhận.</p>}
          <div className="mt-4 flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={reset}>
              Hủy
            </Button>
            <Button type="submit" variant="primary" disabled={busy || !reason.trim() || sameAsAgent}>
              Lưu verdict {label}
            </Button>
          </div>
        </form>
      </Modal>

      <Modal open={modal === "escalate"} onClose={reset} title="Chuyển lên Tier-2">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const full = [picked.join("; "), reason.trim()].filter(Boolean).join(". ");
            send({ run_id, action: "escalate", reason: full || undefined }, `Đã chuyển ${c.cluster_id} lên Tier-2`);
          }}
        >
          <fieldset>
            <legend className="text-[13px]">Vì sao cần Tier-2 xem?</legend>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {ESCALATE_REASONS.map((r) => {
                const on = picked.includes(r);
                return (
                  <button
                    key={r}
                    type="button"
                    aria-pressed={on}
                    onClick={() => setPicked((p) => (on ? p.filter((x) => x !== r) : [...p, r]))}
                    className={cx("inline-flex items-center gap-1 rounded-md border px-2.5 py-1 text-[13px] transition-colors", on ? "border-signal bg-signal-soft text-signal" : "border-line text-ink-2 hover:bg-panel-2")}
                  >
                    {on && <Check size={13} aria-hidden />}
                    {r}
                  </button>
                );
              })}
            </div>
          </fieldset>
          <label className="mt-3 block text-[13px]">
            Ghi thêm <span className="text-muted">(không bắt buộc)</span>
            <textarea value={reason} onChange={(e) => setReason(e.target.value)} rows={2} placeholder="Ví dụ: host này là máy chủ kế toán" className="mt-1 w-full rounded-md border border-line-strong bg-panel-2 px-3 py-2 text-[13.5px]" />
          </label>
          <div className="mt-4 flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={reset}>
              Hủy
            </Button>
            <Button type="submit" variant="primary" disabled={busy || (!picked.length && !reason.trim())}>
              Chuyển lên Tier-2
            </Button>
          </div>
        </form>
      </Modal>
    </section>
  );
}

/** Các quyết định trước của cụm (mới nhất trước, bỏ quyết định đang hiện ở trên). */
function DecisionHistory({ items }: { items: Decision[] }) {
  return (
    <details className="group mt-3 border-t border-line pt-2 text-[13px]">
      <summary className="flex cursor-pointer list-none items-center gap-1.5 text-muted hover:text-ink">
        <ChevronRight size={14} className="transition-transform group-open:rotate-90" aria-hidden />
        {items.length} quyết định trước
      </summary>
      <ol className="mt-2 space-y-2">
        {items.map((d) => (
          <li key={`${d.decided_at}-${d.decided_by}-${d.action}`} className="border-l-2 border-line pl-2.5">
            <div className="flex flex-wrap items-center gap-1.5">
              {ACTION_LABEL[d.action]}
              {d.label && <VerdictBadge v={d.label} />}
            </div>
            <div className="text-muted">
              {d.decided_by} · {local(d.decided_at)}
            </div>
            {d.reason && <p className="mt-0.5 text-ink-2">{d.reason}</p>}
          </li>
        ))}
      </ol>
    </details>
  );
}

function PiiPanel({ host }: { host: string }) {
  const s = useSession();
  const [shown, setShown] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const reveal = async () => {
    try {
      const out = await api.reveal(host);
      setShown(out.original);
    } catch (err) {
      setNote(err instanceof ApiError && err.status === 404 ? "Bảng giả danh chưa được nạp vào DB nên chưa xem được giá trị gốc." : err instanceof ApiError ? err.message : "Không xem được");
    }
  };
  return (
    <section className="rounded-xl border border-line bg-panel p-4 text-[13px]">
      <h2 className="text-[14px] font-semibold">Dữ liệu cá nhân</h2>
      <p className="mt-1.5 text-muted">Hostname, user và IP nội bộ đã thay bằng token nhất quán (HMAC) trước mọi lời gọi tool và LLM.</p>
      {shown ? (
        <p className="mt-2 font-mono text-signal">
          {host} = {shown}
        </p>
      ) : note ? (
        <p className="mt-2 text-muted">{note}</p>
      ) : s.can("pseudonym:reveal") ? (
        <Button className="mt-3" onClick={reveal}>
          <Eye size={14} /> Hiện giá trị gốc của host
        </Button>
      ) : (
        <p className="mt-2 flex items-center gap-1.5 text-muted">
          <Lock size={13} /> Chỉ Tier-2 được xem giá trị gốc (có ghi audit).
        </p>
      )}
      {shown && (
        <p className="mt-1 flex items-center gap-1.5 text-[13px] text-muted">
          <ShieldAlert size={12} /> Lượt xem đã ghi audit log.
        </p>
      )}
    </section>
  );
}
