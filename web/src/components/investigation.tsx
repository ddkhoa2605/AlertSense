"use client";

// Khối dùng chung của trang chi tiết cụm (6.5): bằng chứng, ngân sách điều tra, chuỗi câu hỏi theo template (cụm ngoài
// family), thanh confidence so với ngưỡng routing, và phạm vi ảnh hưởng (blast radius, CMDB giả lập).

import { ChevronDown, Crown, Hourglass, Radar } from "lucide-react";
import { useEffect, useState } from "react";
import { Section, cx, num } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { short } from "@/lib/format";
import type { BlastRadius, Criticality, Evidence, QuestionTemplate, Verdict } from "@/lib/types";

/** Ngân sách điều tra mặc định của một cụm (src/agents/triage/budget.py). */
export const BUDGET = { questions: 8, toolCalls: 12, seconds: 20 };
export const SKIPPED_BUDGET = "SKIPPED_BUDGET";

const STATUS_TEXT: Record<string, string> = {
  SKIPPED_BUDGET: "hết ngân sách",
  TIMEOUT: "hết giờ",
  UNRESOLVED: "chưa xác định",
  NOT_RUN: "chưa chạy",
};

const STATUS_TITLE: Record<string, string> = {
  SKIPPED_BUDGET: "Không gọi tool vì cụm đã dùng hết ngân sách điều tra",
  TIMEOUT: "Tool không trả kết quả trong thời gian cho phép",
  UNRESOLVED: "Tool chạy nhưng không ra được giá trị dùng được",
  NOT_RUN: "Câu hỏi không được chạy trong run này",
};

export function StatusChip({ status }: { status: string }) {
  const tone =
    status === "FOUND"
      ? "bg-signal-soft text-signal"
      : status === "NONE"
        ? "bg-panel-2 text-muted ring-1 ring-line"
        : status === SKIPPED_BUDGET || status === "NOT_RUN"
          ? "border border-dashed border-ne/50 bg-panel-2 text-ne"
          : "bg-ne-soft text-ne";
  return (
    <span className={cx("inline-block rounded-[4px] px-1.5 font-mono text-[13px] whitespace-nowrap", tone)} title={STATUS_TITLE[status]}>
      {STATUS_TEXT[status] ?? status}
    </span>
  );
}

export function EvidenceCard({ e }: { e: Evidence }) {
  const params = Object.entries(e.params ?? {})
    .map(([k, val]) => `${k}=${short(val, 60)}`)
    .join(", ");
  const skipped = e.status === SKIPPED_BUDGET;
  return (
    <div className={cx("rounded-md border px-3 py-2", skipped ? "border-dashed border-ne/40 bg-panel" : "border-line bg-panel-2")}>
      <div className="flex flex-wrap items-center gap-2 font-mono text-[13px]">
        <span className="rounded-[4px] bg-signal-soft px-1.5 text-signal">{e.evidence_id}</span>
        <span className="text-ink">
          {e.tool}/{e.query_template}
        </span>
        <StatusChip status={e.status} />
        {e.host_alert_count_in_window !== null && <span className="text-muted">{num(e.host_alert_count_in_window)} alert trên host trong cửa sổ</span>}
      </div>
      {skipped ? (
        <p className="mt-1 text-[13px] text-muted">Tool không được gọi. Câu này tính là chưa có câu trả lời.</p>
      ) : (
        <>
          {params && <div className="mt-1 overflow-x-auto font-mono text-[13px] whitespace-nowrap text-muted">{params}</div>}
          {e.value !== null && e.value !== undefined && (
            <div className="mt-1 font-mono text-[13px] break-all">
              {e.untrusted && <span className="text-signal">&lt;untrusted&gt;</span>}
              {short(e.value)}
              {e.untrusted && <span className="text-signal">&lt;/untrusted&gt;</span>}
            </div>
          )}
          {e.source && (
            <div className="mt-1 font-mono text-[13px] text-muted">
              nguồn {e.source.index}, doc {e.source.doc_id}, trường {e.source.field}
            </div>
          )}
        </>
      )}
    </div>
  );
}

/** Băng báo khi có câu hỏi bị bỏ qua vì hết ngân sách: verdict khi đó không thể là BTP / FP. */
export function BudgetNotice({ ledger }: { ledger: Evidence[] }) {
  const skipped = new Set(ledger.filter((e) => e.status === SKIPPED_BUDGET).map((e) => e.question_id));
  if (skipped.size === 0) return null;
  return (
    <div className="flex gap-3 border-b border-line bg-ne-soft/50 px-4 py-3 text-[13px]">
      <Hourglass size={16} className="mt-0.5 shrink-0 text-ne" aria-hidden />
      <p className="max-w-[75ch]">
        <span className="font-medium text-ne">Hết ngân sách điều tra.</span> Mỗi cụm được tối đa {BUDGET.questions} câu hỏi, {BUDGET.toolCalls} lần gọi tool và {BUDGET.seconds} giây.{" "}
        {skipped.size} câu chưa được hỏi nên agent không kết luận lành tính; cụm cần analyst xem tiếp.
      </p>
    </div>
  );
}

const ANSWER_TONE: Record<string, string> = {
  YES: "bg-panel text-ink ring-1 ring-line-strong",
  NO: "bg-panel-2 text-muted ring-1 ring-line",
  UNKNOWN: "bg-ne-soft text-ne",
};

const HYPOTHESIS_TEXT: Record<string, string> = {
  malicious: "kiểm hướng tấn công",
  benign: "kiểm hướng lành tính",
  context: "tham khảo, không đủ để đóng",
};

/** Chuỗi điều tra của cụm ngoài family: câu hỏi của template → bằng chứng → câu trả lời YES / NO / UNKNOWN. */
export function TemplateInvestigation({ verdict, ledger, ruleId }: { verdict: Verdict; ledger: Evidence[]; ruleId: string }) {
  const answers = verdict.answers ?? [];
  const templateId = (answers[0]?.question_id ?? ledger[0]?.question_id ?? "").split("#")[0] || null;
  const [template, setTemplate] = useState<QuestionTemplate | null>(null);

  useEffect(() => {
    if (!templateId) return;
    api.template(templateId).then(setTemplate).catch(() => setTemplate(null));
  }, [templateId]);

  if (!templateId)
    return (
      <Section title="Chuỗi điều tra">
        <div className="max-w-[75ch] px-4 py-4 text-[13.5px]">
          <p>Rule {ruleId} không thuộc family nào và chưa có template điều tra được duyệt, nên agent không có câu hỏi để hỏi và không đưa ra kết luận.</p>
          <p className="mt-2 text-muted">Cụm chuyển cho analyst xem tay. Khi Lead duyệt một template cho rule này, lần triage sau sẽ có câu hỏi và bằng chứng ở đây.</p>
        </div>
      </Section>
    );

  const questionOf = (qid: string) => template?.questions.find((q) => `${template.template_id}#${q.id}` === qid);
  const answerOf = (qid: string) => answers.find((a) => a.question_id === qid)?.answer ?? "UNKNOWN";
  const ids = template ? template.questions.map((q) => `${template.template_id}#${q.id}`) : Array.from(new Set([...answers.map((a) => a.question_id), ...ledger.map((e) => e.question_id)]));
  const evidenceOf = (qid: string) => ledger.filter((e) => e.question_id === qid);

  return (
    <Section title="Chuỗi điều tra theo template" aside={<span className="font-mono text-[13px] text-muted">{template ? `${template.template_id} v${template.version ?? "?"}` : templateId}</span>}>
      <BudgetNotice ledger={ledger} />
      <ol className="divide-y divide-line">
        {ids.map((qid, i) => {
          const q = questionOf(qid);
          const answer = answerOf(qid);
          const ev = evidenceOf(qid);
          const reading = q?.interpretation && ev[0] ? q.interpretation[ev[0].status] : undefined;
          return (
            <li key={qid}>
              <details className="group">
                <summary className="grid cursor-pointer list-none grid-cols-[28px_1fr_16px] items-start gap-3 px-4 py-3 hover:bg-panel-2 [&::-webkit-details-marker]:hidden">
                  <span className={cx("mt-0.5 flex h-6 w-6 items-center justify-center rounded-full font-mono text-[13px] font-medium", answer === "UNKNOWN" ? "bg-ne-soft text-ne" : "bg-signal-soft text-signal")}>{i + 1}</span>
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
                      <p className="font-medium">
                        {q?.text ?? qid}
                        {q?.required && <span className="ml-1.5 text-[13px] font-normal text-muted">bắt buộc</span>}
                      </p>
                      <span className={cx("rounded-[4px] px-1.5 font-mono text-[13px] font-medium", ANSWER_TONE[answer] ?? ANSWER_TONE.UNKNOWN)}>{answer}</span>
                    </div>
                    <div className="mt-1 flex flex-wrap gap-x-3 gap-y-1 text-[13px] text-muted">
                      {q && <span>{HYPOTHESIS_TEXT[q.hypothesis] ?? q.hypothesis}</span>}
                      <span className="flex flex-wrap gap-1.5 font-mono text-[13px]">
                        {ev.length === 0
                          ? "không có bằng chứng"
                          : ev.map((e) => (
                              <span key={e.evidence_id}>
                                {e.evidence_id} <StatusChip status={e.status} />
                              </span>
                            ))}
                      </span>
                    </div>
                  </div>
                  <ChevronDown size={16} className="mt-1 text-muted transition-transform group-open:rotate-180" aria-hidden />
                </summary>
                <div className="space-y-2 px-4 pb-4 pl-[56px]">
                  {reading && <p className="text-[13px] text-ink-2">{reading}</p>}
                  {ev.map((e) => (
                    <EvidenceCard key={e.evidence_id} e={e} />
                  ))}
                </div>
              </details>
            </li>
          );
        })}
      </ol>
    </Section>
  );
}

/** Confidence của Classifier so với ngưỡng routing quy tắc 4 (dưới ngưỡng thì vào Tier-2). */
export function ConfidenceMeter({ confidence, threshold }: { confidence: number; threshold: number }) {
  const below = confidence < threshold;
  const fmt = (n: number) => n.toLocaleString("vi-VN", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  return (
    <div>
      <div className="flex items-baseline justify-between text-[13px]">
        <span className="text-muted">Confidence của Classifier</span>
        <span className={cx("font-mono font-medium", below ? "text-ne" : "text-ink")}>{fmt(confidence)}</span>
      </div>
      <div
        className="relative mt-1.5 h-2 rounded-[3px] bg-panel-2 ring-1 ring-line ring-inset"
        role="meter"
        aria-valuemin={0}
        aria-valuemax={1}
        aria-valuenow={confidence}
        aria-label={`Confidence ${fmt(confidence)}, ngưỡng ${fmt(threshold)}`}
      >
        <div className={cx("h-full rounded-[3px]", below ? "bg-ne" : "bg-ink-2")} style={{ width: `${Math.max(0, Math.min(1, confidence)) * 100}%` }} />
        <div className="absolute -top-1 -bottom-1 w-px bg-ink" style={{ left: `${threshold * 100}%` }} aria-hidden />
      </div>
      <p className="mt-1.5 text-[13px] text-muted">
        {below ? `Dưới ngưỡng ${fmt(threshold)}: cụm vào hàng đợi Tier-2.` : `Đạt ngưỡng ${fmt(threshold)} của routing.`}
      </p>
    </div>
  );
}

const CRIT_ORDER: Criticality[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
const CRIT_COLOR: Record<Criticality, string> = { CRITICAL: "bg-sev-critical", HIGH: "bg-sev-high", MEDIUM: "bg-sev-medium", LOW: "bg-sev-low" };
const CRIT_TEXT: Record<Criticality, string> = { CRITICAL: "trọng yếu", HIGH: "cao", MEDIUM: "trung bình", LOW: "thấp" };

/** Máy khác cùng zone với host của cụm (tool blast_radius, CMDB giả lập). */
export function BlastRadiusPanel({ clusterId }: { clusterId: string }) {
  const [data, setData] = useState<BlastRadius | null>(null);
  const [note, setNote] = useState<string | null>(null);

  useEffect(() => {
    setData(null);
    setNote(null);
    api
      .blastRadius(clusterId)
      .then(setData)
      .catch((err) => setNote(err instanceof ApiError ? err.message : "Không tải được phạm vi ảnh hưởng"));
  }, [clusterId]);

  return (
    <section className="rounded-xl border border-line bg-panel p-4 text-[13px]">
      <h2 className="flex items-center gap-1.5 text-[14px] font-semibold">
        <Radar size={15} className="text-muted" aria-hidden /> Phạm vi ảnh hưởng
      </h2>
      {note ? (
        <p className="mt-2 text-muted">{note}</p>
      ) : !data ? (
        <p className="mt-2 text-muted">Đang tính…</p>
      ) : (
        <>
          <p className="mt-2 leading-relaxed">
            {data.peer_count === 0 ? (
              <>Không có máy nào khác trong zone <span className="font-mono">{data.zone}</span> của host này.</>
            ) : (
              <>
                <span className="font-mono text-[15px] font-semibold">{num(data.peer_count)}</span> máy khác cùng zone <span className="font-mono">{data.zone}</span> có thể bị ảnh hưởng nếu host bị chiếm.
              </>
            )}
          </p>
          {data.peer_count > 0 && (
            <>
              <div className="mt-3 flex h-2.5 gap-px overflow-hidden rounded-[3px]" aria-hidden>
                {CRIT_ORDER.filter((k) => data.by_criticality[k] > 0).map((k) => (
                  <span key={k} className={CRIT_COLOR[k]} style={{ flexGrow: data.by_criticality[k] }} />
                ))}
              </div>
              <ul className="mt-2 grid grid-cols-2 gap-x-3 gap-y-1 text-[13px]">
                {CRIT_ORDER.map((k) => (
                  <li key={k} className={cx("flex items-center justify-between gap-2", data.by_criticality[k] === 0 && "text-muted")}>
                    <span className="flex items-center gap-1.5">
                      <span className={cx("h-2 w-2 rounded-[2px]", CRIT_COLOR[k])} aria-hidden />
                      {CRIT_TEXT[k]}
                    </span>
                    <span className="font-mono">{num(data.by_criticality[k])}</span>
                  </li>
                ))}
              </ul>
            </>
          )}
          {data.crown_jewel_peers > 0 && (
            <p className="mt-3 flex items-center gap-1.5 font-medium">
              <Crown size={13} className="text-sev-critical" aria-hidden /> {num(data.crown_jewel_peers)} máy chứa tài sản quan trọng nhất
            </p>
          )}
          {data.host_is_sensor && <p className="mt-3 rounded-md bg-panel-2 px-3 py-2 text-[13px] text-ink-2">Host là cảm biến Suricata, không phải máy bị tấn công. Số trên là zone của cảm biến; xem IP đích trong alert để biết máy thật.</p>}
          <p className="mt-3 text-[13px] text-muted">Số liệu từ CMDB giả lập ({data.context_tag}), zone gán theo vai trò máy.</p>
        </>
      )}
    </section>
  );
}
