"use client";

import { Frame } from "./frame";
// Nhận định từ bằng chứng (evidence_assessment). Cột "Ủng hộ / Chống attack" chỉ hiện khi có claim INTERPRETATION;
// OBSERVATION và ABSENCE_IN_SCOPE luôn ở nhóm trung lập. Không có nhãn "đã xác minh".

import { cx } from "@/components/ui";
import { ts } from "@/lib/format";
import type { ClaimScope, InvestigationSummary, SummaryClaim } from "@/lib/types";
import { ATTESTATION_TEXT, ATTESTATION_TITLE, CLAIM_TYPE_TEXT } from "./labels";
import { DocLink } from "./raw-alert";

function scopeText(s: ClaimScope): string {
  const window = s.window_from || s.window_to ? `, cửa sổ ${ts(s.window_from)} – ${ts(s.window_to)} UTC` : ", không giới hạn cửa sổ";
  return `${s.tool}/${s.query_template}${window}`;
}

function ClaimCard({ c }: { c: SummaryClaim }) {
  return (
    <li className="px-4 py-3">
      <div className="flex flex-wrap items-center gap-1.5">
        <span
          className={cx(
            "rounded-[4px] px-1.5 text-[13px]",
            c.claim_type === "INTERPRETATION" ? "bg-panel text-ink font-medium ring-1 ring-line-strong" : "bg-panel-2 text-muted ring-1 ring-line",
          )}
          title={c.claim_type}
        >
          {CLAIM_TYPE_TEXT[c.claim_type]}
        </span>
        <span
          className={cx("rounded-[4px] px-1.5 text-[13px]", c.attestation === "VERDICT_REFERENCED_PASS" ? "bg-signal-soft text-signal" : "border border-dashed border-line-strong text-muted")}
          title={ATTESTATION_TITLE[c.attestation]}
        >
          {ATTESTATION_TEXT[c.attestation]}
        </span>
        {c.slot && (
          <span className="rounded-[4px] bg-panel-2 px-1.5 font-mono text-[13px] ring-1 ring-line">
            <span className="text-muted">{c.slot} = </span>
            {c.slot_value ?? "—"}
          </span>
        )}
      </div>
      <p className="mt-1.5 text-[13.5px] leading-relaxed">{c.text}</p>
      {c.claim_type === "ABSENCE_IN_SCOPE" && c.scope && (
        <p className="mt-0.5 text-[13px] text-ink-2">
          Phạm vi đã truy vấn: <span className="font-mono">{scopeText(c.scope)}</span>. Ngoài phạm vi này chưa được kiểm.
        </p>
      )}
      {c.mapping_id && <p className="mt-0.5 font-mono text-[13px] text-muted">mapping {c.mapping_id}</p>}
      <div className="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[13px]">
        {c.sources.map((s) => (
          <span key={`${s.evidence_id}-${s.doc_id}-${s.field}`} className="inline-flex items-center gap-1">
            <DocLink docId={s.doc_id} index={s.index} evidenceId={s.evidence_id} />
            <span className="font-mono text-muted">trường {s.field}</span>
          </span>
        ))}
        {c.evidence_ids.map((e) => (
          <span key={e} className="rounded-[4px] bg-signal-soft px-1.5 font-mono text-signal">
            {e}
          </span>
        ))}
      </div>
    </li>
  );
}

function ClaimList({ title, items, empty }: { title: string; items: SummaryClaim[]; empty: string }) {
  return (
    <div className="min-w-0">
      <h3 className="border-b border-line bg-panel-2 px-4 py-2 text-[13px] font-medium text-ink-2">
        {title} <span className="font-mono text-muted">{items.length}</span>
      </h3>
      {items.length === 0 ? (
        <p className="px-4 py-3 text-[13px] text-muted">{empty}</p>
      ) : (
        <ul className="divide-y divide-line">
          {items.map((c) => (
            <ClaimCard key={c.statement_id} c={c} />
          ))}
        </ul>
      )}
    </div>
  );
}

export function ClaimLists({ summary, bare }: { summary: InvestigationSummary; bare?: boolean }) {
  const { supports_attack, against_attack, neutral } = summary.evidence_assessment;
  const hasInterpretation = [...supports_attack, ...against_attack].some((c) => c.claim_type === "INTERPRETATION");
  const total = supports_attack.length + against_attack.length + neutral.length;
  return (
    <Frame bare={bare}
 title="Nhận định từ bằng chứng" aside={<span className="text-[13px] text-muted">{total} nhận định, mỗi nhận định trỏ về evidence</span>}>
      {total === 0 ? (
        <p className="px-4 py-4 text-[13px] text-muted">Chưa có nhận định nào rút được từ bằng chứng của run này.</p>
      ) : (
        <>
          {hasInterpretation && (
            <div className="grid border-b border-line md:grid-cols-2 md:divide-x md:divide-line">
              <ClaimList title="Ủng hộ giả thuyết tấn công" items={supports_attack} empty="Không có diễn giải nào." />
              <ClaimList title="Chống giả thuyết tấn công" items={against_attack} empty="Không có diễn giải nào." />
            </div>
          )}
          <ClaimList title="Trung lập (quan sát, không quan sát thấy trong phạm vi)" items={neutral} empty="Không có." />
        </>
      )}
    </Frame>
  );
}
