"use client";

// Investigation Summary dạng gọn (D13), theo thứ tự đọc của trang alert SOC (lý do một câu ở đầu, vài trường cần xem
// trước, chi tiết mở khi cần): kết luận (conclusion.text nguyên văn); điều bảng luật đang chờ (chỉ tham khảo); mọi câu đã hỏi;
// mục còn thiếu không gắn câu hỏi và bước kiểm tiếp. Nhận định, timeline, độ phủ,
// nguồn nằm trong sheet bên phải. Quy tắc D13: không có "đã xác minh", ABSENCE_IN_SCOPE chỉ là "không quan sát thấy
// trong phạm vi", NEEDS_EVIDENCE không có nút hay gợi ý đóng, không render HTML / Markdown từ log.

import { Info, Lightbulb, Maximize2, MoreHorizontal, TriangleAlert } from "lucide-react";
import { useMemo, useState } from "react";
import UseAnimations from "react-useanimations";
import type { Animation } from "react-useanimations";
import alertTriangle from "react-useanimations/lib/alertTriangle";
import checkCircle from "react-useanimations/lib/checkCircle";
import clock from "react-useanimations/lib/clock";
import copyAnim from "react-useanimations/lib/copy";
import fileText from "react-useanimations/lib/fileText";
import list from "react-useanimations/lib/list";
import messageSquare from "react-useanimations/lib/messageSquare";
import { Accordion, AccordionItem, DropMenu, Pop, Sheet, Tip } from "@/components/overlay";
import { Button, cx } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { ts } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { FactSlot, InvestigationSummary, NextCheck, Policy, UnresolvedItem } from "@/lib/types";
import { ClaimLists } from "./claims";
import { AttentionChip } from "./conclusion";
import { CoverageList } from "./coverage";
import { NE_REASON_TEXT, UNRESOLVED_TEXT, WARNING_TEXT, slotShort } from "./labels";
import { SummaryTimeline } from "./timeline";
import { ConditionRow, buildTrail } from "./trail";

type Section = "claims" | "unresolved" | "timeline" | "coverage" | "source";

const LABEL_TEXT: Record<string, string> = {
  NEEDS_EVIDENCE: "Chưa kết luận",
  TP: "Tấn công thật",
  FP: "Báo động nhầm",
  BTP: "Đúng luật nhưng lành tính",
};

export function SummaryBrief({
  summary: s,
  policy,
  factSlots,
  ruleId,
}: {
  summary: InvestigationSummary;
  policy: Policy | null;
  factSlots?: Record<string, FactSlot> | null;
  ruleId: string;
}) {
  const [open, setOpen] = useState(false);
  const [sections, setSections] = useState<string[]>(["claims"]);
  const openAt = (sec: Section) => {
    setSections((cur) => (cur.includes(sec) ? cur : [...cur, sec]));
    setOpen(true);
  };
  const copy = useCopyMarkdown(s.cluster_id);

  const snap = s.verdict_snapshot;
  const ne = snap.label === "NEEDS_EVIDENCE";
  const { nodes, closing } = useMemo(() => buildTrail(s, policy, { factSlots, ruleId }), [s, policy, factSlots, ruleId]);
  // Điều kiện của dòng gợi ý đóng gần nhất: đang chờ trước, đã khớp sau; câu không thuộc dòng đó xếp riêng.
  const conds = [...nodes.filter((n) => n.role === "blocks"), ...nodes.filter((n) => n.role === "meets")];
  const others = nodes.filter((n) => n.role === "other");
  const tied = new Set(nodes.flatMap((n) => n.unresolved.map((u) => u.statement_id)));
  const loose = s.unresolved.filter((u) => !tied.has(u.statement_id));
  const claims = [...s.evidence_assessment.supports_attack, ...s.evidence_assessment.against_attack, ...s.evidence_assessment.neutral];
  const ran = s.coverage.questions.filter((x) => x.status !== "NOT_RUN").length;
  // totals = số mục trước khi cắt (CLAIMS_TRUNCATED); bản summary cũ không có trường này
  const t = s.totals;
  const claimTotal = t ? t.supports_attack + t.against_attack + t.neutral : claims.length;
  const claimMeta = claimTotal > claims.length ? `${claims.length}/${claimTotal}, đã cắt` : `${claims.length}`;
  const unresolvedMeta = t && t.unresolved > s.unresolved.length ? `${s.unresolved.length}/${t.unresolved}, đã cắt` : `${s.unresolved.length}`;
  // Lý do: conclusion.text nguyên văn của builder (D13, không tự diễn giải); ghi chú dòng luật nằm trong tooltip R{n}.
  const row = snap.matched_row && policy?.version === snap.policy_version ? policy.entailment[snap.matched_row - 1] : undefined;
  const reason = s.conclusion.text;

  return (
    <section className="rounded-xl border border-line bg-panel" aria-label="Tóm tắt điều tra">
      {/* Đầu: kết luận + lý do một câu + thao tác */}
      <header className="flex flex-wrap items-start gap-3 px-4 pt-4 pb-4 sm:flex-nowrap sm:px-5">
        <span className={cx("mt-0.5 flex h-10 w-10 shrink-0 items-center justify-center rounded-[2px] text-white", ne ? "bg-alert-tile" : "bg-signal")}>
          <UseAnimations animation={ne ? alertTriangle : checkCircle} size={22} loop={1} autoplay strokeColor="currentColor" />
        </span>
        <div className="min-w-0 flex-1 basis-[calc(100%-52px)] sm:basis-auto">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-[18px] leading-tight font-semibold">{LABEL_TEXT[snap.label] ?? snap.label}</h2>
            {snap.ne_reason && <AttentionChip attention={snap.ne_reason.attention} />}
          </div>
          <p className="mt-1 max-w-[70ch] text-[14px] leading-snug text-ink-2">
            {reason}
            {row && snap.matched_row && (
              <Tip
                label={
                  <>
                    <span className="block">{`Dòng R${snap.matched_row} của bảng luật ${snap.family ?? ""} v${snap.policy_version ?? "?"}${snap.ne_reason ? ` · ${NE_REASON_TEXT[snap.ne_reason.code]}` : ""}`}</span>
                    {row.note && <span className="mt-1 block opacity-80">{row.note}</span>}
                  </>
                }
              >
                <span className="ml-1.5 cursor-help rounded-[4px] bg-panel-2 px-1 font-mono text-[13px] text-muted ring-1 ring-line">R{snap.matched_row}</span>
              </Tip>
            )}
          </p>
          {snap.downgraded_from && (
            <p className="mt-1.5 inline-flex items-center gap-1.5 rounded-md bg-ne-soft px-2 py-1 text-[13px] text-ne">
              <TriangleAlert size={14} aria-hidden />
              Verifier hạ từ {snap.downgraded_from} xuống NEEDS_EVIDENCE
            </p>
          )}
        </div>

        <div className="flex w-full shrink-0 items-center gap-1 sm:w-auto">
          {s.warnings.length > 0 && (
            <Pop
              align="end"
              trigger={
                <button className="inline-flex h-8 items-center gap-1.5 rounded-md px-2 text-[13px] text-muted hover:bg-panel-2 hover:text-ink focus-visible:outline-2 focus-visible:outline-signal">
                  <Info size={15} aria-hidden /> {s.warnings.length} lưu ý
                </button>
              }
            >
              <p className="mb-2 font-medium">Lưu ý về dữ liệu</p>
              <ul className="space-y-1.5 text-ink-2">
                {s.warnings.map((w) => (
                  <li key={w}>{WARNING_TEXT[w]}</li>
                ))}
              </ul>
            </Pop>
          )}
          <Button size="sm" onClick={() => openAt("claims")}>
            <Maximize2 size={14} /> Chi tiết
          </Button>
          <DropMenu
            label="Thao tác khác"
            trigger={
              <button className="flex h-8 w-8 items-center justify-center rounded-md text-muted hover:bg-panel-2 hover:text-ink focus-visible:outline-2 focus-visible:outline-signal">
                <MoreHorizontal size={18} />
              </button>
            }
            items={[
              { label: "Copy Markdown", icon: <UseAnimations animation={copyAnim} size={18} />, onSelect: copy },
              { label: "Độ phủ câu hỏi", icon: <UseAnimations animation={list} size={18} />, onSelect: () => openAt("coverage") },
              { label: "Nguồn và phiên bản", icon: <UseAnimations animation={fileText} size={18} />, onSelect: () => openAt("source") },
            ]}
          />
        </div>
      </header>

      {/* Điều bảng luật đang chờ (dòng gợi ý đóng gần nhất, chỉ tham khảo), rồi các câu còn lại */}
      <div className="border-t border-line">
        {closing && conds.length > 0 ? (
          <p className="px-5 pt-4 pb-2 text-[14px] font-medium">
            Điều bảng luật đang chờ
            <span className="ml-2 font-normal text-muted">chỉ để tham khảo · dòng R{closing.row}</span>
          </p>
        ) : (
          ne && (
            <p className="flex gap-2 px-5 pt-4 pb-2 text-[14px] text-ink-2">
              <Info size={16} className="mt-0.5 shrink-0 text-muted" aria-hidden />
              {snap.ne_reason?.code === "NO_CLOSING_ROW"
                ? "Bảng luật không có trường hợp lành tính cho loại cụm này, nên luôn cần người xem."
                : "Chưa đối chiếu được với bảng luật (policy đã đổi phiên bản hoặc chưa tải)."}
            </p>
          )
        )}
        <ul className="divide-y divide-line/70">
          {conds.map((n) => (
            <ConditionRow key={n.q.question_id} n={n} />
          ))}
        </ul>
        {closing && conds.length > 0 && ne && (
          <p className="flex gap-2 border-t border-line/70 px-5 py-2.5 text-[13px] text-muted">
            <Info size={15} className="mt-0.5 shrink-0" aria-hidden />
            Bảng luật không tự đóng cụm NEEDS_EVIDENCE. Khớp điều kiện chưa đủ để đóng; analyst quyết định.
          </p>
        )}
        {others.length > 0 && (
          <>
            <p className="px-5 pt-3 pb-1 text-[13px] text-muted">{conds.length ? "Câu khác agent đã hỏi" : `${others.length} câu agent đã hỏi`}</p>
            <ul className="divide-y divide-line/70 pb-1">
              {others.map((n) => (
                <ConditionRow key={n.q.question_id} n={n} />
              ))}
            </ul>
          </>
        )}
      </div>

      {/* Còn thiếu ngoài câu hỏi + bước tiếp */}
      {(loose.length > 0 || ne) && (
        <div className="flex flex-wrap items-center gap-2 border-t border-line px-5 py-3">
          {loose.map((u) => (
            <LooseToken key={u.statement_id} u={u} />
          ))}
          {s.next_checks.length ? (
            s.next_checks.map((c, i) => <NextCheckToken key={c.check_id} c={c} n={i + 1} />)
          ) : (
            ne && (
              <span className="inline-flex items-center gap-1.5 text-[13px] text-muted">
                <Lightbulb size={15} aria-hidden />
                Chưa có bước kiểm tiếp: {s.provenance.playbook_id ? "playbook không có bước cho mục còn thiếu" : "family này chưa có playbook"}
              </span>
            )
          )}
        </div>
      )}

      <footer className="flex flex-wrap items-center gap-1 border-t border-line px-3 py-2 text-[13px] text-muted">
        <FooterButton anim={messageSquare} onClick={() => openAt("claims")}>
          {claims.length} nhận định
        </FooterButton>
        <FooterButton anim={clock} onClick={() => openAt("timeline")}>
          {s.timeline.total} mốc thời gian
        </FooterButton>
        <FooterButton anim={list} onClick={() => openAt("coverage")}>
          {ran}/{s.coverage.questions.length} câu đã chạy
        </FooterButton>
        {snap.ne_reason?.retriage_after && <span className="px-2">triage lại sau {ts(snap.ne_reason.retriage_after)} UTC</span>}
        <span className="ml-auto px-2">snapshot {ts(s.snapshot_at)} UTC</span>
      </footer>

      <Sheet open={open} onOpenChange={setOpen} title="Chi tiết điều tra" sub={<span className="font-mono">{s.cluster_id}</span>} width="w-[min(720px,100vw)]">
        <Accordion value={sections} onValueChange={setSections}>
          <AccordionItem value="claims" title="Nhận định từ bằng chứng" meta={claimMeta}>
            <ClaimLists summary={s} bare />
          </AccordionItem>
          <AccordionItem value="unresolved" title="Còn thiếu" meta={unresolvedMeta}>
            <UnresolvedList items={s.unresolved} />
          </AccordionItem>
          <AccordionItem value="timeline" title="Timeline" meta={`${s.timeline.items.length}/${s.timeline.total}`}>
            <SummaryTimeline summary={s} bare />
          </AccordionItem>
          <AccordionItem value="coverage" title="Độ phủ câu hỏi" meta={`${ran}/${s.coverage.questions.length}`}>
            <CoverageList nodes={nodes} dns={s.coverage.dns_queries_status} />
          </AccordionItem>
          <AccordionItem value="source" title="Nguồn và phiên bản">
            <SourceInfo s={s} />
          </AccordionItem>
        </Accordion>
      </Sheet>
    </section>
  );
}

/* ───────────── Token ───────────── */

const tokenCls = "inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-[13px] leading-tight focus-visible:outline-2 focus-visible:outline-signal";

function LooseToken({ u }: { u: UnresolvedItem }) {
  return (
    <Pop
      trigger={
        <button className={cx(tokenCls, "border-ne/40 bg-ne-soft text-ink hover:border-ne")}>
          <TriangleAlert size={14} className="text-ne" aria-hidden />
          {u.slot ? slotShort(u.slot) : UNRESOLVED_TEXT[u.reason]}
        </button>
      }
    >
      <p className="font-medium">{UNRESOLVED_TEXT[u.reason]}</p>
      <p className="mt-1.5 leading-relaxed text-ink-2">{u.text}</p>
      <p className="mt-1.5 leading-relaxed text-ink-2">{u.why_it_matters}</p>
    </Pop>
  );
}

function NextCheckToken({ c, n }: { c: NextCheck; n: number }) {
  return (
    <Pop
      trigger={
        <button className={cx(tokenCls, "border-signal/30 bg-signal-soft text-ink hover:border-signal")}>
          <Lightbulb size={14} className="text-signal" aria-hidden />
          <span className="font-mono text-muted">{n}</span>
          <span className="max-w-[36ch] truncate">{c.text}</span>
          {!c.available_in_dataset && <span className="text-muted">· nguồn ngoài</span>}
        </button>
      }
    >
      <p className="font-medium leading-snug">{c.text}</p>
      <p className="mt-2 text-muted">Dữ liệu cần</p>
      <p className="mt-0.5">{c.data_needed}</p>
      <p className="mt-2 text-muted">
        {c.available_in_dataset ? "Có trong dataset" : "Cần nguồn ngoài AIT-ADS"} · theo {slotShort(c.trigger.slot)} · playbook v{c.playbook_version}
      </p>
    </Pop>
  );
}

function FooterButton({ anim, onClick, children }: { anim: Animation; onClick: () => void; children: React.ReactNode }) {
  return (
    <UseAnimations
      animation={anim}
      interaction="hover-replay"
      size={17}
      render={(ev, an) => (
        <button
          {...ev}
          onClick={(e) => {
            ev.onClick(e);
            onClick();
          }}
          className="inline-flex h-8 items-center gap-1.5 rounded-md px-2 hover:bg-panel-2 hover:text-ink focus-visible:outline-2 focus-visible:outline-signal"
        >
          <span {...an} />
          {children}
        </button>
      )}
    />
  );
}

/* ───────────── Trong sheet ───────────── */

function UnresolvedList({ items }: { items: UnresolvedItem[] }) {
  if (!items.length) return <p className="px-5 text-[13px] text-muted">Không có mục nào.</p>;
  return (
    <ul className="space-y-2 px-5">
      {items.map((u) => (
        <li key={u.statement_id} className="flex gap-3 rounded-xl border border-line px-3.5 py-3">
          <TriangleAlert size={16} className="mt-0.5 shrink-0 text-ne" aria-hidden />
          <div className="min-w-0 text-[13px]">
            <p className="font-medium">
              {slotShort(u.slot)} <span className="font-normal text-ne">· {UNRESOLVED_TEXT[u.reason]}</span>
            </p>
            <p className="mt-1 leading-relaxed text-ink-2">{u.why_it_matters}</p>
          </div>
        </li>
      ))}
    </ul>
  );
}

function SourceInfo({ s }: { s: InvestigationSummary }) {
  const p = s.provenance;
  const rows: [string, React.ReactNode][] = [
    ["Run", <span key="r" className="font-mono">{s.run_id}</span>],
    ["Snapshot", `${ts(s.snapshot_at)} UTC`],
    ["Policy", `${p.policy_id ?? "—"} v${p.policy_version_used ?? "?"} (verdict dùng v${s.verdict_snapshot.policy_version ?? "?"})`],
    ["Playbook", p.playbook_id ? `${p.playbook_id} v${p.playbook_version}${p.playbook_reviewed_by ? `, review bởi ${p.playbook_reviewed_by}` : ", chưa review"}` : "chưa có"],
    ["Builder", <span key="b" className="font-mono">{s.builder_version} · {s.inputs_hash.slice(0, 12)}…</span>],
  ];
  return (
    <div className="px-5">
      <dl className="grid grid-cols-[110px_1fr] gap-x-3 gap-y-2 text-[13px]">
        {rows.map(([k, v]) => (
          <div key={k} className="contents">
            <dt className="text-muted">{k}</dt>
            <dd className="min-w-0 break-words">{v}</dd>
          </div>
        ))}
      </dl>
      {s.warnings.length > 0 && (
        <ul className="mt-3 space-y-1 rounded-md bg-panel-2 px-3 py-2 text-[13px] text-ink-2">
          {s.warnings.map((w) => (
            <li key={w}>{WARNING_TEXT[w]}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

function useCopyMarkdown(clusterId: string) {
  const session = useSession();
  return async () => {
    try {
      await navigator.clipboard.writeText(await api.investigationSummaryMarkdown(clusterId));
      session.toast("Đã copy tóm tắt điều tra (Markdown)");
    } catch (err) {
      if (err instanceof ApiError) session.fail(err);
      else session.toast("Trình duyệt không cho copy vào clipboard", "error");
    }
  };
}
