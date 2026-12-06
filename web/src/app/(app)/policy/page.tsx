"use client";

import { ArrowRight } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Button, Modal, PageHeader, Section, Tag, VerdictBadge } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { local } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { EntailmentRow, PolicyReview, PolicySuggestion } from "@/lib/types";

const STATUS: Record<string, string> = { draft: "Nháp", approved: "Đã duyệt", retired: "Đã thay" };
const SOURCE: Record<string, string> = { manual: "Viết tay", suggested: "Từ gợi ý" };
const TH = "px-4 py-2.5 font-medium";
const THEAD = "border-b border-line bg-panel-2 text-[13px] font-semibold tracking-[0.05em] text-muted uppercase";

export default function PolicyPage() {
  const s = useSession();
  const [items, setItems] = useState<PolicyReview[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [pick, setPick] = useState<{ policy: PolicyReview; suggestion: PolicySuggestion } | null>(null);
  const [busy, setBusy] = useState(false);
  const allowed = s.can("policy:approve");

  const load = useCallback(async () => {
    try {
      setItems(await api.policyReview());
      setFailed(false);
    } catch (err) {
      s.fail(err);
      setFailed(true);
    }
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (allowed) void load();
  }, [allowed, load]);

  if (!allowed) return <PageHeader title="Duyệt policy" sub="Chỉ Tier-2 / Lead có quyền duyệt policy." />;

  const approve = async () => {
    if (!pick || busy) return;
    setBusy(true);
    try {
      const out = await api.approvePolicy(pick.policy.family, pick.suggestion.suggestion_id, pick.suggestion.policy_version);
      s.toast(`Đã duyệt ${out.family} v${out.version}. Lần triage tiếp theo dùng phiên bản này.`);
      setPick(null);
      await load();
    } catch (err) {
      s.fail(err);
      // Người khác vừa duyệt hoặc gợi ý không còn: đóng hộp thoại và lấy lại danh sách.
      if (err instanceof ApiError && err.status === 409) {
        setPick(null);
        await load();
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeader
        title="Duyệt policy"
        sub="Gợi ý sinh từ các lần analyst sửa verdict và chỉ theo hướng siết: bớt gợi ý đóng hoặc hạ xuống cần thêm bằng chứng. Duyệt tạo phiên bản mới, có audit và chạy ngay. Gợi ý chưa duyệt ở lại danh sách."
      />
      {items === null ? (
        failed ? (
          <div className="flex items-center gap-3">
            <p className="text-muted">Không tải được danh sách policy.</p>
            <Button onClick={() => void load()}>Thử lại</Button>
          </div>
        ) : (
          <p className="text-muted">Đang tải…</p>
        )
      ) : items.length === 0 ? (
        <p className="text-muted">Chưa có family nào có policy.</p>
      ) : (
        <div className="space-y-5">
          {items.map((p) => (
            <FamilyCard key={p.family} policy={p} onPick={(suggestion) => setPick({ policy: p, suggestion })} />
          ))}
        </div>
      )}

      <Modal open={pick !== null} onClose={() => !busy && setPick(null)} title="Duyệt gợi ý policy">
        {pick && (
          <>
            <p className="text-[13.5px] leading-relaxed">
              Dòng {pick.suggestion.row} của <span className="font-mono">{pick.policy.family}</span> v{pick.suggestion.policy_version} sẽ đổi như dưới đây trong một phiên bản mới. Các cụm đã có verdict không bị tính lại.
            </p>
            <div className="mt-3">
              <Change suggestion={pick.suggestion} />
            </div>
            <div className="mt-5 flex justify-end gap-2">
              <Button onClick={() => setPick(null)} disabled={busy}>
                Để sau
              </Button>
              <Button variant="primary" onClick={() => void approve()} disabled={busy}>
                {busy ? "Đang duyệt…" : "Duyệt"}
              </Button>
            </div>
          </>
        )}
      </Modal>
    </>
  );
}

function FamilyCard({ policy: p, onPick }: { policy: PolicyReview; onPick: (s: PolicySuggestion) => void }) {
  return (
    <Section
      title={<span className="font-mono">{p.family}</span>}
      aside={
        <div className="flex flex-wrap items-center justify-end gap-1.5">
          <Tag tone="signal">Đang chạy v{p.version}</Tag>
          <Tag>{p.source === "db" ? `Bản Lead duyệt (file v${p.file_version})` : "Theo file"}</Tag>
        </div>
      }
    >
      <p className="px-4 pt-3 text-[13px] leading-relaxed text-ink-2">{p.description}</p>
      {p.db_status === "stale" && <Note>Bản Lead duyệt v{p.db_version} đã nghỉ vì file v{p.file_version} bằng hoặc mới hơn.</Note>}
      {p.db_status === "broken" && (
        <Note>
          Bản Lead duyệt v{p.db_version} không chạy được nên đang dùng file: {p.db_error}
        </Note>
      )}
      {p.ignored_feedback > 0 && <Note>{p.ignored_feedback} feedback không được tính vì không rõ thuộc bản Lead duyệt cũ hay file (cùng số phiên bản, khác nội dung).</Note>}

      <div className="space-y-3 px-4 py-4">
        {p.suggestions.length === 0 ? (
          <p className="text-[13px] text-muted">Không có gợi ý cho phiên bản này. Gợi ý xuất hiện khi analyst sửa verdict của một dòng luật từ 3 lần và chiếm ít nhất một nửa số quyết định.</p>
        ) : (
          p.suggestions.map((x) => (
            <div key={x.suggestion_id} className="rounded-xl border border-line p-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="text-[13px]">
                  <div className="font-semibold">Dòng luật {x.row}</div>
                  <div className="mt-0.5 text-muted">
                    Analyst sửa {x.override_count} trên {x.decisions} quyết định
                  </div>
                </div>
                <Button variant="primary" onClick={() => onPick(x)}>
                  Xem và duyệt
                </Button>
              </div>
              <div className="mt-3">
                <Change suggestion={x} />
              </div>
            </div>
          ))
        )}
      </div>

      <details className="border-t border-line">
        <summary className="cursor-pointer px-4 py-3 text-[13px] font-medium">Câu hỏi và rule ({p.questions.length} câu)</summary>
        <div className="overflow-x-auto border-t border-line">
          <table className="w-full min-w-[720px] text-left text-[13px]">
            <thead className={THEAD}>
              <tr>
                <th className={TH}>Câu</th>
                <th className={TH}>Nội dung</th>
                <th className={TH}>Rule được hỏi</th>
                <th className={TH}>Duyệt bởi</th>
              </tr>
            </thead>
            <tbody>
              {p.questions.map((c) => (
                <tr key={c.question_id} className="border-b border-line align-top last:border-0">
                  <td className="px-4 py-2.5 font-mono">{c.question_id}</td>
                  <td className="px-4 py-2.5">{c.text}</td>
                  <td className="px-4 py-2.5">
                    <div className="flex flex-wrap gap-1">
                      {c.rules.map((r) => {
                        const ok = c.approved_for_rules === null || c.approved_for_rules.includes(r);
                        return (
                          <Tag key={r} tone={ok ? "muted" : "ne"} title={ok ? undefined : "Chưa duyệt câu này cho rule"}>
                            {ok ? r : `${r} chưa duyệt`}
                          </Tag>
                        );
                      })}
                    </div>
                  </td>
                  <td className="px-4 py-2.5">
                    {c.approved_by ?? "—"}
                    {c.approved_for_rules === null && <div className="text-[13px] text-muted">không khai báo theo rule</div>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>

      <details className="border-t border-line">
        <summary className="cursor-pointer px-4 py-3 text-[13px] font-medium">Lịch sử phiên bản Lead duyệt ({p.history.length})</summary>
        {p.history.length === 0 ? (
          <p className="border-t border-line px-4 py-3 text-[13px] text-muted">Chưa duyệt gợi ý nào cho family này.</p>
        ) : (
          <div className="overflow-x-auto border-t border-line">
            <table className="w-full min-w-[560px] text-left text-[13px]">
              <thead className={THEAD}>
                <tr>
                  <th className={TH}>Phiên bản</th>
                  <th className={TH}>Trạng thái</th>
                  <th className={TH}>Nguồn</th>
                  <th className={TH}>Người duyệt</th>
                  <th className={TH}>Lúc</th>
                </tr>
              </thead>
              <tbody>
                {p.history.map((h) => (
                  <tr key={h.version} className="border-b border-line last:border-0">
                    <td className="tabular px-4 py-2.5">v{h.version}</td>
                    <td className="px-4 py-2.5">{STATUS[h.status]}</td>
                    <td className="px-4 py-2.5">{SOURCE[h.source]}</td>
                    <td className="px-4 py-2.5">{h.approved_by ?? "—"}</td>
                    <td className="px-4 py-2.5">{local(h.approved_at ?? h.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </details>
    </Section>
  );
}

function Note({ children }: { children: React.ReactNode }) {
  return <p className="px-4 pt-2 text-[13px] leading-relaxed text-ne">{children}</p>;
}

function Change({ suggestion: x }: { suggestion: PolicySuggestion }) {
  return (
    <div className="rounded-xl bg-panel-2 px-4 py-3">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2 text-[13px]">
        <Outcome row={x.before} />
        <ArrowRight size={15} className="text-muted" aria-label="đổi thành" />
        <Outcome row={x.after} />
      </div>
      <ul className="mt-2.5 space-y-0.5 font-mono text-[13px] text-ink-2">
        {Object.entries(x.before.when ?? {}).map(([k, v]) => (
          <li key={k} className="break-words">
            {k} = {Array.isArray(v) ? v.join(" | ") : v}
          </li>
        ))}
      </ul>
      {x.before.note && <p className="mt-2 text-[13px] text-muted">{x.before.note}</p>}
    </div>
  );
}

function Outcome({ row }: { row: EntailmentRow }) {
  return (
    <span className="inline-flex items-center gap-2">
      {row.verdict && <VerdictBadge v={row.verdict} />}
      {row.verdict !== "NEEDS_EVIDENCE" && row.priority && <span className="font-mono text-[13px]">{row.priority}</span>}
      <span className="text-ink-2">{row.close_suggestion ? "gợi ý đóng" : "không gợi ý đóng"}</span>
    </span>
  );
}
