"use client";

// Chi tiết một phiên bản mục context: phạm vi, khẳng định, bằng chứng (chỉ fields_used / locator / sha256, không cấu hình thô),
// vòng đời, lịch sử sự kiện bất biến, và hiệu lực thực tính cho một yêu cầu cụ thể (host, điểm quan sát, path) tại một thời điểm.

import { ArrowLeft, CircleCheck, CircleX } from "lucide-react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";
import { StatusTag } from "@/components/context";
import { Button, Section, Tag } from "@/components/ui";
import { ApiError, api } from "@/lib/api";
import { EVENT_LABEL, KIND_LABEL, claimSummary, displayStatus, expiresSoon, reasonText, who } from "@/lib/context";
import { local } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { ContextEnvelope, ContextEvent } from "@/lib/types";

const PROVENANCE: Record<string, string> = {
  OBSERVED: "quan sát từ cấu hình thu thập",
  DECLARED: "người khai báo",
  INFERRED: "suy ra, chưa kiểm chứng",
  APPROVED: "đã duyệt",
};

export default function ContextItemPage() {
  const { id } = useParams<{ id: string }>();
  const s = useSession();
  const [env, setEnv] = useState<ContextEnvelope | null>(null);
  const [history, setHistory] = useState<ContextEvent[] | null>(null);
  const [missing, setMissing] = useState(false);

  useEffect(() => {
    api.contextItem(id).then(setEnv, (err) => (err instanceof ApiError && err.status === 404 ? setMissing(true) : s.fail(err)));
    api.contextHistory(id).then(setHistory, () => setHistory([]));
  }, [id]); // eslint-disable-line react-hooks/exhaustive-deps

  if (missing)
    return (
      <div className="mx-auto max-w-[60ch] py-16 text-center">
        <h1 className="text-[20px] font-semibold">Không mở được mục này</h1>
        <p className="mt-2 text-[14px] leading-relaxed text-ink-2">Mục không tồn tại, hoặc bạn chưa được cấp quyền đọc loại context và host của nó. Nhờ Admin kiểm tra quyền nếu bạn cần xem.</p>
        <Link href="/context" className="mt-5 inline-flex h-9 items-center gap-1.5 rounded-xl border border-line-strong px-3.5 text-[13px] hover:bg-panel-2">
          <ArrowLeft size={14} aria-hidden /> Về Context Registry
        </Link>
      </div>
    );
  if (!env) return <p className="py-16 text-center text-[13px] text-muted">Đang tải…</p>;

  const { item } = env;
  const status = displayStatus(item);
  const meId = s.me?.id;

  return (
    <div>
      <div className="mb-6">
        <div className="flex flex-wrap items-center gap-2 text-[13px] text-muted">
          <span>{KIND_LABEL[item.kind]}</span>
          <span aria-hidden>·</span>
          <span className="font-mono">{item.environment}</span>
          <span aria-hidden>·</span>
          <span className="font-mono">
            {item.lineage_id} v{item.version}
          </span>
        </div>
        <h1 className="mt-1.5 text-[24px] font-semibold tracking-[-0.02em] break-words">{claimSummary(item) || item.id}</h1>
        <div className="mt-2.5 flex flex-wrap items-center gap-2">
          <StatusTag status={status} />
          {expiresSoon(item) && <Tag tone="ne">Hết hạn trong 14 ngày</Tag>}
          {item.bundle_id && <Tag>Bó {item.bundle_id}</Tag>}
        </div>
      </div>

      {(item.status === "CANDIDATE" || item.status === "UNDER_REVIEW") && (
        <p className="mb-5 rounded-xl border border-ne/40 bg-ne-soft px-4 py-3 text-[13.5px] text-ne">
          Mục chưa được duyệt nên <b>chưa có hiệu lực</b>: triage không dùng nó để đóng alert.
        </p>
      )}

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="min-w-0 space-y-5">
          <Section title="Khẳng định và phạm vi">
            <dl className="grid gap-x-6 px-4 py-2 text-[13px] sm:grid-cols-[160px_minmax(0,1fr)]">
              {Object.entries(item.claim).map(([k, v]) => (
                <Row key={k} k={k} v={v} />
              ))}
              {Object.entries(item.scope).map(([k, v]) => (
                <Row key={`scope.${k}`} k={`phạm vi: ${SCOPE_LABEL[k] ?? k}`} v={v} />
              ))}
              {!!item.requires?.length && <Row k="phụ thuộc" v={item.requires.map((r) => `${KIND_LABEL[r.kind as keyof typeof KIND_LABEL] ?? r.kind} (${Object.values(r.selector).join(", ")})`)} />}
            </dl>
          </Section>

          <Section title="Bằng chứng" aside={<span className="text-[13px] text-muted">chỉ trường đã dùng và băm, không hiện cấu hình gốc</span>}>
            <ul>
              {item.evidence.map((e) => (
                <li key={e.evidence_id} className="border-b border-line/70 px-4 py-3 text-[13px] last:border-0">
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <span className="font-mono font-medium">{e.evidence_id}</span>
                    <span className="text-muted">
                      {e.source_type}
                      {e.extractor && ` · ${e.extractor}@${e.extractor_version ?? "?"}`}
                      {e.retrieved_at && ` · ${local(e.retrieved_at)}`}
                    </span>
                  </div>
                  <div className="mt-1 font-mono break-all text-ink-2">{e.locator}</div>
                  <div className="mt-1 font-mono text-muted" title={e.sha256}>
                    sha256 {e.sha256.slice(0, 16)}…
                  </div>
                  {!!e.fields_used?.length && (
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      {e.fields_used.map((f) => (
                        <Tag key={f}>{f}</Tag>
                      ))}
                    </div>
                  )}
                </li>
              ))}
            </ul>
          </Section>

          <Section title="Lịch sử">
            <ol>
              {history === null && <li className="px-4 py-6 text-center text-[13px] text-muted">Đang tải…</li>}
              {history?.map((e) => (
                <li key={e.seq} className="grid grid-cols-[48px_minmax(0,1fr)_auto] gap-3 border-b border-line/70 px-4 py-2.5 text-[13px] last:border-0">
                  <span className="text-muted tabular-nums">#{e.seq}</span>
                  <span>
                    {EVENT_LABEL[e.type] ?? e.type}
                    {typeof e.payload.reason === "string" && <span className="text-muted">: {e.payload.reason}</span>}
                    {e.payload.emergency === true && (
                      <span className="ml-1.5">
                        <Tag tone="ne">khẩn, cần hậu kiểm</Tag>
                      </span>
                    )}
                    <span className="block text-muted">{who(e.actor, meId)}</span>
                  </span>
                  <span className="text-ink-2 tabular-nums">{local(e.recorded_at)}</span>
                </li>
              ))}
            </ol>
          </Section>
        </div>

        <aside className="space-y-4">
          <Effective id={item.id} hosts={item.scope.hosts} points={item.scope.observation_points} paths={item.scope.paths} />

          <Section title="Vòng đời">
            <dl className="px-4 py-1 text-[13px]">
              {[
                ["Nguồn gốc", PROVENANCE[item.provenance_class] ?? item.provenance_class],
                ["Đề xuất", `${who(item.proposed_by, meId)}, ${local(item.recorded_at)}`],
                ["Duyệt", item.approved_by ? `${who(item.approved_by, meId)}, ${local(item.approved_at)}` : "chưa"],
                ["Hết hạn", item.expires_at ? local(item.expires_at) : "—"],
                ...(item.revoked_by ? [["Thu hồi", `${who(item.revoked_by, meId)}, ${local(item.revoked_at)}`]] : []),
              ].map(([k, v]) => (
                <div key={k} className="flex justify-between gap-3 border-b border-line/70 py-2 last:border-0">
                  <dt className="text-ink-2">{k}</dt>
                  <dd className="text-right">{v}</dd>
                </div>
              ))}
            </dl>
            <p className="border-t border-line px-4 py-2.5 font-mono text-[13px] break-all text-muted" title="Người duyệt gửi lại băm này; nội dung đổi sau khi xem thì lần duyệt bị từ chối">
              content_hash {env.content_hash.slice(0, 24)}…
            </p>
          </Section>
        </aside>
      </div>
    </div>
  );
}

const SCOPE_LABEL: Record<string, string> = { hosts: "host", observation_points: "điểm quan sát", paths: "path", zones: "vùng" };

function Row({ k, v }: { k: string; v: unknown }) {
  const text = Array.isArray(v)
    ? v.map((x) => (typeof x === "object" && x ? Object.values(x as Record<string, unknown>).join(" ") : String(x))).join(", ")
    : typeof v === "object" && v
      ? Object.entries(v as Record<string, unknown>)
          .map(([a, b]) => `${a}: ${String(b)}`)
          .join(", ")
      : String(v);
  return (
    <>
      <dt className="pt-2 text-muted sm:border-b sm:border-line/70 sm:pb-2">{k}</dt>
      <dd className="border-b border-line/70 pb-2 font-mono break-words sm:pt-2">{text}</dd>
    </>
  );
}

/** Hiệu lực thực cho một yêu cầu: không tính sẵn, người xem chọn host / điểm quan sát / path đang hỏi. */
function Effective({ id, hosts, points, paths }: { id: string; hosts?: string[]; points?: string[]; paths?: string[] }) {
  const s = useSession();
  const [form, setForm] = useState({ host: hosts?.[0] ?? "", observation_point: points?.[0] ?? "", path: paths?.[0] ?? "" });
  const [result, setResult] = useState<ContextEnvelope["effective_authorization"]>(null);
  const [busy, setBusy] = useState(false);

  const check = async () => {
    setBusy(true);
    try {
      const out = await api.contextItem(id, {
        as_of: new Date().toISOString(),
        host: form.host || undefined,
        observation_point: form.observation_point || undefined,
        path: form.path || undefined,
      });
      setResult(out.effective_authorization);
    } catch (err) {
      s.fail(err);
    } finally {
      setBusy(false);
    }
  };

  const field = (key: keyof typeof form, label: string) => (
    <label className="block text-[13px]">
      <span className="text-muted">{label}</span>
      <input value={form[key]} onChange={(e) => setForm({ ...form, [key]: e.target.value })} className="mt-1 h-8 w-full rounded-md border border-line-strong bg-panel px-2 font-mono text-[13px]" />
    </label>
  );

  return (
    <Section title="Hiệu lực thực">
      <div className="space-y-2.5 px-4 py-3">
        <p className="text-[13px] leading-relaxed text-ink-2">Trạng thái ghi chưa đủ: mục chỉ có hiệu lực với đúng host, điểm quan sát và path trong phạm vi, tại thời điểm còn hạn.</p>
        {field("host", "Host đã xác định")}
        {field("observation_point", "Điểm quan sát")}
        {field("path", "Path")}
        <Button size="sm" onClick={check} disabled={busy}>
          {busy ? "Đang kiểm…" : "Kiểm tra bây giờ"}
        </Button>
      </div>
      {result && (
        <div className="border-t border-line px-4 py-3 text-[13px]" aria-live="polite">
          {result.authorized ? (
            <p className="flex items-center gap-1.5 font-medium">
              <CircleCheck size={15} aria-hidden /> Có hiệu lực
            </p>
          ) : (
            <>
              <p className="flex items-center gap-1.5 font-medium text-ne">
                <CircleX size={15} aria-hidden /> Không có hiệu lực
              </p>
              <ul className="mt-1.5 list-disc space-y-1 pl-5 text-ink-2">
                {result.reasons.map((r) => (
                  <li key={r}>
                    {reasonText(r)} <span className="font-mono text-muted">{r}</span>
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
      )}
    </Section>
  );
}
