"use client";

// Context Registry (Q1, chỉ đọc): mục context đã đề xuất / duyệt, hàng đợi duyệt theo bó, ứng viên và nhật ký hash chain.
// API chỉ trả mục người gọi có authority đọc trên (environment, kind, scope); ứng viên luôn chưa có hiệu lực.

import { Database } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";
import { Notice } from "@/components/admin";
import { PageHeader, Section, Segmented, StatStrip, Tag, num } from "@/components/ui";
import { api } from "@/lib/api";
import { EVENT_LABEL, KINDS, KIND_LABEL, claimSummary, displayStatus, expiresSoon, useContextEnv, who } from "@/lib/context";
import { local } from "@/lib/format";
import { StatusTag } from "@/components/context";
import { useSession } from "@/lib/session";
import type { ContextBundle, ContextCandidate, ContextEnvelope, ContextEvent, ContextKind } from "@/lib/types";

type Tab = "items" | "queue" | "candidates" | "audit";

export default function ContextPage() {
  const s = useSession();
  const [env, setEnv] = useContextEnv();
  const [draft, setDraft] = useState(env);
  const [tab, setTab] = useState<Tab>("items");
  const [kind, setKind] = useState<ContextKind | "">("");
  const [items, setItems] = useState<ContextEnvelope[] | null>(null);
  const [queue, setQueue] = useState<ContextBundle[] | null>(null);
  const [candidates, setCandidates] = useState<ContextCandidate[] | null>(null);

  useEffect(() => setDraft(env), [env]);
  useEffect(() => {
    setItems(null);
    setQueue(null);
    setCandidates(null);
    const fail = (err: unknown) => s.fail(err);
    api.contextItems({ environment: env, kind: kind || undefined, limit: 200 }).then(
      (r) => setItems(r.items),
      (e) => (fail(e), setItems([])),
    );
    api.contextQueue(env).then(setQueue, (e) => (fail(e), setQueue([])));
    api.contextCandidates(env).then(
      (r) => setCandidates(r.map((x) => x.candidate)),
      (e) => (fail(e), setCandidates([])),
    );
  }, [env, kind]); // eslint-disable-line react-hooks/exhaustive-deps

  const approved = items?.filter((e) => displayStatus(e.item) === "APPROVED").length;
  const soon = items?.filter((e) => expiresSoon(e.item)).length ?? 0;
  const pending = queue?.reduce((n, b) => n + b.items.length, 0);

  return (
    <div>
      <PageHeader
        title="Context Registry"
        sub="Context môi trường đã được người có thẩm quyền duyệt để triage có căn cứ đóng alert nhiễu. Chỉ hiện mục bạn được cấp quyền đọc."
        aside={
          <form
            className="flex items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (draft.trim()) setEnv(draft.trim());
            }}
          >
            <label htmlFor="ctx-env" className="text-[13px] text-muted">
              Môi trường
            </label>
            <input
              id="ctx-env"
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              onBlur={() => draft.trim() && draft.trim() !== env && setEnv(draft.trim())}
              className="h-9 w-44 rounded-md border border-line-strong bg-panel px-2.5 font-mono text-[13px]"
            />
          </form>
        }
      />

      {soon > 0 && (
        <Notice>
          <b>{num(soon)} mục</b> hết hạn trong 14 ngày tới. Hết hạn thì mục tự mất hiệu lực; muốn giữ phải đề xuất bản mới và duyệt lại.
        </Notice>
      )}

      <StatStrip
        items={[
          { label: "Mục bạn xem được", value: items ? num(items.length) : "…" },
          { label: "Đang hiệu lực", value: approved === undefined ? "…" : num(approved), note: "đã duyệt, chưa hết hạn" },
          { label: "Chờ duyệt", value: pending === undefined ? "…" : num(pending), tone: pending ? "ne" : undefined, note: queue ? `${num(queue.length)} bó` : undefined },
          { label: "Ứng viên", value: candidates ? num(candidates.length) : "…", note: "chưa có hiệu lực" },
        ]}
      />

      <div className="mt-5 mb-3 flex flex-wrap items-center justify-between gap-3">
        <Segmented<Tab>
          label="Xem"
          value={tab}
          onChange={setTab}
          options={[
            { value: "items", label: "Mục" },
            { value: "queue", label: `Chờ duyệt${pending ? ` (${pending})` : ""}` },
            { value: "candidates", label: "Ứng viên" },
            { value: "audit", label: "Nhật ký" },
          ]}
        />
        {tab === "items" && (
          <select value={kind} onChange={(e) => setKind(e.target.value as ContextKind | "")} aria-label="Lọc theo loại" className="h-8 rounded-md border border-line-strong bg-panel px-2 text-[13px]">
            <option value="">Mọi loại</option>
            {KINDS.map((k) => (
              <option key={k} value={k}>
                {KIND_LABEL[k]}
              </option>
            ))}
          </select>
        )}
      </div>

      {tab === "items" && <ItemTable rows={items} meId={s.me?.id} />}
      {tab === "queue" && <QueueView bundles={queue} meId={s.me?.id} />}
      {tab === "candidates" && <CandidateTable rows={candidates} />}
      {tab === "audit" && <AuditView meId={s.me?.id} />}
    </div>
  );
}

function Empty({ children }: { children: React.ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-2 px-6 py-12 text-center text-[13px] text-muted">
      <Database size={20} aria-hidden />
      <p className="max-w-[52ch] leading-relaxed">{children}</p>
    </div>
  );
}

function Loading({ cols }: { cols: number }) {
  return (
    <tr>
      <td colSpan={cols} className="px-4 py-8 text-center text-muted">
        Đang tải…
      </td>
    </tr>
  );
}

function ItemTable({ rows, meId }: { rows: ContextEnvelope[] | null; meId?: string }) {
  if (rows && rows.length === 0)
    return (
      <Section>
        <Empty>Chưa có mục nào bạn được đọc ở môi trường này. Nếu bạn cần xem, nhờ Admin cấp quyền đọc theo loại và host ở mục Cài đặt Context Registry.</Empty>
      </Section>
    );
  return (
    <Section className="min-w-0">
      <div className="overflow-x-auto">
        <table className="w-full min-w-[820px] text-left text-[13px]">
          <thead className="text-muted">
            <tr className="border-b border-line">
              <th className="py-2.5 pl-4 font-normal">Khẳng định</th>
              <th className="w-36 py-2.5 pr-3 font-normal">Loại</th>
              <th className="w-40 py-2.5 pr-3 font-normal">Host</th>
              <th className="w-52 py-2.5 pr-3 font-normal">Trạng thái</th>
              <th className="w-36 py-2.5 pr-3 font-normal">Hết hạn</th>
              <th className="w-32 py-2.5 pr-4 font-normal">Đề xuất bởi</th>
            </tr>
          </thead>
          <tbody>
            {rows === null && <Loading cols={6} />}
            {rows?.map(({ item }) => (
              <tr key={item.id} className="border-b border-line/70 last:border-0 hover:bg-panel-2/60">
                <td className="py-2.5 pl-4">
                  <Link href={`/context/${encodeURIComponent(item.id)}`} className="font-medium hover:underline">
                    {claimSummary(item) || item.id}
                  </Link>
                  <div className="font-mono text-muted">
                    {item.id} · v{item.version}
                  </div>
                </td>
                <td className="py-2.5 pr-3">{KIND_LABEL[item.kind] ?? item.kind}</td>
                <td className="py-2.5 pr-3 font-mono text-ink-2">{item.scope.hosts?.join(", ") ?? "—"}</td>
                <td className="py-2.5 pr-3">
                  <StatusTag status={displayStatus(item)} />
                </td>
                <td className={expiresSoon(item) ? "py-2.5 pr-3 text-ne tabular-nums" : "py-2.5 pr-3 text-ink-2 tabular-nums"}>{item.expires_at ? local(item.expires_at) : "—"}</td>
                <td className="py-2.5 pr-4 text-ink-2">{who(item.proposed_by, meId)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Section>
  );
}

function Estimate({ est }: { est: { label: string; groups: Record<string, number> } | null | undefined }) {
  if (!est) return <span className="text-muted">—</span>;
  const opened = est.groups.opened_by_context ?? 0;
  return (
    <span
      title={Object.entries(est.groups)
        .map(([k, v]) => `${k}: ${v}`)
        .join("\n")}
    >
      <b className="tabular-nums">{num(opened)}</b> cụm có thể đóng <span className="text-muted">({est.label})</span>
    </span>
  );
}

function QueueView({ bundles, meId }: { bundles: ContextBundle[] | null; meId?: string }) {
  if (bundles === null)
    return (
      <Section>
        <p className="px-4 py-8 text-center text-[13px] text-muted">Đang tải…</p>
      </Section>
    );
  if (bundles.length === 0)
    return (
      <Section>
        <Empty>Không có mục nào đang chờ duyệt ở môi trường này.</Empty>
      </Section>
    );
  return (
    <div className="space-y-4">
      {bundles.map((b) => (
        <Section
          key={b.bundle_id}
          title={b.items.length > 1 ? `Bó ${b.bundle_id}` : "Mục đơn lẻ"}
          aside={<span className="text-[13px] text-muted">{b.items.length > 1 ? `${b.items.length} mục, quyết định từng mục` : local(b.submitted_at)}</span>}
        >
          <ul>
            {b.items.map(({ item, fast_estimate, requires }) => (
              <li key={item.id} className="flex flex-wrap items-start justify-between gap-x-6 gap-y-1.5 border-b border-line/70 px-4 py-3 text-[13px] last:border-0">
                <div className="min-w-0">
                  <Link href={`/context/${encodeURIComponent(item.id)}`} className="font-medium hover:underline">
                    {claimSummary(item) || item.id}
                  </Link>
                  <div className="text-muted">
                    {KIND_LABEL[item.kind]} · <span className="font-mono">{item.scope.hosts?.join(", ") ?? "không gắn host"}</span> · đề xuất bởi {who(item.proposed_by, meId)}
                  </div>
                  {!!requires?.length && (
                    <div className="mt-1 text-ink-2">Phụ thuộc: {requires.map((r) => `${KIND_LABEL[r.kind as ContextKind] ?? r.kind} (${Object.values(r.selector).join(", ")})`).join("; ")}</div>
                  )}
                </div>
                <div className="shrink-0 text-ink-2">
                  <Estimate est={fast_estimate} />
                </div>
              </li>
            ))}
          </ul>
        </Section>
      ))}
    </div>
  );
}

const IDENTITY_LABEL: Record<string, string> = { RESOLVED: "đã xác định host", AMBIGUOUS: "IP khớp nhiều host", UNKNOWN: "chưa rõ host", NOT_APPLICABLE: "không cần host" };

function CandidateTable({ rows }: { rows: ContextCandidate[] | null }) {
  if (rows && rows.length === 0)
    return (
      <Section>
        <Empty>Chưa có ứng viên. Ứng viên được gom từ các cụm thiếu context (NEEDS_EVIDENCE) và luôn chưa có hiệu lực cho tới khi được đề xuất và duyệt.</Empty>
      </Section>
    );
  return (
    <Section className="min-w-0">
      <div className="overflow-x-auto">
        <table className="w-full min-w-[760px] text-left text-[13px]">
          <thead className="text-muted">
            <tr className="border-b border-line">
              <th className="py-2.5 pl-4 font-normal">Ứng viên</th>
              <th className="w-36 py-2.5 pr-3 font-normal">Loại</th>
              <th className="w-40 py-2.5 pr-3 font-normal">Danh tính</th>
              <th className="w-20 py-2.5 pr-3 text-right font-normal">Cụm</th>
              <th className="w-64 py-2.5 pr-4 font-normal">Tác động</th>
            </tr>
          </thead>
          <tbody>
            {rows === null && <Loading cols={5} />}
            {rows?.map((c) => (
              <tr key={c.candidate_id} className="border-b border-line/70 align-top last:border-0">
                <td className="py-2.5 pl-4">
                  <div className="font-mono">{c.claim_natural_key ?? c.candidate_id}</div>
                  <div className="mt-1 flex flex-wrap gap-1.5">
                    <Tag tone="ne">Chưa có hiệu lực</Tag>
                    {c.context_item_id && (
                      <Link href={`/context/${encodeURIComponent(c.context_item_id)}`} className="text-muted hover:underline">
                        mục {c.context_item_id}
                      </Link>
                    )}
                  </div>
                </td>
                <td className="py-2.5 pr-3">{KIND_LABEL[c.kind] ?? c.kind}</td>
                <td className={c.identity_state === "AMBIGUOUS" || c.identity_state === "UNKNOWN" ? "py-2.5 pr-3 text-ne" : "py-2.5 pr-3 text-ink-2"}>
                  {IDENTITY_LABEL[c.identity_state] ?? c.identity_state}
                </td>
                <td className="py-2.5 pr-3 text-right tabular-nums">{num(c.cluster_ids?.length ?? 0)}</td>
                <td className="py-2.5 pr-4 text-ink-2">
                  <Estimate est={c.fast_estimate} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Section>
  );
}

function AuditView({ meId }: { meId?: string }) {
  const s = useSession();
  const [page, setPage] = useState<{ items: ContextEvent[]; next_cursor: string | null; chain_valid: boolean } | null>(null);
  const [cursor, setCursor] = useState<string | undefined>();
  useEffect(() => {
    api.contextAudit({ cursor, limit: 50 }).then(setPage, (e) => (s.fail(e), setPage({ items: [], next_cursor: null, chain_valid: true })));
  }, [cursor]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <Section
      title="Nhật ký Registry"
      aside={
        page && (
          <Tag tone={page.chain_valid ? "tp" : "ne"} title="Mỗi sự kiện băm kèm băm của sự kiện trước; sửa bất kỳ dòng nào làm chuỗi gãy">
            {page.chain_valid ? "Chuỗi băm toàn vẹn" : "Chuỗi băm bị gãy"}
          </Tag>
        )
      }
    >
      {page && !page.chain_valid && <p className="border-b border-line bg-ne-soft px-4 py-2.5 text-[13px] text-ne">Nhật ký đã bị sửa ngoài ứng dụng. Báo Admin kiểm tra ngay.</p>}
      {page?.items.length === 0 ? (
        <Empty>Chưa có sự kiện nào trên các mục bạn được đọc.</Empty>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[720px] text-left text-[13px]">
            <thead className="text-muted">
              <tr className="border-b border-line">
                <th className="w-16 py-2.5 pl-4 font-normal">#</th>
                <th className="w-40 py-2.5 pr-3 font-normal">Lúc</th>
                <th className="py-2.5 pr-3 font-normal">Sự kiện</th>
                <th className="py-2.5 pr-3 font-normal">Mục</th>
                <th className="w-36 py-2.5 pr-4 font-normal">Người</th>
              </tr>
            </thead>
            <tbody>
              {page === null && <Loading cols={5} />}
              {page?.items.map((e) => (
                <tr key={e.seq} className="border-b border-line/70 last:border-0">
                  <td className="py-2.5 pl-4 text-muted tabular-nums">{e.seq}</td>
                  <td className="py-2.5 pr-3 text-ink-2 tabular-nums">{local(e.recorded_at)}</td>
                  <td className="py-2.5 pr-3">
                    {EVENT_LABEL[e.type] ?? e.type}
                    {typeof e.payload.reason === "string" && <span className="text-muted">: {e.payload.reason}</span>}
                    {e.payload.emergency === true && (
                      <span className="ml-1.5">
                        <Tag tone="ne">khẩn</Tag>
                      </span>
                    )}
                  </td>
                  <td className="py-2.5 pr-3">
                    <Link href={`/context/${encodeURIComponent(e.item_id)}`} className="font-mono hover:underline">
                      {e.item_id}
                    </Link>
                  </td>
                  <td className="py-2.5 pr-4 text-ink-2">{who(e.actor, meId)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {(cursor || page?.next_cursor) && (
        <div className="flex justify-end gap-2 border-t border-line px-4 py-2.5">
          {cursor && (
            <button className="h-7 rounded-md border border-line-strong px-2.5 text-[13px] hover:bg-panel-2" onClick={() => setCursor(undefined)}>
              Về mới nhất
            </button>
          )}
          {page?.next_cursor && (
            <button className="h-7 rounded-md border border-line-strong px-2.5 text-[13px] hover:bg-panel-2" onClick={() => setCursor(page.next_cursor!)}>
              Cũ hơn
            </button>
          )}
        </div>
      )}
    </Section>
  );
}
