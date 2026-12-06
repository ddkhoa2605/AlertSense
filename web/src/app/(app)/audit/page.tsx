"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { Button, PageHeader, Section, Tag, cx } from "@/components/ui";
import { api } from "@/lib/api";
import { describe } from "@/lib/audit";
import { local } from "@/lib/format";
import { ROLE_LABEL, useSession } from "@/lib/session";
import type { AuditEntry, Role } from "@/lib/types";

const PAGE = 50;

// Lọc theo bảng có trigger audit (src/api/audit/repository.py).
const FILTERS: { key: string | undefined; label: string }[] = [
  { key: undefined, label: "Tất cả" },
  { key: "routing_decisions", label: "Triage" },
  { key: "feedback", label: "Quyết định" },
  { key: "clusters", label: "Trạng thái cụm" },
  { key: "pseudonym_map", label: "Xem giá trị gốc" },
  { key: "policy_versions", label: "Policy" },
  { key: "users", label: "Tài khoản" },
];

// Admin không có audit:read: chỉ xem thay đổi cấu hình qua /admin/audit (API lọc sẵn bảng).
const ADMIN_FILTERS: { key: string | undefined; label: string }[] = [
  { key: undefined, label: "Tất cả" },
  { key: "users", label: "Tài khoản" },
  { key: "policy_versions", label: "Policy" },
  { key: "suppression_rules", label: "Suppression" },
];

export default function AuditPage() {
  const s = useSession();
  const full = s.can("audit:read");
  const filters = full ? FILTERS : ADMIN_FILTERS;
  // users:manage: đổi id tài khoản trong log thành email (log UPDATE chỉ giữ trường đổi, không có email)
  const [emails, setEmails] = useState<Record<string, string>>({});
  const canUsers = s.can("users:manage");
  useEffect(() => {
    if (canUsers) api.users().then((us) => setEmails(Object.fromEntries(us.map((u) => [u.id, u.email])))).catch(() => undefined);
  }, [canUsers]);
  const [filter, setFilter] = useState<string | undefined>(undefined);
  const [items, setItems] = useState<AuditEntry[] | null>(null);
  const [total, setTotal] = useState(0);
  const [busy, setBusy] = useState(false);

  const load = useCallback(
    async (offset: number) => {
      setBusy(true);
      try {
        const page = await (full ? api.audit : api.adminAudit)({ entity_type: filter, limit: PAGE, offset });
        setTotal(page.total);
        setItems((prev) => (offset === 0 ? page.items : [...(prev ?? []), ...page.items]));
      } catch (err) {
        s.fail(err);
        setItems((prev) => prev ?? []);
      } finally {
        setBusy(false);
      }
    },
    [filter, full, s],
  );

  useEffect(() => {
    setItems(null);
    load(0);
  }, [load]);

  return (
    <>
      <PageHeader
        title={full ? "Audit log" : "Nhật ký thay đổi"}
        sub={
          full
            ? "Trigger trong Postgres ghi mọi lần triage, quyết định, đổi trạng thái cụm, xem giá trị gốc và sửa tài khoản, kèm người thực hiện. Log chỉ ghi thêm, không sửa hay xoá được."
            : "Ai tạo, khoá, đổi vai tài khoản; ai duyệt policy hay suppression. Hoạt động triage chỉ Tier-2 xem được."
        }
      />

      <div className="mb-4 flex flex-wrap gap-1.5" role="radiogroup" aria-label="Lọc theo loại thao tác">
        {filters.map((f) => (
          <button
            key={f.label}
            role="radio"
            aria-checked={filter === f.key}
            onClick={() => setFilter(f.key)}
            className={cx("h-8 rounded-md border px-3 text-[13px]", filter === f.key ? "border-signal bg-signal-soft text-signal" : "border-line text-ink-2 hover:bg-panel-2")}
          >
            {f.label}
          </button>
        ))}
      </div>

      <Section>
        {items === null ? (
          <p className="px-4 py-10 text-center text-muted">Đang tải…</p>
        ) : items.length === 0 ? (
          <p className="px-4 py-10 text-center text-muted">Chưa có thao tác nào trong nhóm này.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[820px] text-left text-[13px]">
              <thead className="border-b border-line bg-panel-2 text-[13px] font-semibold tracking-[0.05em] text-muted uppercase">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Thời điểm</th>
                  <th className="px-2 py-2.5 font-medium">Người thực hiện</th>
                  <th className="px-2 py-2.5 font-medium">Thao tác</th>
                  {full && <th className="px-4 py-2.5 font-medium">Request</th>}
                </tr>
              </thead>
              <tbody>
                {items.map((e) => {
                  const d = describe(e, emails);
                  return (
                    <tr key={e.id} className="border-b border-line align-top last:border-0">
                      <td className="px-4 py-2.5 whitespace-nowrap text-ink-2">{local(e.ts)}</td>
                      <td className="px-2 py-2.5">
                        <div>{e.actor ?? "hệ thống"}</div>
                        {e.actor_role && <div className="text-[13px] text-muted">{ROLE_LABEL[e.actor_role as Role] ?? e.actor_role}</div>}
                      </td>
                      <td className="px-2 py-2.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          {e.action === "REVEAL" && <Tag tone="ne">REVEAL</Tag>}
                          {d.link ? (
                            <Link href={`/clusters/${d.link}`} className="hover:text-signal">
                              {d.what}
                            </Link>
                          ) : (
                            <span>{d.what}</span>
                          )}
                        </div>
                        {d.detail && <div className="mt-0.5 max-w-[60ch] text-[13px] text-muted">{d.detail}</div>}
                      </td>
                      {full && <td className="px-4 py-2.5 font-mono text-[13px] text-muted">{e.request_id ? e.request_id.slice(0, 12) : "—"}</td>}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {items && items.length < total && (
          <div className="flex items-center justify-between border-t border-line px-4 py-3 text-[13px] text-muted">
            <span>
              {items.length} / {total} dòng
            </span>
            <Button size="sm" onClick={() => load(items.length)} disabled={busy}>
              Tải thêm
            </Button>
          </div>
        )}
      </Section>
    </>
  );
}
