"use client";

// Mảnh dùng chung của các trang quản trị (/system, /routing, /suppression, /policies).

import { Check, Info, Minus, TriangleAlert } from "lucide-react";
import { useEffect, useState } from "react";
import { Section, cx } from "@/components/ui";
import { ROLE_LABEL, useSession } from "@/lib/session";
import type { Role } from "@/lib/types";

/** Ô báo đầu trang: icon vuông cam đậm (cảnh báo) hoặc xám (ghi chú), một câu nói điều cần làm. */
export function Notice({ tone = "warn", children }: { tone?: "warn" | "info"; children: React.ReactNode }) {
  const warn = tone === "warn";
  return (
    <div className={cx("mb-5 flex items-start gap-3 rounded-xl border px-4 py-3 text-[13px] leading-relaxed", warn ? "border-ne/40 bg-ne-soft" : "border-line bg-panel")}>
      <span className={cx("flex h-7 w-7 shrink-0 items-center justify-center rounded-[2px]", warn ? "bg-ne text-panel" : "bg-panel-2 text-muted")} aria-hidden>
        {warn ? <TriangleAlert size={15} /> : <Info size={15} />}
      </span>
      <div className="min-w-0 pt-1 text-ink">{children}</div>
    </div>
  );
}

/** Tải một endpoint admin một lần; lỗi báo qua session (toast) và trả null để trang hiện trạng thái rỗng. */
export function useAdmin<T>(load: () => Promise<T>): T | null | undefined {
  const s = useSession();
  const [data, setData] = useState<T | null | undefined>(undefined);
  useEffect(() => {
    let alive = true;
    load()
      .then((d) => alive && setData(d))
      .catch((err) => {
        if (!alive) return;
        s.fail(err);
        setData(null);
      });
    return () => {
      alive = false;
    };
  }, []);
  return data;
}

/** Thanh tỉ lệ ngang mảnh (0–1), dùng trong bảng. */
export function Share({ value, color = "var(--signal)" }: { value: number; color?: string }) {
  return (
    <div className="h-1.5 w-full overflow-hidden rounded-[2px] bg-line">
      <div
        className="h-full rounded-[2px]"
        style={{
          width: `${value > 0 ? Math.max(2, Math.min(100, value * 100)) : 0}%`,
          background: color,
        }}
      />
    </div>
  );
}

export const uptime = (sec: number) => {
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return d ? `${d} ngày ${h} giờ` : h ? `${h} giờ ${m} phút` : `${m} phút`;
};

// Ma trận quyền chép từ src/api/auth/rbac.py: sửa ở đó thì sửa cả đây.
const PERMS: { label: string; roles: Role[] }[] = [
  { label: "Xem hàng đợi, chi tiết điều tra", roles: ["tier1", "tier2"] },
  { label: "Xác nhận / sửa verdict thường, gợi ý đóng", roles: ["tier1", "tier2"] },
  { label: "Escalate lên Tier-2", roles: ["tier1", "tier2"] },
  { label: "Duyệt severity cao, NEEDS_EVIDENCE, sự cố", roles: ["tier2"] },
  { label: "Duyệt chặn IP / khoá tài khoản", roles: ["tier2"] },
  { label: "Duyệt policy, template, suppression", roles: ["tier2"] },
  { label: "Xem giá trị gốc của token giả danh", roles: ["tier2"] },
  { label: "Xem eval, chi phí, audit log đầy đủ", roles: ["tier2"] },
  { label: "Quản lý tài khoản", roles: ["admin"] },
  { label: "Xem routing, suppression, phiên bản policy", roles: ["admin"] },
];

export function PermissionMatrix() {
  return (
    <Section title="Quyền theo vai" className="mt-5">
      <div className="overflow-x-auto">
        <table className="w-full min-w-[520px] text-[13px]">
          <thead className="text-muted">
            <tr className="border-b border-line">
              <th className="px-4 py-2.5 text-left font-normal">Việc</th>
              {(["tier1", "tier2", "admin"] as Role[]).map((r) => (
                <th key={r} className="w-28 py-2.5 font-normal">
                  {ROLE_LABEL[r]}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {PERMS.map((p) => (
              <tr key={p.label} className="border-b border-line/70 last:border-0">
                <td className="px-4 py-2">{p.label}</td>
                {(["tier1", "tier2", "admin"] as Role[]).map((r) => (
                  <td key={r} className="py-2 text-center">
                    {p.roles.includes(r) ? <Check size={15} className="mx-auto text-fp" aria-label="có" /> : <Minus size={15} className="mx-auto text-line-strong" aria-label="không" />}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Section>
  );
}
