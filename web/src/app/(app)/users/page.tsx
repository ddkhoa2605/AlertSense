"use client";

import { UserPlus } from "lucide-react";
import { useEffect, useState } from "react";
import { PermissionMatrix } from "@/components/admin";
import { Button, Modal, PageHeader, Section, Tag } from "@/components/ui";
import { api } from "@/lib/api";
import { ROLE_LABEL, useSession } from "@/lib/session";
import type { Role, UserOut } from "@/lib/types";

const ROLES: Role[] = ["tier1", "tier2", "admin"];

export default function UsersPage() {
  const s = useSession();
  const [users, setUsers] = useState<UserOut[] | null>(null);
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ email: "", display_name: "", role: "tier1" as Role, password: "" });

  const load = () =>
    api
      .users()
      .then(setUsers)
      .catch((err) => {
        s.fail(err);
        setUsers([]);
      });
  useEffect(() => {
    load();
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const update = async (u: UserOut, body: { role?: Role; active?: boolean }) => {
    try {
      await api.updateUser(u.id, body);
      s.toast(`Đã cập nhật ${u.email}`);
      load();
    } catch (err) {
      s.fail(err);
    }
  };

  return (
    <>
      <PageHeader
        title="Tài khoản"
        sub="Admin tạo tài khoản, đổi vai trò, khoá tài khoản. Admin không triage và không xem giá trị gốc (tách nhiệm vụ). Mọi thay đổi ghi audit."
        aside={
          <Button variant="primary" onClick={() => setOpen(true)}>
            <UserPlus size={14} /> Tạo tài khoản
          </Button>
        }
      />
      <Section>
        {users === null ? (
          <p className="px-4 py-6 text-muted">Đang tải…</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] text-left text-[13.5px]">
              <thead className="border-b border-line bg-panel-2 text-[13px] font-semibold tracking-[0.05em] text-muted uppercase">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Tài khoản</th>
                  <th className="px-2 py-2.5 font-medium">Vai trò</th>
                  <th className="px-2 py-2.5 font-medium">Trạng thái</th>
                  <th className="px-4 py-2.5 text-right font-medium">Thao tác</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id} className="border-b border-line last:border-0">
                    <td className="px-4 py-2.5">
                      <div className="font-medium">{u.display_name}</div>
                      <div className="font-mono text-[13px] text-muted">{u.email}</div>
                    </td>
                    <td className="px-2 py-2.5">
                      <select
                        value={u.role}
                        disabled={u.id === s.me?.id}
                        onChange={(e) => update(u, { role: e.target.value as Role })}
                        className="h-8 rounded-md border border-line-strong bg-panel-2 px-2 text-[13px]"
                        aria-label={`Vai trò của ${u.email}`}
                      >
                        {ROLES.map((r) => (
                          <option key={r} value={r}>
                            {ROLE_LABEL[r]}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td className="px-2 py-2.5">{u.active ? <Tag>Hoạt động</Tag> : <Tag tone="ne">Đã khoá</Tag>}</td>
                    <td className="px-4 py-2.5 text-right">
                      {u.id !== s.me?.id && (
                        <Button size="sm" onClick={() => update(u, { active: !u.active })}>
                          {u.active ? "Khoá" : "Mở khoá"}
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>

      <PermissionMatrix />

      <Modal open={open} onClose={() => setOpen(false)} title="Tạo tài khoản">
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            try {
              await api.createUser(form);
              s.toast(`Đã tạo ${form.email}`);
              setOpen(false);
              setForm({ email: "", display_name: "", role: "tier1", password: "" });
              load();
            } catch (err) {
              s.fail(err);
            }
          }}
          className="space-y-3"
        >
          {(
            [
              ["email", "Email", "email"],
              ["display_name", "Tên hiển thị", "text"],
              ["password", "Mật khẩu (≥ 12 ký tự)", "password"],
            ] as const
          ).map(([k, label, type]) => (
            <label key={k} className="block text-[13px]">
              {label}
              <input
                type={type}
                required
                minLength={k === "password" ? 12 : 1}
                value={form[k]}
                onChange={(e) => setForm({ ...form, [k]: e.target.value })}
                autoComplete={k === "password" ? "new-password" : "off"}
                className="mt-1 h-10 w-full rounded-md border border-line-strong bg-panel-2 px-3 text-[14px]"
              />
            </label>
          ))}
          <label className="block text-[13px]">
            Vai trò
            <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value as Role })} className="mt-1 h-10 w-full rounded-md border border-line-strong bg-panel-2 px-2 text-[14px]">
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {ROLE_LABEL[r]}
                </option>
              ))}
            </select>
          </label>
          <div className="flex justify-end gap-2 pt-1">
            <Button type="button" variant="ghost" onClick={() => setOpen(false)}>
              Hủy
            </Button>
            <Button type="submit" variant="primary">
              Tạo
            </Button>
          </div>
        </form>
      </Modal>
    </>
  );
}
