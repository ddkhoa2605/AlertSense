"use client";

// Admin: phiên bản policy đang chạy theo family (/admin/policies) và số cụm có verdict chạy với bản cũ. Admin không
// duyệt policy (Tier-2 làm ở /policy); trang này cho biết khi nào cần báo Tier-2 triage lại.

import { FileClock } from "lucide-react";
import { Notice, Share, useAdmin } from "@/components/admin";
import { PageHeader, Section, StatStrip, num, pct } from "@/components/ui";
import { SideCard } from "@/components/worklist";
import { api } from "@/lib/api";

export default function PoliciesPage() {
  const p = useAdmin(api.adminPolicies);
  const total = p?.policies.reduce((n, x) => n + x.in_family_clusters, 0) ?? 0;
  const triaged = p?.policies.reduce((n, x) => n + x.triaged, 0) ?? 0;
  const approved = p?.policies.filter((x) => x.source === "approved").length ?? 0;

  return (
    <div>
      <PageHeader title="Phiên bản policy" sub="Mỗi family chạy một bảng luật có phiên bản. Khi Tier-2 duyệt bản mới, verdict cũ không tự đổi theo." />

      {!!p?.outdated_total && (
        <Notice>
          <b>{num(p.outdated_total)} cụm</b> có verdict chạy với policy cũ: hệ thống đã tắt nút đóng một click cho các cụm này. Báo Tier-2 triage lại.
        </Notice>
      )}

      <StatStrip
        items={[
          {
            label: "Family có policy",
            value: p ? num(p.policies.length) : "…",
            note: p ? `${approved} bản do Tier-2 duyệt trên web` : undefined,
          },
          { label: "Cụm thuộc family", value: p ? num(total) : "…" },
          {
            label: "Đã triage",
            value: p ? num(triaged) : "…",
            bar: total ? triaged / total : undefined,
            note: total ? pct(triaged / total) : undefined,
          },
          {
            label: "Cần triage lại",
            value: p ? num(p.outdated_total) : "…",
            tone: p?.outdated_total ? "ne" : undefined,
            note: "verdict chạy policy cũ",
          },
        ]}
      />

      <div className="mt-5 grid gap-5 xl:grid-cols-[minmax(0,1fr)_380px]">
        <Section title="Theo family" className="min-w-0 self-start">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] text-left text-[13px]">
              <thead className="text-muted">
                <tr className="border-b border-line">
                  <th className="py-2.5 pl-4 font-normal">Family</th>
                  <th className="py-2.5 pr-3 font-normal">Đang chạy</th>
                  <th className="w-20 py-2.5 pr-3 text-right font-normal">Cụm</th>
                  <th className="w-36 py-2.5 pr-3 font-normal">Đã triage</th>
                  <th className="w-28 py-2.5 pr-4 text-right font-normal">Cần triage lại</th>
                </tr>
              </thead>
              <tbody>
                {p?.policies.map((x) => (
                  <tr key={x.family} className="border-b border-line/70 last:border-0">
                    <td className="py-2.5 pl-4 font-mono">{x.family}</td>
                    <td className="py-2.5 pr-3">
                      <span className="font-mono">v{x.version}</span>
                      <span className="ml-2 text-muted">{x.source === "approved" ? `Tier-2 duyệt (repo v${x.file_version ?? "?"})` : "bản trong repo"}</span>
                    </td>
                    <td className="py-2.5 pr-3 text-right tabular-nums">{num(x.in_family_clusters)}</td>
                    <td className="py-2.5 pr-3">
                      <div className="flex items-center gap-2">
                        <span className="w-10 text-right tabular-nums">{num(x.triaged)}</span>
                        <Share value={x.in_family_clusters ? x.triaged / x.in_family_clusters : 0} />
                      </div>
                    </td>
                    <td className={x.outdated ? "py-2.5 pr-4 text-right font-semibold text-ne tabular-nums" : "py-2.5 pr-4 text-right text-muted tabular-nums"}>{num(x.outdated)}</td>
                  </tr>
                ))}
                {p === undefined && (
                  <tr>
                    <td colSpan={5} className="px-4 py-8 text-center text-muted">
                      Đang tải…
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </Section>

        <aside className="space-y-4">
          <SideCard icon={<FileClock size={16} aria-hidden />} title="Ai làm gì" count={3} empty="" more={{ href: "/audit", label: "Xem lịch sử duyệt policy" }}>
            <dl className="px-4 py-1 text-[13px]">
              {[
                ["Viết, sửa bảng luật", "nhóm agent, qua PR"],
                ["Duyệt bản mới trên web", "Tier-2 / Lead"],
                ["Triage lại cụm cũ", "Tier-1 / Tier-2"],
              ].map(([k, v]) => (
                <div key={k} className="flex justify-between gap-3 border-b border-line/70 py-2 last:border-0">
                  <dt className="text-ink-2">{k}</dt>
                  <dd className="shrink-0 text-muted">{v}</dd>
                </div>
              ))}
            </dl>
          </SideCard>
        </aside>
      </div>
    </div>
  );
}
