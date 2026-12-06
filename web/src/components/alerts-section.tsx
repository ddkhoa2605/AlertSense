"use client";

import { ChevronDown, ChevronRight, ShieldAlert } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { ts } from "@/lib/format";
import type { AlertRecord } from "@/lib/types";
import { Section, Tag, num } from "./ui";

const FIELDS: (keyof AlertRecord)[] = ["host", "src_ip", "dst_ip", "user", "src_user", "dst_user", "process", "command_line", "url", "user_agent", "suricata_signature", "location", "full_log"];

/** Giá trị log hiển thị dạng văn bản thuần (React escape). Trường untrusted bọc <untrusted> và cắt độ dài. */
function Value({ name, value, untrusted }: { name: string; value: unknown; untrusted: boolean }) {
  const text = typeof value === "string" ? value : JSON.stringify(value);
  const shown = untrusted && text.length > 400 ? `${text.slice(0, 400)}…` : text;
  return (
    <div className="grid grid-cols-[minmax(110px,150px)_1fr] gap-3 py-0.5">
      <span className="text-muted">{name}</span>
      <span className="break-all">
        {untrusted && <span className="text-signal">&lt;untrusted&gt;</span>}
        {shown}
        {untrusted && <span className="text-signal">&lt;/untrusted&gt;</span>}
      </span>
    </div>
  );
}

export function AlertsSection({ clusterId, representative }: { clusterId: string; representative: string }) {
  const [data, setData] = useState<{ total: number; items: AlertRecord[] } | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [error, setError] = useState(false);

  useEffect(() => {
    api
      .clusterAlerts(clusterId, 20)
      .then((d) => {
        setData(d);
        setOpen(d.items[0]?.doc_id ?? null);
      })
      .catch(() => setError(true));
  }, [clusterId]);

  return (
    <Section
      title="Alert gốc"
      aside={<span className="text-[13px] text-muted">{data ? `${Math.min(data.items.length, data.total)} / ${num(data.total)} alert, đã giả danh` : "Đang tải…"}</span>}
    >
      {error && <p className="px-4 py-4 text-[13px] text-muted">Không tải được alert của cụm.</p>}
      <p className="border-b border-line px-4 py-2.5 text-[13px] text-muted">
        <ShieldAlert size={13} className="mr-1 inline text-signal" aria-hidden />
        Trường đánh dấu &lt;untrusted&gt; do kẻ tấn công kiểm soát được. Agent chỉ đọc chúng như dữ liệu, không bao giờ như chỉ dẫn.
      </p>
      <ul className="divide-y divide-line">
        {data?.items.map((a) => {
          const expanded = open === a.doc_id;
          return (
            <li key={a.doc_id}>
              <button onClick={() => setOpen(expanded ? null : a.doc_id)} className="flex w-full items-center gap-3 px-4 py-2.5 text-left hover:bg-panel-2" aria-expanded={expanded}>
                {expanded ? <ChevronDown size={14} className="shrink-0 text-muted" /> : <ChevronRight size={14} className="shrink-0 text-muted" />}
                <span className="w-[120px] shrink-0 font-mono text-[13px] text-ink-2">{ts(a["@timestamp"])}</span>
                <span className="min-w-0 flex-1 truncate text-[13px]">{a.rule.description}</span>
                {a.doc_id === representative && <Tag tone="signal">đại diện</Tag>}
                {a.injection_suspect && <Tag tone="ne">nghi chèn lệnh</Tag>}
              </button>
              {expanded && (
                <div className="bg-panel-2 px-4 py-3 font-mono text-[13px] leading-relaxed text-ink-2">
                  <Value name="doc_id" value={a.doc_id} untrusted={false} />
                  <Value name="rule" value={`${a.rule.id} (level ${a.rule.level})${a.rule.mitre?.length ? `, MITRE ${a.rule.mitre.join(", ")}` : ""}`} untrusted={false} />
                  {FIELDS.filter((f) => a[f] !== undefined && a[f] !== null && a[f] !== "").map((f) => (
                    <Value key={f} name={f} value={a[f]} untrusted={a.untrusted_fields.includes(f)} />
                  ))}
                </div>
              )}
            </li>
          );
        })}
      </ul>
    </Section>
  );
}
