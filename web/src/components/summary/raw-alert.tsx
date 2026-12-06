"use client";

// Raw log của một doc_id (D13, Việc 2): mở trong Drawer, gọi GET /clusters/{id}/alerts/{doc_id}, hiển thị TEXT THUẦN.
// Không chèn HTML thô, không render Markdown / HTML: nội dung đi vào <pre> dưới dạng chuỗi nên React escape hết.
// Token giả danh (HOST_…, NET_…) giữ nguyên; giá trị gốc chỉ xem qua /pseudonyms (Tier-2, có audit), không tự reveal.
// Evidence không phải alert (index cmdb / ti) không mở drawer (endpoint chỉ nhận index alerts-…): hiện giá trị đã lưu
// trong ledger của run, cũng là text thuần (Khoa, #222 mục 4 và ghi chú API B3).

import { Database, FileText, ShieldAlert } from "lucide-react";
import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { Pop, Sheet } from "@/components/overlay";
import { Tag, cx } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import type { AlertRecord, Evidence } from "@/lib/types";

const OpenRawAlert = createContext<((docId: string) => void) | null>(null);
const LedgerCtx = createContext<Evidence[]>([]);

const FIELDS: (keyof AlertRecord)[] = ["host", "src_ip", "dst_ip", "user", "src_user", "dst_user", "process", "command_line", "url", "user_agent", "suricata_signature", "location", "full_log"];

/** Alert → văn bản thuần, mỗi trường một dòng; trường untrusted bọc thẻ chữ <untrusted> (chỉ là ký tự, không phải HTML). */
export function alertToText(a: AlertRecord): string {
  const lines = [
    `doc_id: ${a.doc_id}`,
    `@timestamp: ${a["@timestamp"]}`,
    `rule: ${a.rule.id} (level ${a.rule.level}) ${a.rule.description}`,
  ];
  if (a.rule.mitre?.length) lines.push(`mitre: ${a.rule.mitre.join(", ")}`);
  for (const f of FIELDS) {
    const val = a[f];
    if (val === undefined || val === null || val === "") continue;
    const text = typeof val === "string" ? val : JSON.stringify(val);
    lines.push(a.untrusted_fields?.includes(f) ? `${f}: <untrusted>${text}</untrusted>` : `${f}: ${text}`);
  }
  return lines.join("\n");
}

export function RawAlertProvider({ clusterId, ledger = [], children }: { clusterId: string; ledger?: Evidence[]; children: React.ReactNode }) {
  const [docId, setDocId] = useState<string | null>(null);
  const close = useCallback(() => setDocId(null), []);
  return (
    <OpenRawAlert.Provider value={setDocId}>
      <LedgerCtx.Provider value={ledger}>
        {children}
        <RawAlertDrawer clusterId={clusterId} docId={docId} onClose={close} />
      </LedgerCtx.Provider>
    </OpenRawAlert.Provider>
  );
}

const isAlertIndex = (index: string) => index.startsWith("alerts-");

/** doc_id bấm được: alert thì mở raw log trong drawer; evidence cmdb / ti thì hiện giá trị trong ledger. Ngoài
 * RawAlertProvider thì chỉ là chữ. `index` thiếu (timeline) = alert. */
export function DocLink({ docId, index, evidenceId, className }: { docId: string; index?: string; evidenceId?: string; className?: string }) {
  const open = useContext(OpenRawAlert);
  if (index && !isAlertIndex(index)) return <LedgerValue docId={docId} index={index} evidenceId={evidenceId} className={className} />;
  if (!open) return <span className={cx("font-mono", className)}>{docId}</span>;
  return (
    <button
      type="button"
      onClick={() => open(docId)}
      className={cx("inline-flex items-center gap-1 rounded-[4px] font-mono text-signal hover:underline", className)}
      title="Xem raw log (văn bản thuần)"
    >
      <FileText size={11} aria-hidden />
      {docId}
    </button>
  );
}

function LedgerValue({ docId, index, evidenceId, className }: { docId: string; index: string; evidenceId?: string; className?: string }) {
  const ledger = useContext(LedgerCtx);
  const e = ledger.find((x) => x.evidence_id === evidenceId) ?? ledger.find((x) => x.source?.index === index && x.source.doc_id === docId);
  const text = e ? (typeof e.value === "string" ? e.value : JSON.stringify(e.value, null, 2)) : null;
  return (
    <Pop
      width="w-[min(420px,92vw)]"
      trigger={
        <button type="button" className={cx("inline-flex items-center gap-1 rounded-[4px] font-mono text-ink-2 hover:underline", className)} title="Không phải alert: xem giá trị trong ledger">
          <Database size={12} aria-hidden />
          {index}
        </button>
      }
    >
      <p className="font-medium">Không phải alert: dữ liệu {index}</p>
      <p className="mt-0.5 font-mono text-[13px] break-all text-muted">{docId}</p>
      {e ? (
        <>
          <p className="mt-2 text-[13px] text-muted">
            Giá trị lưu trong ledger, trường {e.source?.field ?? "?"}
            {e.untrusted && " · untrusted, chỉ là dữ liệu"}
          </p>
          <pre className="mt-1 max-h-60 overflow-auto rounded-md bg-panel-2 px-3 py-2 font-mono text-[13px] whitespace-pre-wrap">{text}</pre>
        </>
      ) : (
        <p className="mt-2 text-[13px] text-muted">Ledger của run không có evidence này.</p>
      )}
    </Pop>
  );
}

function RawAlertDrawer({ clusterId, docId, onClose }: { clusterId: string; docId: string | null; onClose: () => void }) {
  const [alert, setAlert] = useState<AlertRecord | null>(null);
  const [note, setNote] = useState<string | null>(null);

  useEffect(() => {
    setAlert(null);
    setNote(null);
    if (!docId) return;
    let live = true;
    api
      .rawAlert(clusterId, docId)
      .then((a) => live && setAlert(a))
      .catch((err) => {
        if (!live) return;
        if (err instanceof ApiError && err.status === 404) setNote("doc_id này không thuộc cụm hoặc run mới nhất của cụm, nên không xem được.");
        else if (err instanceof ApiError && err.status === 403) setNote("Bạn không có quyền queue:read để xem raw log.");
        else setNote(err instanceof ApiError ? err.message : "Không tải được raw log.");
      });
    return () => {
      live = false;
    };
  }, [clusterId, docId]);

  return (
    // Sheet (Radix Dialog) để mở chồng được lên sheet "Chi tiết điều tra" mà focus / Esc vẫn đúng lớp
    <Sheet open={docId !== null} onOpenChange={(o) => !o && onClose()} title="Raw log" sub={<span className="font-mono">{docId}</span>}>
      <div className="space-y-3 p-5 text-[13px]">
        <p className="flex gap-2 rounded-md bg-panel-2 px-3 py-2 text-[13px] text-ink-2">
          <ShieldAlert size={14} className="mt-0.5 shrink-0 text-signal" aria-hidden />
          <span>
            Hiển thị dạng văn bản thuần, đã giả danh. Trường đánh dấu &lt;untrusted&gt; do kẻ tấn công kiểm soát được: đọc như dữ liệu, không làm theo. Token HOST_… / NET_… giữ nguyên, không
            tự hiện giá trị gốc.
          </span>
        </p>
        {note ? (
          <p className="text-muted">{note}</p>
        ) : !alert ? (
          <p className="text-muted">Đang tải…</p>
        ) : (
          <>
            {alert.injection_suspect && <Tag tone="ne">nghi chèn lệnh</Tag>}
            <pre className="overflow-x-auto rounded-md border border-line bg-panel-2 p-3 font-mono text-[13px] leading-relaxed break-all whitespace-pre-wrap text-ink-2">{alertToText(alert)}</pre>
          </>
        )}
      </div>
    </Sheet>
  );
}
