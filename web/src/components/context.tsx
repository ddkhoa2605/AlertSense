import { STATUS_META } from "@/lib/context";
import { Tag } from "./ui";

export function StatusTag({ status }: { status: string }) {
  const m = STATUS_META[status] ?? { label: status, tone: "muted" as const };
  return <Tag tone={m.tone}>{m.label}</Tag>;
}
