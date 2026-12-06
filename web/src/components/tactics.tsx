import { TACTIC_NAME } from "@/lib/format";
import { cx } from "./ui";

/** Chuỗi tactic ATT&CK theo kill-chain, dạng chip nối bằng mũi tên. */
export function TacticChain({ tactics, size = "md" }: { tactics: string[]; size?: "sm" | "md" }) {
  if (tactics.length === 0) return <span className="text-[13px] text-muted">—</span>;
  return (
    <ol className="flex flex-wrap items-center gap-1.5" aria-label={`Chuỗi ${tactics.length} tactic`}>
      {tactics.map((t, i) => (
        <li key={t} className="flex items-center gap-1.5">
          {i > 0 && <span className="text-muted" aria-hidden>→</span>}
          <span className={cx("rounded-md border border-line-strong bg-panel", size === "sm" ? "px-1.5 py-px text-[13px]" : "px-2 py-0.5 text-[13px]")}>
            {TACTIC_NAME[t] ?? t}
            {size === "md" && <span className="ml-1 font-mono text-[13px] text-muted">{t}</span>}
          </span>
        </li>
      ))}
    </ol>
  );
}
