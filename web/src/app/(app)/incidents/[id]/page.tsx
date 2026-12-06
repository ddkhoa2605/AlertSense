"use client";

import { ArrowLeft, Play } from "lucide-react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import { TacticChain } from "@/components/tactics";
import { Button, Section, Tag, VerdictBadge, cx, num } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { TACTIC_NAME, ts } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { ClusterSummary, IncidentDetail } from "@/lib/types";

export default function IncidentPage() {
  const { id } = useParams<{ id: string }>();
  const s = useSession();
  const [inc, setInc] = useState<IncidentDetail | null>(null);
  const [missing, setMissing] = useState(false);
  const [bulk, setBulk] = useState<{ done: number; total: number } | null>(null);

  const load = useCallback(async () => {
    try {
      setInc(await api.incident(id));
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) setMissing(true);
      else s.fail(err);
    }
  }, [id, s]);

  useEffect(() => {
    load();
  }, [load]);

  if (missing)
    return (
      <p className="py-20 text-center text-muted">
        Không có sự cố {id}.{" "}
        <Link href="/incidents" className="text-signal hover:underline">
          Quay lại danh sách
        </Link>
      </p>
    );
  if (!inc) return <p className="py-20 text-center text-muted">Đang tải…</p>;

  const all = [...inc.steps.flatMap((st) => st.clusters), ...inc.attached];
  const pending = Array.from(new Map(all.filter((c) => c.family && !c.latest).map((c) => [c.cluster_id, c])).values());
  const multi = inc.tactics.length >= 2;

  const triageAll = async () => {
    setBulk({ done: 0, total: pending.length });
    for (let i = 0; i < pending.length; i++) {
      try {
        await api.triage(pending[i].cluster_id);
      } catch (err) {
        s.fail(err);
        break;
      }
      setBulk({ done: i + 1, total: pending.length });
    }
    setBulk(null);
    await load();
  };

  return (
    <>
      <Link href="/incidents" className="mb-4 inline-flex items-center gap-1.5 text-[13px] text-muted hover:text-ink">
        <ArrowLeft size={14} /> Sự cố
      </Link>

      <div className="mb-5 flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="font-mono text-[22px] font-semibold">{inc.incident_id}</h1>
            {multi ? <Tag tone="tp">Chuỗi {inc.tactics.length} tactic: Tier-2</Tag> : <Tag>Một tactic</Tag>}
          </div>
          <p className="mt-1 font-mono text-[13px] text-muted">
            kịch bản {inc.scenario} · {ts(inc.first_ts)} → {ts(inc.last_ts)} UTC · {inc.hosts.length} host
          </p>
        </div>
        {s.can("verdict:review") && pending.length > 0 && (
          <Button variant="primary" onClick={triageAll} disabled={bulk !== null}>
            <Play size={14} /> {bulk ? `Đang triage ${bulk.done}/${bulk.total}` : `Triage ${pending.length} cụm chưa chạy`}
          </Button>
        )}
      </div>

      <section className={cx("mb-6 rounded-xl border p-4", multi ? "border-tp/30 bg-tp-soft/30" : "border-line bg-panel")}>
        <div className="mb-2 text-[13px] text-ink-2">
          {multi
            ? "Các bước nối tiếp trên cùng host / IP / user. Một cụm nhìn riêng có thể vô hại, nhưng nằm trong chuỗi này thì được đưa Tier-2."
            : "Sự cố chỉ có một tactic: chưa phải chuỗi tấn công nhiều bước."}
        </div>
        <TacticChain tactics={inc.tactics} />
      </section>

      <h2 className="mb-3 text-[15px] font-semibold">Theo từng bước kill-chain</h2>
      <ol className="mb-6 grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        {inc.steps.map((step, i) => (
          <li key={step.tactic} className="flex min-w-0 flex-col rounded-xl border border-line bg-panel">
            <header className="border-b border-line px-4 py-3">
              <span className="font-display text-[14px] font-semibold text-signal">{i + 1}</span>
              <div className="font-medium">{TACTIC_NAME[step.tactic] ?? step.tactic}</div>
              <div className="font-mono text-[13px] text-muted">
                {step.tactic} · {step.clusters.length} cụm
              </div>
            </header>
            <ul className="divide-y divide-line">
              {step.clusters.map((c) => (
                <ClusterRow key={c.cluster_id} c={c} />
              ))}
            </ul>
          </li>
        ))}
      </ol>

      {inc.attached.length > 0 && (
        <Section title={`Cụm gắn kèm (${inc.attached.length})`} aside={<span className="text-[13px] text-muted">Không có tín hiệu tấn công; chung thực thể và nằm trong cửa sổ sự cố</span>}>
          <ul className="divide-y divide-line">
            {inc.attached.map((c) => (
              <ClusterRow key={c.cluster_id} c={c} />
            ))}
          </ul>
        </Section>
      )}
    </>
  );
}

function ClusterRow({ c }: { c: ClusterSummary }) {
  return (
    <li>
      <Link href={`/clusters/${c.cluster_id}`} className="block px-4 py-2.5 hover:bg-panel-2">
        <div className="flex items-center justify-between gap-2">
          <span className="truncate font-mono text-[13px] font-medium">{c.cluster_id}</span>
          {c.latest ? <VerdictBadge v={c.decision?.label ?? c.latest.label} /> : <span className="text-[13px] text-muted">{c.family ? "chưa triage" : "ngoài family"}</span>}
        </div>
        <div className="mt-0.5 flex items-center justify-between gap-2 font-mono text-[13px] text-muted">
          <span>
            rule {c.rule_id} · {ts(c.first_ts, false)}
          </span>
          <span>{num(c.alert_count)} alert</span>
        </div>
      </Link>
    </li>
  );
}
