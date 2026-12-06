"""B1.2 — Smoke test parser trên ruf0x/wazuh-alerts (738 alert Wazuh thật, Hugging Face).

Mục đích: kiểm tra src/ingest/normalize.py không chỉ chạy được với field riêng của AIT-ADS.
KHÔNG dùng nhãn TP/FP của bộ này cho việc gì (không rõ nguồn gốc nhãn).

Bộ dữ liệu ở dạng instruction / input / output; alert JSON nằm trong một trong các cột đó.
Script tự tìm đoạn JSON alert (đối tượng có khoá "rule") trong mọi cột chuỗi.

Dùng (đặt file tải về vào data/ruf0x/, chấp nhận .json, .jsonl, .csv, .parquet):
    python -m src.ingest.smoke_ruf0x data/ruf0x/<file> --out out/smoke_ruf0x.md
"""

from __future__ import annotations

import argparse
import csv
import json
import traceback
from collections import Counter
from pathlib import Path

from src.ingest.normalize import HostResolver, normalize

FIELDS = ["host", "src_ip", "dst_ip", "user", "url", "user_agent", "process", "full_log",
          "suricata_signature"]


def load_records(path: Path) -> list[dict]:
    suffix = path.suffix.lower()
    if suffix == ".parquet":
        import pandas as pd  # chỉ cần khi file là parquet

        return pd.read_parquet(path).to_dict(orient="records")
    if suffix == ".csv":
        with path.open(encoding="utf-8", newline="") as f:
            return list(csv.DictReader(f))
    text = path.read_text(encoding="utf-8")
    try:
        data = json.loads(text)
        if isinstance(data, dict):
            data = next((v for v in data.values() if isinstance(v, list)), [data])
        return list(data)
    except json.JSONDecodeError:
        return [json.loads(line) for line in text.splitlines() if line.strip()]


def find_alert(obj) -> dict | None:
    """Tìm đối tượng alert Wazuh (dict có khoá "rule") trong một bản ghi bất kỳ."""
    if isinstance(obj, dict):
        if "rule" in obj and isinstance(obj["rule"], dict):
            return obj
        for v in obj.values():
            found = find_alert(v)
            if found:
                return found
    elif isinstance(obj, list):
        for v in obj:
            found = find_alert(v)
            if found:
                return found
    elif isinstance(obj, str) and "rule" in obj:
        decoder = json.JSONDecoder()
        for i, ch in enumerate(obj):
            if ch != "{":
                continue
            try:
                candidate, _ = decoder.raw_decode(obj[i:])
            except json.JSONDecodeError:
                continue
            found = find_alert(candidate)
            if found:
                return found
    return None


def run(records: list[dict]) -> dict:
    alerts, not_found = [], 0
    for rec in records:
        a = find_alert(rec)
        if a is None:
            not_found += 1
        else:
            alerts.append(a)
    resolver = HostResolver()
    for a in alerts:
        resolver.observe(a)
    resolver.finalize()

    ok, errors = 0, Counter()
    error_examples: dict[str, str] = {}
    present, host_sources, rules = Counter(), Counter(), Counter()
    for i, a in enumerate(alerts):
        if not a.get("id"):  # một số bản ghi có thể không giữ id gốc
            a = {**a, "id": f"ruf0x-{i}"}
        try:
            doc, source = normalize(a, "ruf0x", resolver, split="dev")
        except Exception as e:  # noqa: BLE001 — smoke test: gom mọi lỗi để báo cáo
            key = f"{type(e).__name__}: {e}"[:120]
            errors[key] += 1
            error_examples.setdefault(key, traceback.format_exc(limit=2))
            continue
        ok += 1
        host_sources[source] += 1
        rules[doc["rule"]["id"]] += 1
        for f in FIELDS:
            if doc.get(f) not in (None, ""):
                present[f] += 1
    return {"records": len(records), "alerts": len(alerts), "not_found": not_found, "ok": ok,
            "errors": errors, "error_examples": error_examples, "present": present,
            "host_sources": host_sources, "rules": rules}


def render(r: dict, source: Path) -> str:
    n = max(r["ok"], 1)
    lines = [
        "# Smoke test parser trên ruf0x/wazuh-alerts (B1.2)", "",
        f"Nguồn: `{source.name}`. Nhãn TP/FP của bộ này không được dùng.", "",
        f"- Bản ghi đọc được: **{r['records']}**",
        f"- Tìm thấy alert JSON: **{r['alerts']}** (không tìm thấy: {r['not_found']})",
        f"- Chuẩn hoá thành công: **{r['ok']}** / {r['alerts']} "
        f"({r['ok'] / max(r['alerts'], 1):.1%})",
        f"- Lỗi: **{sum(r['errors'].values())}**", "",
        "## Tỉ lệ có giá trị sau chuẩn hoá", "", "| Trường | Tỉ lệ |", "|---|---|",
    ]
    lines += [f"| `{f}` | {r['present'][f] / n:.1%} |" for f in FIELDS]
    lines += ["", "## host lấy từ đâu", ""]
    lines += [f"- {k}: {v}" for k, v in r["host_sources"].most_common()]
    lines += ["", "## Rule (top 15)", "", "| rule.id | số alert |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in r["rules"].most_common(15)]
    lines += ["", "## Lỗi", ""]
    if not r["errors"]:
        lines.append("Không có lỗi.")
    for k, v in r["errors"].most_common():
        lines += [f"- **{v}×** {k}", "", "```", r["error_examples"][k].strip(), "```", ""]
    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file", type=Path)
    ap.add_argument("--out", type=Path, default=Path("out/smoke_ruf0x.md"))
    a = ap.parse_args()
    r = run(load_records(a.file))
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(render(r, a.file), encoding="utf-8")
    print(f"{r['ok']}/{r['alerts']} alert chuẩn hoá thành công, {sum(r['errors'].values())} lỗi. "
          f"Báo cáo: {a.out}")


if __name__ == "__main__":
    main()
