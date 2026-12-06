"""Bảng bối cảnh kịch bản dạng token cho người gán (KHDL 5.1, task 1.2b).

Người gán đọc bảng này trước khi gán: IP kẻ tấn công, host bị tấn công, cảm biến Suricata và khung giờ từng bước,
tất cả ở dạng token giống thẻ cụm và phiếu (cùng `data/normalized`, cùng khoá giả danh). Không có bảng thì các ca cần
biết "IP này có phải kẻ tấn công không" (ca 1, 4, 8 của `docs/label_definitions.md`) mỗi người đoán một kiểu.

Nguồn: bước tấn công của từng alert lấy từ `labels/<split>/l1_alerts.csv.gz` (L1, `src.labels.l1`), token lấy từ alert
đã chuẩn hoá. IP kẻ tấn công: IP nguồn của alert KHÔNG phải Suricata thuộc một bước tấn công, hoặc request mang
User-Agent "Nmap Scripting Engine". Rộng hơn R2 của L1 (chỉ wpscan / dirb) để có cả nguồn quét dịch vụ (ví dụ rule
5706 ở shaw); alert Suricata vẫn bị loại vì có thể là chiều máy nạn nhân trả lời. `host` của alert Suricata là cảm
biến, không phải máy bị tấn công.

Bảng chỉ có các bước sinh ra alert Wazuh; bước không sinh alert (ví dụ crack mật khẩu offline) không xuất hiện.

Giá trị thật (`--reveal`) chỉ cho dev, đúng `label_definitions.md` mục 5 ("bảng tra token → giá trị thật chỉ của dev").
Với val / test, nhãn L1 là của người phân xử: chỉ người phân xử (D) chạy, thêm `--arbiter`; bảng chỉ có token.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any

SURICATA_RULE = "86601"
NMAP_ENGINE = "nmap scripting engine"
TOP = 8  # số dòng tối đa mỗi danh sách trong bảng


def _is_nmap_engine(alert: Mapping[str, Any]) -> bool:
    text = f"{alert.get('user_agent') or ''} {alert.get('full_log') or ''}".lower()
    return NMAP_ENGINE in text


def scenario_context(alerts: Iterable[Mapping[str, Any]], steps: Mapping[str, str]) -> dict[str, Any]:
    """Bối cảnh của một kịch bản. `steps`: doc_id → bước L1 ("-" hoặc thiếu = không phải tấn công)."""
    by_step: dict[str, dict[str, Any]] = {}
    attacker_ips: Counter[str] = Counter()
    other_src: Counter[str] = Counter()  # IP nguồn của alert KHÔNG thuộc bước tấn công
    other_days: dict[str, set[str]] = {}
    for a in alerts:
        rule = str((a.get("rule") or {}).get("id"))
        src = a.get("src_ip")
        step = steps.get(a["doc_id"], "-")
        if src and rule != SURICATA_RULE and (step not in ("-", "") or _is_nmap_engine(a)):
            attacker_ips[src] += 1
        if step in ("-", ""):
            if src:
                other_src[src] += 1
                other_days.setdefault(src, set()).add(a["_ts"].strftime("%d/%m"))
            continue
        s = by_step.setdefault(step, {"step": step, "first_ts": a["_ts"], "last_ts": a["_ts"], "alerts": 0,
                                      "hosts": Counter(), "sensors": Counter(), "ip_pairs": Counter()})  # fmt: skip
        s["first_ts"], s["last_ts"] = min(s["first_ts"], a["_ts"]), max(s["last_ts"], a["_ts"])
        s["alerts"] += 1
        (s["sensors"] if rule == SURICATA_RULE else s["hosts"])[a.get("host")] += 1
        if src or a.get("dst_ip"):
            s["ip_pairs"][(src, a.get("dst_ip"))] += 1
    ordered = sorted(by_step.values(), key=lambda s: s["first_ts"])
    return {
        "steps": [{**s, "hosts": dict(s["hosts"]), "sensors": dict(s["sensors"]), "ip_pairs": dict(s["ip_pairs"])}
                  for s in ordered],  # fmt: skip
        "attacker_ips": dict(attacker_ips),
        # Máy kẻ tấn công cũng là máy trong testbed có lưu lượng thường ngày: IP đó chưa đủ để chọn MALICIOUS.
        "attacker_ip_other": {ip: (other_src[ip], sorted(other_days[ip])) for ip in attacker_ips if other_src[ip]},
    }


def _ts(value: datetime) -> str:
    return value.strftime("%Y-%m-%d %H:%M")


def _show(token: str | None, reveal: Mapping[str, str] | None) -> str:
    if not token:
        return "—"
    real = (reveal or {}).get(token)
    return f"`{token}` ({real})" if real else f"`{token}`"


def _top(counter: Mapping[Any, int], fmt) -> str:
    items = sorted(counter.items(), key=lambda kv: (-kv[1], str(kv[0])))
    shown = ", ".join(f"{fmt(k)} ×{n}" for k, n in items[:TOP])
    return shown + (f", … (+{len(items) - TOP})" if len(items) > TOP else "") if items else "—"


def render_markdown(
    contexts: Mapping[str, Mapping[str, Any]], *, split: str, reveal: Mapping[str, str] | None = None
) -> str:
    """Bảng markdown. `reveal` (token → giá trị thật) chỉ cho dev."""
    if reveal and split != "dev":
        raise ValueError("Chỉ được hiện giá trị thật cho dev; val / test chỉ có token")
    lines = [
        f"# Bối cảnh kịch bản cho người gán ({split})",
        "",
        "Đọc trước khi gán (KHDL 5.1). Token giống thẻ cụm và phiếu. Giờ là UTC. Nguồn: nhãn L1 theo alert "
        "(`src.labeling.context`); chỉ có các bước sinh ra alert. IP kẻ tấn công = IP nguồn của alert không phải "
        "Suricata thuộc bước tấn công, hoặc User-Agent Nmap Scripting Engine.",
        "",
        "Không dùng bảng để suy nhãn của một cụm chỉ vì trùng giờ: vẫn phải thấy nội dung alert khớp hành vi tấn "
        "công (`docs/label_definitions.md`). Host của alert Suricata là cảm biến, không phải máy bị tấn công.",
    ]
    for scenario, ctx in contexts.items():
        lines += ["", f"## {scenario}", ""]
        ips = _top(ctx["attacker_ips"], lambda t: _show(t, reveal))
        lines += [f"**IP kẻ tấn công:** {ips}", ""]
        for ip, (count, days) in sorted(ctx.get("attacker_ip_other", {}).items()):
            lines += [f"- ⚠️ {_show(ip, reveal)} còn {count:,} alert **ngoài** các bước tấn công đã gán nhãn (ngày {', '.join(days)}). "
                      "IP này không tự quyết định nhãn: nhiều ngày khác nhau thường là lưu lượng thường của máy đó; cùng "
                      "ngày tấn công thì xem nội dung alert có khớp hành vi tấn công không."]  # fmt: skip
        if ctx.get("attacker_ip_other"):
            lines.append("")
        if not ctx["steps"]:
            lines.append("Không có bước tấn công nào sinh alert.")
            continue
        lines += ["| Bước | Từ | Đến | Alert | Máy bị tấn công (host) | Cảm biến Suricata | Cặp IP nguồn → đích |",
                  "| --- | --- | --- | --- | --- | --- | --- |"]  # fmt: skip
        for s in ctx["steps"]:
            pairs = _top(s["ip_pairs"], lambda p: f"{_show(p[0], reveal)} → {_show(p[1], reveal)}")
            lines.append(
                f"| {s['step']} | {_ts(s['first_ts'])} | {_ts(s['last_ts'])} | {s['alerts']:,} "
                f"| {_top(s['hosts'], lambda t: _show(t, reveal))} | {_top(s['sensors'], lambda t: _show(t, reveal))} "
                f"| {pairs} |"
            )
    return "\n".join(lines) + "\n"
