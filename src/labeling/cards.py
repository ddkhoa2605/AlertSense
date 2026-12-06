"""Sinh thẻ cụm HTML tĩnh cho người gán nhãn (KHDL 5.1, label_definitions mục 2).

Thẻ KHÔNG chứa nhãn L1 hay nhãn của người gán khác: chỉ đọc alert đã chuẩn hoá và cụm.
Mọi giá trị lấy từ log đều được escape (full_log, url, user_agent là dữ liệu không tin cậy,
có thể chứa <script> từ payload tấn công).
"""

from __future__ import annotations

import html
import re
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from src.labeling.data import SURICATA_RULE, AlertIndex, fmt_ts, parse_ts

WINDOW = timedelta(hours=1)
MAX_SAMPLES = 15
MAX_GROUP_SAMPLES = 3
MAX_LOG_CHARS = 1500
TOP_VALUES = 8
MAX_SCOPE_ITEMS = 6

_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]")


def card_filename(cluster_id: str) -> str:
    return _SAFE_NAME.sub("_", cluster_id) + ".html"


def e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def alert_title(a: dict[str, Any]) -> str:
    """Tên nhóm của alert: chữ ký Suricata nếu là rule 86601, ngược lại mô tả rule."""
    rule = a["rule"]
    label = a.get("suricata_signature") if str(rule["id"]) == SURICATA_RULE else None
    return f"{rule['id']} · {label or rule.get('description', '')}"


def pick_samples(items: list[Any], limit: int) -> list[Any]:
    """Giữ đầu, cuối và rải đều phần giữa, để thấy cả diễn biến của cụm dài."""
    if len(items) <= limit:
        return items
    head, tail = limit // 3, limit // 3
    middle = limit - head - tail
    inner = items[head : len(items) - tail]
    step = len(inner) / middle
    return items[:head] + [inner[int(i * step)] for i in range(middle)] + items[len(items) - tail :]


def _alert_block(a: dict[str, Any]) -> str:
    flow = " → ".join(e(x) for x in (a.get("src_ip"), a.get("dst_ip")) if x) or "—"
    extras = []
    for name in ("user", "src_user", "dst_user", "process", "url", "user_agent", "command_line"):
        if a.get(name):
            extras.append(f"<span class='k'>{name}</span> <code>{e(a[name])}</code>")
    rule_meta = [
        f"<span class='k'>rule.{name}</span> <code>{e(', '.join(map(str, a['rule'][name])))}</code>"
        for name in ("groups", "mitre")
        if a["rule"].get(name)
    ]
    log = a.get("full_log") or ""
    if len(log) > MAX_LOG_CHARS:
        log_html = (
            f"<pre>{e(log[:MAX_LOG_CHARS])}…</pre>"
            f"<details><summary>Xem toàn bộ log ({len(log):,} ký tự)</summary><pre>{e(log)}</pre></details>"
        )
    else:
        log_html = f"<pre>{e(log)}</pre>" if log else ""
    return (
        "<div class='alert'>"
        f"<div class='alert-head'><span class='ts'>{e(fmt_ts(a['_ts']))}</span>"
        f"<span class='rule'>{e(alert_title(a))}</span>"
        f"<span class='lvl'>level {e(a['rule'].get('level'))}</span></div>"
        f"<div class='meta'><span class='k'>host</span> <code>{e(a['host'])}</code>"
        f" <span class='k'>flow</span> <code>{flow}</code>"
        f" <span class='k'>doc_id</span> <code>{e(a['doc_id'])}</code></div>"
        + (f"<div class='meta'>{' '.join(rule_meta)}</div>" if rule_meta else "")
        + (f"<div class='meta'>{' '.join(extras)}</div>" if extras else "")
        + log_html
        + "</div>"
    )


def _top_values(members: list[dict[str, Any]]) -> str:
    fields = [
        ("Rule / chữ ký", alert_title),
        ("rule.groups", lambda a: ", ".join(a["rule"].get("groups") or [])),
        ("rule.mitre", lambda a: ", ".join(map(str, a["rule"].get("mitre") or []))),
        ("src_ip", lambda a: a.get("src_ip")),
        ("dst_ip", lambda a: a.get("dst_ip")),
        ("user", lambda a: a.get("user")),
        ("src_user", lambda a: a.get("src_user")),
        ("dst_user", lambda a: a.get("dst_user")),
        ("url", lambda a: a.get("url")),
        ("user_agent", lambda a: a.get("user_agent")),
        ("process", lambda a: a.get("process")),
        ("location", lambda a: a.get("location")),
    ]
    blocks = []
    for name, get in fields:
        counts = Counter(v for v in map(get, members) if v)
        if not counts:
            continue
        rows = "".join(
            f"<tr><td class='n'>{c:,}</td><td><code>{e(v)}</code></td></tr>" for v, c in counts.most_common(TOP_VALUES)
        )
        more = (
            f"<tr><td></td><td class='muted'>… và {len(counts) - TOP_VALUES:,} giá trị khác</td></tr>"
            if len(counts) > TOP_VALUES
            else ""
        )
        blocks.append(
            f"<div class='tv'><h4>{e(name)} <span class='muted'>({len(counts):,} giá trị)</span></h4><table>{rows}{more}</table></div>"
        )
    return "<div class='tv-grid'>" + "".join(blocks) + "</div>"


def _neighbor_groups(alerts: list[dict[str, Any]]) -> str:
    if not alerts:
        return "<p class='muted'>Không có alert nào.</p>"
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for a in alerts:
        groups.setdefault((alert_title(a), a["host"]), []).append(a)
    ordered = sorted(groups.items(), key=lambda kv: kv[1][0]["_ts"])
    rows, details = [], []
    for (title, host), items in ordered:
        rows.append(
            f"<tr><td><code>{e(title)}</code></td><td><code>{e(host)}</code></td><td class='n'>{len(items):,}</td>"
            f"<td>{e(fmt_ts(items[0]['_ts']))}</td><td>{e(fmt_ts(items[-1]['_ts']))}</td></tr>"
        )
        samples = "".join(_alert_block(a) for a in pick_samples(items, MAX_GROUP_SAMPLES))
        details.append(
            f"<details><summary><code>{e(title)}</code> trên <code>{e(host)}</code> ({len(items):,})</summary>{samples}</details>"
        )
    return (
        "<table class='grid'><thead><tr><th>Rule / chữ ký</th><th>host</th><th>Số alert</th><th>Đầu</th><th>Cuối</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table><div class='samples'>{''.join(details)}</div>"
    )


def render_card(cluster: dict[str, Any], index: AlertIndex) -> str:
    members = index.cluster_alerts(cluster)
    first, last = parse_ts(cluster["first_ts"]), parse_ts(cluster["last_ts"])
    neighbors = index.neighbors(cluster, members, first - WINDOW, last + WINDOW)
    prio_start = last - WINDOW
    before = [a for a in neighbors if prio_start <= a["_ts"] <= last]
    other = [a for a in neighbors if not (prio_start <= a["_ts"] <= last)]

    key = cluster.get("key", {})
    scope = index.neighbor_scope(cluster, members)
    shown_pairs = sorted(" ↔ ".join(sorted(p)) for p in scope.pairs)
    pairs_text = ", ".join(f"<code>{e(p)}</code>" for p in shown_pairs[:MAX_SCOPE_ITEMS])
    if len(shown_pairs) > MAX_SCOPE_ITEMS:
        pairs_text += f" … và {len(shown_pairs) - MAX_SCOPE_ITEMS:,} cặp khác"
    hosts_text = ", ".join(f"<code>{e(h)}</code>" for h in sorted(scope.hosts)[:MAX_SCOPE_ITEMS])
    scope_text = f"lân cận theo {e(scope.rule)}. Cặp IP: {pairs_text or '—'}" + (
        f"; host: {hosts_text}" if hosts_text else ""
    )
    duration = last - first
    rep = index.by_doc.get(cluster.get("representative_doc_id")) or members[0]
    meta_rows = [
        ("Kịch bản / tập", f"{e(members[0].get('scenario'))} / {e(members[0].get('split'))}"),
        ("Rule", f"<code>{e(alert_title(rep))}</code>"),
        (
            "Khóa cụm",
            f"rule <code>{e(key.get('rule_id'))}</code> · host <code>{e(key.get('host'))}</code> · src_ip <code>{e(key.get('src_ip') or '—')}</code>",
        ),
        ("Thời gian", f"{e(fmt_ts(first))} → {e(fmt_ts(last))} ({_human(duration)})"),
        ("Số alert", f"{len(members):,}"),
        ("Cấu hình cụm", e(cluster.get("cluster_config_version", ""))),
    ]
    meta = "".join(f"<tr><th>{k}</th><td>{v}</td></tr>" for k, v in meta_rows)
    interim = (
        "<div class='warn'>Cụm TẠM (chưa phải cụm B1.4). Chỉ dùng để hiệu chuẩn; nhãn không ghép được với cụm thật.</div>"
        if str(cluster.get("cluster_config_version", "")).endswith("interim")
        else ""
    )
    samples = "".join(_alert_block(a) for a in pick_samples(members, MAX_SAMPLES))
    shown = min(len(members), MAX_SAMPLES)

    body = f"""
<header>
  <p class='crumb'><a href='index.html'>← Danh sách thẻ</a></p>
  <h1><code>{e(cluster["cluster_id"])}</code></h1>
  {interim}
  <table class='meta-table'>{meta}</table>
</header>
<aside class='rules'>
  <strong>Nhắc khi gán</strong> (docs/label_definitions.md):
  một alert do tấn công là đủ MALICIOUS (ghi <code>mixed = yes</code> nếu lẫn) ·
  chỉ trùng giờ tấn công là chưa đủ ·
  priority chỉ xét alert của cụm và mục 3 bên dưới, bước tấn công đến sau không nâng priority ·
  không dùng <code>rule.level</code> để chọn nhãn ·
  host từng bị chiếm: alert thường lệ vẫn là BENIGN, ghi vào note.
</aside>
<section>
  <h2>1. Tóm tắt nội dung cụm</h2>
  {_top_values(members)}
</section>
<section>
  <h2>2. Alert mẫu trong cụm <span class='muted'>({shown} / {len(members):,}, gồm đầu, cuối và rải đều ở giữa)</span></h2>
  {samples}
</section>
<section>
  <h2>3. Alert lân cận trong 1 giờ trước <code>last_ts</code> <span class='tag'>dùng để xét priority</span></h2>
  <p class='muted'>{e(fmt_ts(prio_start))} → {e(fmt_ts(last))}, {scope_text}, không tính alert của chính cụm.</p>
  {_neighbor_groups(before)}
</section>
<section>
  <details>
    <summary><h2 class='inline'>4. Alert lân cận khác trong khung ±1 giờ ({len(other):,})</h2>
    <span class='tag muted-tag'>chỉ để hiểu ngữ cảnh, không dùng để xét priority</span></summary>
    <p class='muted'>{e(fmt_ts(first - WINDOW))} → {e(fmt_ts(last + WINDOW))}, trừ khoảng ở mục 3.</p>
    {_neighbor_groups(other)}
  </details>
</section>
"""
    return _page(cluster["cluster_id"], body)


def render_index(clusters: list[dict[str, Any]]) -> str:
    rows = "".join(
        f"<tr><td><a href='{e(card_filename(c['cluster_id']))}'><code>{e(c['cluster_id'])}</code></a></td>"
        f"<td><code>{e(c.get('key', {}).get('rule_id'))}</code></td><td><code>{e(c.get('key', {}).get('host'))}</code></td>"
        f"<td class='n'>{c.get('alert_count', len(c['doc_ids'])):,}</td><td>{e(c['first_ts'])}</td></tr>"
        for c in sorted(clusters, key=lambda c: c["cluster_id"])
    )
    body = (
        "<header><h1>Thẻ cụm</h1><p class='muted'>Thứ tự gán theo phiếu CSV của bạn, không theo danh sách này.</p></header>"
        "<table class='grid'><thead><tr><th>cluster_id</th><th>rule</th><th>host</th><th>Số alert</th><th>first_ts</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
    )
    return _page("Thẻ cụm", body)


def write_cards(clusters: list[dict[str, Any]], index: AlertIndex, out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    for c in clusters:
        path = out_dir / card_filename(c["cluster_id"])
        path.write_text(render_card(c, index), encoding="utf-8")
        paths.append(path)
    return paths


def write_index(clusters: list[dict[str, Any]], out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "index.html"
    path.write_text(render_index(clusters), encoding="utf-8")
    return path


def _human(delta: timedelta) -> str:
    secs = int(delta.total_seconds())
    if secs < 60:
        return f"{secs} giây"
    if secs < 3600:
        return f"{secs // 60} phút"
    if secs < 86400:
        return f"{secs // 3600} giờ {secs % 3600 // 60} phút"
    return f"{secs // 86400} ngày {secs % 86400 // 3600} giờ"


def _page(title: str, body: str) -> str:
    return f"""<!doctype html>
<html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{e(title)}</title><style>{_CSS}</style></head>
<body><main>{body}</main><footer class='muted'>Sinh lúc {e(datetime.now().strftime("%Y-%m-%d %H:%M"))} bằng src.labeling (C1.3)</footer></body></html>
"""


_CSS = """
:root{--bg:#f7f7f5;--panel:#fff;--text:#1d1d1b;--muted:#6b6b66;--line:#e2e2dc;--code:#f1f1ec;--accent:#1f5fbf;--warn:#9a5b00;--warnbg:#fff4e0}
@media (prefers-color-scheme:dark){:root{--bg:#161615;--panel:#1f1f1d;--text:#e8e8e3;--muted:#9a9a93;--line:#34342f;--code:#2a2a27;--accent:#7fb0ff;--warn:#f0b35a;--warnbg:#3a2c12}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1200px;margin:0 auto;padding:24px 16px}h1{font-size:20px;margin:4px 0 12px}h2{font-size:16px;margin:0 0 10px}h2.inline{display:inline}
h4{font-size:13px;margin:0 0 4px}a{color:var(--accent)}code,pre{font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace}
code{background:var(--code);padding:1px 4px;border-radius:4px;word-break:break-all}
pre{background:var(--code);padding:8px 10px;border-radius:6px;white-space:pre-wrap;word-break:break-all;margin:6px 0 0}
header,section,aside{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:16px}
aside.rules{font-size:13px;color:var(--muted)}aside.rules strong{color:var(--text)}
table{border-collapse:collapse}th,td{text-align:left;vertical-align:top;padding:4px 8px}
.meta-table th{color:var(--muted);font-weight:500;white-space:nowrap}
.grid{width:100%}.grid th{border-bottom:1px solid var(--line);color:var(--muted);font-weight:500}.grid td{border-bottom:1px solid var(--line)}
td.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.tv-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:12px}.tv td{padding:2px 6px}
.alert{border:1px solid var(--line);border-radius:6px;padding:8px 10px;margin:8px 0}
.alert-head{display:flex;gap:12px;flex-wrap:wrap;font-weight:600}.ts{font-variant-numeric:tabular-nums}.lvl{color:var(--muted);font-weight:400}
.meta{margin-top:4px}.k{color:var(--muted);font-size:12px}.muted{color:var(--muted);font-weight:400}
.tag{display:inline-block;font-size:12px;font-weight:500;padding:1px 6px;border-radius:4px;background:var(--code);margin-left:6px}
.warn{background:var(--warnbg);color:var(--warn);border-radius:6px;padding:8px 10px;margin-bottom:10px;font-weight:600}
details{margin:6px 0}summary{cursor:pointer}.samples{margin-top:8px}footer{text-align:center;padding:0 0 24px;font-size:12px}
.crumb{margin:0;font-size:13px}
"""
