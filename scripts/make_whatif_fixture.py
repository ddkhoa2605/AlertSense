"""Sinh fixture what-if cho `--registry-mode shadow --registry-fixture` từ `context_shadow.jsonl` của MỘT lần chạy SHADOW với Registry rỗng.

python scripts/make_whatif_fixture.py <context_shadow.jsonl> --out fixture.json [--min-alerts 3] [--include-ppa] [--only-uncovered]

Fixture là duyệt GIẢ LẬP "chấp nhận mọi thứ đã quan sát" (asset_identity theo src_ip, package_repository theo Host header + đích + đường dẫn): đây là CẬN TRÊN
về tác động, KHÔNG phải authorization thật và không bao giờ là kết quả vận hành. Mặc định bỏ kho cá nhân (PPA, Launchpad) vì chúng cần chủ kho thật duyệt từng
đường dẫn; `--include-ppa` chỉ để đo giới hạn trên. Không dùng nhãn, không đọc dữ liệu ngoài file shadow; chỉ giá trị đã có trong alert (đã giả danh).
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # chạy trực tiếp `python scripts/...` từ thư mục gốc repo

from src.context_registry.contract import check_context_item  # noqa: E402
from src.tools.allowlist import DNS_ALLOWED_RRTYPES  # noqa: E402
from src.tools.blockers import DNS_TLD_SIGNATURES  # noqa: E402

EXPIRES_AT = "2026-03-01T00:00:00Z"  # runtime duyệt lúc 2026-01-01: 59 ngày, dưới mọi trần theo kind
PERSONAL_ARCHIVE_EXPIRES_AT = "2026-01-20T00:00:00Z"  # kho cá nhân (PPA) có trần 30 ngày
LAUNCHPAD = ("launchpad.net", "launchpadcontent.net")


def _h(text: str, n: int = 10) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:n]


def _base(item_id: str, kind: str, environment: str, claim: dict[str, Any], scope: dict[str, Any], covers: dict[str, Any], locator: str, text: str) -> dict[str, Any]:
    return {
        "schema_version": "1", "id": item_id, "lineage_id": item_id, "version": 1, "kind": kind, "environment": environment, "claim": claim, "scope": scope,
        "provenance_class": "INFERRED",
        "evidence": [{"evidence_id": f"ev-{item_id}", "source_type": "alert_observation", "locator": locator, "sha256": hashlib.sha256(text.encode()).hexdigest(),
                      "retrieved_at": "2026-01-01T00:00:00Z", "fields_used": ["src_ip", "dst_ip", "http_hostname", "url"], "covers": covers}],
        "config_fingerprint": {f"whatif:{item_id}": hashlib.sha256(text.encode()).hexdigest()},
        "status": "CANDIDATE", "proposed_by": "user:fixture-proposer", "recorded_at": "2026-01-01T00:00:00Z",
        "_expires_at": PERSONAL_ARCHIVE_EXPIRES_AT if claim.get("personal_archive") else EXPIRES_AT,
    }


def host_id(src_ip: str) -> str:
    return f"host-{_h(src_ip)}"


def _prefix(url: str, depth: int) -> str:
    parts = [p for p in url.split("/") if p]
    return "/" + "/".join(parts[:depth]) if parts else "/"


def dns_items(alerts: list[dict[str, Any]], environment: str, min_alerts: int = 3) -> tuple[list[dict[str, Any]], set[str]]:
    """what-if cho `dns_resolver` (+ `dns_domain`, vì luật cũ cần cả miền đã duyệt): từ alert DNS TLD dev đã chuẩn hóa. Trả (mục, IP resolver cần asset_identity).
    Chỉ alert rule 86601 có chữ ký DNS TLD, mọi câu A/AAAA, dns_query == dns_queries[0]. Miền = hai nhãn cuối của tên. Ngưỡng `min_alerts` theo resolver và theo miền."""
    resolvers: dict[str, dict[str, set[str]]] = {}
    domains: dict[str, int] = collections.Counter()
    for a in alerts:
        queries, types = a.get("dns_queries"), a.get("dns_rrtypes")
        if (a.get("rule", {}).get("id") != "86601" or a.get("suricata_signature") not in DNS_TLD_SIGNATURES or not isinstance(queries, list) or not queries
                or not isinstance(types, list) or len(types) != len(queries) or any(t not in DNS_ALLOWED_RRTYPES for t in types) or a.get("dns_query") != queries[0]
                or not a.get("dst_ip") or not a.get("host")):
            continue
        entry = resolvers.setdefault(a["dst_ip"], {"sensors": set(), "alerts": []})  # type: ignore[arg-type]
        entry["sensors"].add(a["host"])
        entry["alerts"].append(1)  # type: ignore[arg-type]
        for q in queries:
            name = str(q).lower().rstrip(".")
            labels = name.split(".")
            if len(labels) >= 2:
                domains[".".join(labels[-2:])] += 1
    items: list[dict[str, Any]] = []
    ips: set[str] = set()
    for ip, e in sorted(resolvers.items()):
        if len(e["alerts"]) < min_alerts:
            continue
        hid = host_id(ip)
        ips.add(ip)
        sensors = sorted(e["sensors"])
        items.append(_base(f"wi-dnsres-{_h(ip)}", "dns_resolver", environment, {"host_id": hid, "role": "recursive"}, {"hosts": [hid], "observation_points": sensors},
                           {"host_ids": [hid], "observation_points": sensors}, f"whatif://observed-resolver/{ip}", ip + "|" + ",".join(sensors)))
    for domain, count in sorted(domains.items()):
        if count < min_alerts:
            continue
        items.append(_base(f"wi-dnsdom-{_h(domain)}", "dns_domain", environment,
                           {"domains": [domain], "owner_evidence": "WHAT-IF: quan sát trong alert dev; KHÔNG có chủ miền xác nhận", "third_party_subdomains": False},
                           {"zones": ["whatif-dns"]}, {"zones": ["whatif-dns"]}, f"whatif://observed-domain/{domain}", domain))
    return items, ips


APP_PATH_PATTERN = "/remote.php/dav/files/*/**"
APP_REQUIRED_PARAMS = ["preview=1"]


def app_items(alerts: list[dict[str, Any]], environment: str, min_alerts: int = 1) -> list[dict[str, Any]]:
    """what-if cho `known_application_behavior`: tái hiện đúng hành vi ứng dụng mà code đang ghim (ảnh thu nhỏ WebDAV, `preview=1`), nhưng khai theo HOST.
    Host = trường `host` của alert Apache có URL khớp mẫu đó (log của chính host ứng dụng). Method và status chưa kiểm (alert chuẩn hóa không có)."""
    import re

    pattern = re.compile(r"^/remote\.php/dav/files/[^/?#%]+/[^?#%]+\?(?:[^#]*&)?preview=1(?:&[^#]*)?$")
    hosts: collections.Counter[str] = collections.Counter()
    for a in alerts:
        url = a.get("url")
        if isinstance(url, str) and a.get("host") and "%" not in url and ".." not in url and pattern.match(url):
            hosts[a["host"]] += 1
    chosen = sorted(h for h, n in hosts.items() if n >= min_alerts)
    if not chosen:
        return []
    claim = {"application": "ownCloud (what-if)", "version": "unknown", "host_ids": chosen,
             "endpoint": {"method": "GET", "path_pattern": APP_PATH_PATTERN, "required_params": APP_REQUIRED_PARAMS},
             "rationale": "WHAT-IF: hành vi ảnh thu nhỏ WebDAV quan sát trong log Apache dev; không có chủ ứng dụng xác nhận"}
    return [_base("wi-app-thumbnail", "known_application_behavior", environment, claim, {"hosts": chosen, "observation_points": chosen},
                  {"host_ids": chosen, "observation_points": chosen}, "whatif://observed-app/thumbnail", ",".join(chosen))]


def sensor_items(coverage_yaml: Path, environment: str) -> list[dict[str, Any]]:
    """what-if cho `sensor_declaration`: khai báo cảm biến CẦN CHO MỖI KỊCH BẢN lấy từ inventory của coverage what-if (mọi cảm biến có phép đo AIT-LDS).
    Đây là GIẢ ĐỊNH về 'cần những cảm biến nào'; operational / data vẫn là phép đo thật trong coverage.yaml."""
    import yaml

    data = yaml.safe_load(coverage_yaml.read_text(encoding="utf-8")) or {}
    items = []
    for inv in data.get("inventories", ()):
        sc = inv["scenario"]
        sources = [{"source_id": s, "source_type": "suricata", "placement": {"host_id": s}, "monitored_scope": {"zones": [sc]}} for s in sorted(inv["sources"])]
        items.append(_base(f"wi-sensors-{sc}", "sensor_declaration", environment, {"sources": sources}, {"zones": [sc]}, {"zones": [sc]},
                           f"whatif://coverage-inventory/{sc}", ",".join(sorted(inv["sources"]))))
    return items


def build(records: list[dict[str, Any]], environment: str, min_alerts: int = 3, include_ppa: bool = False, only_uncovered: bool = False,
          dns_alerts: list[dict[str, Any]] | None = None, app_alerts: list[dict[str, Any]] | None = None, coverage_yaml: Path | None = None,
          wire: tuple[str, ...] = (), no_items: tuple[str, ...] = ()) -> dict[str, Any]:
    usable = [r for r in records if r.get("kind") == "package_repository" and isinstance(r.get("observed"), dict)
              and all(r["observed"].get(k) for k in ("src_ip", "dst_ip", "http_hostname", "sensor"))
              and not (only_uncovered and r.get("legacy"))]
    pkg: dict[tuple[str, str], dict[str, Any]] = {}
    sources: set[str] = set()
    skipped_ppa = 0
    for r in usable:
        o = r["observed"]
        host = o["http_hostname"].lower().split(":")[0]
        if not include_ppa and host.endswith(LAUNCHPAD):
            skipped_ppa += 1
            continue
        depth = 2 if host.endswith(LAUNCHPAD) else 1
        url = o.get("url")
        if host.endswith(LAUNCHPAD) and not url:
            continue
        entry = pkg.setdefault((host, o["sensor"]), {"alerts": 0, "dst": set(), "src": set(), "paths": set()})
        entry["alerts"] += 1
        entry["dst"].add(o["dst_ip"])
        entry["src"].add(o["src_ip"])
        if url:
            entry["paths"].add(_prefix(url, depth))
    items: list[dict[str, Any]] = []
    for (host, sensor), e in sorted(pkg.items()):
        if e["alerts"] < min_alerts or "package_repository" in no_items:  # ablation: không mục kho gói nào được duyệt
            continue
        sources |= e["src"]
        networks = sorted({f"{ip}/{128 if ':' in ip else 32}" for ip in e["dst"]})
        hosts = sorted(host_id(s) for s in e["src"])
        claim: dict[str, Any] = {"ecosystem": "apt", "hostnames": [host], "networks": networks, "suite": "unknown", "personal_archive": host.endswith(LAUNCHPAD)}
        scope: dict[str, Any] = {"hosts": hosts, "observation_points": [sensor]}
        covers: dict[str, Any] = {"host_ids": hosts, "observation_points": [sensor]}
        if e["paths"] and (claim["personal_archive"] or len(e["paths"]) <= 3):
            claim["paths"] = scope["paths"] = covers["paths"] = sorted(e["paths"])
        elif claim["personal_archive"]:
            continue
        item_id = f"wi-pkg-{_h(host + sensor)}"
        items.append(_base(item_id, "package_repository", environment, claim, scope, covers, f"whatif://observed/{host}@{sensor}", json.dumps([host, sensor, sorted(e['dst'])])))
    extra_items, resolver_ips = dns_items(dns_alerts, environment, min_alerts) if dns_alerts else ([], set())
    items.extend(extra_items)
    if app_alerts is not None and "known_application_behavior" not in no_items:
        items.extend(app_items(app_alerts, environment))
    if coverage_yaml is not None and "sensor_declaration" not in no_items:
        items.extend(sensor_items(coverage_yaml, environment))
    for ip in sorted(set() if "asset_identity" in no_items else sources | resolver_ips):  # ablation: không danh tính host nào được duyệt
        hid = host_id(ip)
        claim_id = {"host_id": hid, "hostnames": [hid], "addresses": [{"ip": ip, "role": "internal", "valid_from": "2000-01-01T00:00:00Z"}]}
        items.append(_base(f"wi-id-{_h(ip)}", "asset_identity", environment, claim_id, {"hosts": [hid]}, {"host_ids": [hid]}, f"whatif://observed/{ip}", ip))
    errors = {i["id"]: e for i in items if (e := check_context_item({k: v for k, v in i.items() if k != "_expires_at"}))}
    if errors:
        raise ValueError(f"fixture sinh ra không hợp lệ: {errors}")
    return {
        "meta": {
            "label": "WHAT-IF: duyệt GIẢ LẬP mọi thứ đã quan sát; cận trên về tác động, KHÔNG phải authorization thật, KHÔNG phải kết quả vận hành",
            "source_records": len(records), "usable_records": len(usable), "skipped_ppa_records": skipped_ppa, "min_alerts": min_alerts,
            "include_ppa": include_ppa, "only_uncovered": only_uncovered, "package_repository_items": sum(i["kind"] == "package_repository" for i in items),
            "asset_identity_items": sum(i["kind"] == "asset_identity" for i in items),
            "dns_resolver_items": sum(i["kind"] == "dns_resolver" for i in items), "dns_domain_items": sum(i["kind"] == "dns_domain" for i in items),
            "known_application_behavior_items": sum(i["kind"] == "known_application_behavior" for i in items),
            "sensor_declaration_items": sum(i["kind"] == "sensor_declaration" for i in items), "wire": sorted(wire), "no_items": sorted(no_items),
        },
        "items": items,
        "wire": sorted(wire),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("shadow", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--environment", default="dev", help="phải trùng split của lần chạy dùng fixture (runtime dùng split làm environment)")
    parser.add_argument("--min-alerts", type=int, default=3)
    parser.add_argument("--include-ppa", action="store_true")
    parser.add_argument("--only-uncovered", action="store_true", help="bỏ alert mà legacy đã xác nhận (chỉ đo phần legacy chưa giải thích)")
    parser.add_argument("--normalized", type=Path, nargs="*", default=[], help="tệp .jsonl.gz đã chuẩn hóa (dev) để thêm what-if dns_resolver, dns_domain và known_application_behavior")
    parser.add_argument("--coverage-yaml", type=Path, default=None, help="coverage.yaml what-if (make_coverage_whatif.py): thêm sensor_declaration từ inventory của nó")
    parser.add_argument("--wire", action="append", default=[], choices=["known_application_behavior", "sensor_declaration"],
                        help="kind mà Registry QUYẾT ĐỊNH thay nguồn cũ trong what-if; thiếu mục đã duyệt thì nguồn đó bị chặn (fail-safe)")
    parser.add_argument("--no-items", action="append", default=[], choices=["known_application_behavior", "sensor_declaration", "asset_identity", "package_repository"],
                        help="không sinh mục cho kind này (biến thể 'chưa ai duyệt': đo mức phụ thuộc)")
    a = parser.parse_args(argv)
    records = [json.loads(line) for line in a.shadow.read_text(encoding="utf-8").splitlines() if line.strip()]
    import gzip

    dns_alerts: list[dict[str, Any]] = []
    for path in a.normalized:
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            dns_alerts.extend(json.loads(line) for line in fh)
    fixture = build(records, a.environment, a.min_alerts, a.include_ppa, a.only_uncovered, dns_alerts or None, dns_alerts or None, a.coverage_yaml,
                    tuple(a.wire), tuple(a.no_items))
    a.out.write_text(json.dumps(fixture, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    sys.stdout.write(json.dumps(fixture["meta"], ensure_ascii=False, indent=1) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
