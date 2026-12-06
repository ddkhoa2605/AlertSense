"""WHAT-IF chỉ để nghiên cứu (không phải phê duyệt, không đổi file trong repo). Chỉ dev. Cờ: --cov --mirrors a,b --ondrej --dns --out DIR."""
import argparse, csv, gzip, json, os, sys, tempfile
from pathlib import Path
import yaml
sys.path.insert(0, ".")
from src.tools import allowlist, coverage
from src.evaluation.__main__ import main as evaluation_main

ap = argparse.ArgumentParser()
ap.add_argument("--cov", action="store_true"); ap.add_argument("--mirrors", default=""); ap.add_argument("--ondrej", action="store_true")
ap.add_argument("--dns", action="store_true"); ap.add_argument("--alldomains", action="store_true"); ap.add_argument("--out", required=True)
a = ap.parse_args()
DEV = ("russellmitchell", "shaw")
tmp = Path(tempfile.mkdtemp())
# allowlist
doc = yaml.safe_load(Path("config/allowlist.yaml").read_text(encoding="utf-8"))
WI = "WHAT-IF nghiên cứu, không phải phê duyệt"
mirrors = {m["id"]: m for m in doc["mirrors"]}
for mid in [m for m in a.mirrors.split(",") if m]:
    mirrors[mid].update(assurance="AUTHORIZED", provenance=WI, evidence=WI) if False else mirrors[mid].update(assurance="AUTHORIZED", provenance=WI)
if a.ondrej:
    doc["mirrors"].append({"id": "ondrej_php_ppa", "assurance": "AUTHORIZED", "provenance": WI, "hostnames": ["ppa.launchpad.net"],
                           "networks": list(mirrors["oisf_suricata_ppa"]["networks"]), "paths": ["/ondrej/php/"],
                           "source": "kyoushi-environment: playbooks/deploy/owncloud/main.yml (apt_repository ppa:ondrej/php, host cloud_share)"})
if a.dns:
    for d in doc.get("dns_domains") or []:
        d.update(assurance="AUTHORIZED", provenance=WI)
if a.alldomains:  # WHAT-IF: duyệt mọi miền DNS TLD đã thấy trên dev (giả định third_party_subdomains: false); dùng để đo phần phụ thuộc dns_domain
    doc.setdefault("dns_domains", []).append({"id": "wi_all_observed_domains", "assurance": "AUTHORIZED", "provenance": WI, "source": WI,
        "domains": ["neuweb.biz", "neustar.biz", "matomo.cloud", "cpx.to", "avct.cloud", "accountinsight.cloud", "mozit.cloud", "hcg.cloud"], "third_party_subdomains": False})
al = tmp / "allowlist.yaml"; al.write_text(yaml.safe_dump(doc, allow_unicode=True, sort_keys=False), encoding="utf-8")
allowlist.ALLOWLIST_PATH = al
# CMDB (resolver)
src = Path("data/private/cmdb_hosts_dev.csv")
rows = list(csv.DictReader(src.open(encoding="utf-8-sig")))
RES = {"russellmitchell": {"HOST_FC9BE0D32F87", "HOST_CAB53070F95C"}, "shaw": {"HOST_FC9BE0D32F87"}}  # inet-dns, inet-firewall theo server_configs (IP khớp token)
cols = ["scenario_scope", "host", "ip", "synthetic", "context_tag", "assurance", "authorized_role", "provenance"]
out = []
for r in rows:
    r = dict(r); r["context_tag"] = "context-v2"; r["assurance"] = "INFERRED"; r["authorized_role"] = ""; r["provenance"] = ""
    if a.dns and r["host"] in RES.get(r["scenario_scope"], set()):
        r.update(assurance="AUTHORIZED", authorized_role="dns_resolver", provenance=WI)
    out.append(r)
cm = tmp / "cmdb.csv"
with cm.open("w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=cols); w.writeheader(); w.writerows(out)
os.environ["ALERTSENSE_CMDB_HOSTS"] = str(cm)
# coverage
if a.cov:
    parts = ["inventories:\n"]; layers = ["attestations:\n"]
    for sc in DEV:
        hosts, lo, hi = set(), None, None
        for line in gzip.open(f"data/normalized/{sc}.jsonl.gz", "rt", encoding="utf-8"):
            x = json.loads(line); hosts.add(x["host"]); t = x["@timestamp"]
            lo = t if lo is None or t < lo else lo; hi = t if hi is None or t > hi else hi
        parts.append(f"  - id: wi_{sc}\n    scenario: {sc}\n    sources: {sorted(hosts)}\n    assurance: AUTHORIZED\n    provenance: '{WI}'\n    evidence: '{WI}'\n")
        for h in sorted(hosts):
            for k in coverage.LAYERS:
                layers.append(f"  - id: wi_{sc}_{h}_{k}\n    scenario: {sc}\n    source: {h}\n    layer: {k}\n    valid_from: '2000-01-01T00:00:00Z'\n    valid_to: '2100-01-01T00:00:00Z'\n    assurance: AUTHORIZED\n    provenance: '{WI}'\n    evidence: '{WI}'\n")
    cf = tmp / "coverage.yaml"; cf.write_text("".join(parts) + "".join(layers), encoding="utf-8")
    coverage.COVERAGE_PATH = cf
else:
    coverage.COVERAGE_PATH = tmp / "absent.yaml"
Path(a.out).mkdir(parents=True, exist_ok=True)
(Path(a.out) / "WHAT_IF.json").write_text(json.dumps({"is_authorization": False, "cov": a.cov, "mirrors": a.mirrors, "ondrej": a.ondrej, "dns": a.dns}), encoding="utf-8")
raise SystemExit(evaluation_main(["run", "--config", "D", "--split", "dev", "--scope", "all", "--classifier", "off", "--result-dir", a.out]))
