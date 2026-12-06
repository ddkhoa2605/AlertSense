"""M0 (Context Registry): thu bằng chứng cấu hình gói apt cho host dev; chỉ đọc, không tạo AUTHORIZED.

Đọc (chỉ scenario dev, qua HTTP range): `gather/<host>/facts.json` của host hạ tầng (chỉ vài khoá, không ghi bí mật), tệp apt trong `gather/<host>/configs/`
nếu CÓ (thực tế chỉ `monitoring`), và ba tệp provisioning công khai của kyoushi-environment (owncloud, suricata, audit). Quan sát APT lấy từ
alert AIT-ADS cục bộ (`--ads-dir`). Không đọc `labels/`, `rules/`, `processing/`, `dataset.yaml`, host `attacker`, host người dùng.

Đầu ra: JSON đã lọc (chỉ dòng `deb ...` công khai và vài cờ cấu hình) + bảng markdown. Không suy rộng: một host chỉ có bằng chứng loại nào thì ghi đúng loại đó.
Mọi mục ở mức tối đa CONFIG_*, `authorization` luôn NONE.
"""

from __future__ import annotations

import argparse
import collections
import json
import re
import sys
import urllib.request
import zipfile
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).parent))
from ait_lds import HTTPRange  # noqa: E402

DEV = ("russellmitchell", "shaw")
SKIP_HOST = re.compile(r"^(attacker|internal_employee|remote_employee|ext_user)")
APT_LIST = re.compile(r"(^|/)apt/(sources\.list|sources\.list\.d/[^/]+\.list)$")
DEB_LINE = re.compile(r"^deb(-src)?\s+\S+")
# Ghim commit để chạy lại cho cùng kết quả (không đọc `main` đang đổi).
PINNED = {"kyoushi-environment": "cb905f49e49ebaac1ec31d60b101904bb19c3445", "alert-data-set": "ce927ddaeaa674f6909e1de676fa7dc293e393bd"}
RAW = "https://raw.githubusercontent.com/ait-aecid/{repo}/{sha}/{path}"
PROVISIONING = {
    "owncloud": "provisioning/ansible/playbooks/deploy/owncloud/main.yml",
    "audit": "provisioning/ansible/playbooks/deploy/audit/main.yml",
    "servers_suricata": "provisioning/ansible/group_vars/servers/suricata.yml",
}
KINDS = ("canonical", "oisf_ppa", "ondrej_ppa", "other")
LICENSE_NOTE = (
    "Trích từ AIT-LDS v2.0 (CC BY-NC-SA 4.0, https://zenodo.org/records/5789064). Chỉ giữ các dòng `deb ...` công khai (URL kho) và vài cờ cấu hình, không bản sao tệp; "
    "dùng cho nghiên cứu / kiểm thử, không phân phối lại dữ liệu gốc. Ba tệp provisioning và `server_configs` đọc từ ait-aecid/kyoushi-environment và ait-aecid/alert-data-set "
    "(GPL-3.0), ghim commit; chỉ trích sự kiện cấu hình (tên kho, cờ), không sao chép mã."
)


def fetch(repo: str, path: str) -> str:
    with urllib.request.urlopen(RAW.format(repo=repo, sha=PINNED[repo], path=path), timeout=60) as r:  # noqa: S310
        return r.read().decode("utf-8", "replace")


def provisioning() -> dict:
    out: dict = {"suricata_use_ppa_default": None, "audit_disables_ppa_on": [], "apt_repositories": []}
    sur = yaml.safe_load(fetch("kyoushi-environment", PROVISIONING["servers_suricata"]))
    out["suricata_use_ppa_default"] = sur.get("suricata_use_ppa")
    for play in yaml.safe_load(fetch("kyoushi-environment", PROVISIONING["audit"])) or []:
        for task in play.get("tasks", []):
            facts = task.get("set_fact") or {}
            if facts.get("suricata_use_ppa") is False and "Debian" in str(task.get("when", "")):
                out["audit_disables_ppa_on"].append({"hosts": play.get("hosts"), "when": str(task.get("when"))})
    for play in yaml.safe_load(fetch("kyoushi-environment", PROVISIONING["owncloud"])) or []:
        for task in play.get("tasks", []):
            for sub in [task, *(task.get("block") or [])]:
                if "apt_repository" in sub:
                    out["apt_repositories"].append({"hosts": play.get("hosts"), "repo": sub["apt_repository"].get("repo")})
    return out


def classify(host_header: str, url: str) -> str:
    if host_header in ("archive.ubuntu.com", "security.ubuntu.com"):
        return "canonical"
    if "/oisf/suricata-stable/" in url:
        return "oisf_ppa"
    if "/ondrej/php/" in url:
        return "ondrej_ppa"
    return "other"


def attributable_ips(cfg: dict) -> tuple[dict[str, str], dict[str, str]]:
    """(ip -> host_dir dùng được để gán OBSERVED, ip -> host_dir của máy cổng / nhiều địa chỉ). Máy cổng (nhóm `firewall`, hoặc nhiều IPv4) nhìn thấy cả lưu lượng
    của host phía sau NAT mang địa chỉ của nó, nên một alert mang IP đó KHÔNG chứng minh host cổng tự dùng kho: ghi riêng, không phải bằng chứng của host."""
    direct: dict[str, str] = {}
    gateway: dict[str, str] = {}
    conflicts: set[str] = set()
    for key, h in cfg.items():
        if "attacker" in h.get("groups", []):
            continue
        ips = h.get("ipv4_addresses", [])
        target = gateway if ("firewall" in h.get("groups", []) or len(ips) > 1) else direct
        for ip in ips:
            if ip in direct or ip in gateway:
                conflicts.add(ip)  # một IP của hai host: không gán cho ai
            target[ip] = key
    for ip in conflicts:
        direct.pop(ip, None)
        gateway.pop(ip, None)
    return direct, gateway


def observed(ads_dir: Path, scenario: str, direct: dict[str, str], gateway: dict[str, str]) -> dict[str, collections.Counter]:
    counts: dict[str, collections.Counter] = {k: collections.Counter() for k in KINDS}
    path = ads_dir / f"{scenario}_wazuh.json"
    if not path.is_file():
        return counts
    with path.open(encoding="utf-8") as f:
        for line in f:
            try:
                d = json.loads(line)
            except ValueError:
                continue
            data = d.get("data") or {}
            if "APT User-Agent" not in ((data.get("alert") or {}).get("signature") or ""):
                continue
            http = data.get("http") or {}
            kind = classify(http.get("hostname") or "", http.get("url") or "")
            ip = data.get("src_ip")
            counts[kind][direct.get(ip) or ("GATEWAY:" + gateway[ip] if ip in gateway else "UNATTRIBUTED")] += 1
    return counts


def scenario_evidence(scenario: str, prov: dict, ads_dir: Path | None) -> dict:
    zf = zipfile.ZipFile(HTTPRange(f"https://zenodo.org/records/5789064/files/{scenario}.zip?download=1"))
    names = zf.namelist()
    cfg = yaml.safe_load(fetch("alert-data-set", f"server_configs/{scenario}.yaml"))
    direct, gateway = attributable_ips(cfg)
    obs = observed(ads_dir, scenario, direct, gateway) if ads_dir else {k: collections.Counter() for k in KINDS}
    hosts = sorted({n.split("/")[1] for n in names if n.startswith("gather/") and n.endswith("/facts.json")})
    rows = []
    for dirname in hosts:
        if SKIP_HOST.match(dirname):
            continue
        facts = json.loads(zf.read(f"gather/{dirname}/facts.json"))  # chỉ đọc vài khoá bên dưới; không ghi phần còn lại
        groups = [g for g in facts.get("group_names", []) if g in {"servers", "dmz", "intranet", "dnat", "proxied", "internet", "dnsservers", "mailserver", "share"}]
        af = facts.get("ansible_facts", {})
        lists = {}
        for n in names:
            if n.startswith(f"gather/{dirname}/configs/") and APT_LIST.search(n):
                lines = [ln.strip() for ln in zf.read(n).decode("utf-8", "replace").splitlines() if DEB_LINE.match(ln.strip()) and "@" not in ln]
                lists[n.split("/configs/")[1]] = lines
        hostname = af.get("hostname") or dirname
        rows.append({
            "host_dir": dirname, "hostname": hostname, "distribution": af.get("distribution"), "release": af.get("distribution_release"),
            "groups": groups, "suricata_use_ppa": facts.get("suricata_use_ppa"), "gathered_apt_lists": lists,
            "observed_apt_alerts": {k: obs[k].get(dirname, 0) for k in KINDS},
        })
    for row in rows:
        row["status"] = status_of(row, prov)
    attributed = {r["host_dir"] for r in rows}
    unattributed = {k: sum(v for key, v in obs[k].items() if key == "UNATTRIBUTED" or (key not in attributed and not key.startswith("GATEWAY:"))) for k in KINDS}
    at_gateway = {k: {key: v for key, v in obs[k].items() if key.startswith("GATEWAY:")} for k in KINDS}
    return {"scenario": scenario, "hosts": rows, "observed_unattributed": unattributed, "observed_at_gateway": at_gateway}


def status_of(row: dict, prov: dict) -> dict:
    """Mỗi kho một danh sách các LOẠI bằng chứng; chỉ ghi đúng loại có. `authorization` luôn NONE."""
    lists = [ln for lines in row["gathered_apt_lists"].values() for ln in lines]
    status = {}
    canonical = ["DECLARED_CONFIG"] if any("archive.ubuntu.com" in ln or "security.ubuntu.com" in ln for ln in lists) else []
    oisf = ["DECLARED_CONFIG"] if any("oisf/suricata-stable" in ln for ln in lists) else []
    # `audit/main.yml` tắt PPA trên Debian (set_fact), còn `facts.json` chỉ ghi giá trị mặc định của nhóm: Debian không tính là cấu hình dùng PPA.
    disabled_on_debian = any("Debian" in d["when"] for d in prov["audit_disables_ppa_on"])
    if row["suricata_use_ppa"] is True and "servers" in row["groups"] and not (disabled_on_debian and row["distribution"] == "Debian"):
        oisf.append("CONFIG_GROUP_DEFAULT")
    ondrej = ["CONFIG_PROVISIONING"] if any(r["repo"] == "ppa:ondrej/php" and r["hosts"] == row["host_dir"] for r in prov["apt_repositories"]) else []
    for name, classes in (("canonical_ubuntu", canonical), ("oisf_suricata_ppa", oisf), ("ondrej_php_ppa", ondrej)):
        key = {"canonical_ubuntu": "canonical", "oisf_suricata_ppa": "oisf_ppa", "ondrej_php_ppa": "ondrej_ppa"}[name]
        if row["observed_apt_alerts"][key]:
            classes = [*classes, "OBSERVED"]
        status[name] = {"evidence": classes or ["UNKNOWN"], "authorization": "NONE"}
    return status


def to_markdown(doc: dict) -> str:
    out = ["# Bằng chứng cấu hình gói apt (M0, dev)", "", doc["license_note"], "",
           "Mỗi ô là danh sách **loại bằng chứng** đang có cho (host, kho); `authorization` luôn `NONE`. `DECLARED_CONFIG`: có tệp apt thu thập trên chính host; "
           "`CONFIG_PROVISIONING`: playbook nhắm đúng host đó; `CONFIG_GROUP_DEFAULT`: giá trị mặc định của nhóm `servers` ghi trong `facts.json` của host (không phải tệp apt, không phải cấu hình riêng); "
           "`OBSERVED`: alert APT mang nguồn là địa chỉ **duy nhất** của host (alert mang địa chỉ máy cổng / nhiều địa chỉ ghi riêng, không là bằng chứng của host đó); `UNKNOWN`: không có gì. "
           "**Không suy rộng bằng chứng từ host này sang host khác.** Tên host trong AIT-LDS là hư cấu.", ""]
    for sc in doc["scenarios"]:
        out += [f"## {sc['scenario']}", "", "| Host | OS | Nhóm | canonical_ubuntu | oisf_suricata_ppa | ondrej_php_ppa |", "|---|---|---|---|---|---|"]
        for r in sc["hosts"]:
            cell = lambda k: ", ".join(r["status"][k]["evidence"])  # noqa: E731
            out.append(f"| {r['hostname']} | {r['distribution']} {r['release']} | {', '.join(r['groups'])} | {cell('canonical_ubuntu')} | {cell('oisf_suricata_ppa')} | {cell('ondrej_php_ppa')} |")
        out += ["", "Alert APT không gán được cho host nào (địa chỉ NAT hoặc ngoài `server_configs`): " + ", ".join(f"{k} {v}" for k, v in sc["observed_unattributed"].items()),
                "Alert APT mang địa chỉ máy cổng / nhiều địa chỉ (không gán cho host): " + ", ".join(f"{k} {sum(v.values())}" for k, v in sc["observed_at_gateway"].items()), ""]
    return "\n".join(out) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ads-dir", type=Path, default=None, help="thư mục chứa <scenario>_wazuh.json (AIT-ADS cục bộ)")
    ap.add_argument("--json-out", type=Path, required=True)
    ap.add_argument("--md-out", type=Path, required=True)
    a = ap.parse_args()
    prov = provisioning()
    doc = {"license_note": LICENSE_NOTE, "pinned_commits": PINNED, "provisioning": prov, "scenarios": [scenario_evidence(sc, prov, a.ads_dir) for sc in DEV]}
    a.json_out.parent.mkdir(parents=True, exist_ok=True)
    a.md_out.parent.mkdir(parents=True, exist_ok=True)
    a.json_out.write_text(json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    a.md_out.write_text(to_markdown(doc), encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
