"""Dựng inventory HOST token từ normalized dev hoặc bản ghi host ↔ IP từ raw AIT-ADS.

Vai trò tài sản không nằm ở đây mà ở `context/cmdb_roles.csv`. NormalizedAlert không chứa agent.ip,
nên chỉ đầu vào raw dựng được ánh xạ host ↔ IP. Output chứa token phụ thuộc key nên không commit.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
from collections import defaultdict
from pathlib import Path

from src.agents.triage.guard.mapping_store import EncryptedMappingStore
from src.agents.triage.guard.service import pseudonymize_ip
from src.ingest.normalize import SURICATA_RULE, HostResolver, is_duplicate, is_skipped_line

CONTEXT_TAG = "context-v2"
DEV_SCENARIOS = ("russellmitchell", "shaw")
FIELDS = ("scenario_scope", "host", "ip", "synthetic", "context_tag")


def _scenario_alerts(path: Path):
    with path.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            if not line.strip() or is_skipped_line(line):
                continue
            try:
                alert = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_number}: JSON alert không hợp lệ") from exc
            if not is_duplicate(alert):
                yield alert


def collect_hosts(raw_dir: str | Path) -> dict[str, dict[str, set[str]]]:
    """Resolve host and agent IPs from dev only; never enumerate validation or test inputs."""
    directory = Path(raw_dir)
    missing = [scenario for scenario in DEV_SCENARIOS if not (directory / f"{scenario}_wazuh.json").is_file()]
    if missing:
        raise FileNotFoundError(f"Thiếu raw AIT-ADS dev cho scenario: {', '.join(missing)}")

    hosts_by_scenario: dict[str, dict[str, set[str]]] = {}
    for scenario in DEV_SCENARIOS:
        path = directory / f"{scenario}_wazuh.json"
        resolver = HostResolver()
        for alert in _scenario_alerts(path):
            resolver.observe(alert)
        resolver.finalize()
        hosts: dict[str, set[str]] = defaultdict(set)
        for alert in _scenario_alerts(path):
            host, source = resolver.resolve(alert)
            if host == "unknown" or source == "agent_ip_fallback":
                continue
            agent = alert.get("agent") or {}
            agent_ip = agent.get("ip") if isinstance(agent, dict) else None
            if (
                source in {"predecoder", "agent_ip_map"}
                and str(alert.get("rule", {}).get("id")) != SURICATA_RULE
                and agent_ip
                and agent_ip not in resolver.ambiguous
            ):
                hosts[host].add(agent_ip)
            else:
                hosts.setdefault(host, set())
        hosts_by_scenario[scenario] = dict(hosts)
    if not any(hosts_by_scenario.values()):
        raise ValueError(f"Không tìm thấy host hợp lệ trong {directory}")
    return hosts_by_scenario


def collect_hosts_from_normalized(normalized_dir: str | Path) -> dict[str, dict[str, set[str]]]:
    """Đọc đúng hai file normalized dev allowlist; schema này không chứa agent IP."""
    directory = Path(normalized_dir)
    hosts_by_scenario: dict[str, dict[str, set[str]]] = {}
    for scenario in DEV_SCENARIOS:
        path = directory / f"{scenario}.jsonl.gz"
        if not path.is_file():
            raise FileNotFoundError(f"Thiếu normalized AIT-ADS dev cho scenario: {scenario}")
        hosts: set[str] = set()
        with gzip.open(path, "rt", encoding="utf-8") as source:
            for line_number, line in enumerate(source, start=1):
                if not line.strip():
                    continue
                try:
                    alert = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"{path}:{line_number}: JSON alert chuẩn hóa không hợp lệ") from exc
                if not isinstance(alert, dict):
                    raise ValueError(f"{path}:{line_number}: normalized alert phải là object")
                if alert.get("scenario") != scenario or alert.get("split") != "dev":
                    raise ValueError(f"{path}:{line_number}: chỉ chấp nhận scenario dev được allowlist")
                if alert.get("pseudonymized") is not False:
                    raise ValueError(f"{path}:{line_number}: cần alert chưa pseudonymize để tạo HOST token")
                host = alert.get("host")
                if not isinstance(host, str) or not host.strip():
                    raise ValueError(f"{path}:{line_number}: host phải là chuỗi không rỗng")
                hosts.add(host)
        if not hosts:
            raise ValueError(f"Không tìm thấy host hợp lệ trong {path}")
        hosts_by_scenario[scenario] = {host: set() for host in hosts}
    return hosts_by_scenario


def _write_cmdb(
    hosts_by_scenario: dict[str, dict[str, set[str]]],
    output: str | Path,
    mapping_store: EncryptedMappingStore,
) -> int:
    output_path = Path(output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    with mapping_store.batch():
        for scenario, hosts in sorted(hosts_by_scenario.items()):
            for original_host, original_ips in sorted(hosts.items(), key=lambda item: item[0].casefold()):
                ips = sorted({pseudonymize_ip(ip, mapping_store) for ip in original_ips} - {None})
                rows.append(
                    {
                        "scenario_scope": scenario,
                        "host": mapping_store.pseudonymize("HOST", original_host),
                        "ip": ";".join(ips),
                        "synthetic": "true",
                        "context_tag": CONTEXT_TAG,
                    }
                )
        with output_path.open("w", encoding="utf-8", newline="") as target:
            writer = csv.DictWriter(target, fieldnames=FIELDS, lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)
    return len(rows)


def build_cmdb(
    raw_dir: str | Path,
    output: str | Path,
    mapping_store: EncryptedMappingStore,
) -> int:
    return _write_cmdb(collect_hosts(raw_dir), output, mapping_store)


def build_cmdb_from_normalized(
    normalized_dir: str | Path,
    output: str | Path,
    mapping_store: EncryptedMappingStore,
) -> int:
    """Build a HOST-token inventory; normalized input has no agent-IP mapping."""
    return _write_cmdb(collect_hosts_from_normalized(normalized_dir), output, mapping_store)


def main() -> None:
    from dotenv import load_dotenv

    load_dotenv()
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("--raw-dir", type=Path)
    inputs.add_argument("--normalized-dir", type=Path)
    parser.add_argument("--output", type=Path, default=Path("data/private/cmdb_hosts_dev.csv"))
    parser.add_argument("--mapping-path", type=Path, default=None)
    args = parser.parse_args()
    store = EncryptedMappingStore(path=args.mapping_path)
    if args.normalized_dir is not None:
        count = build_cmdb_from_normalized(args.normalized_dir, args.output, store)
        record_type = "HOST inventory (normalized; không có IP)"
    else:
        count = build_cmdb(args.raw_dir or Path("data/ait_ads"), args.output, store)
        record_type = "host ↔ IP"
    print(f"Đã ghi {count} bản ghi {record_type} (dev only), tag={CONTEXT_TAG}: {args.output}")


if __name__ == "__main__":
    main()
