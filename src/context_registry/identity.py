"""Asset Identity Resolution (docs/context_registry.md 3.6): RESOLVED / AMBIGUOUS / UNKNOWN.

Chỉ dùng mục `asset_identity` còn HIỆU LỰC THỰC tại `as_of`; địa chỉ phải hợp lệ tại `event_time`. Địa chỉ `nat` / `public` chỉ tính ở
điểm quan sát được khai (`observed_at_points`). Nhiều host cùng khớp một IP (NAT, gateway) là AMBIGUOUS, không chọn một host.
`agent_ip` (IP của agent gửi log) KHÔNG phải IP lưu lượng nên hàm này không nhận nó: không bao giờ dùng nó để suy host của lưu lượng.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from src.context_registry.contract import parse_time
from src.context_registry.lifecycle import Request
from src.context_registry.store import InMemoryRegistryStore


@dataclass(frozen=True)
class Resolution:
    state: str  # RESOLVED | AMBIGUOUS | UNKNOWN
    host_id: str | None = None
    candidates: tuple[str, ...] = ()
    reasons: tuple[str, ...] = field(default_factory=tuple)


def resolve_traffic_ip(
    store: InMemoryRegistryStore,
    environment: str,
    traffic_ip: str,
    event_time: datetime,
    as_of: datetime,
    observation_point: str | None = None,
) -> Resolution:
    hosts: dict[str, str] = {}
    for item_id in store.item_ids(environment, "asset_identity"):
        item = store.get(item_id, as_of)
        if item is None:
            continue
        host_id = item["claim"]["host_id"]
        probe = Request(host_id=host_id, identity_state="RESOLVED", event_time=event_time)
        if not store.effective(item_id, probe, as_of).authorized:
            continue
        for address in item["claim"]["addresses"]:
            if address["ip"] != traffic_ip:
                continue
            if not (parse_time(address["valid_from"]) <= event_time and ("valid_to" not in address or event_time < parse_time(address["valid_to"]))):
                continue
            if address["role"] in ("nat", "public") and observation_point not in address.get("observed_at_points", ()):
                continue
            hosts[host_id] = item_id
    if not hosts:
        return Resolution("UNKNOWN", reasons=("NO_EFFECTIVE_ADDRESS_MATCH",))
    if len(hosts) > 1:
        return Resolution("AMBIGUOUS", None, tuple(sorted(hosts)), ("MULTIPLE_HOSTS_FOR_ADDRESS",))
    host_id = next(iter(hosts))
    return Resolution("RESOLVED", host_id, (host_id,))
