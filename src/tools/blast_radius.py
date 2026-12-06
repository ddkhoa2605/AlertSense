"""Đếm tài sản cùng zone giả lập trong inventory của một scenario."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Protocol

from src.context import SimulatedCMDB


class ScenarioAlertStore(Protocol):
    def scenario_alerts(self, scenario: str) -> Sequence[Mapping[str, Any]]: ...


def blast_radius(
    host: str,
    *,
    scenario: str,
    store: ScenarioAlertStore,
    cmdb: SimulatedCMDB,
) -> dict[str, Any]:
    """Đếm các host khác cùng zone; inventory lấy từ alert của đúng scenario."""
    if cmdb.asset_lookup(host) is None:
        raise LookupError("host không có trong CMDB")
    inventory = {alert["host"] for alert in store.scenario_alerts(scenario)}
    if host not in inventory:
        raise LookupError(f"host không có trong inventory của scenario {scenario!r}")
    for peer in inventory:
        if cmdb.asset_lookup(peer) is None:
            raise LookupError(f"inventory của scenario {scenario!r} có host không có trong CMDB")
    result = cmdb.blast_radius(host, inventory)
    if result is None:
        raise LookupError("host không có trong CMDB")
    return result
