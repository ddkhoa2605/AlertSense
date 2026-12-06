import pytest
from cryptography.fernet import Fernet

from src.agents.triage.guard.mapping_store import EncryptedMappingStore
from src.context import SimulatedCMDB
from src.tools.blast_radius import blast_radius
from src.tools.store import NormalizedStore
from tests.test_tools.test_store import alert, write_data


class ScenarioStore:
    def __init__(self, scenarios):
        self.scenarios = scenarios

    def scenario_alerts(self, scenario):
        return [{"host": host} for host in self.scenarios[scenario]]


@pytest.fixture
def world(tmp_path):
    mapping = EncryptedMappingStore(tmp_path / "mapping.enc", Fernet.generate_key())
    hosts = {name: mapping.pseudonymize("HOST", name) for name in ("mail", "inet-dns", "webserver", "internal-share")}
    store = ScenarioStore({
        "shaw": [hosts["mail"], hosts["inet-dns"], hosts["inet-dns"], hosts["internal-share"]],
        "russellmitchell": [hosts["mail"], hosts["webserver"]],
    })
    return SimulatedCMDB(mapping), store, hosts


def test_counts_distinct_peers_only_in_requested_scenario_and_zone(world):
    cmdb, store, hosts = world

    result = blast_radius(hosts["mail"], scenario="shaw", store=store, cmdb=cmdb)

    assert result["host"] == hosts["mail"]
    assert result["zone"] == "dmz"
    assert result["peer_count"] == 1
    assert result["by_criticality"] == {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    assert result["crown_jewel_peers"] == 1
    assert result["synthetic"] is True


def test_rejects_host_missing_from_scenario_or_cmdb(world):
    cmdb, store, hosts = world

    with pytest.raises(LookupError, match="inventory"):
        blast_radius(hosts["webserver"], scenario="shaw", store=store, cmdb=cmdb)
    with pytest.raises(LookupError, match="CMDB"):
        blast_radius("HOST_0123456789AB", scenario="shaw", store=store, cmdb=cmdb)
    with pytest.raises(ValueError, match="HOST token"):
        blast_radius("mail", scenario="shaw", store=store, cmdb=cmdb)


def test_rejects_unresolvable_inventory_instead_of_undercounting(world):
    cmdb, store, hosts = world
    store.scenarios["shaw"].append("HOST_0123456789AB")

    with pytest.raises(LookupError, match="inventory.*CMDB"):
        blast_radius(hosts["mail"], scenario="shaw", store=store, cmdb=cmdb)


def test_uses_real_normalized_store_inventory(tmp_path, world):
    cmdb, _, hosts = world
    alerts = [
        alert("a1", "2022-01-25T10:00:00Z", host=hosts["mail"]),
        alert("a2", "2022-01-25T10:00:01Z", host=hosts["inet-dns"]),
    ]
    norm, clusters = write_data(tmp_path, alerts, [])
    store = NormalizedStore(norm, clusters)

    result = blast_radius(hosts["mail"], scenario="shaw", store=store, cmdb=cmdb)

    assert result["peer_count"] == 1
    assert result["by_criticality"]["CRITICAL"] == 1
