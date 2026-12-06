"""GET /api/v1/clusters/{id}/blast-radius (6.4): endpoint bọc tool blast_radius trên CMDB giả lập."""

from __future__ import annotations

import pytest

from src.context import SimulatedCMDB
from tests.test_api.conftest import login
from tests.test_api.test_triage import api, repo, service  # noqa: F401  (fixture dùng chung)

# Fixture `service` có HOST_004 (máy web) và HOST_005 (máy bị sudo) trong kịch bản shaw.
NAMES = {"HOST_004": "intranet-server", "HOST_005": "mail"}


class FakeMapping:
    """Thay EncryptedMappingStore: token → tên gốc, chỉ trả kết quả của `fn` như bản thật."""

    def __init__(self, names):
        self.names = names

    def apply_to_original(self, token, fn):
        name = self.names.get(token)
        return None if name is None else fn(name)


@pytest.fixture
def cmdb(service, monkeypatch):  # noqa: F811
    cmdb = SimulatedCMDB(FakeMapping(NAMES))
    monkeypatch.setattr(service, "cmdb", cmdb)
    return cmdb


def test_blast_radius_counts_peers_of_the_cluster_host_in_the_same_scenario(api, cmdb):  # noqa: F811
    response = api.get("/api/v1/clusters/cl-shaw-1/blast-radius", headers=login(api, "tier1"))

    assert response.status_code == 200, response.text
    body = response.json()
    expected = cmdb.blast_radius("HOST_004", {"HOST_004", "HOST_005"})
    assert body["cluster_id"] == "cl-shaw-1" and body["host"] == "HOST_004"
    assert {k: body[k] for k in expected} == expected
    assert body["synthetic"] is True and body["host_is_sensor"] is False


def test_host_missing_from_cmdb_is_a_409_not_a_silent_zero(api, service, monkeypatch):  # noqa: F811
    monkeypatch.setattr(service, "cmdb", SimulatedCMDB(FakeMapping({"HOST_004": "intranet-server"})))

    response = api.get("/api/v1/clusters/cl-shaw-1/blast-radius", headers=login(api, "tier1"))

    assert response.status_code == 409 and "CMDB" in response.json()["detail"]


def test_no_cmdb_is_409(api, service, monkeypatch):  # noqa: F811
    monkeypatch.setattr(service, "cmdb", None)

    assert api.get("/api/v1/clusters/cl-shaw-1/blast-radius", headers=login(api, "tier1")).status_code == 409


@pytest.mark.parametrize("role,code", [("tier1", 200), ("tier2", 200), ("admin", 403)])
def test_blast_radius_permissions_and_unknown_cluster(api, cmdb, role, code):  # noqa: F811
    assert api.get("/api/v1/clusters/cl-shaw-1/blast-radius", headers=login(api, role)).status_code == code
    assert api.get("/api/v1/clusters/cl-shaw-999/blast-radius", headers=login(api, "tier1")).status_code == 404
