"""asset_lookup/user_profile và CmdbRecordStore, trên CMDB giả lập thật (khóa tạm, không cần dữ liệu của nhóm)."""

from __future__ import annotations

import json

import pytest
from cryptography.fernet import Fernet

from src.agents.triage.contracts import validate
from src.agents.triage.guard.mapping_store import EncryptedMappingStore
from src.context import SimulatedCMDB
from src.tools.asset_lookup import CmdbRecordStore
from src.tools.base import ToolContext, run
from tests.test_tools.fakes import InMemoryStore


@pytest.fixture
def mapping(tmp_path) -> EncryptedMappingStore:
    return EncryptedMappingStore(tmp_path / "mapping.enc", Fernet.generate_key())


@pytest.fixture
def ctx(mapping) -> ToolContext:
    return ToolContext(store=InMemoryStore([]), scenario="shaw", split="dev", cmdb=SimulatedCMDB(mapping))


def profile(ctx, user):
    return run("asset_lookup", "user_profile", {"user": user}, ctx)


@pytest.mark.parametrize(
    ("name", "account_type", "privileged"),
    [("root", "privileged_admin", True), ("www-data", "service_account", False), ("jhall", "local_account", False),
     ("michael.sutton", "mailbox_user", False)],
)
def test_known_user_returns_account_type_and_privilege(mapping, ctx, name, account_type, privileged) -> None:
    token = mapping.pseudonymize("USER", name)
    res = profile(ctx, token)
    assert validate(res, "tool_result") == []
    assert res["status"] == "FOUND" and res["host_alert_count_in_window"] is None
    assert {(r["field"], r["value"]) for r in res["records"]} == {
        ("account_type", account_type), ("privileged", privileged)}
    assert all(r["index"] == "cmdb" and r["doc_id"] == token and not r["untrusted"] for r in res["records"])
    assert name not in json.dumps(res)  # tên gốc không lộ qua tool


def test_unknown_token_is_none_and_not_a_log_window(ctx) -> None:
    res = profile(ctx, "USER_0123456789AB")
    assert validate(res, "tool_result") == []
    assert res["status"] == "NONE" and res["host_alert_count_in_window"] is None  # tra bảng, không phải cửa sổ log


def test_name_that_is_not_a_token_is_an_error_not_none(ctx) -> None:
    res = profile(ctx, "root")  # chưa qua guard: không được coi là "không có hồ sơ"
    assert validate(res, "tool_result") == []
    assert res["status"] == "ERROR"


def test_missing_cmdb_is_an_error_with_a_clear_message(mapping) -> None:
    res = profile(ToolContext(store=InMemoryStore([]), scenario="shaw", split="dev"), mapping.pseudonymize("USER", "root"))
    assert res["status"] == "ERROR" and "cmdb" in res["error"]


# --- CmdbRecordStore (cho Verifier) -------------------------------------------------------------------------


def test_cmdb_record_store_returns_the_profile_for_a_token(mapping) -> None:
    store = CmdbRecordStore(SimulatedCMDB(mapping))
    token = mapping.pseudonymize("USER", "root")
    record = store.get("cmdb", token)
    assert record is not None and record["account_type"] == "privileged_admin" and record["privileged"] is True


@pytest.mark.parametrize(("index", "doc_id"), [("alerts-dev-shaw", "USER_0123456789AB"), ("cmdb", "USER_0123456789AB"),
                                              ("cmdb", "root")])
def test_cmdb_record_store_returns_none_for_anything_else(mapping, index, doc_id) -> None:
    assert CmdbRecordStore(SimulatedCMDB(mapping)).get(index, doc_id) is None
