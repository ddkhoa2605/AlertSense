import gzip
import json
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from src.agents.triage.guard.mapping_store import EncryptedMappingStore
from src.agents.triage.guard.service import pseudonymize_ip
from src.context.build_cmdb import DEV_SCENARIOS, build_cmdb, build_cmdb_from_normalized
from src.context.cmdb import (
    SimulatedCMDB,
    classify_host,
    classify_user,
    load_host_records,
    load_role_rules,
    load_user_rules,
)
from src.context.qdrant import CONTEXT_TAG, QdrantRestClient, load_snapshot, load_to_qdrant, lookup_ioc


def _mapping(tmp_path):
    return EncryptedMappingStore(tmp_path / "mapping.enc", Fernet.generate_key())


def _write_snapshot(directory: Path, docs: list[dict]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "snapshot.jsonl"
    path.write_text("".join(json.dumps(doc) + "\n" for doc in docs), encoding="utf-8")
    return path


def _ti_doc(item_id: str, kind: str, indicator: str, classification: str) -> dict:
    return {
        "id": item_id,
        "indicator_type": kind,
        "indicator": indicator,
        "category": "scanner",
        "classification": classification,
        "confidence": 0.8,
        "description": "synthetic fixture",
        "source": "synthetic-lab",
        "context_tag": CONTEXT_TAG,
    }


DEV_HOSTS = (
    "intranet-server",
    "internal-share",
    "cloud-share",
    "inet-dns",
    "collinsbecker-mail",
    "mail",
    "webserver",
    "vpn",
    "inet-firewall",
    "agent-10.38.242.230",
)


def test_role_rules_cover_every_dev_host_with_a_specific_role():
    rules = load_role_rules()
    roles = {host: classify_host(host, rules) for host in DEV_HOSTS}

    assert roles["intranet-server"].asset_role == "web_application"
    assert roles["intranet-server"].crown_jewel is True
    assert roles["internal-share"].zone == "intranet"
    assert roles["cloud-share"].zone == "dmz"
    assert roles["inet-dns"].asset_role == "dns_server"
    assert roles["collinsbecker-mail"].asset_role == roles["mail"].asset_role == "email_server"
    assert roles["inet-firewall"].asset_role == "network_appliance"
    assert roles["agent-10.38.242.230"].asset_role == "unresolved_agent"
    assert all(rule.pattern != "*" for rule in roles.values())
    assert classify_host("Intranet_Server", rules) == roles["intranet-server"]
    assert classify_host("pc-17", rules).asset_role == "workstation"


def test_role_rules_require_catch_all_and_tag(tmp_path):
    path = tmp_path / "roles.csv"
    header = "pattern,asset_role,criticality,owner,zone,crown_jewel,synthetic,context_tag\n"
    path.write_text(header + f"*mail*,email_server,HIGH,messaging,dmz,false,true,{CONTEXT_TAG}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="quy tắc mặc định"):
        load_role_rules(path)
    path.write_text(header + "*,workstation,MEDIUM,it,internal,false,true,context-v0\n", encoding="utf-8")
    with pytest.raises(ValueError, match="context_tag"):
        load_role_rules(path)


def test_cmdb_lookup_uses_tokens_only_and_never_returns_original_name(tmp_path):
    mapping = _mapping(tmp_path)
    cmdb = SimulatedCMDB(mapping)
    web = mapping.pseudonymize("HOST", "intranet-server")

    asset = cmdb.asset_lookup(web)

    assert asset["host"] == web
    assert asset["asset_role"] == "web_application"
    assert asset["criticality"] == "CRITICAL"
    assert "intranet-server" not in json.dumps(asset)
    # Quy tắc khớp nguyên tên (`internal-share`) không được làm lộ tên qua kết quả.
    share = cmdb.asset_lookup(mapping.pseudonymize("HOST", "internal-share"))
    assert "internal-share" not in json.dumps(share)
    assert share["default_profile"] is False
    assert cmdb.asset_lookup(mapping.pseudonymize("HOST", "pc-17"))["default_profile"] is True
    assert cmdb.asset_lookup("HOST_0123456789AB") is None
    with pytest.raises(ValueError, match="HOST token"):
        cmdb.asset_lookup("intranet-server")


def test_user_rules_classify_every_dev_account_type():
    rules = load_user_rules()

    assert classify_user("root", rules).account_type == "privileged_admin"
    assert classify_user("root", rules).privileged is True
    assert classify_user("www-data", rules).account_type == "service_account"
    assert classify_user("<michael.sutton>", rules).account_type == "mailbox_user"
    assert classify_user("jhall", rules).account_type == "local_account"
    assert classify_user("gmarsh", rules).pattern == "*"


def test_cmdb_user_lookup_uses_tokens_only(tmp_path):
    mapping = _mapping(tmp_path)
    cmdb = SimulatedCMDB(mapping)
    root = mapping.pseudonymize("USER", "root")

    profile = cmdb.asset_lookup(root)

    assert profile["user"] == root
    assert profile["account_type"] == "privileged_admin"
    assert "root" not in json.dumps(profile).replace(root, "")
    assert cmdb.asset_lookup("USER_0123456789AB") is None


def test_blast_radius_counts_other_assets_in_same_zone(tmp_path):
    mapping = _mapping(tmp_path)
    cmdb = SimulatedCMDB(mapping)
    tokens = {name: mapping.pseudonymize("HOST", name) for name in DEV_HOSTS}

    radius = cmdb.blast_radius(tokens["mail"], tokens.values())

    # dmz: cloud-share, inet-dns, collinsbecker-mail, webserver, vpn (không đếm chính nó)
    assert radius["zone"] == "dmz"
    assert radius["peer_count"] == 5
    assert radius["by_criticality"] == {"CRITICAL": 1, "HIGH": 4, "MEDIUM": 0, "LOW": 0}
    assert radius["crown_jewel_peers"] == 1
    assert cmdb.blast_radius(tokens["mail"], [tokens["mail"]])["peer_count"] == 0
    assert "mail" not in json.dumps(radius)


def test_cmdb_builder_uses_dev_only_and_pseudonymizes_host_and_ip(tmp_path):
    raw_dir = tmp_path / "raw"
    raw_dir.mkdir()
    for scenario in DEV_SCENARIOS:
        alert = {
            "id": scenario,
            "predecoder": {"hostname": "mail01"},
            "agent": {"ip": "10.1.2.3"},
            "location": "/var/log/mail.log",
            "rule": {"id": "5503"},
        }
        (raw_dir / f"{scenario}_wazuh.json").write_text(json.dumps(alert) + "\n", encoding="utf-8")

    mapping = _mapping(tmp_path)
    output = tmp_path / "cmdb_hosts.csv"

    assert build_cmdb(raw_dir, output, mapping) == 2
    content = output.read_text(encoding="utf-8")
    assert "mail01" not in content
    assert "10.1.2.3" not in content
    assert "NET_A.2.3" in content
    records = load_host_records(output, mapping)
    assert {record["scenario_scope"] for record in records} == set(DEV_SCENARIOS)
    cmdb = SimulatedCMDB(mapping, records=records)
    mail = mapping.pseudonymize("HOST", "mail01")
    assert cmdb.host_for_ip(pseudonymize_ip("10.1.2.3", mapping), "shaw") == mail
    assert cmdb.host_for_ip("NET_A.9.9", "shaw") is None
    assert cmdb.asset_lookup(mail)["asset_role"] == "email_server"


def test_approved_resolver_is_scoped_to_inventory_and_known_roles(tmp_path):
    mapping = _mapping(tmp_path)
    dns = mapping.pseudonymize("HOST", "inet-dns")
    firewall = mapping.pseudonymize("HOST", "inet-firewall")
    workstation = mapping.pseudonymize("HOST", "pc-17")
    records = [
        {"scenario_scope": "russellmitchell", "host": dns, "ips": ["NET_A.1.1"]},
        {"scenario_scope": "russellmitchell", "host": firewall, "ips": ["NET_A.1.2"]},
        {"scenario_scope": "russellmitchell", "host": workstation, "ips": ["NET_A.1.3"]},
        {"scenario_scope": "shaw", "host": workstation, "ips": ["NET_A.1.1"]},
        {"scenario_scope": "shaw", "host": "HOST_0123456789AB", "ips": ["NET_A.1.4"]},
    ]
    cmdb = SimulatedCMDB(mapping, records=records)

    assert cmdb.is_approved_resolver("russellmitchell", "NET_A.1.1") is None  # A4b: vai trò suy từ tên host không phải phê duyệt
    assert cmdb.is_approved_resolver("russellmitchell", "NET_A.1.2") is None
    assert cmdb.is_approved_resolver("russellmitchell", "NET_A.1.3") is False
    assert cmdb.is_approved_resolver("russellmitchell", "NET_A.1.4") is None
    assert cmdb.is_approved_resolver("shaw", "NET_A.1.1") is False
    assert cmdb.is_approved_resolver("shaw", "NET_A.1.2") is None
    assert cmdb.is_approved_resolver("shaw", "NET_A.1.4") is None
    with pytest.raises(ValueError, match="IP token"):
        cmdb.is_approved_resolver("russellmitchell", "10.1.1.1")


def test_approved_resolver_rejects_ambiguous_ip(tmp_path):
    mapping = _mapping(tmp_path)
    cmdb = SimulatedCMDB(mapping, records=[
        {"scenario_scope": "shaw", "host": mapping.pseudonymize("HOST", host), "ips": ["NET_A.1.1"]}
        for host in ("inet-dns", "pc-17")
    ])
    with pytest.raises(ValueError, match="nhiều host"):
        cmdb.is_approved_resolver("shaw", "NET_A.1.1")


def test_cmdb_builder_fails_explicitly_when_dev_input_is_missing(tmp_path):
    raw_dir = tmp_path / "raw"
    raw_dir.mkdir()

    with pytest.raises(FileNotFoundError, match="raw AIT-ADS dev"):
        build_cmdb(raw_dir, tmp_path / "cmdb.csv", _mapping(tmp_path))


def _write_normalized_inputs(directory: Path, split_by_scenario: dict[str, str] | None = None) -> None:
    directory.mkdir()
    splits = split_by_scenario or {}
    for scenario in DEV_SCENARIOS:
        hosts = ("mail01", "mail01") if scenario == "russellmitchell" else ("webserver",)
        path = directory / f"{scenario}.jsonl.gz"
        with gzip.open(path, "wt", encoding="utf-8") as target:
            for host in hosts:
                target.write(
                    json.dumps(
                        {
                            "scenario": scenario,
                            "split": splits.get(scenario, "dev"),
                            "host": host,
                            "pseudonymized": False,
                        }
                    )
                    + "\n"
                )


def test_normalized_cmdb_builder_creates_host_only_tokens(tmp_path):
    normalized_dir = tmp_path / "normalized"
    _write_normalized_inputs(normalized_dir)
    mapping = _mapping(tmp_path)
    output = tmp_path / "cmdb_hosts.csv"

    assert build_cmdb_from_normalized(normalized_dir, output, mapping) == 2
    content = output.read_text(encoding="utf-8")
    assert "mail01" not in content and "webserver" not in content
    records = load_host_records(output, mapping)
    assert {record["scenario_scope"] for record in records} == set(DEV_SCENARIOS)
    assert all(not record["ips"] for record in records)

    cmdb = SimulatedCMDB(mapping, records=records)
    mail = mapping.pseudonymize("HOST", "mail01")
    assert cmdb.asset_lookup(mail)["asset_role"] == "email_server"
    assert cmdb.host_for_ip("NET_A.1.1", "shaw") is None


def test_normalized_cmdb_builder_rejects_non_dev_records(tmp_path):
    normalized_dir = tmp_path / "normalized"
    _write_normalized_inputs(normalized_dir, {"shaw": "test"})

    with pytest.raises(ValueError, match="chỉ chấp nhận scenario dev"):
        build_cmdb_from_normalized(normalized_dir, tmp_path / "cmdb_hosts.csv", _mapping(tmp_path))


def test_host_records_reject_invalid_ip_token(tmp_path):
    path = tmp_path / "cmdb_hosts.csv"
    path.write_text(
        f"scenario_scope,host,ip,synthetic,context_tag\nrussellmitchell,web01,NET_A.999.2,true,{CONTEXT_TAG}\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="IP không hợp lệ"):
        load_host_records(path, _mapping(tmp_path))


def test_snapshot_is_global_and_normalizes_domains(tmp_path):
    path = _write_snapshot(
        tmp_path / "ti",
        [
            _ti_doc("attack-domain", "domain", "Scanner.Attacker.Example.", "attack"),
            _ti_doc("noise-ip", "ip", "198.51.100.202", "noise"),
        ],
    )

    docs = load_snapshot(path.parent)

    assert [doc["indicator"] for doc in docs] == ["scanner.attacker.example", "198.51.100.202"]
    assert all("scenario" not in doc for doc in docs)
    assert all(doc["context_tag"] == CONTEXT_TAG and doc["source"] == "synthetic-lab" for doc in docs)


def test_snapshot_rejects_scenario_specific_intelligence(tmp_path):
    doc = _ti_doc("scenario-ioc", "domain", "hostile.example", "attack")
    doc["scenario"] = "russellmitchell"
    _write_snapshot(tmp_path / "ti", [doc])

    with pytest.raises(ValueError, match="không được gắn scenario"):
        load_snapshot(tmp_path / "ti")


class FakeQdrant:
    def __init__(self):
        self.calls = []

    def request(self, method, path, body=None, *, expected_status=None):
        self.calls.append((method, path, body))
        if method == "GET" and path.startswith("/collections/"):
            return None
        if path.endswith("/points/scroll"):
            return {"result": {"points": [{"payload": {"indicator": "noise.example", "classification": "noise"}}]}}
        return {}


def test_qdrant_load_is_tagged_chunked_and_reproducible(tmp_path):
    snapshot = tmp_path / "ti"
    _write_snapshot(
        snapshot,
        [
            _ti_doc("attack-ip", "ipv4", "192.0.2.122", "attack"),
            _ti_doc("noise-domain", "domain", "Noise.Example", "noise"),
        ],
    )
    docs = load_snapshot(snapshot)
    client = FakeQdrant()

    assert load_to_qdrant(docs, client, batch_size=1) == 2
    first_points = [
        point for _, path, body in client.calls if path.endswith("/points?wait=true") for point in body["points"]
    ]
    assert len(first_points) == 2
    assert all(point["payload"]["context_tag"] == CONTEXT_TAG for point in first_points)
    assert all(point["payload"]["indicator_type"] in {"ip", "domain"} for point in first_points)
    assert all("scenario" not in point["payload"] for point in first_points)
    second_client = FakeQdrant()
    load_to_qdrant(docs, second_client, batch_size=1)
    second_points = [
        point for _, path, body in second_client.calls if path.endswith("/points?wait=true") for point in body["points"]
    ]
    assert [point["id"] for point in first_points] == [point["id"] for point in second_points]
    assert [point["vector"] for point in first_points] == [point["vector"] for point in second_points]


def test_qdrant_waits_for_service_readiness():
    class StartingQdrant(QdrantRestClient):
        def __init__(self):
            self.attempts = 0

        def request(self, method, path, body=None, *, expected_status=None):
            self.attempts += 1
            if self.attempts == 1:
                raise RuntimeError("not ready")
            return {}

    client = StartingQdrant()

    client.wait_until_ready(timeout=1, poll_interval=0.001)

    assert client.attempts == 2


def test_ioc_lookup_is_global_and_normalizes_domain_case():
    client = FakeQdrant()

    hits = lookup_ioc(client, "Noise.Example.", indicator_type="domain")

    assert hits[0]["payload"]["indicator"] == "noise.example"
    assert "classification" not in hits[0]["payload"]
    method, path, body = client.calls[-1]
    assert (method, path) == ("POST", "/collections/alertsense-ti-global-context-v2/points/scroll")
    assert {condition["key"] for condition in body["filter"]["must"]} == {
        "context_tag",
        "indicator_type",
        "indicator",
    }
    assert body["filter"]["must"][1]["match"]["value"] == "domain"
    assert body["filter"]["must"][2]["match"]["value"] == "noise.example"

    lookup_ioc(client, "198.51.100.202", indicator_type="ipv4")

    assert client.calls[-1][2]["filter"]["must"][1]["match"]["value"] == "ip"


def test_snapshot_pseudonymizes_internal_ips_like_the_guard(tmp_path):
    mapping = _mapping(tmp_path)
    _write_snapshot(
        tmp_path / "ti",
        [
            _ti_doc("lab", "ip", "172.19.131.174", "attack"),
            _ti_doc("public", "ip", "198.51.100.202", "noise"),
        ],
    )

    with pytest.raises(ValueError, match="mapping store"):
        load_snapshot(tmp_path / "ti")
    docs = load_snapshot(tmp_path / "ti", mapping_store=mapping)

    assert docs[0]["indicator"] == pseudonymize_ip("172.19.131.174", mapping)
    assert docs[1]["indicator"] == "198.51.100.202"
    client = FakeQdrant()
    lookup_ioc(client, docs[0]["indicator"])
    assert client.calls[-1][2]["filter"]["must"][2]["match"]["value"] == docs[0]["indicator"]


def test_vector_text_does_not_contain_eval_label(tmp_path):
    _write_snapshot(tmp_path / "ti", [_ti_doc("x", "domain", "hostile.example", "attack")])
    client = FakeQdrant()

    load_to_qdrant(load_snapshot(tmp_path / "ti"), client)

    point = next(p for _, path, body in client.calls if path.endswith("/points?wait=true") for p in body["points"])
    assert "attack" not in point["payload"]["document_text"]


def test_committed_snapshot_loads_with_guarded_internal_ips(tmp_path):
    mapping = _mapping(tmp_path)

    docs = load_snapshot(Path("context/ti"), mapping_store=mapping)

    by_class = {label: [d for d in docs if d["classification"] == label] for label in ("attack", "noise")}
    assert len(by_class["attack"]) == 4 and len(by_class["noise"]) == 3
    assert all("scenario" not in doc for doc in docs)
    lab_ips = [d["indicator"] for d in docs if d["id"].startswith("lab-ip-")]
    assert lab_ips and all(ip.startswith("NET_") for ip in lab_ips)


# --- #181: danh sách host ↔ IP phải được nạp vào CMDB của pipeline thật ----------------------------------------------------


def _hosts_csv(path: Path, tag: str = "context-v2") -> Path:
    path.write_text("scenario_scope,host,ip,synthetic,context_tag\n"
                    f"russellmitchell,inet-dns,NET_A.231.254,true,{tag}\n"
                    f"russellmitchell,mail,NET_A.2.3,true,{tag}\n", encoding="utf-8")
    return path


def test_load_cmdb_records_degrades_to_empty_with_a_warning(tmp_path, caplog):
    from src.agents.triage.environment import load_cmdb_records

    mapping = _mapping(tmp_path)
    assert load_cmdb_records(None, mapping) == []
    assert load_cmdb_records(tmp_path / "khong_co.csv", mapping) == []
    with caplog.at_level("WARNING"):
        assert load_cmdb_records(_hosts_csv(tmp_path / "stale.csv", tag="context-v1"), mapping) == []
    assert "bỏ qua danh sách host CMDB" in caplog.text


def test_loaded_records_make_the_resolver_lookup_work_end_to_end(tmp_path):
    """Chuỗi như default_environment dựng: load_cmdb_records -> SimulatedCMDB -> is_approved_resolver. Trước đây CMDB của pipeline
    không có bản ghi nên mọi IP ra None."""
    from src.agents.triage.environment import load_cmdb_records

    mapping = _mapping(tmp_path)
    empty = SimulatedCMDB(mapping, records=load_cmdb_records(tmp_path / "khong_co.csv", mapping))
    assert empty.host_for_ip("NET_A.231.254", "russellmitchell") is None
    cmdb = SimulatedCMDB(mapping, records=load_cmdb_records(_hosts_csv(tmp_path / "hosts.csv"), mapping))
    assert cmdb.host_for_ip("NET_A.231.254", "russellmitchell") is not None  # inet-dns
    assert cmdb.is_approved_resolver("russellmitchell", "NET_A.2.3") is False  # mail
    assert cmdb.is_approved_resolver("shaw", "NET_A.231.254") is None  # scenario không có danh sách (kiểu val / test)


def test_load_cmdb_records_none_is_silent_missing_file_warns(tmp_path, caplog):
    from src.agents.triage.environment import load_cmdb_records

    mapping = _mapping(tmp_path)
    with caplog.at_level("WARNING"):
        assert load_cmdb_records(None, mapping) == []  # chủ động tắt: im lặng
    assert caplog.text == ""
    with caplog.at_level("WARNING"):
        assert load_cmdb_records(tmp_path / "khong_co.csv", mapping) == []  # cấu hình nhưng thiếu file: phải cảnh báo
    assert "không thấy danh sách host CMDB" in caplog.text


def test_load_cmdb_records_row_with_missing_cell_is_empty_not_a_crash(tmp_path, caplog):
    """Header hợp lệ nhưng dòng thiếu ô IP: trước đây None.split ném AttributeError và làm hỏng khởi tạo môi trường."""
    from src.agents.triage.environment import load_cmdb_records

    bad = tmp_path / "short.csv"
    bad.write_text("scenario_scope,host,synthetic,context_tag,ip\nshaw,HOST_111111111111,true,context-v2\n", encoding="utf-8")
    with caplog.at_level("WARNING"):
        assert load_cmdb_records(bad, _mapping(tmp_path)) == []
    assert "số ô không khớp tiêu đề" in caplog.text
    extra = tmp_path / "extra.csv"
    extra.write_text("scenario_scope,host,ip,synthetic,context_tag\nshaw,HOST_111111111111,NET_A.1.1,true,context-v2,thua\n",
                     encoding="utf-8")
    assert load_cmdb_records(extra, _mapping(tmp_path)) == []


def test_load_cmdb_records_unreadable_file_falls_back_but_token_and_mapping_errors_surface(tmp_path, monkeypatch, caplog):
    import pathlib

    import src.context.cmdb as cmdb_mod
    from src.agents.triage.environment import load_cmdb_records

    path = _hosts_csv(tmp_path / "hosts.csv")
    mapping = _mapping(tmp_path)

    def deny(*_a, **_k):
        raise PermissionError("không có quyền")

    with monkeypatch.context() as m:  # kiểm tra tồn tại file cũng lỗi: không có quyền vào thư mục
        m.setattr(pathlib.Path, "is_file", deny)
        with caplog.at_level("WARNING"):
            assert load_cmdb_records(path, mapping) == []
    assert "không đọc được danh sách host CMDB" in caplog.text
    caplog.clear()
    with monkeypatch.context() as m:  # mở / đọc file lỗi
        m.setattr(cmdb_mod, "read_host_rows", deny)
        with caplog.at_level("WARNING"):
            assert load_cmdb_records(path, mapping) == []
    assert "không đọc được danh sách host CMDB" in caplog.text

    # Lỗi sinh ra khi TOKEN HOÁ (không ghi được file mapping, khoá / giải mã mapping) không phải "dữ liệu thiếu": phải nổi lên.
    for exc in (RuntimeError("giải mã mapping lỗi"), OSError("hết đĩa khi ghi mapping")):
        def boom(*_a, _exc=exc, **_k):
            raise _exc

        monkeypatch.setattr(cmdb_mod, "tokenize_host_rows", boom)
        with pytest.raises(type(exc)):
            load_cmdb_records(path, mapping)


def test_load_cmdb_records_opens_the_file_once_so_a_removed_file_cannot_break_startup(tmp_path, monkeypatch):
    """File bị xoá / thay ngay sau lần đọc: trước đây lần mở thứ hai ném FileNotFoundError và làm hỏng khởi tạo môi trường."""
    import src.context.cmdb as cmdb_mod
    from src.agents.triage.environment import load_cmdb_records

    path = _hosts_csv(tmp_path / "hosts.csv")
    real_read = cmdb_mod.read_host_rows
    opened = []

    def read_then_delete(p):
        rows = real_read(p)
        opened.append(p)
        path.unlink()  # mất file ngay sau lần đọc duy nhất
        return rows

    monkeypatch.setattr(cmdb_mod, "read_host_rows", read_then_delete)
    records = load_cmdb_records(path, _mapping(tmp_path))
    assert [r["scenario_scope"] for r in records] == ["russellmitchell", "russellmitchell"]
    assert len(opened) == 1


def test_make_cmdb_uses_env_override_and_none_disables(tmp_path, monkeypatch):
    from src.agents.triage.environment import CMDB_HOSTS_ENV, make_cmdb

    mapping = _mapping(tmp_path)
    csv_path = _hosts_csv(tmp_path / "hosts.csv")
    monkeypatch.setenv(CMDB_HOSTS_ENV, str(csv_path))
    assert make_cmdb(mapping).host_for_ip("NET_A.231.254", "russellmitchell") is not None
    assert make_cmdb(mapping, cmdb_hosts=None).host_for_ip("NET_A.231.254", "russellmitchell") is None
    monkeypatch.delenv(CMDB_HOSTS_ENV)
    assert make_cmdb(mapping, cmdb_hosts=csv_path).host_for_ip("NET_A.231.254", "russellmitchell") is not None


def test_make_cmdb_explicit_path_wins_even_when_equal_to_the_default(tmp_path, monkeypatch):
    """Phân biệt 'không truyền' với 'truyền đúng đường dẫn mặc định': hai cách gọi không được chọn hai file khác nhau theo kiểu Path / str."""
    from src.agents.triage import environment as env_mod
    from src.agents.triage.environment import CMDB_HOSTS_ENV, make_cmdb

    mapping = _mapping(tmp_path)
    default_file = _hosts_csv(tmp_path / "default.csv")
    other = tmp_path / "other.csv"
    other.write_text("scenario_scope,host,ip,synthetic,context_tag\n", encoding="utf-8")
    monkeypatch.setattr(env_mod, "DEFAULT_CMDB_HOSTS", default_file)
    monkeypatch.setenv(CMDB_HOSTS_ENV, str(other))
    assert make_cmdb(mapping).records == []  # không truyền: biến môi trường thắng
    for explicit in (default_file, str(default_file)):  # truyền rõ: luôn dùng đúng đường dẫn đó, dù là Path hay chuỗi
        assert make_cmdb(mapping, cmdb_hosts=explicit).host_for_ip("NET_A.231.254", "russellmitchell") is not None


def test_default_environment_hands_a_cmdb_with_records_to_the_tools(tmp_path, monkeypatch):
    """Chạy thật default_environment (store giả): CMDB trong ToolContext phải có bản ghi host ↔ IP, nếu không is_approved_resolver
    luôn None ở pipeline thật dù test đơn vị qua."""
    import src.tools.store as store_mod
    from src.agents.triage.environment import default_environment

    key = Fernet.generate_key()
    monkeypatch.setenv("ALERTSENSE_PSEUDONYM_KEY", key.decode())
    monkeypatch.setenv("ALERTSENSE_PSEUDONYM_MAP", str(tmp_path / "map.enc"))
    mapping = EncryptedMappingStore(tmp_path / "map.enc", key)
    csv_path = _hosts_csv(tmp_path / "hosts.csv")
    assert SimulatedCMDB(mapping, records=load_host_records(csv_path, mapping)).records  # tạo mapping tên host thật

    class StubStore:
        def __init__(self, *_a, **_k):
            pass

    monkeypatch.setattr(store_mod, "NormalizedStore", StubStore)
    env = default_environment(norm_dir=tmp_path, clusters_path=tmp_path / "c.jsonl", cmdb_hosts=csv_path)
    toolbox = env.toolbox_for({"cluster_id": "cl-x", "scenario": "russellmitchell", "split": "dev"})
    assert toolbox.ctx.cmdb.host_for_ip("NET_A.231.254", "russellmitchell") is not None


def test_no_pipeline_entry_point_builds_a_cmdb_without_the_host_list():
    """CLI, API, harness và slots phải cùng dùng make_cmdb: dựng thẳng SimulatedCMDB(...) là bỏ qua danh sách host ↔ IP."""
    import inspect

    import src.api.triage.deps as deps
    import src.evaluation.harness as harness
    import src.evaluation.slots as slots

    for module in (deps, harness, slots):
        source = inspect.getsource(module)
        assert "SimulatedCMDB(" not in source, module.__name__
        assert "make_cmdb" in source, module.__name__


# --- A4b: resolver chỉ được duyệt bằng bản ghi AUTHORIZED -----------------------------------------------------------------------


def _authorized_csv(path: Path, assurance: str, role: str, provenance: str = "ticket-1") -> Path:
    path.write_text("scenario_scope,host,ip,synthetic,context_tag,assurance,authorized_role,provenance\n"
                    f"russellmitchell,mail,NET_A.2.3,true,context-v2,{assurance},{role},{provenance}\n", encoding="utf-8")
    return path


def test_only_an_authorized_record_approves_a_resolver(tmp_path):
    mapping = _mapping(tmp_path)
    records = load_host_records(_authorized_csv(tmp_path / "a.csv", "AUTHORIZED", "dns_resolver"), mapping)
    assert SimulatedCMDB(mapping, records=records).is_approved_resolver("russellmitchell", "NET_A.2.3") is True
    plain = load_host_records(_hosts_csv(tmp_path / "plain.csv"), mapping)
    assert SimulatedCMDB(mapping, records=plain).is_approved_resolver("russellmitchell", "NET_A.231.254") is None


@pytest.mark.parametrize(("assurance", "role", "provenance"), [
    ("INFERRED", "dns_resolver", "p"),
    ("AUTHORIZED", "dns_resolver", ""),
    ("AUTHORIZED", "mail", "p"),
    ("trusted", "", "p"),
])
def test_bad_authorization_columns_are_rejected(tmp_path, assurance, role, provenance):
    with pytest.raises(ValueError):
        load_host_records(_authorized_csv(tmp_path / "bad.csv", assurance, role, provenance), _mapping(tmp_path))


def test_duplicate_csv_columns_are_rejected(tmp_path):
    path = tmp_path / "dup.csv"
    path.write_text("scenario_scope,host,ip,synthetic,context_tag,assurance,authorized_role,provenance,assurance\n"
                    "russellmitchell,mail,NET_A.2.3,true,context-v2,INFERRED,dns_resolver,p,AUTHORIZED\n", encoding="utf-8")
    with pytest.raises(ValueError, match="cột trùng"):
        load_host_records(path, _mapping(tmp_path))
