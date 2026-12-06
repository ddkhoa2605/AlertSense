"""Gom cụm tạm, tìm alert lân cận, thẻ HTML (C1.3)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from src.labeling.cards import card_filename, pick_samples, render_card, write_cards, write_index
from src.labeling.data import AlertIndex, interim_clusters, load_alerts, parse_ts
from tests.test_labeling.conftest import make_alert


@pytest.mark.parametrize(
    "raw",
    ["2022-01-24T03:40:12.000+00:00", "2022-01-24T03:40:12.000+0000", "2022-01-24T03:40:12Z", "2022-01-24T03:40:12"],
)
def test_parse_ts_variants(raw):
    assert parse_ts(raw) == datetime(2022, 1, 24, 3, 40, 12, tzinfo=UTC)


def test_parse_ts_converts_offset_to_utc():
    assert parse_ts("2022-01-24T05:40:12+02:00") == datetime(2022, 1, 24, 3, 40, 12, tzinfo=UTC)


def _clusters(norm_dir):
    alerts = load_alerts(norm_dir, "russellmitchell")
    return alerts, {c["cluster_id"]: c for c in interim_clusters(alerts, "russellmitchell")}


def test_interim_clusters_split_by_key_and_gap(norm_dir):
    _, by_id = _clusters(norm_dir)
    docs = {cid: c["doc_ids"] for cid, c in by_id.items()}
    assert docs == {
        "cl-russellmitchell-tmp1": ["n1"],
        "cl-russellmitchell-tmp2": ["a1", "a2", "a3"],  # khoảng lặng 10 phút <= 30 phút
        "cl-russellmitchell-tmp3": ["b1"],  # khác src_ip
        "cl-russellmitchell-tmp4": ["a4"],  # cách a3 40 phút > 30 phút
        "cl-russellmitchell-tmp5": ["s1"],
        "cl-russellmitchell-tmp6": ["s2"],
    }


def test_interim_cluster_follows_cluster_contract(norm_dir):
    _, by_id = _clusters(norm_dir)
    c = by_id["cl-russellmitchell-tmp2"]
    assert c["key"] == {"rule_id": "31101", "host": "intranet_server", "src_ip": "192.168.230.122"}
    assert c["alert_count"] == 3 and c["representative_doc_id"] == "a1"
    assert c["cluster_config_version"] == "v1-interim"
    assert parse_ts(c["last_ts"]) > parse_ts(c["first_ts"])
    assert c["suppression"] is None and c["reopen"] is False


def test_neighbors_same_host_excludes_own_alerts(norm_dir):
    alerts, by_id = _clusters(norm_dir)
    idx = AlertIndex(alerts)
    c = by_id["cl-russellmitchell-tmp2"]
    members = idx.cluster_alerts(c)
    got = idx.neighbors(c, members, parse_ts(c["first_ts"]).replace(hour=2), parse_ts(c["last_ts"]).replace(hour=4))
    assert [a["doc_id"] for a in got] == ["n1", "b1", "a4"]


def test_suricata_neighbors_follow_ip_pair_both_directions(norm_dir):
    """C12 (a) và ca 4: lân cận theo cặp {src_ip, dst_ip}, không phân biệt chiều; host Suricata là cảm biến."""
    alerts, by_id = _clusters(norm_dir)
    idx = AlertIndex(alerts)
    c = by_id["cl-russellmitchell-tmp5"]
    members = idx.cluster_alerts(c)
    scope = idx.neighbor_scope(c, members)
    assert scope.pairs == {frozenset({"172.19.130.4", "192.168.230.122"})} and scope.hosts == set()
    got = idx.neighbors(c, members, parse_ts("2022-01-24T03:00:00Z"), parse_ts("2022-01-24T06:00:00Z"))
    # s2 là chiều ngược của cùng cặp. a1–a4 chỉ có IP kẻ tấn công (trên host khác) nên KHÔNG vào (C12).
    assert {a["doc_id"] for a in got} == {"s2"}


def test_cmdb_adds_victim_host_and_pairs(norm_dir):
    """C12 (b): có CMDB thì alert syslog của máy nạn nhân (không có IP) vào được qua host của IP trong cặp."""
    alerts, by_id = _clusters(norm_dir)
    idx = AlertIndex(alerts, ip_to_host={"172.19.130.4": "intranet_server"})
    c = by_id["cl-russellmitchell-tmp5"]
    members = idx.cluster_alerts(c)
    scope = idx.neighbor_scope(c, members)
    assert scope.hosts == {"intranet_server"}
    got = idx.neighbors(c, members, parse_ts("2022-01-24T03:00:00Z"), parse_ts("2022-01-24T06:00:00Z"))
    # (a): a1–a4 giờ có cặp {192.168.230.122, IP của intranet_server}; (b): b1 cùng host nạn nhân (n1 lúc 02:50, ngoài khung)
    assert {a["doc_id"] for a in got} == {"a1", "a2", "a3", "a4", "b1", "s2"}


def test_neighbor_scope_uses_member_hosts_not_cluster_key(norm_dir):
    """Khóa cụm của B1.4 mang token (HOST_001); lân cận phải theo host của chính alert thành viên."""
    alerts, by_id = _clusters(norm_dir)
    idx = AlertIndex(alerts)
    c = dict(by_id["cl-russellmitchell-tmp2"], key={"rule_id": "31101", "host": "HOST_001", "src_ip": "NET_x"})
    members = idx.cluster_alerts(c)
    assert idx.neighbor_scope(c, members).hosts == {"intranet_server"}
    got = idx.neighbors(c, members, parse_ts("2022-01-24T02:00:00Z"), parse_ts("2022-01-24T04:20:00Z"))
    assert [a["doc_id"] for a in got] == ["n1", "b1", "a4"]


def test_card_shows_rule_groups_and_mitre(norm_dir):
    alerts, by_id = _clusters(norm_dir)
    alerts[0]["rule"]["mitre"] = ["T1595"]
    html = render_card(by_id["cl-russellmitchell-tmp1"], AlertIndex(alerts))
    assert "rule.groups" in html and "rule.mitre" in html and "T1595" in html


def test_card_splits_priority_window(norm_dir):
    alerts, by_id = _clusters(norm_dir)
    html = render_card(by_id["cl-russellmitchell-tmp2"], AlertIndex(alerts))
    sec3, sec4 = html.split("<h2>3.", 1)[1].split("<h2 class='inline'>4.", 1)
    # n1 (-10 phút) và b1 (5 phút) nằm trong 1 giờ trước last_ts; a4 (60 phút) nằm sau last_ts
    assert "doc_id</span> <code>n1</code>" in sec3 and "doc_id</span> <code>b1</code>" in sec3
    assert "<code>a4</code>" not in sec3 and "doc_id</span> <code>a4</code>" in sec4


def test_card_escapes_untrusted_log(tmp_path):
    payload = "<script>alert(1)</script>"
    alerts = [make_alert("x1", 0, full_log=f"GET /?q={payload}", url=f"/?q={payload}")]
    for a in alerts:
        a["_ts"] = parse_ts(a["@timestamp"])
    cluster = interim_clusters(alerts, "russellmitchell")[0]
    html = render_card(cluster, AlertIndex(alerts))
    assert "<script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "Content-Security-Policy" in html


def test_card_has_no_label_columns(norm_dir):
    """Thẻ chỉ dựng từ alert và cụm, không có trường nhãn nào để lộ."""
    alerts, by_id = _clusters(norm_dir)
    html = render_card(by_id["cl-russellmitchell-tmp2"], AlertIndex(alerts)).lower()
    for word in ("l1_label", "event_label", "time_label", "primary_label", "sub_label"):
        assert word not in html


def test_interim_card_shows_warning(norm_dir):
    alerts, by_id = _clusters(norm_dir)
    assert "Cụm TẠM" in render_card(by_id["cl-russellmitchell-tmp1"], AlertIndex(alerts))


def test_write_cards_and_index(norm_dir, tmp_path):
    alerts, by_id = _clusters(norm_dir)
    out = tmp_path / "cards"
    paths = write_cards(list(by_id.values()), AlertIndex(alerts), out)
    index = write_index(list(by_id.values()), out)
    assert len(paths) == 6 and all(p.exists() for p in paths)
    assert card_filename("cl-russellmitchell-tmp2") in index.read_text(encoding="utf-8")


def test_card_filename_is_safe():
    assert card_filename("cl-x/../../etc") == "cl-x_.._.._etc.html"


def test_pick_samples_keeps_head_tail():
    items = list(range(100))
    got = pick_samples(items, 15)
    assert len(got) == 15 and got[:5] == [0, 1, 2, 3, 4] and got[-5:] == [95, 96, 97, 98, 99]
    assert pick_samples([1, 2], 15) == [1, 2]


def test_missing_doc_id_is_reported(norm_dir):
    alerts, by_id = _clusters(norm_dir)
    c = dict(by_id["cl-russellmitchell-tmp2"], doc_ids=["a1", "nope"])
    with pytest.raises(KeyError, match="1 doc_id"):
        AlertIndex(alerts).cluster_alerts(c)
