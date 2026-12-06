"""PR-B2 (R41, #182): allowlist DNS. `allowlisted_dns` / `explain_dns_blockers` và loader `dns_domains`.

Alert DNS chỉ được GIẢI THÍCH là lành tính khi đủ MỌI điều kiện. Phần lớn test dưới đây là phản ví dụ: kiểu rút dữ liệu qua DNS (dnsteal)
mà mỗi điều kiện sinh ra để chặn.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from src.tools.allowlist import (
    MAX_DNS_BLOCKERS,
    AllowlistError,
    allowlisted_dns,
    approved_dns_domains,
    explain_dns_blockers,
    load_dns_domains,
)
from src.tools.blockers import DNS_TLD_SIGNATURES

RESOLVER, OTHER_HOST = "NET_INT.9", "NET_INT.5"
DOMAINS = (("yahoo_test", ("oath.cloud",)), ("neu_test", ("neustar.biz",)))
SIG = "ET INFO Observed DNS Query to .cloud TLD"


def resolver(ip: str) -> bool | None:
    return {RESOLVER: True, OTHER_HOST: False}.get(ip)  # IP lạ: None


def alert(*queries: str, types: tuple[str, ...] | None = None, dst: str | None = RESOLVER, doc: str = "d1", **extra: Any) -> dict[str, Any]:
    a: dict[str, Any] = {
        "doc_id": doc, "rule": {"id": "86601"}, "suricata_signature": SIG, "dst_ip": dst,
        "dns_query": queries[0] if queries else None, "dns_queries": list(queries), "dns_rrtypes": list(types or ("A",) * len(queries)),
    }
    a.update(extra)
    return a


# --- loader -----------------------------------------------------------------------------------------------------------------------


def _write(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "allowlist.yaml"
    path.write_text(body, encoding="utf-8")
    return path


GOOD = """
dns_domains:
  - id: yahoo_test
    domains: [oath.cloud]
    source: "https://example.org/chu-so-huu"
    third_party_subdomains: false
    assurance: AUTHORIZED
    provenance: "test: phê duyệt giả định"
"""


def test_the_committed_config_approves_no_domain() -> None:
    """A4b: mọi mục đang commit là INFERRED nên không miền nào được duyệt để giải thích alert."""
    assert approved_dns_domains() == ()


def test_an_unauthorized_entry_is_validated_but_not_approved(tmp_path) -> None:
    assert load_dns_domains(_write(tmp_path, GOOD.replace("assurance: AUTHORIZED", "assurance: INFERRED"))) == ()
    with pytest.raises(AllowlistError, match="assurance"):
        load_dns_domains(_write(tmp_path, GOOD.replace("assurance: AUTHORIZED", "assurance: OK")))


def test_authorizing_the_committed_entries_would_approve_exactly_oath_cloud(authorized_allowlist) -> None:
    """Danh sách đã duyệt (01/12, Khoa chọn cách 1: nguồn là RDAP): CHỈ oath.cloud. Thêm miền khác là mở chỗ được đóng cụm nên phải sửa test này
    cùng nguồn và số đo dev; neustar.biz (không chốt được chủ) và matomo.cloud (cho thuê subdomain) cố ý KHÔNG có."""
    approved = approved_dns_domains()
    assert approved == (("yahoo_oath", ("oath.cloud",)),)
    assert all(d not in domains for _, domains in approved for d in ("matomo.cloud", "neustar.biz"))


def test_loader_reads_valid_entries_and_missing_file_or_block_is_empty(tmp_path) -> None:
    assert load_dns_domains(_write(tmp_path, GOOD)) == (("yahoo_test", ("oath.cloud",)),)
    assert load_dns_domains(_write(tmp_path, "mirrors: []\n")) == ()
    assert load_dns_domains(_write(tmp_path, "dns_domains: []\n")) == ()
    assert load_dns_domains(tmp_path / "khong_co.yaml") == ()


@pytest.mark.parametrize(
    "body",
    [
        GOOD.replace('    source: "https://example.org/chu-so-huu"\n', ""),  # thiếu source
        GOOD.replace("    third_party_subdomains: false\n", ""),  # thiếu khẳng định miền không cho bên thứ ba tạo subdomain
        GOOD.replace("third_party_subdomains: false", "third_party_subdomains: true"),
        GOOD.replace("[oath.cloud]", "['*.oath.cloud']"),  # wildcard
        GOOD.replace("[oath.cloud]", "[cloud]"),  # không có dấu chấm
        GOOD.replace("[oath.cloud]", "[Oath.Cloud]"),  # chữ hoa
        GOOD.replace("[oath.cloud]", "[' oath.cloud']"),
        GOOD.replace("[oath.cloud]", "[oath.cloud, oath.cloud]"),  # trùng miền
        GOOD + GOOD.replace("dns_domains:", "").replace("domains: [oath.cloud]", "domains: [khac.cloud]"),  # trùng id
        "dns_domains:\n  - id: x\n    domains: []\n    source: s\n    third_party_subdomains: false\n",
        "dns_domains:\n  - not-a-mapping\n",
        GOOD.replace("[oath.cloud]", "[co.uk]"),  # hậu tố công cộng: mọi *.co.uk sẽ được giải thích
        GOOD.replace("[oath.cloud]", "[com.au]"),
        GOOD.replace("[oath.cloud]", "[oath.cloud, org.uk]"),
    ],
    ids=["no-source", "no-assertion", "third-party-true", "wildcard", "no-dot", "uppercase", "space", "dup-domain", "dup-id", "empty-domains", "not-mapping", "co-uk", "com-au", "org-uk"],
)
def test_loader_rejects_malformed_entries(tmp_path, body) -> None:
    with pytest.raises(AllowlistError):
        load_dns_domains(_write(tmp_path, body))


# --- allowlisted_dns: điều kiện dương -------------------------------------------------------------------------------------------------


def test_approved_names_resolver_and_types_are_explained() -> None:
    assert allowlisted_dns(alert("real.rotation.guce.aws.oath.cloud"), resolver, DOMAINS) == "yahoo_test"
    assert allowlisted_dns(alert("oath.cloud"), resolver, DOMAINS) == "yahoo_test"  # đúng miền đăng ký
    assert allowlisted_dns(alert("A.B.OATH.CLOUD."), resolver, DOMAINS) == "yahoo_test"  # chữ hoa, MỘT dấu chấm cuối
    assert allowlisted_dns(alert("a.oath.cloud", "b.oath.cloud", types=("A", "AAAA")), resolver, DOMAINS) == "yahoo_test"
    assert allowlisted_dns(alert("x.neustar.biz"), resolver, DOMAINS) == "neu_test"


# --- allowlisted_dns: phản ví dụ ----------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("a", "why"),
    [
        (alert("a.oath.cloud", dst=None), "không có đích"),
        (alert("a.oath.cloud", dst="NET_INT.77"), "resolver không biết (None): kiểu dnsteal tới resolver của kẻ tấn công"),
        (alert("a.oath.cloud", dst=OTHER_HOST), "đích là máy khác resolver (False)"),
        (alert("a.oath.cloud", "x.evil.example"), "gói 2 truy vấn, câu sau lạ"),
        (alert("x.evil.example", "a.oath.cloud"), "câu đầu lạ"),
        (alert("a.oath.cloud", "b.neustar.biz"), "hai mục allowlist khác nhau trong một gói"),
        (alert("a.oath.cloud", types=("TXT",)), "TXT (đường hầm DNS)"),
        (alert("a.oath.cloud", "b.oath.cloud", types=("A", "NULL")), "một câu NULL"),
        (alert("a.oath.cloud", types=("CNAME",)), "CNAME"),
        (alert("evil-oath.cloud"), "hậu tố không theo ranh giới nhãn"),
        (alert("oath.cloud.evil.to"), "miền đã duyệt nằm GIỮA tên"),
        (alert("xoath.cloud"), "dính liền không có dấu chấm"),
        (alert("a." + "b" * 33 + ".oath.cloud"), "nhãn 33 ký tự"),
        (alert("a.b.c.d.e.f.oath.cloud"), "6 nhãn trước miền"),
        (alert("a_b.oath.cloud"), "ký tự '_' ngoài [a-z0-9-]"),
        (alert(".oath.cloud"), "nhãn rỗng"),
        (alert("a..oath.cloud"), "nhãn rỗng giữa tên"),
        (alert("l" * 31 + "." + "m" * 31 + "." + "n" * 31 + ".oath.cloud"), "tên quá 100 ký tự"),
        (alert(""), "tên rỗng"),
        (alert("a.oath.cloud.."), "hai dấu chấm cuối (nhãn rỗng)"),
        (alert("a.oath.cloud...", "b.oath.cloud"), "nhiều dấu chấm cuối"),
        (alert("a.oath.cloud", dns_query="data.evil.to"), "dns_query mâu thuẫn với dns_queries[0]: q8 sẽ trích dns_query làm bằng chứng"),
        (alert("a.oath.cloud", dns_query="A.OATH.CLOUD"), "dns_query khác dns_queries[0] dù chỉ khác chữ hoa"),
    ],
    ids=lambda x: x if isinstance(x, str) else "",
)
def test_not_explained(a, why) -> None:
    assert allowlisted_dns(a, resolver, DOMAINS) is None, why


def test_null_or_missing_lists_never_fall_back_to_the_first_query() -> None:
    """R31: `dns_query` (câu đầu) có thể hợp lệ khi `dns_queries` là null (câu sau hỏng): tool KHÔNG được quay về dùng dns_query."""
    ok = alert("a.oath.cloud")
    assert allowlisted_dns({**ok, "dns_queries": None}, resolver, DOMAINS) is None
    assert allowlisted_dns({**ok, "dns_rrtypes": None}, resolver, DOMAINS) is None
    assert allowlisted_dns({**ok, "dns_queries": []}, resolver, DOMAINS) is None
    assert allowlisted_dns({k: v for k, v in ok.items() if k != "dns_queries"}, resolver, DOMAINS) is None
    assert allowlisted_dns({**ok, "dns_rrtypes": ["A", "A"]}, resolver, DOMAINS) is None  # lệch độ dài
    assert allowlisted_dns({**ok, "dns_queries": ["a.oath.cloud", 7], "dns_rrtypes": ["A", "A"]}, resolver, DOMAINS) is None
    assert allowlisted_dns({**ok, "dns_query": None}, resolver, DOMAINS) is None


def test_no_approved_domain_explains_nothing() -> None:
    assert allowlisted_dns(alert("a.oath.cloud"), resolver, ()) is None


def test_distinct_names_are_counted_after_the_same_single_dot_normalisation() -> None:
    """`a.oath.cloud.` và `a.oath.cloud` là cùng một tên; `a.oath.cloud..` bị từ chối chứ không gộp vào hai tên kia."""
    same = [_dns(1, "a.oath.cloud"), _dns(2, "A.OATH.CLOUD.")]
    assert explain_dns_blockers(same, resolver, DOMAINS, DNS_TLD_SIGNATURES) == {"d1", "d2"}
    assert explain_dns_blockers([*same, _dns(3, "a.oath.cloud..")], resolver, DOMAINS, DNS_TLD_SIGNATURES) == {"d1", "d2"}


# --- explain_dns_blockers: điều kiện mức cụm ------------------------------------------------------------------------------------------------


def _dns(i: int, name: str, **kw: Any) -> dict[str, Any]:
    return alert(name, doc=f"d{i}", **kw)


def test_explains_only_the_matching_dns_alerts_and_not_other_kinds() -> None:
    blockers = [_dns(1, "a.oath.cloud"), _dns(2, "x.evil.example"),
                {**_dns(3, "b.oath.cloud"), "suricata_signature": "ET INFO DNS Query for Suspicious .ga Domain"},  # chữ ký không thuộc ba DNS TLD
                {**_dns(4, "c.oath.cloud"), "rule": {"id": "31101"}}]
    assert explain_dns_blockers(blockers, resolver, DOMAINS, DNS_TLD_SIGNATURES) == {"d1"}


def test_too_many_blockers_in_the_cluster_explain_nothing() -> None:
    ok = [_dns(i, "a.oath.cloud") for i in range(MAX_DNS_BLOCKERS)]
    assert len(explain_dns_blockers(ok, resolver, DOMAINS, DNS_TLD_SIGNATURES)) == MAX_DNS_BLOCKERS
    assert explain_dns_blockers([*ok, _dns(99, "a.oath.cloud")], resolver, DOMAINS, DNS_TLD_SIGNATURES) == set()  # 21 alert


def test_too_many_distinct_names_under_one_entry_explain_nothing() -> None:
    six = [_dns(i, f"n{i}.oath.cloud") for i in range(6)]
    assert len(explain_dns_blockers(six, resolver, DOMAINS, DNS_TLD_SIGNATURES)) == 6
    assert explain_dns_blockers([*six, _dns(7, "n7.oath.cloud")], resolver, DOMAINS, DNS_TLD_SIGNATURES) == set()  # 7 tên: kiểu dnsteal


def test_distinct_names_are_counted_per_entry_not_overall() -> None:
    mixed = [_dns(i, f"n{i}.oath.cloud") for i in range(6)] + [_dns(10 + i, f"m{i}.neustar.biz") for i in range(6)]
    assert len(explain_dns_blockers(mixed, resolver, DOMAINS, DNS_TLD_SIGNATURES)) == 12  # mỗi mục 6 tên, tổng 12 alert (≤ 20)


def test_nothing_is_explained_without_domains_or_blockers() -> None:
    assert explain_dns_blockers([], resolver, DOMAINS, DNS_TLD_SIGNATURES) == set()
    assert explain_dns_blockers([_dns(1, "a.oath.cloud")], resolver, (), DNS_TLD_SIGNATURES) == set()


def test_approved_domains_follow_the_file_content_so_a_revoked_domain_stops_counting_immediately(tmp_path, monkeypatch) -> None:
    """Thu hồi một miền (xóa khỏi YAML) phải có hiệu lực ngay lần gọi sau, kể cả khi thời gian sửa và kích thước file KHÔNG đổi (hệ tệp thô,
    hai lần sửa cùng một tick): đệm theo NỘI DUNG, không theo mtime hay đường dẫn."""
    import os

    import src.tools.allowlist as al

    path = tmp_path / "allowlist.yaml"
    monkeypatch.setattr(al, "ALLOWLIST_PATH", path)
    assert al.approved_dns_domains() == ()  # chưa có file
    path.write_text(GOOD, encoding="utf-8")
    assert al.approved_dns_domains() == (("yahoo_test", ("oath.cloud",)),)  # thêm miền: có hiệu lực ngay
    before = path.stat()
    path.write_text(GOOD.replace("oath.cloud", "oath.cloux"), encoding="utf-8")  # cùng độ dài, nội dung khác
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))  # khôi phục đúng mtime cũ
    assert path.stat().st_size == before.st_size and path.stat().st_mtime_ns == before.st_mtime_ns
    assert al.approved_dns_domains() == (("yahoo_test", ("oath.cloux",)),)  # vẫn đọc lại: khóa theo nội dung
    path.write_text("dns_domains: []" + chr(10), encoding="utf-8")
    assert al.approved_dns_domains() == ()  # thu hồi: có hiệu lực ngay
    path.unlink()
    assert al.approved_dns_domains() == ()


def test_unreadable_config_is_fail_closed_and_a_broken_one_is_loud(tmp_path, monkeypatch) -> None:
    import pathlib

    import src.tools.allowlist as al

    path = tmp_path / "allowlist.yaml"
    path.write_text(GOOD, encoding="utf-8")
    monkeypatch.setattr(al, "ALLOWLIST_PATH", path)
    assert al.approved_dns_domains() != ()
    with monkeypatch.context() as m:  # không đọc được (quyền, lỗi đĩa): rỗng, KHÔNG dùng lại miền đã đệm
        m.setattr(pathlib.Path, "read_text", lambda self, *a, **k: (_ for _ in ()).throw(PermissionError("không có quyền")))
        assert al.approved_dns_domains() == ()
    assert al.approved_dns_domains() != ()  # đọc lại được thì có hiệu lực lại
    path.write_text(GOOD.replace("    source:", "    nguon:"), encoding="utf-8")
    with pytest.raises(AllowlistError):  # cấu hình hỏng: ném lỗi, không âm thầm coi là rỗng
        al.approved_dns_domains()


@pytest.mark.parametrize("body", ["dns_domains: [unclosed", "chi la mot chuoi", "dns_domains: {a: b}"])
def test_yaml_syntax_and_shape_errors_surface_as_allowlist_error(tmp_path, body) -> None:
    with pytest.raises(AllowlistError):
        load_dns_domains(_write(tmp_path, body))
