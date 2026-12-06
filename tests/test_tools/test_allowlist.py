"""Allowlist mirror (config/allowlist.yaml, R30): APT chỉ là nhiễu khi Host header VÀ dst_ip cùng thuộc một mục."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.tools.allowlist import AllowlistError, allowlisted_mirror, load_dns_domains, load_mirrors, matching_mirror
from src.tools.related_alerts import is_known_noise
from tests.test_tools.fakes import make_alert

APT = "ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management"


def _apt(host, dst):
    return make_alert("a", "2022-01-24T02:00:00Z", "86601", signature=APT, http_hostname=host, dst_ip=dst)


@pytest.mark.parametrize(("host", "dst", "expected"), [
    ("archive.ubuntu.com", "91.189.88.142", "canonical_ubuntu"),
    ("de.archive.ubuntu.com", "185.125.190.36", "canonical_ubuntu"),   # tên miền con, dải 185.125.188.0/22
    ("security.ubuntu.com", "91.189.91.39", "canonical_ubuntu"),
    # 29/11 (Codex review vòng 2): PPA là kho người dùng tự đăng gói, cùng dải IP Canonical -> chỉ là nhiễu khi ĐƯỜNG DẪN kho đã
    # duyệt (mục oisf_suricata_ppa, test bên dưới); không có url hay kho khác thì không.
    ("ppa.launchpad.net", "91.189.95.85", None),  # không có url: không biết kho của ai
    ("attacker.launchpad.net", "91.189.95.85", None),
    ("archive.ubuntu.com", "203.0.113.7", None),        # Host đúng, đích lạ: mirror giả trên IP công khai
    ("evil.example", "91.189.88.142", None),            # đích Canonical nhưng Host lạ
    ("archive.ubuntu.com.evil.example", "91.189.88.142", None),  # hậu tố giả
    ("archive.ubuntu.com", "NET_A.2.15", None),         # token IP nội bộ: không phải mirror công khai
    (None, "91.189.88.142", None),
])
def test_mirror_match_needs_host_and_destination(host, dst, expected) -> None:
    assert matching_mirror(_apt(host, dst)) == expected


def test_apt_alert_is_noise_only_when_allowlisted(authorized_allowlist) -> None:
    assert is_known_noise(_apt("archive.ubuntu.com", "91.189.88.152")) is True
    assert is_known_noise(_apt("archive.ubuntu.com", "203.0.113.7")) is False
    longer = make_alert("b", "2022-01-24T02:00:00Z", "86601", signature=APT + " MALWARE C2",
                        http_hostname="archive.ubuntu.com", dst_ip="91.189.88.152")
    assert is_known_noise(longer) is False  # chữ ký neo hai đầu


def test_missing_or_bad_allowlist(tmp_path: Path) -> None:
    assert load_mirrors(tmp_path / "missing.yaml") == ()
    bad = tmp_path / "bad.yaml"
    bad.write_text("mirrors:\n  - id: x\n    hostnames: [a.b]\n    networks: [1.2.3.4/8]\n    source: s\n", encoding="utf-8")
    with pytest.raises(AllowlistError, match="dải IP sai"):
        load_mirrors(bad)
    nosrc = tmp_path / "nosrc.yaml"
    nosrc.write_text("mirrors:\n  - id: x\n    hostnames: [a.b]\n    networks: [1.2.0.0/16]\n", encoding="utf-8")
    with pytest.raises(AllowlistError, match="source"):
        load_mirrors(nosrc)


@pytest.mark.parametrize(("url", "expected"), [
    ("/oisf/suricata-stable/ubuntu/dists/bionic/InRelease", "oisf_suricata_ppa"),  # kho chính thức của Suricata, đã duyệt
    ("/ondrej/php/ubuntu/dists/bionic/InRelease", None),           # PPA cá nhân chưa duyệt
    ("/attacker/payload/ubuntu/dists/bionic/InRelease", None),     # Codex review vòng 2: PPA của kẻ tấn công
    ("/oisf/suricata-stablex/ubuntu/x", None),                     # tiền tố theo ranh giới "/"
    ("/oisf/suricata-stable/../../attacker/payload/x", None),      # thành phần ".."
    ("/oisf/suricata-stable/%2e%2e/attacker/x", None),             # mã hoá
    ("/oisf/suricata-stable//x", None),
    (None, None),
])
def test_ppa_is_allowlisted_only_by_approved_repository_path(url, expected) -> None:
    alert = make_alert("p", "2022-01-24T02:00:00Z", "86601", signature=APT, http_hostname="ppa.launchpad.net",
                       dst_ip="91.189.95.85", url=url)
    assert matching_mirror(alert) == expected


def test_paths_must_be_plain_absolute_prefixes(tmp_path: Path) -> None:
    bad = tmp_path / "bad_path.yaml"
    bad.write_text("mirrors:\n  - id: x\n    hostnames: [a.b]\n    networks: [1.2.0.0/16]\n    paths: [/a/../b/]\n    source: s\n",
                   encoding="utf-8")
    with pytest.raises(AllowlistError, match="paths"):
        load_mirrors(bad)


@pytest.mark.parametrize("paths_line", ["", "    paths: []\n", "    paths: null\n"])
def test_shared_repository_host_requires_paths(tmp_path: Path, paths_line: str) -> None:
    """Codex review vòng 3: thiếu / rỗng / null `paths` trên Launchpad thì mọi PPA (kể cả của kẻ tấn công) thành nhiễu."""
    cfg = tmp_path / "ppa.yaml"
    cfg.write_text("mirrors:\n  - id: x\n    hostnames: [ppa.launchpad.net]\n    networks: [91.189.88.0/21]\n"
                   + paths_line + "    source: s\n", encoding="utf-8")
    with pytest.raises(AllowlistError, match="BẮT BUỘC"):
        load_mirrors(cfg)
    wildcard = tmp_path / "wild.yaml"
    wildcard.write_text("mirrors:\n  - id: y\n    hostnames: ['*.launchpad.net']\n    networks: [91.189.88.0/21]\n    source: s\n",
                        encoding="utf-8")
    with pytest.raises(AllowlistError, match="BẮT BUỘC"):
        load_mirrors(wildcard)


# --- A4b: chỉ mục AUTHORIZED mới được loại blocker -----------------------------------------------------------------------------


def _config(tmp_path: Path, extra: str) -> Path:
    path = tmp_path / "assurance.yaml"
    path.write_text("mirrors:\n  - id: x\n    hostnames: [a.b]\n    networks: [1.2.0.0/16]\n    source: s\n" + extra, encoding="utf-8")
    return path


@pytest.mark.parametrize("extra", ["", "    assurance: INFERRED\n    provenance: p\n", "    assurance: OBSERVED\n    provenance: p\n"])
def test_unauthorized_mirror_matches_but_does_not_approve(tmp_path: Path, extra: str) -> None:
    cfg = _config(tmp_path, extra)
    assert matching_mirror(_apt("a.b", "1.2.3.4"), cfg) == "x"
    assert allowlisted_mirror(_apt("a.b", "1.2.3.4"), cfg) is None


def test_authorized_mirror_with_provenance_approves(tmp_path: Path) -> None:
    cfg = _config(tmp_path, "    assurance: AUTHORIZED\n    provenance: ticket-1\n")
    assert allowlisted_mirror(_apt("a.b", "1.2.3.4"), cfg) == "x"


@pytest.mark.parametrize(("extra", "message"), [
    ("    assurance: AUTHORIZED\n", "provenance"),
    ("    assurance: authorized\n    provenance: p\n", "assurance"),
])
def test_bad_assurance_is_rejected(tmp_path: Path, extra: str, message: str) -> None:
    with pytest.raises(AllowlistError, match=message):
        load_mirrors(_config(tmp_path, extra))


def test_apt_to_a_committed_mirror_stays_a_blocker() -> None:
    """Mục đang commit là INFERRED: khớp Host + dst_ip nhưng chưa ai phê duyệt."""
    alert = _apt("archive.ubuntu.com", "91.189.88.152")
    assert matching_mirror(alert) == "canonical_ubuntu"
    assert is_known_noise(alert) is False


# --- Codex review A4b: thu hồi có hiệu lực ngay, đầu vào mơ hồ thì ném lỗi ----------------------------------------------------


def test_revoking_a_mirror_takes_effect_on_the_next_call(tmp_path: Path) -> None:
    cfg = _config(tmp_path, "    assurance: AUTHORIZED\n    provenance: ticket-1\n")
    alert = _apt("a.b", "1.2.3.4")
    assert allowlisted_mirror(alert, cfg) == "x"
    _config(tmp_path, "    assurance: INFERRED\n    provenance: ticket-1\n")
    assert allowlisted_mirror(alert, cfg) is None
    _config(tmp_path, "    assurance: AUTHORIZED\n    provenance: ticket-1\n")
    assert allowlisted_mirror(alert, cfg) == "x"
    cfg.unlink()
    assert allowlisted_mirror(alert, cfg) is None


@pytest.mark.parametrize("loader", [load_mirrors, load_dns_domains])
def test_duplicate_keys_are_rejected_not_resolved_by_last_one(tmp_path: Path, loader) -> None:
    both = "    assurance: INFERRED\n    assurance: AUTHORIZED\n    provenance: p\n"
    cfg = _config(tmp_path, both + "dns_domains:\n  - id: d\n    domains: [oath.cloud]\n    source: s\n    third_party_subdomains: false\n" + both)
    with pytest.raises(AllowlistError, match="trùng khóa"):
        loader(cfg)
