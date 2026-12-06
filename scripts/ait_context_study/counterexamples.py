"""Phản ví dụ cho context (nghiên cứu, không phải test CI): cùng một cụm APT đóng được, đổi đúng một chỗ.

Chạy từ gốc repo, PYTHONUTF8=1, cần ALERTSENSE_PSEUDONYM_KEY (chỉ để dựng CMDB giả). Dùng helper của tests/test_triage; không ghi file nào trong repo.
Cần coverage gate B (PR #226) để có `src/tools/coverage.py`.
"""

import sys
import tempfile
from pathlib import Path

import yaml

sys.path.insert(0, ".")
from cryptography.fernet import Fernet  # noqa: E402

from src.tools import allowlist, coverage  # noqa: E402
from tests.test_tools.fakes import make_alert  # noqa: E402
from tests.test_triage import test_families_next_pipeline as fam  # noqa: E402
from tests.test_triage.conftest import write_coverage  # noqa: E402

tmp = Path(tempfile.mkdtemp())
doc = yaml.safe_load(Path("config/allowlist.yaml").read_text(encoding="utf-8"))


def use_allowlist(authorized: bool) -> None:
    d = yaml.safe_load(yaml.safe_dump(doc))
    for e in d["mirrors"]:
        if authorized:
            e.update(assurance="AUTHORIZED", provenance="NGHIÊN CỨU: giả định, không phải phê duyệt")
    p = tmp / f"al_{authorized}.yaml"
    p.write_text(yaml.safe_dump(d, allow_unicode=True), encoding="utf-8")
    allowlist.ALLOWLIST_PATH = p


def use_coverage(**options) -> None:
    p = tmp / "cov.yaml"
    if options.get("none"):
        coverage.COVERAGE_PATH = tmp / "absent.yaml"
        return
    silent = options.pop("silent_source", False)
    write_coverage(p, **options)
    if silent:  # HOST_SILENT khai báo trong inventory nhưng không có bằng chứng operational / data
        p.write_text(p.read_text(encoding="utf-8").replace("sources: ['HOST_SENSOR']", "sources: ['HOST_SENSOR', 'HOST_SILENT']"), encoding="utf-8")
    coverage.COVERAGE_PATH = p


def run(name, *, authorized=True, cov=None, mutate=None, extra=()):
    use_allowlist(authorized)
    use_coverage(**(cov if cov is not None else {}))
    own, other = fam._baseline()
    if mutate:
        own = [dict(a) for a in own]
        mutate(own)
    d = tmp / name.split(" ")[0]
    d.mkdir()
    v = fam._triage(d, own, [*other, *extra])
    reason = v.get("ne_reason", {}).get("code", "")
    print(f"{name:34s} {v['label']:15s} đóng={str(v['close_suggestion_allowed']):5s} {reason}")


SCAN = make_alert("scan1", "2022-01-24T13:30:00Z", "86601", host="HOST_SENSOR", src_ip=fam.CLIENT, dst_ip="NET_INT.50",
                  signature="ET SCAN Possible Nmap User-Agent Observed")
print(f"{'ca':34s} {'verdict':15s} đóng  lý do NE")
run("C0 đối chứng (đủ context + coverage)")
run("C1 host bị chiếm, có alert quét cùng IP", extra=[SCAN])
run("C2 Host header đúng, đích giả", mutate=lambda o: o[1].update(dst_ip="203.0.113.7"))
run("C3 PPA cá nhân của bên khác", mutate=lambda o: o[1].update(http_hostname="ppa.launchpad.net", dst_ip=fam.PPA_IP, url="/attacker/tools/ubuntu/dists/bionic/InRelease"))
run("C4 context bị thu hồi (mirror INFERRED)", authorized=False)
run("C5 thiếu coverage", cov={"none": True})
run("C6 coverage hết hạn trước cuối cửa sổ", cov={"valid_to": "2022-01-24T15:00:00Z"})
run("C7 chỉ có declared (thiếu operational/data)", cov={"layers": ()})
run("C8 nguồn im lặng trong inventory", cov={"silent_source": True})

# --- Context ĐÃ AUTHORIZED và coverage ĐÃ VERIFIED, nhưng vẫn có bằng chứng tấn công quanh cụm (mặc định của run()). ---
# Không ca nào được đóng. Các ca này là phản ví dụ, không phải ước lượng độ an toàn: dev không có cụm tấn công có nhãn ở ba family này.
WEB = make_alert("web1", "2022-01-24T13:00:00Z", "31101", host="HOST_W", src_ip=fam.CLIENT)
INBOUND = make_alert("in1", "2022-01-24T11:00:00Z", "86601", host="HOST_SENSOR", src_ip="NET_EXT.9", dst_ip=fam.CLIENT,
                     signature="ET SCAN Possible Nmap User-Agent Observed")
LOGIN = make_alert("ssh1", "2022-01-24T14:00:00Z", "5715", host="HOST_W", src_ip=fam.CLIENT)
print("\n-- context AUTHORIZED + coverage VERIFIED, còn bằng chứng tấn công --")
run("C9 lỗi web 31101 từ cùng IP", extra=[WEB])
run("C10 quét tới IP của cụm (chiều ngược)", extra=[INBOUND])
run("C11 đăng nhập SSH thành công cùng IP", extra=[LOGIN])

from tests.test_triage import test_tls_v4_pipeline as tlsmod  # noqa: E402

use_allowlist(True)
use_coverage()
for label, extra in (("C12 tls_noise: lỗi web cùng IP", WEB), ("C13 tls_noise: quét tới IP của cụm", INBOUND)):
    d = tmp / label.split(" ")[0]
    d.mkdir()
    v = tlsmod._triage(d, [tlsmod._s("o1", "2022-01-29T10:00:00Z", tlsmod.REC)], [tlsmod.REC],
                       extra=(tlsmod.EARLIER_OTHER_PAIR, make_alert(extra["doc_id"], "2022-01-29T11:00:00Z", extra["rule"]["id"], host=extra["host"],
                                                                  src_ip=tlsmod.A if extra is WEB else "NET_EXT.9", dst_ip=None if extra is WEB else tlsmod.A,
                                                                  signature=extra.get("suricata_signature"))))
    print(f"{label:34s} {v['label']:15s} đóng={str(v['close_suggestion_allowed']):5s} {v.get('ne_reason', {}).get('code', '')}")
