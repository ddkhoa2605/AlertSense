"""Một lệnh cho người gán: từ file ID (do người phân xử chọn) ra thẻ cụm + phiếu CSV + trang HTML điền phiếu.

    # Gán mù test (C1.5), sau khi Dương gửi labeling/test_ids.txt:
    python scripts/prepare_labeling.py --split test --ids labeling/test_ids.txt --labeler C --ingest

    # Gán đôi 20% validation (C1.5), sau khi Dương gửi labeling/val_c20_ids.txt:
    python scripts/prepare_labeling.py --split val --ids labeling/val_c20_ids.txt --labeler C --sheet-name sheet_C20

Các bước (gọi đúng lệnh của công cụ C1.3, `python -m src.labeling`):
  1. Kiểm file ID, file cụm `clusters/<split>.jsonl`, dữ liệu `data/normalized/<kịch bản>.jsonl.gz`.
     Thiếu dữ liệu: có `--ingest` thì giải nén ĐÚNG các kịch bản trong file ID từ data/downloads/ait_ads.zip và chạy
     ingest + guard (cần ALERTSENSE_PSEUDONYM_KEY trong .env); không có thì in lệnh cần chạy rồi dừng.
  2. `cards`: thẻ cụm HTML vào labeling/cards/ (không commit).
  3. `sheet`: phiếu `labels/<split>/<sheet-name>.csv` (không ghi đè phiếu đã có; test bị .gitignore tới hạn 21/11).
  4. `form`: trang HTML dẫn từng bước, tự bấm giờ, xuất CSV.

Quy tắc gán mù (labeling/README.md): file ID do người KHÔNG gán tập đó chọn (`sample` dùng L1 chỉ người phân xử có);
không mở `*.strata.csv`; không push phiếu test trước hạn.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.ingest.normalize import SPLIT_OF  # noqa: E402

ZIP = Path("data/downloads/ait_ads.zip")
RAW_DIR = Path("data/ait_ads")
NORM_DIR = Path("data/normalized")


def _run(*args: str) -> None:
    cmd = [sys.executable, "-m", *args]
    print("$ python -m " + " ".join(args), flush=True)
    subprocess.run(cmd, cwd=ROOT, check=True)


def read_ids(path: Path) -> list[str]:
    ids = [line.split("#")[0].strip() for line in path.read_text(encoding="utf-8").splitlines()]
    return [i for i in ids if i]


def scenarios_of(ids: list[str]) -> list[str]:
    # cluster_id = cl-<kịch bản>-<số> (contracts/cluster.json)
    return sorted({i.split("-")[1] for i in ids if i.startswith("cl-") and i.count("-") >= 2})


def ensure_data(split: str, scenarios: list[str], ingest: bool) -> None:
    wrong = [s for s in scenarios if SPLIT_OF.get(s) != split]
    if wrong:
        sys.exit(f"file ID có cụm của kịch bản không thuộc tập {split}: {', '.join(wrong)}")
    missing = [s for s in scenarios if not (ROOT / NORM_DIR / f"{s}.jsonl.gz").exists()]
    if not missing:
        return
    if not ingest:
        names = " ".join(f"{s}_wazuh.json" for s in missing)
        sys.exit(
            f"thiếu dữ liệu đã chuẩn hóa cho: {', '.join(missing)}. Chạy lại với --ingest, hoặc:\n"
            f"  unzip -j {ZIP} {names} -d {RAW_DIR}\n"
            + "".join(f"  python -m src.ingest.load_ait --scenario {s} --no-opensearch\n" for s in missing)
        )
    if not (ROOT / ZIP).exists():
        sys.exit(f"không có {ZIP}: tải ait_ads.zip (Zenodo 8263181, md5 43db6b1f0996e0024befd617706c50e9) vào đó")
    (ROOT / RAW_DIR).mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(ROOT / ZIP) as z:
        names = set(z.namelist())
        for s in missing:
            member = f"{s}_wazuh.json"
            if member not in names:
                sys.exit(f"{ZIP} không có {member}")
            target = ROOT / RAW_DIR / member
            if not target.exists():
                print(f"giải nén {member}", flush=True)
                with z.open(member) as src, target.open("wb") as dst:
                    while chunk := src.read(1 << 20):
                        dst.write(chunk)
    for s in missing:
        _run("src.ingest.load_ait", "--scenario", s, "--no-opensearch", "--report", f"out/ingest_report_{s}.md")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--split", choices=["dev", "val", "test"], required=True)
    ap.add_argument("--ids", type=Path, required=True, help="file cluster_id do người phân xử gửi")
    ap.add_argument("--labeler", required=True, help="B, C hoặc D")
    ap.add_argument("--sheet-name", help="mặc định sheet_<labeler>; gán đôi 20%% validation: sheet_C20")
    ap.add_argument("--sheet", type=Path, help="đường dẫn phiếu (mặc định labels/<split>/<sheet-name>.csv)")
    ap.add_argument("--clusters", type=Path, help="mặc định clusters/<split>.jsonl")
    ap.add_argument("--ingest", action="store_true", help="tự giải nén + ingest kịch bản còn thiếu")
    a = ap.parse_args(argv)

    if not a.ids.exists():
        sys.exit(f"không có {a.ids}: chờ người phân xử gửi file ID (labeling/README.md)")
    ids = read_ids(a.ids)
    if not ids:
        sys.exit(f"{a.ids} rỗng")
    clusters = a.clusters or Path(f"clusters/{a.split}.jsonl")
    if not (ROOT / clusters).exists():
        sys.exit(f"không có {clusters} (gom cụm B1.4: python -m src.pretriage.cluster --split {a.split})")
    sheet = a.sheet or Path(f"labels/{a.split}/{a.sheet_name or 'sheet_' + a.labeler}.csv")
    if (ROOT / sheet).exists():
        sys.exit(f"đã có {sheet}: không ghi đè phiếu đang gán. Muốn sinh lại form thì chạy: "
                 f"python -m src.labeling form --sheet {sheet}")  # fmt: skip

    ensure_data(a.split, scenarios_of(ids), a.ingest)
    print(f"{len(ids)} cụm, tập {a.split}, người gán {a.labeler}", flush=True)
    _run("src.labeling", "cards", "--clusters", str(clusters), "--ids", str(a.ids), "--norm-dir", str(NORM_DIR))
    _run("src.labeling", "sheet", "--clusters", str(clusters), "--ids", str(a.ids), "--labeler", a.labeler,
         "--out", str(sheet), "--norm-dir", str(NORM_DIR))  # fmt: skip
    _run("src.labeling", "form", "--sheet", str(sheet))
    print(f"\nXong. Mở trang form ở trên bằng trình duyệt; gán xong bấm 'Xuất phiếu CSV' và chép đè vào {sheet}.")
    print(f"Kiểm phiếu: python -m src.labeling check {sheet} --complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
