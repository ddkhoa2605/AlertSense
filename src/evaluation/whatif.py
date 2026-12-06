"""Chạy harness ở chế độ CONTEXT_APPROVAL_WHAT_IF: giả định các mirror trong config/context_whatif.yaml là AUTHORIZED.

Chỉ để đo tiềm năng; cấu hình mặc định không đổi. Không chạy trên test, không ghi vào thư mục kết quả mặc định hay thư mục
đang chứa lượt chạy mặc định. Mỗi thư mục lượt chạy có `context_mode.json` và dòng đầu của `score.md` ghi chế độ, để số
what-if không bị đọc nhầm thành số mặc định (AIT_ADS_ONLY) khi chép riêng thư mục đó. `compare` từ chối mọi thư mục mang dấu này.

Dùng:
    python -m src.evaluation.whatif run --config D --split dev --scope all --classifier off
"""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import yaml

from src.evaluation.__main__ import main as evaluation_main
from src.tools import allowlist

MODE = "CONTEXT_APPROVAL_WHAT_IF"
OVERLAY_PATH = Path("config/context_whatif.yaml")
DEFAULT_RESULT_DIR = Path("result/context_approval_what_if")
# Danh sách cờ được phép, viết đủ tên: argparse nhận cờ viết tắt và lấy lần xuất hiện cuối. Không có --clusters / --allow-test.
ALLOWED_FLAGS = frozenset({"--config", "--split", "--scope", "--classifier", "--result-dir", "--norm-dir", "--verdicts", "--labelled-only"})


def _read_overlay(path: Path) -> list[str]:
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if set(doc) != {"mode", "assume_authorized_mirrors"} or doc["mode"] != MODE:
        raise ValueError(f"{path}: chỉ nhận đúng `mode: {MODE}` và `assume_authorized_mirrors`")
    ids = doc["assume_authorized_mirrors"]
    if not isinstance(ids, list) or not ids:
        raise ValueError(f"{path}: assume_authorized_mirrors phải là danh sách không rỗng")
    return ids


@contextmanager
def what_if_allowlist(overlay: Path = OVERLAY_PATH) -> Iterator[Path]:
    """Trong khối này, allowlist là bản chép tạm của config mặc định với các mirror được nêu nâng lên AUTHORIZED."""
    ids = _read_overlay(overlay)
    original = allowlist.ALLOWLIST_PATH
    doc = yaml.safe_load(original.read_text(encoding="utf-8"))
    mirrors = {m["id"]: m for m in doc.get("mirrors") or []}
    unknown = [i for i in ids if i not in mirrors]
    if unknown:
        raise ValueError(f"{overlay}: mirror không có trong {original}: {unknown}")
    for mirror_id in ids:
        mirrors[mirror_id].update(assurance=allowlist.AUTHORIZED, provenance=f"WHAT-IF giả định theo {overlay.as_posix()}, không phải phê duyệt")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "allowlist_what_if.yaml"
        path.write_text(yaml.safe_dump(doc, allow_unicode=True, sort_keys=False), encoding="utf-8")
        allowlist.ALLOWLIST_PATH = path
        try:
            yield path
        finally:
            allowlist.ALLOWLIST_PATH = original


def _run_folders(result_dir: Path) -> list[Path]:
    """Mọi thư mục con, kể cả lượt chạy chết sớm (mới có extractor.json)."""
    return [d for d in result_dir.glob("*") if d.is_dir()]


def _check_reusable(result_dir: Path, digest: str) -> None:
    """Một thư mục kết quả chỉ chứa lượt what-if của ĐÚNG cấu hình này: không đè lượt mặc định, không đổi nhãn số cũ sang cấu hình mới."""
    bad = []
    for folder in _run_folders(result_dir):
        try:
            seen = json.loads((folder / "context_mode.json").read_text(encoding="utf-8"))["allowlist_sha256"]
        except (OSError, ValueError, KeyError, TypeError):
            seen = None
        if seen != digest:
            bad.append(folder.name)
    if bad:
        raise SystemExit(f"{result_dir} có lượt chạy thiếu context_mode.json hoặc dùng allowlist khác, chọn thư mục mới: {', '.join(sorted(bad))}")


def _mark(result_dir: Path, marker: dict) -> None:
    """Ghi dấu vào thư mục cha và mọi lượt chạy (đã qua `_check_reusable` nên cùng một cấu hình)."""
    text = json.dumps(marker, ensure_ascii=False, indent=1) + "\n"
    banner = f"> **{MODE}**: giả định {', '.join(marker['assume_authorized_mirrors'])} được duyệt. Không phải số mặc định (AIT_ADS_ONLY), không dùng làm R0 / gate."
    result_dir.mkdir(parents=True, exist_ok=True)
    for folder in (result_dir, *_run_folders(result_dir)):
        (folder / "context_mode.json").write_text(text, encoding="utf-8")
        score = folder / "score.md"
        if folder != result_dir and score.exists():
            body = score.read_text(encoding="utf-8")
            if not body.startswith(f"> **{MODE}**"):
                score.write_text(f"{banner}\n\n{body}", encoding="utf-8")


def _option(argv: list[str], name: str) -> str | None:
    for i, arg in enumerate(argv):
        if arg == name and i + 1 < len(argv):
            return argv[i + 1]
        if arg.startswith(name + "="):
            return arg.split("=", 1)[1]
    return None


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] != "run":
        raise SystemExit("what-if chỉ có lệnh `run`")
    flags = [a.split("=", 1)[0] for a in argv if a.startswith("-")]
    bad = sorted({f for f in flags if f not in ALLOWED_FLAGS or flags.count(f) > 1})
    if bad:
        raise SystemExit(f"what-if không nhận (hoặc nhận một lần) các cờ: {', '.join(bad)}")
    if _option(argv, "--split") not in ("dev", "val"):
        raise SystemExit("what-if chỉ chạy trên --split dev / val, không bao giờ mở test")
    result_dir = _option(argv, "--result-dir")
    if result_dir is None:
        result_dir = str(DEFAULT_RESULT_DIR)
        argv += ["--result-dir", result_dir]
    elif Path(result_dir).resolve() == Path("result").resolve():
        raise SystemExit("what-if không được ghi vào thư mục kết quả mặc định `result`")
    ids = _read_overlay(OVERLAY_PATH)
    print(f"== {MODE}: giả định {', '.join(ids)} được duyệt; không phải số mặc định ==", flush=True)
    with what_if_allowlist() as path:
        marker = {"mode": MODE, "is_authorization": False, "assume_authorized_mirrors": ids,
                  "allowlist_sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        _check_reusable(Path(result_dir), marker["allowlist_sha256"])
        try:
            code = evaluation_main(argv)
        finally:
            _mark(Path(result_dir), marker)
    print(f"== {MODE}: đã đánh dấu kết quả trong {result_dir} ==")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
