"""Khóa baseline pre-registry (docs/context_registry.md mục 10): ghi PRE_REGISTRY_BASELINE.json cạnh kết quả đã chạy.

python scripts/pre_registry_baseline.py --repo <worktree> --results result/D-dev-all@<sha> result/D-val-all@<sha> [--provisional "lý do"]

Ghi: commit, băm dataset manifest, băm policy và cấu hình, snapshot context (rỗng ở baseline), cờ cutover (LEGACY), các thư mục kết quả.
Chỉ đọc manifest và cấu hình; KHÔNG đọc labels hay dữ liệu test.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path


def tree_hash(root: Path, patterns: tuple[str, ...]) -> str:
    digest = hashlib.sha256()
    for pattern in patterns:
        for path in sorted(root.glob(pattern)):
            if path.is_file():
                digest.update(path.relative_to(root).as_posix().encode())
                digest.update(path.read_bytes())
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--results", type=Path, nargs="+", required=True)
    parser.add_argument("--provisional", default=None, help="Lý do nếu baseline chỉ tạm thời (ví dụ gate B chưa merge vào main)")
    args = parser.parse_args()
    repo = args.repo.resolve()
    sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    record = {
        "created_at": datetime.now(UTC).isoformat(),
        "commit": sha,
        "dataset_manifest_sha256": tree_hash(repo, ("docs/manifest_ait.json",)),
        "policy_sha256": tree_hash(repo, ("policies/**/*.yaml", "policies/**/*.yml")),
        "config_sha256": tree_hash(repo, ("config/*.yaml",)),
        "context_snapshot": {"registry": "empty", "context_snapshot_id": None},
        "cutover": "LEGACY (cờ OFF)",
        "harness": {"config": "D", "scope": "all", "classifier": "off", "mode": "AIT_ADS_ONLY"},
        "provisional": args.provisional,
        "note": "Chỉ so label, close_suggestion, route, priority, slot cũ; bỏ qua metadata mới. R0 lịch sử d866627 giữ nguyên, không thay bằng file này.",
    }
    for result in args.results:
        target = (repo / result) if not result.is_absolute() else result
        (target / "PRE_REGISTRY_BASELINE.json").write_text(json.dumps({**record, "result_dir": result.as_posix()}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        print("ghi", target / "PRE_REGISTRY_BASELINE.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
