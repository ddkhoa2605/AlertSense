"""CLI eval harness v0 (B1.8). Xem src/evaluation/harness.py."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from src.evaluation.compare import run_compare
from src.evaluation.compare_models import CompareModelsError, run_compare_models
from src.evaluation.harness import CONFIGS, SCOPES, run


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m src.evaluation", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="chạy một cấu hình trên một tập, ghi result/<config>-<split>@<sha>/score.md")
    r.add_argument("--config", choices=CONFIGS, required=True)
    r.add_argument("--split", choices=["dev", "val", "test"], default="dev",
                   help="val cần nhãn validation; test bị khóa tới 09/12 và cần --allow-test (chống leakage)")
    r.add_argument("--allow-test", action="store_true",
                   help="chỉ cho eval cuối từ 09/12: mỗi cấu hình chạy test đúng một lần")
    r.add_argument("--clusters", type=Path, help="mặc định clusters/<split>.jsonl")
    r.add_argument("--norm-dir", type=Path, default=Path("data/normalized"))
    r.add_argument("--result-dir", type=Path, default=Path("result"))
    r.add_argument("--verdicts", type=Path,
                   help="chỉ cho A: thư mục kết quả baseline A (có verdicts.jsonl, run.json); harness không gọi LLM")
    r.add_argument("--scope", choices=SCOPES, default="family",
                   help="C, D: family = chỉ cụm thuộc family (mặc định); all = mọi cụm, báo thêm bảng toàn tập")
    r.add_argument("--labelled-only", action="store_true",
                   help="C, D: chỉ chạy pipeline cho cụm có nhãn (val / test gán nhãn một mẫu); metric không đổi")
    r.add_argument("--registry-mode", choices=("legacy", "shadow", "whatif"), default="legacy",
                   help="Context Registry: legacy (mặc định, không đổi gì) | shadow (đánh giá song song, KHÔNG đổi verdict; ghi context_shadow.jsonl) | "
                        "whatif (CHỈ ĐỂ ĐO: Registry duyệt giả lập quyết định, verdict đổi; cần --registry-fixture; kết quả luôn gắn nhãn what-if)")
    r.add_argument("--registry-fixture", type=Path, default=None,
                   help="chỉ với shadow: file mục duyệt GIẢ LẬP (what-if, không phải authorization thật); thiếu = Registry rỗng")
    r.add_argument("--coverage-whatif", type=Path, default=None,
                   help="chỉ với whatif: coverage.yaml what-if dựng từ phép đo AIT-LDS (scripts/make_coverage_whatif.py) thay cho config/coverage.yaml")
    r.add_argument("--classifier", choices=("auto", "on", "off"), default=None,
                   help="C, D: Classifier LLM cho cụm NGOÀI family (OUT_OF_SCOPE). auto = như trước (theo bộ trích); on = luôn gọi "
                        "LLM của TRIAGE_PROVIDER (tốn phí với anthropic / openai; local = vLLM); off = không bao giờ gọi. "
                        "Mặc định theo TRIAGE_CLASSIFIER (auto). Luôn không gợi ý đóng")
    c = sub.add_parser("compare", help="so hai lần chạy, ghi compare_vs_<cũ>.md; exit 1 khi có regression (task 4.2)")
    c.add_argument("new", type=Path, help="thư mục kết quả lần này, ví dụ result/D-dev@<sha mới>")
    c.add_argument("old", type=Path, help="thư mục kết quả lần trước (thường là bản đã commit trên main)")
    c.add_argument("--split", help="mặc định đọc từ tên thư mục <config>-<split>@<sha>")
    c.add_argument("--explained", type=Path,
                   help="file `<cluster_id> <lý do>` mỗi dòng: cụm đổi verdict có chủ đích, không chặn nhưng vẫn in")
    m = sub.add_parser("compare-models", help="so model–model theo cụm trên các lần chạy cùng một tập (ghi compare_models.md / .jsonl / .json)")
    m.add_argument("--run", action="append", required=True, metavar="NHÃN=THƯ_MỤC", help="một lần chạy đã có predictions.jsonl; lặp lại cho mỗi model (≥ 2)")
    m.add_argument("--out", type=Path, default=Path("result/compare_models"))
    m.add_argument("--split", choices=["dev", "val", "test"], help="thêm chấm nhãn (dev, val); test bị khóa như lệnh run")
    a = ap.parse_args(argv)
    if a.cmd == "compare-models":
        try:
            out, _ = run_compare_models(a.run, a.out, a.split)
        except CompareModelsError as exc:
            raise SystemExit(f"compare-models: {exc}") from exc
        sys.stdout.write(out.read_text(encoding="utf-8"))
        print(f"\nĐã ghi {out}")
        return 0
    if a.cmd == "compare":
        out, comparison = run_compare(a.new, a.old, a.split, a.explained)
        sys.stdout.write(out.read_text(encoding="utf-8"))
        print(f"\nĐã ghi {out}")
        return 1 if comparison.regression else 0
    out = run(a.config, a.split, clusters_path=a.clusters or Path(f"clusters/{a.split}.jsonl"), norm_dir=a.norm_dir,
              result_dir=a.result_dir, verdicts_path=a.verdicts, allow_test=a.allow_test, scope=a.scope,
              labelled_only=a.labelled_only, classifier=a.classifier,
              registry_mode=a.registry_mode, registry_fixture=a.registry_fixture, coverage_whatif=a.coverage_whatif)
    sys.stdout.write((out / "score.md").read_text(encoding="utf-8"))
    print(f"\nĐã ghi {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
