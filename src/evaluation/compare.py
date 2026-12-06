"""So hai lần chạy eval (task 4.2, MVP 10.3): regression của một PR đổi policy / template / prompt.

Đầu vào là hai thư mục kết quả của harness (`result/<config>-<split>@<sha>/`, có `predictions.jsonl`): lần mới và lần
trước (thường là bản đã commit trên `main`). Ghi `compare_vs_<tên thư mục cũ>.md` vào thư mục mới, gồm recall hai lần,
danh sách cụm bị lật verdict (cụm tấn công TP bị lật thành FP / BTP lên đầu) và prompt nào đã đổi.

Chặn (exit 1) khi:
- recall TP trên các cụm tấn công **có ở cả hai lần** giảm; hoặc
- có cụm tấn công đang TP bị lật thành FP / BTP; hoặc
- có cụm tấn công **chưa bị đóng** (NEEDS_EVIDENCE) ở lần trước, hoặc chưa có verdict ở lần trước, mà lần này ra FP / BTP.
  Recall TP không thấy trường hợp này (cụm không TP ở cả hai lần), nhưng đây là bỏ sót mới: chính rủi ro của PR mở thêm
  dòng đóng (giảm NEEDS_EVIDENCE) hoặc mở rộng phạm vi family.
Thư mục kết quả what-if (có `context_mode.json` ở nó hoặc thư mục cha) bị từ chối ở cả hai vế.

So trên cụm chung để một PR mở rộng phạm vi family (thêm cụm mới) không làm recall "giảm" giả, và một PR thu hẹp phạm vi
không che được cụm bị lật. Cụm tấn công TP ở lần trước nhưng không còn verdict ở lần mới được báo riêng.

Cụm đổi verdict có chủ đích ghi trong file `--explained` (mỗi dòng `<cluster_id> <lý do>`): không chặn, không tính vào
recall dùng để chặn, nhưng vẫn in kèm lý do và recall kể cả cụm đó.

Dùng:
    python -m src.evaluation compare result/D-dev@<sha mới> result/D-dev@<sha cũ>
    python -m src.evaluation compare result/D-dev@<sha mới> result/D-dev@<sha cũ> --explained eval/explained_flips.txt
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

from src.evaluation.harness import Prediction, Truth, check_split_allowed, load_truth

CLOSED = ("FP", "BTP")
# Tên thư mục harness: <config>[-<biến thể>]-<split>[-all]@<sha>, ví dụ D-dev@…, D-dev-all@… (--scope all),
# D-local-val@… (7.6), D-haiku-skills-val@… (7b.7).
RESULT_DIR_NAME = re.compile(
    r"^(?P<config>[A-Z])-(?:[a-z0-9]+-)*?(?P<split>dev|val|test)(?:-all)?@(?P<sha>\w+)$"
)
_PREDICTION_FIELDS = {f.name for f in fields(Prediction)}


def check_default_mode(result_dir: Path) -> None:
    """Từ chối kết quả what-if (`src/evaluation/whatif.py`): số giả định context đã được phê duyệt không làm vế gate.
    Xét cả thư mục cha vì lượt chạy chết sớm có thể chỉ được đánh dấu ở đó."""
    resolved = result_dir.resolve()
    for folder in (resolved, resolved.parent):
        if (folder / "context_mode.json").exists():
            raise SystemExit(f"{result_dir}: có {folder / 'context_mode.json'}, đây là kết quả what-if; compare chỉ so số mặc định (AIT_ADS_ONLY)")


def read_predictions(result_dir: Path) -> dict[str, Prediction]:
    path = result_dir / "predictions.jsonl"
    if not path.exists():
        raise SystemExit(f"không thấy {path}: chạy `python -m src.evaluation run` trước")
    out: dict[str, Prediction] = {}
    with path.open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                # Bản cũ đã commit có thể thiếu trường mới (latency_ms…): bỏ khoá lạ, trường thiếu lấy mặc định.
                raw = {k: v for k, v in json.loads(line).items() if k in _PREDICTION_FIELDS}
                out[raw["cluster_id"]] = Prediction(**raw)
    return out


def read_prompt_hashes(result_dir: Path) -> dict[str, str] | None:
    """`prompt_hashes` trong run.json của pipeline (thư mục `run/` cạnh predictions) hoặc của baseline A. Không giả định
    tập khoá cố định: khoá mới (`skills/<tên>`, prompt Classifier) được báo là "mới", không làm lỗi."""
    for path in (result_dir / "run.json", *sorted(result_dir.glob("run/**/run.json"))):
        if path.exists():
            return dict(json.loads(path.read_text(encoding="utf-8")).get("prompt_hashes") or {})
    return None


# Cấu hình của lần chạy C / D trong extractor.json: khác nhau thì chênh lệch có thể do cấu hình, không do code (review #194, #198).
CONFIG_KEYS: tuple[tuple[str, ...], ...] = (
    ("mode",), ("provider",), ("model",),
    ("classifier", "mode"), ("classifier", "enabled"), ("classifier", "model"),
    ("cmdb", "records"), ("cmdb", "sha256"),
)


def read_run_config(result_dir: Path) -> dict[str, Any] | None:
    path = result_dir / "extractor.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def _config_changes(old: Mapping[str, Any] | None, new: Mapping[str, Any] | None) -> list[tuple[str, Any, Any]] | None:
    """(khoá, cũ, mới) cho mỗi mục cấu hình khác nhau; None khi một trong hai lần không có extractor.json (A, R, kết quả cũ).
    Bản extractor.json cũ thiếu khoá (ví dụ chưa có `cmdb`) thì khoá đó không so, để không cảnh báo giả."""
    if old is None or new is None:
        return None
    out = []
    for path in CONFIG_KEYS:
        o, n = old, new
        for part in path:
            o = o.get(part) if isinstance(o, Mapping) else None
            n = n.get(part) if isinstance(n, Mapping) else None
        has_o = isinstance(old.get(path[0]), Mapping) if len(path) > 1 else path[0] in old
        has_n = isinstance(new.get(path[0]), Mapping) if len(path) > 1 else path[0] in new
        if has_o and has_n and o != n:
            out.append((".".join(path), o, n))
    return out


def parse_result_name(result_dir: Path) -> tuple[str, str] | None:
    m = RESULT_DIR_NAME.match(result_dir.name)
    return (m["config"], m["split"]) if m else None


@dataclass
class Comparison:
    new_name: str
    old_name: str
    config: str
    split: str
    recall_common_old: tuple[int, int]
    recall_common_new: tuple[int, int]
    recall_all_old: tuple[int, int]
    recall_all_new: tuple[int, int]
    tp_to_closed: list[tuple[str, str, str, str]]  # cluster_id, rule_id, nhãn cũ, nhãn mới
    other_flips: list[tuple[str, str, str, str, str]]  # + nhãn người
    dropped_tp: list[str]  # cụm tấn công TP ở lần trước, lần mới không có verdict
    added: int
    prompt_changes: list[tuple[str, str]] | None  # (khoá, "đổi" | "mới" | "bỏ"); None khi thiếu run.json
    # Cụm đổi verdict có trong file giải thích: không chặn, nhưng vẫn in kèm lý do. (cụm, rule, cũ, mới, nhãn người, lý do)
    explained_flips: list[tuple[str, str, str, str, str, str]] = field(default_factory=list)
    unused_explained: list[str] = field(default_factory=list)  # dòng giải thích không khớp cụm nào bị lật
    recall_raw_old: tuple[int, int] | None = None  # recall trên cụm chung kể cả cụm đã giải thích (chỉ báo)
    recall_raw_new: tuple[int, int] | None = None
    # Cấu hình chạy khác nhau giữa hai lần (chỉ cảnh báo, không chặn); None khi không so được.
    config_changes: list[tuple[str, Any, Any]] | None = None
    # Cụm tấn công không TP ở lần trước (NEEDS_EVIDENCE, hoặc "—" khi lần trước chưa có verdict) mà lần này bị đóng.
    attack_closed: list[tuple[str, str, str, str]] = field(default_factory=list)  # cluster_id, rule_id, cũ, mới

    @property
    def recall_dropped(self) -> bool:
        (old_hit, old_n), (new_hit, new_n) = self.recall_common_old, self.recall_common_new
        return old_n > 0 and new_hit * old_n < old_hit * new_n  # so tỉ lệ, tránh chia số thực

    @property
    def regression(self) -> bool:
        return self.recall_dropped or bool(self.tp_to_closed) or bool(self.attack_closed)


def _recall(preds: Mapping[str, Prediction], truth: Mapping[str, Truth], ids: set[str]) -> tuple[int, int]:
    mal = [cid for cid in ids if truth.get(cid) and truth[cid].label == "MALICIOUS"]
    return sum(preds[cid].label == "TP" for cid in mal), len(mal)


def _prompt_changes(old: dict[str, str] | None, new: dict[str, str] | None) -> list[tuple[str, str]] | None:
    if old is None or new is None:
        return None
    changes = [(k, "đổi") for k in sorted(old.keys() & new.keys()) if old[k] != new[k]]
    changes += [(k, "mới") for k in sorted(new.keys() - old.keys())]
    changes += [(k, "bỏ") for k in sorted(old.keys() - new.keys())]
    return changes


def read_explained(path: Path) -> dict[str, str]:
    """File giải thích: mỗi dòng `<cluster_id> <lý do>`, dòng trống và dòng bắt đầu bằng `#` bỏ qua. Lý do bắt buộc:
    MVP 10.3 chỉ cho qua cụm TP bị lật "đã giải thích", nên một cluster_id trơn không được tính."""
    if not path.exists():
        raise SystemExit(f"không thấy file giải thích {path}")
    out: dict[str, str] = {}
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        parts = line.strip().split(maxsplit=1)
        if not parts or parts[0].startswith("#"):
            continue
        if len(parts) < 2:
            raise SystemExit(f"{path}:{n}: {parts[0]} thiếu lý do (dạng `<cluster_id> <lý do>`)")
        if parts[0] in out:
            raise SystemExit(f"{path}:{n}: {parts[0]} giải thích hai lần")
        out[parts[0]] = parts[1].strip()
    return out


def compare(
    new_dir: Path, old_dir: Path, split: str | None = None, explained: Mapping[str, str] | None = None
) -> Comparison:
    explained = dict(explained or {})
    new_meta, old_meta = parse_result_name(new_dir), parse_result_name(old_dir)
    if split is None:
        if new_meta is None:
            raise SystemExit(f"không đọc được tập từ tên {new_dir.name!r} (dạng <config>-<split>@<sha>): thêm --split")
        split = new_meta[1]
    if old_meta and old_meta[1] != split:
        raise SystemExit(f"{old_dir.name} là tập {old_meta[1]!r}, {new_dir.name} là tập {split!r}: không so khác tập")
    if new_meta and old_meta and new_meta[0] != old_meta[0]:
        raise SystemExit(f"khác cấu hình ({old_meta[0]} và {new_meta[0]}): compare chỉ so cùng một cấu hình")
    # compare đọc nhãn của tập: test vẫn khóa theo ngày. Sau 09/12 kết quả test đã có (chạy bằng --allow-test) nên so
    # được, không cần cờ riêng.
    check_split_allowed(split, allow_test=True)
    check_default_mode(new_dir)
    check_default_mode(old_dir)
    truth = load_truth(split)
    new, old = read_predictions(new_dir), read_predictions(old_dir)
    common = new.keys() & old.keys()

    tp_to_closed, attack_closed, other_flips, explained_flips = [], [], [], []
    for cid in sorted(common):
        o, n = old[cid], new[cid]
        if o.label == n.label:
            continue
        human = truth[cid].label if cid in truth else "—"
        if cid in explained:
            explained_flips.append((cid, n.rule_id, o.label, n.label, human, explained[cid]))
        elif human == "MALICIOUS" and o.label == "TP" and n.label in CLOSED:
            tp_to_closed.append((cid, n.rule_id, o.label, n.label))
        elif human == "MALICIOUS" and o.label not in CLOSED and n.label in CLOSED:
            attack_closed.append((cid, n.rule_id, o.label, n.label))
        else:
            other_flips.append((cid, n.rule_id, o.label, n.label, human))
    for cid in sorted(new.keys() - old.keys()):  # phạm vi rộng hơn: cụm tấn công mới có verdict mà bị đóng ngay
        n = new[cid]
        if n.label in CLOSED and cid in truth and truth[cid].label == "MALICIOUS":
            if cid in explained:
                explained_flips.append((cid, n.rule_id, "—", n.label, "MALICIOUS", explained[cid]))
            else:
                attack_closed.append((cid, n.rule_id, "—", n.label))
    dropped_tp = sorted(
        cid for cid in old.keys() - new.keys()
        if old[cid].label == "TP" and cid in truth and truth[cid].label == "MALICIOUS"
    )  # fmt: skip
    # Recall dùng để chặn bỏ các cụm đã giải thích: một thay đổi có chủ đích (ví dụ TP → NEEDS_EVIDENCE vì thiếu tool)
    # không làm PR bị chặn mãi. Recall kể cả cụm đó vẫn in ra để người review thấy cái giá.
    flipped_explained = {f[0] for f in explained_flips}
    gate = common - flipped_explained

    return Comparison(
        new_name=new_dir.name,
        old_name=old_dir.name,
        config=(new_meta or old_meta or ("?", ""))[0],
        split=split,
        recall_common_old=_recall(old, truth, gate),
        recall_common_new=_recall(new, truth, gate),
        recall_all_old=_recall(old, truth, set(old)),
        recall_all_new=_recall(new, truth, set(new)),
        tp_to_closed=tp_to_closed,
        other_flips=other_flips,
        dropped_tp=dropped_tp,
        added=len(new.keys() - old.keys()),
        prompt_changes=_prompt_changes(read_prompt_hashes(old_dir), read_prompt_hashes(new_dir)),
        config_changes=_config_changes(read_run_config(old_dir), read_run_config(new_dir)),
        explained_flips=explained_flips,
        unused_explained=sorted(explained.keys() - flipped_explained),
        recall_raw_old=_recall(old, truth, common) if flipped_explained else None,
        recall_raw_new=_recall(new, truth, common) if flipped_explained else None,
        attack_closed=attack_closed,
    )


def _ratio(hit: int, n: int) -> str:
    return f"{hit}/{n} ({hit / n:.1%})" if n else f"{hit}/{n} (—)"


def render(c: Comparison) -> str:
    verdict = "**REGRESSION: chặn merge**" if c.regression else "Không có regression"
    lines = [
        f"# So {c.new_name} với {c.old_name}",
        "",
        f"Cấu hình {c.config}, tập `{c.split}`. Kết luận: {verdict}.",
        "",
        *([f"> **Cảnh báo:** hai lần chạy khác cấu hình ({', '.join(k for k, _, _ in c.config_changes)}): chênh lệch bên dưới có "
           "thể do cấu hình chứ không do code. Xem mục \"Cấu hình chạy khác nhau\".", ""] if c.config_changes else []),
        "| Metric | Lần trước | Lần này | Chặn khi |",
        "| --- | --- | --- | --- |",
        f"| Recall TP trên cụm có ở cả hai lần{' (trừ cụm đã giải thích)' if c.explained_flips else ''} | "
        f"{_ratio(*c.recall_common_old)} | {_ratio(*c.recall_common_new)} | "
        f"giảm{' ← **giảm**' if c.recall_dropped else ''} |",
        *([f"| Recall TP trên cụm chung, kể cả cụm đã giải thích (chỉ báo) | {_ratio(*c.recall_raw_old)} | "
           f"{_ratio(*c.recall_raw_new)} | |"] if c.recall_raw_old is not None else []),
        f"| Recall TP trên mọi cụm của từng lần (chỉ báo) | {_ratio(*c.recall_all_old)} | {_ratio(*c.recall_all_new)} | |",
        f"| Cụm tấn công TP bị lật thành FP / BTP | | **{len(c.tp_to_closed)}** | > 0 |",
        f"| Cụm tấn công chưa đóng (NEEDS_EVIDENCE / chưa có verdict) bị đóng thành FP / BTP | | "
        f"**{len(c.attack_closed)}** | > 0 |",
        f"| Cụm đổi verdict khác | | {len(c.other_flips)} | |",
        f"| Cụm đổi verdict đã giải thích (không chặn) | | {len(c.explained_flips)} | |",
        f"| Cụm mới có verdict (phạm vi rộng hơn) | | {c.added} | |",
        f"| Cụm tấn công TP không còn verdict (phạm vi hẹp hơn) | | {len(c.dropped_tp)} | |",
        "",
        "## Cụm tấn công TP bị lật thành FP / BTP",
        "",
    ]
    if c.tp_to_closed:
        lines += ["| Cụm | Rule | Lần trước | Lần này |", "| --- | --- | --- | --- |"]
        lines += [f"| {cid} | {rule} | {o} | **{n}** |" for cid, rule, o, n in c.tp_to_closed]
    else:
        lines.append("Không có.")
    lines += ["", "## Cụm tấn công chưa đóng bị đóng thành FP / BTP", ""]
    if c.attack_closed:
        lines += ["| Cụm | Rule | Lần trước | Lần này |", "| --- | --- | --- | --- |"]
        lines += [f"| {cid} | {rule} | {o} | **{n}** |" for cid, rule, o, n in c.attack_closed]
    else:
        lines.append("Không có.")
    lines += ["", "## Cụm đổi verdict khác", ""]
    if c.other_flips:
        lines += ["| Cụm | Rule | Lần trước | Lần này | Nhãn người |", "| --- | --- | --- | --- | --- |"]
        lines += [f"| {cid} | {rule} | {o} | {n} | {h} |" for cid, rule, o, n, h in c.other_flips]
    else:
        lines.append("Không có.")
    if c.explained_flips or c.unused_explained:
        lines += ["", "## Cụm đổi verdict đã giải thích", ""]
        if c.explained_flips:
            lines += ["| Cụm | Rule | Lần trước | Lần này | Nhãn người | Lý do |", "| --- | --- | --- | --- | --- | --- |"]
            lines += [f"| {cid} | {rule} | {o} | {n} | {h} | {why} |" for cid, rule, o, n, h, why in c.explained_flips]
        if c.unused_explained:
            lines += ["", "Dòng giải thích không khớp cụm nào bị lật (có thể đã cũ, nên xoá): "
                      + ", ".join(c.unused_explained)]  # fmt: skip
    if c.dropped_tp:
        lines += ["", "## Cụm tấn công TP không còn verdict", "",
                  "Lần trước bắt được (TP), lần này nằm ngoài phạm vi chạy: kiểm lại thay đổi phạm vi family.", ""]
        lines += [f"- {cid}" for cid in c.dropped_tp]
    if c.config_changes:
        lines += ["", "## Cấu hình chạy khác nhau", "", "| Mục (`extractor.json`) | Lần trước | Lần này |", "| --- | --- | --- |"]
        lines += [f"| `{k}` | {o} | {n} |" for k, o, n in c.config_changes]
    lines += ["", "## Prompt đã đổi", ""]
    if c.prompt_changes is None:
        lines.append("Không so được: một trong hai lần không có `run.json` (`prompt_hashes`).")
    elif not c.prompt_changes:
        lines.append("Không có prompt nào đổi.")
    else:
        lines += ["| Prompt | Thay đổi |", "| --- | --- |"]
        lines += [f"| `{k}` | {kind} |" for k, kind in c.prompt_changes]
    return "\n".join(lines) + "\n"


def run_compare(
    new_dir: Path, old_dir: Path, split: str | None = None, explained_path: Path | None = None
) -> tuple[Path, Comparison]:
    c = compare(new_dir, old_dir, split, read_explained(explained_path) if explained_path else None)
    out = new_dir / f"compare_vs_{old_dir.name}.md"
    out.write_text(render(c), encoding="utf-8")
    return out, c
