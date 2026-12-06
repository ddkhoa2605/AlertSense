"""Skill cho model local (M7b, 7b.1): gói hướng dẫn theo từng việc, chèn vào system prompt khi bật `--skills`.

Một skill là một thư mục `prompts/skills/<tên>/`:
- `SKILL.md`: quy trình từng bước cho đúng một việc (nội dung là prompt, chỉ Khoa viết);
- `examples.jsonl`: 1–8 ví dụ (mỗi dòng một object JSON), chỉ lấy từ dev;
- `meta.yaml`: `applies_to` (`fact_extractor` / `classifier` / `baseline_direct`), `slots` (tùy chọn: chỉ áp cho các slot
  này), `version`, `approved_by` (bắt buộc: skill chưa duyệt không được nạp, cùng nguyên tắc với policy và template).

Code chỉ nạp, kiểm và ghép; không sửa nội dung. Hash từng skill (SHA-256 của ba file) ghi vào `run.json.prompt_hashes`
với khóa `skills/<tên>`, giống hash của prompt. Cờ tắt thì system prompt giống hệt khi chưa có tính năng này.
Skill chỉ đi vào system prompt: trường untrusted vẫn bọc `<untrusted>` ở phần user như cũ, và đầu ra vẫn do
`parse_answer` / `parse_classification` và Verifier kiểm.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

SKILLS_DIR = Path(__file__).resolve().parents[3] / "prompts" / "skills"
TASKS = ("fact_extractor", "classifier", "baseline_direct")
MAX_EXAMPLES = 8
_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")


class SkillError(ValueError):
    """Skill không hợp lệ hoặc không tồn tại."""


@dataclass(frozen=True)
class Skill:
    name: str
    version: int
    approved_by: str
    applies_to: tuple[str, ...]
    slots: tuple[str, ...]  # rỗng = mọi slot
    body: str
    examples: tuple[dict[str, Any], ...]
    sha256: str


def skills_enabled(override: bool | None = None) -> bool:
    """`--skills` (override) thắng; không có thì lấy `TRIAGE_SKILLS` trong .env (mặc định tắt)."""
    if override is not None:
        return override
    from src.config import get_settings

    return get_settings().triage_skills == "on"


def _root(directory: Path | None) -> Path:
    return Path(directory) if directory is not None else SKILLS_DIR  # tra lúc gọi để test thay được SKILLS_DIR


def load_skill(name: str, directory: Path | None = None) -> Skill:
    if not _NAME.fullmatch(name):
        raise SkillError(f"tên skill {name!r} không hợp lệ (chữ thường, số, gạch dưới)")
    path = _root(directory) / name
    if not path.is_dir():
        raise SkillError(f"không có skill {name!r} ở {path}")
    files = {f: path / f for f in ("meta.yaml", "SKILL.md", "examples.jsonl")}
    missing = [f for f, p in files.items() if not p.is_file()]
    if missing:
        raise SkillError(f"skill {name}: thiếu {', '.join(missing)}")
    raw = {f: p.read_bytes() for f, p in files.items()}
    meta = yaml.safe_load(raw["meta.yaml"].decode("utf-8"))
    if not isinstance(meta, dict):
        raise SkillError(f"skill {name}: meta.yaml không phải một object YAML")

    version, approved_by, applies_to = meta.get("version"), str(meta.get("approved_by") or "").strip(), meta.get("applies_to")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise SkillError(f"skill {name}: version phải là số nguyên ≥ 1")
    if not approved_by:
        raise SkillError(f"skill {name}: thiếu approved_by (skill chưa duyệt không được nạp)")
    if not isinstance(applies_to, list) or not applies_to or not set(applies_to) <= set(TASKS):
        raise SkillError(f"skill {name}: applies_to phải là danh sách không rỗng, mỗi phần tử thuộc {TASKS}")
    slots = meta.get("slots") or []
    if not isinstance(slots, list) or not all(isinstance(s, str) for s in slots):
        raise SkillError(f"skill {name}: slots phải là danh sách tên slot")
    body = raw["SKILL.md"].decode("utf-8").strip()
    if not body:
        raise SkillError(f"skill {name}: SKILL.md rỗng")

    examples: list[dict[str, Any]] = []
    for lineno, line in enumerate(raw["examples.jsonl"].decode("utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            example = json.loads(line)
        except json.JSONDecodeError as exc:
            raise SkillError(f"skill {name}: examples.jsonl dòng {lineno} không phải JSON: {exc}") from exc
        if not isinstance(example, dict):
            raise SkillError(f"skill {name}: examples.jsonl dòng {lineno} phải là object JSON")
        examples.append(example)
    if len(examples) > MAX_EXAMPLES:
        raise SkillError(f"skill {name}: {len(examples)} ví dụ, tối đa {MAX_EXAMPLES}")

    digest = hashlib.sha256()
    for f in files:  # thứ tự cố định; ghi cả tên và độ dài để hai file không đổi chỗ được cho nhau
        digest.update(f"{f}\0{len(raw[f])}\0".encode())
        digest.update(raw[f])
    return Skill(name, version, approved_by, tuple(applies_to), tuple(slots), body, tuple(examples), digest.hexdigest())


def load_skills(directory: Path | None = None) -> dict[str, Skill]:
    """{tên: skill} của mọi thư mục con, theo thứ tự tên. File lẻ (README...) bị bỏ qua."""
    root = _root(directory)
    if not root.is_dir():
        return {}
    return {p.name: load_skill(p.name, root) for p in sorted(root.iterdir()) if p.is_dir()}


def _selected(task: str, slot: str | None, directory: Path | None) -> list[Skill]:
    if task not in TASKS:
        raise SkillError(f"việc {task!r} không hợp lệ, chọn một trong {TASKS}")
    return [s for s in load_skills(directory).values() if task in s.applies_to and (not s.slots or slot in s.slots)]


def render_skills(task: str, slot: str | None = None, directory: Path | None = None) -> str:
    """Khối văn bản ghép vào cuối system prompt; chuỗi rỗng nếu không có skill nào áp dụng."""
    parts = []
    for s in _selected(task, slot, directory):
        examples = "\n".join(json.dumps(e, ensure_ascii=False) for e in s.examples)
        parts.append(f"## Skill: {s.name} (v{s.version})\n{s.body}" + (f"\n\nVí dụ:\n{examples}" if examples else ""))
    return "\n\n".join(parts)


def skill_hashes(task: str, slot: str | None = None, directory: Path | None = None) -> dict[str, str]:
    """`skills/<tên>` → SHA-256, cho `run.json.prompt_hashes`. `slot = None` lấy mọi skill của việc, kể cả skill riêng theo slot."""
    if slot is None:
        chosen = [s for s in load_skills(directory).values() if task in s.applies_to]
    else:
        chosen = _selected(task, slot, directory)
    return {f"skills/{s.name}": s.sha256 for s in chosen}
