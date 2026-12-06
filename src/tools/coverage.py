"""Bao phủ quan sát (config/coverage.yaml, coverage gate B, 05/12): declared, operational và data coverage tách riêng.

"Không thấy alert khác quanh cụm" chỉ là bằng chứng khi các nguồn cần thiết để trả lời câu hỏi đã hoạt động và dữ liệu đã về đủ trong cửa sổ kiểm. Từ chính
luồng alert không suy ra được điều đó (docs/coverage_survey.md): luồng Suricata im nhiều giờ là bình thường. Ba lớp, ba loại bằng chứng:

| Lớp | Trả lời | Mục trong file |
|---|---|---|
| declared | những nguồn nào cần để trả lời câu hỏi đóng (không chỉ nguồn xuất hiện trong cụm) | `inventories` |
| operational | từng nguồn có hoạt động trong cửa sổ không | `attestations`, `layer: operational` |
| data | dữ liệu của nguồn đó có về đủ và truy vấn được không | `attestations`, `layer: data` |

VERIFIED chỉ khi có declared (inventory AUTHORIZED cho kịch bản, chứa mọi cảm biến của cụm) VÀ, với MỌI nguồn trong inventory, cả operational lẫn data phủ
trọn cửa sổ. Chỉ có declared thì KHÔNG phải VERIFIED (UNRESOLVED, MISSING_EVIDENCE). Chỉ mục AUTHORIZED (có `provenance` và `evidence`) được tính; mặc định file không
có mục nào.

Đây KHÔNG phải Context Registry và không phải bằng chứng do hệ thống tự đo: operational / data hiện là khẳng định của người phê duyệt, kèm `evidence` để người
khác kiểm lại. Khi Hạnh có heartbeat, stats hay so bản sao nguồn log, hai lớp này nên do hệ thống xác minh và phê duyệt của người chỉ còn ở lớp declared.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from src.tools.allowlist import ASSURANCE_LEVELS, AUTHORIZED, _load_yaml
from src.tools.base import parse_ts

COVERAGE_PATH = Path("config/coverage.yaml")
LAYERS = ("operational", "data")


class CoverageError(ValueError):
    """config/coverage.yaml sai định dạng."""


@dataclass(frozen=True)
class Inventory:
    id: str
    scenario: str
    sources: frozenset[str]
    provenance: str
    evidence: str


@dataclass(frozen=True)
class LayerEvidence:
    id: str
    scenario: str
    source: str
    layer: str
    valid_from: datetime
    valid_to: datetime
    provenance: str
    evidence: str


@dataclass(frozen=True)
class Registry:
    inventories: tuple[Inventory, ...] = ()
    layers: tuple[LayerEvidence, ...] = ()


@dataclass(frozen=True)
class Assessment:
    verified: bool
    sources: tuple[str, ...]  # nguồn trong inventory đã được kiểm
    missing: tuple[str, ...]  # từng thiếu sót, nêu lớp và nguồn


def load_registry(path: Path | None = None) -> Registry:
    """Mọi mục AUTHORIZED. Không đọc được file thì rỗng (không có bao phủ nào được chấp nhận).

    Đọc file mỗi lần gọi: thu hồi một phê duyệt có hiệu lực ngay (cụm đã lưu vẫn giữ verdict cũ tới lần triage sau, như allowlist)."""
    try:
        text = (path or COVERAGE_PATH).read_text(encoding="utf-8")
    except OSError:
        return Registry()
    return _parse(text)


def _need(entry: dict[str, Any], keys: tuple[str, ...], where: str) -> None:
    missing = [k for k in keys if not str(entry.get(k) or "").strip()]
    if missing:
        raise CoverageError(f"{where}: thiếu {', '.join(missing)}")


def _authorized(entry: dict[str, Any], where: str) -> bool:
    level = entry.get("assurance", "INFERRED")
    if level not in ASSURANCE_LEVELS:
        raise CoverageError(f"{where}: assurance phải là một trong {ASSURANCE_LEVELS}, không phải {level!r}")
    if level != AUTHORIZED:
        return False
    for key in ("provenance", "evidence"):
        if not str(entry.get(key) or "").strip():
            raise CoverageError(f"{where}: assurance AUTHORIZED bắt buộc có {key}")
    return True


def _section(data: dict[str, Any], name: str) -> list[Any]:
    entries = data.get(name) or []
    if not isinstance(entries, list):
        raise CoverageError(f"coverage.yaml: `{name}` phải là danh sách")
    return entries


def _parse(text: str) -> Registry:
    try:
        data = _load_yaml(text) or {}
    except Exception as exc:  # trùng khoá, cú pháp YAML
        raise CoverageError(f"coverage.yaml không đọc được: {exc}") from exc
    if not isinstance(data, dict):
        raise CoverageError("coverage.yaml: phải là một mapping")
    seen: set[str] = set()

    def unique(entry: dict[str, Any], where: str) -> None:
        if entry["id"] in seen:
            raise CoverageError(f"{where}: id {entry['id']!r} trùng")
        seen.add(entry["id"])

    inventories: list[Inventory] = []
    for i, entry in enumerate(_section(data, "inventories")):
        where = f"inventories[{i}]"
        if not isinstance(entry, dict):
            raise CoverageError(f"{where}: phải là một mapping")
        _need(entry, ("id", "scenario"), where)
        unique(entry, where)
        sources = entry.get("sources")
        if not isinstance(sources, list) or not sources or not all(isinstance(s, str) and s.strip() for s in sources):
            raise CoverageError(f"{where}: `sources` phải là danh sách tên nguồn không rỗng")
        if _authorized(entry, where):
            inventories.append(Inventory(str(entry["id"]), str(entry["scenario"]), frozenset(sources),
                                         str(entry["provenance"]).strip(), str(entry["evidence"]).strip()))
    layers: list[LayerEvidence] = []
    for i, entry in enumerate(_section(data, "attestations")):
        where = f"attestations[{i}]"
        if not isinstance(entry, dict):
            raise CoverageError(f"{where}: phải là một mapping")
        _need(entry, ("id", "scenario", "source", "layer", "valid_from", "valid_to"), where)
        unique(entry, where)
        if entry["layer"] not in LAYERS:
            raise CoverageError(f"{where}: layer phải là một trong {LAYERS}, không phải {entry['layer']!r}")
        if not _authorized(entry, where):
            continue
        start, end = _ts(entry["valid_from"], where), _ts(entry["valid_to"], where)
        if start >= end:
            raise CoverageError(f"{where}: valid_from phải sớm hơn valid_to")
        layers.append(LayerEvidence(str(entry["id"]), str(entry["scenario"]), str(entry["source"]), str(entry["layer"]), start, end,
                                    str(entry["provenance"]).strip(), str(entry["evidence"]).strip()))
    return Registry(tuple(inventories), tuple(layers))


def _ts(value: Any, where: str) -> datetime:
    try:
        return parse_ts(value if isinstance(value, str) else value.isoformat())
    except Exception as exc:
        raise CoverageError(f"{where}: thời điểm không hợp lệ {value!r}") from exc


def assess(registry: Registry, scenario: str, cluster_sensors: set[str], lo: datetime, hi: datetime) -> Assessment:
    """VERIFIED khi declared + operational + data đều phủ `[lo, hi)`. Phủ một phần không tính: phần còn lại là không biết."""
    declared = {s for inv in registry.inventories if inv.scenario == scenario for s in inv.sources}
    if not declared:
        return Assessment(False, (), ("declared: chưa có khai báo (inventory AUTHORIZED) các nguồn cần để trả lời câu hỏi đóng cho kịch bản này",))
    missing: list[str] = [f"declared: cảm biến {s} của cụm không nằm trong khai báo" for s in sorted(cluster_sensors - declared)]
    for source in sorted(declared):
        for layer in LAYERS:
            if not any(e.scenario == scenario and e.source == source and e.layer == layer and e.valid_from <= lo and hi <= e.valid_to
                       for e in registry.layers):
                missing.append(f"{layer}: {source}")
    return Assessment(not missing, tuple(sorted(declared)), tuple(missing))
