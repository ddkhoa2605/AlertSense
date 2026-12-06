"""Runtime SHADOW của Context Registry (M5): cầu nối giữa tool triage và Registry.

Mặc định KHÔNG có runtime: mọi tool chạy đúng đường legacy, không tốn thêm gì. Runtime chỉ được cài khi harness/dịch vụ chủ động bật SHADOW; ở SHADOW
Registry được đánh giá song song, kết quả KHÔNG ảnh hưởng verdict, chỉ ghi diff và metadata (`context_shadow.jsonl`). ACTIVE chưa được hỗ trợ ở đây.
"""

from __future__ import annotations

import contextlib
import copy
import json
import threading
from collections.abc import Iterator
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from src.context_registry.authority import AuthorityTable
from src.context_registry.cutover import CutoverFlags
from src.context_registry.lifecycle import content_hash
from src.context_registry.snapshot import build_snapshot
from src.context_registry.store import InMemoryRegistryStore

_cluster: ContextVar[str | None] = ContextVar("context_registry_cluster", default=None)
FIXTURE_TIME = datetime(2026, 1, 1, 0, 0, tzinfo=UTC)
FIXTURE_AS_OF = datetime(2026, 1, 2, 0, 0, tzinfo=UTC)


@dataclass
class ShadowRuntime:
    store: InMemoryRegistryStore
    environment: str
    as_of: datetime
    flags: CutoverFlags
    mode_label: str = "AIT_ADS_ONLY"
    fixture_sha256: str | None = None
    decides: bool = False  # CHỈ chế độ what-if đánh giá: cổng trả kết quả Registry thay cho legacy. SHADOW luôn False.
    wired: frozenset[str] = frozenset()  # kind mà fixture YÊU CẦU Registry quyết định thay nguồn cũ (khóa `wire`); thiếu mục đã duyệt thì nguồn đó bị chặn (fail-safe)
    doc_hosts: dict[str, str] = field(default_factory=dict)  # doc_id -> host (token) của alert, do tool ghi lại cho cổng known_application_behavior
    coverage_path: Path | None = None  # CHỈ what-if: coverage.yaml dựng từ phép đo (scripts/make_coverage_whatif.py) thay cho config/coverage.yaml
    coverage_sha256: str | None = None
    records: list[dict[str, Any]] = field(default_factory=list)
    closed: bool = False
    _seen: set[tuple[Any, ...]] = field(default_factory=set)
    _cache: dict[tuple[Any, ...], tuple[bool, dict[str, Any]]] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self) -> None:
        if self.decides and self.mode_label != "CONTEXT_APPROVAL_WHAT_IF":
            raise ValueError("decides chỉ hợp lệ ở chế độ CONTEXT_APPROVAL_WHAT_IF (kết quả đánh giá, không bao giờ là vận hành)")
        if self.coverage_path is not None and not self.decides:
            raise ValueError("coverage_path chỉ hợp lệ ở chế độ what-if (decides=True): SHADOW không được đổi bằng chứng coverage")
        bad = {k: m for k, m in self.flags.modes.items() if m not in ("LEGACY", "SHADOW")}
        if bad:
            raise ValueError(f"runtime chỉ hỗ trợ LEGACY / SHADOW, không có ACTIVE: {bad}")

    def cached(self, key: tuple[Any, ...], compute: Any) -> tuple[bool, dict[str, Any]]:
        """Kết quả phía Registry theo (cluster, doc_id): tính một lần, nên tool bị hỏi lặp không tốn thêm và không thể làm tool chạm timeout."""
        with self._lock:
            if key in self._cache:
                return self._cache[key]
        value = compute()
        with self._lock:
            return self._cache.setdefault(key, value)

    def note_hosts(self, alerts: Any) -> None:
        with self._lock:
            for a in alerts:
                if a.get("doc_id") and a.get("host"):
                    self.doc_hosts[a["doc_id"]] = a["host"]

    def snapshot_records(self) -> list[dict[str, Any]]:
        with self._lock:
            return sorted(self.records, key=lambda e: (str(e.get("cluster_id")), str(e.get("doc_id"))))

    def record(self, entry: dict[str, Any]) -> None:
        key = (_cluster.get(), entry.get("kind"), entry.get("doc_id"))
        with self._lock:
            if self.closed or key in self._seen:  # đã đóng: thread tool quá hạn không được ghi muộn vào kết quả  # cùng alert được hỏi nhiều lần (nhiều tool, nhiều câu hỏi): chỉ ghi một lần
                return
            self._seen.add(key)
            self.records.append({"cluster_id": _cluster.get(), "what_if": self.mode_label != "AIT_ADS_ONLY", "fixture_sha256": self.fixture_sha256, **entry})

    def mode(self, kind: str) -> str:
        return self.flags.mode(kind)

    def summary(self) -> dict[str, Any]:
        snap = build_snapshot(self.store, self.as_of)
        return {
            "mode": self.mode_label,
            "cutover": dict(self.flags.modes),
            "environment": self.environment,
            "as_of": self.as_of.isoformat(),
            "context_snapshot_id": snap["context_snapshot_id"],
            "registry_seq": snap["registry_seq"],
            "fixture_sha256": self.fixture_sha256,
            "coverage_whatif_sha256": self.coverage_sha256,
            "wired_kinds": sorted(self.wired),
            "what_if": self.mode_label != "AIT_ADS_ONLY",
            "verdicts_changed_by_registry": self.decides,
            "operating_result": False,
            "note": (
                "WHAT-IF: verdict ĐÃ ĐỔI theo Registry giả lập (mục trong fixture là duyệt GIẢ LẬP, không phải authorization thật); chỉ là cận trên về tác động, "
                "KHÔNG phải kết quả vận hành."
                if self.decides
                else "Shadow: verdict không đổi; mục trong fixture là duyệt GIẢ LẬP để đo tác động, không phải authorization thật."
            ),
        }


_RUNTIME: ShadowRuntime | None = None


def install(runtime: ShadowRuntime) -> None:
    global _RUNTIME
    if _RUNTIME is not None:
        raise RuntimeError("đã có runtime Context Registry: hai lần chạy chồng nhau sẽ ghi lẫn kết quả")
    _RUNTIME = runtime


def uninstall(expected: ShadowRuntime | None = None) -> None:
    """Gỡ runtime. `expected` (nếu có) chỉ gỡ khi đúng runtime của lần chạy đó; luôn đóng runtime để thread quá hạn không ghi muộn."""
    global _RUNTIME
    if expected is not None:
        expected.closed = True
        if _RUNTIME is not expected:
            return
    elif _RUNTIME is not None:
        _RUNTIME.closed = True
    _RUNTIME = None


def get() -> ShadowRuntime | None:
    return _RUNTIME


@contextlib.contextmanager
def cluster_scope(cluster_id: str | None) -> Iterator[None]:
    token = _cluster.set(cluster_id)
    try:
        yield
    finally:
        _cluster.reset(token)


def coverage_path() -> Path | None:
    """Đường dẫn coverage.yaml what-if nếu đang ở chế độ what-if có `--coverage-whatif`; None = dùng config/coverage.yaml như thường."""
    runtime = _RUNTIME
    return runtime.coverage_path if runtime is not None and runtime.decides else None


def build_shadow_runtime(environment: str, fixture: Path | None = None, decides: bool = False, coverage_whatif: Path | None = None) -> ShadowRuntime:
    """SHADOW cho package_repository và asset_identity (các kind đã có điểm nối). Có fixture thì nạp mục duyệt GIẢ LẬP (what-if); không thì Registry rỗng."""
    auth = AuthorityTable(admins={"fixture-admin"}, clock=lambda: FIXTURE_TIME)
    auth.grant("fixture-admin", "fixture-proposer", "context:propose", environment)
    auth.grant("fixture-admin", "fixture-approver", "context:approve", environment)
    store = InMemoryRegistryStore(auth, clock=lambda: FIXTURE_TIME)
    flags = CutoverFlags()
    for kind in ("asset_identity", "package_repository", "dns_resolver", "known_application_behavior", "sensor_declaration"):
        flags.transition(kind, "SHADOW", "system:shadow-runtime", FIXTURE_TIME)
    sha = None
    wired: frozenset[str] = frozenset()
    label = "AIT_ADS_ONLY"
    if fixture is not None:
        raw = fixture.read_bytes()
        import hashlib

        sha = hashlib.sha256(raw).hexdigest()
        label = "CONTEXT_APPROVAL_WHAT_IF"
        document = json.loads(raw.decode("utf-8"))
        wired = frozenset(document.get("wire", ()))
        for item in document["items"]:
            item = copy.deepcopy(item)
            if "_expires_at" not in item:
                raise ValueError(f"fixture: mục {item.get('id')} thiếu `_expires_at`")
            expires = item.pop("_expires_at")
            proposed = store.propose(item, "fixture-proposer")
            store.submit(item["id"], "fixture-proposer")
            store.approve(item["id"], "fixture-approver", content_hash(proposed), expires)
    if decides and fixture is None:
        raise ValueError("chế độ what-if cần --registry-fixture (Registry rỗng sẽ chặn mọi đóng dựa vào mirror, không phải what-if)")
    if coverage_whatif is not None and not decides:
        raise ValueError("--coverage-whatif chỉ dùng với chế độ what-if")
    cov_sha = None
    if coverage_whatif is not None:
        import hashlib

        cov_sha = hashlib.sha256(coverage_whatif.read_bytes()).hexdigest()
    return ShadowRuntime(store, environment, FIXTURE_AS_OF, flags, label, sha, decides=decides, coverage_path=coverage_whatif, coverage_sha256=cov_sha, wired=wired)


def write_outputs(runtime: ShadowRuntime, out_dir: Path) -> None:
    (out_dir / "context_mode.json").write_text(json.dumps(runtime.summary(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    with (out_dir / "context_shadow.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
        for entry in runtime.snapshot_records():
            fh.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
