"""Dựng `Environment` của pipeline từ một `AlertStore` (src/tools/base.py) và CMDB giả lập.

`AlertStore` là `NormalizedStore` (`src/tools/store.py`, đọc `data/normalized/*.jsonl.gz` và `clusters/<split>.jsonl`) hoặc
`OpenSearchStore` (`src/tools/opensearch_store.py`), chọn bằng `ALERTSENSE_ALERT_STORE`; không đổi gì ở đây. Mọi tool cần cho demo phải đã có
hàm thân khi chạy: thiếu thì dừng ngay với danh sách tool thiếu, không đợi tới lúc một câu hỏi gọi nhầm.
"""

from __future__ import annotations

import importlib
import logging
import os
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from src.agents.triage.investigate import ContextToolbox
from src.agents.triage.pipeline import Environment
from src.agents.triage.policy import load_policies
from src.agents.triage.templates import load_templates
from src.agents.triage.verifier import CompositeRecordStore, NormalizedRecordStore
from src.context.cmdb import CONTEXT_TAG
from src.tools import base
from src.tools.asset_lookup import CmdbRecordStore
from src.tools.base import AlertStore, ToolContext

log = logging.getLogger(__name__)
# Danh sách host ↔ IP của CMDB (build_cmdb, chỉ dựng từ dev; chứa token nên không commit). Không có file thì CMDB không biết IP nào
# là của host nào: `is_approved_resolver` trả None cho mọi IP (an toàn: không đóng cụm vì DNS).
DEFAULT_CMDB_HOSTS = Path("data/private/cmdb_hosts_dev.csv")
CMDB_HOSTS_ENV = "ALERTSENSE_CMDB_HOSTS"  # đổi đường dẫn mà không sửa code (API, harness, slots dùng chung `make_cmdb`)


class _UseDefaultHosts:
    """Giá trị mặc định của `cmdb_hosts`: "không truyền", để phân biệt với một đường dẫn chỉ định rõ (kể cả đúng đường dẫn mặc định)."""

    def __repr__(self) -> str:
        return "DEFAULT"


USE_DEFAULT_HOSTS = _UseDefaultHosts()

TOOL_MODULES = ("src.tools.log_search", "src.tools.related_alerts", "src.tools.asset_lookup")


def ensure_tools_loaded() -> None:
    """Nạp các module tool (đăng ký template khi import) và kiểm mọi template của DEMO_SPECS đã có hàm thân.

    Điều kiện là template có hàm thân, không phải file module tồn tại: module vắng mặt chỉ được nêu làm nguyên nhân
    khi có template thiếu."""
    absent: list[str] = []
    for name in TOOL_MODULES:
        try:
            importlib.import_module(name)
        except ModuleNotFoundError as exc:
            if exc.name != name:  # thiếu một thư viện bên trong module, không phải module chưa viết
                raise
            absent.append(name)
    missing = base.missing_implementations()
    if missing:
        reason = f"; chưa có module {', '.join(absent)}" if absent else ""
        raise RuntimeError(f"tool cho demo chưa đủ, template chưa có hàm thân: {', '.join(missing)}{reason}")


class _Clusters(Mapping[str, Mapping[str, Any]]):
    """Cụm theo id, hỏi store khi cần: store có thể rất lớn nên không liệt kê hết."""

    def __init__(self, store: AlertStore) -> None:
        self.store = store

    def __getitem__(self, cluster_id: str) -> Mapping[str, Any]:
        return self.store.cluster(cluster_id)

    def __contains__(self, cluster_id: object) -> bool:
        try:
            self.store.cluster(str(cluster_id))
        except KeyError:
            return False
        return True

    def __iter__(self) -> Iterator[str]:  # pragma: no cover - không dùng; pipeline chỉ tra theo id
        raise TypeError("không liệt kê cụm từ store")

    def __len__(self) -> int:  # pragma: no cover
        raise TypeError("không liệt kê cụm từ store")


def load_cmdb_records(path: Path | str | None, mapping_store: Any) -> list[dict[str, Any]]:
    """Bản ghi host ↔ IP của CMDB từ `path`.

    Rỗng khi: `path` là None (chủ động tắt, im lặng); không có file; không truy cập / đọc được file (OSError); file sai định dạng hay
    sai thẻ context (ValueError). Các trường hợp sau kèm cảnh báo. Cố ý không ném lỗi: thiếu danh sách thì mọi tra cứu IP ra "không
    biết", không bao giờ ra "là resolver đã duyệt".

    Chỉ lỗi ĐỌC file được lùi về rỗng. Lỗi sinh ra khi token hoá (khoá / giải mã mapping, không ghi được file mapping, hết đĩa) không
    bị nuốt: đó là lỗi cấu hình, không phải dữ liệu thiếu.
    """
    from src.context.cmdb import read_host_rows, tokenize_host_rows

    if path is None:
        return []
    file = Path(path)
    try:
        if not file.is_file():
            log.warning("không thấy danh sách host CMDB %s: mọi IP ra 'không biết' (dựng bằng python -m src.context.build_cmdb)", path)
            return []
        rows = read_host_rows(file)  # mở file đúng một lần: không có khe hở giữa kiểm tra và đọc
    except OSError as exc:
        log.warning("không đọc được danh sách host CMDB %s: %s: mọi IP ra 'không biết'", path, exc)
        return []
    except ValueError as exc:  # sai cột / số ô
        log.warning("bỏ qua danh sách host CMDB %s: %s (dựng lại bằng python -m src.context.build_cmdb)", path, exc)
        return []
    try:
        return tokenize_host_rows(rows, mapping_store, file)
    except ValueError as exc:  # sai thẻ context, ô trống, IP hỏng, host lặp
        log.warning("bỏ qua danh sách host CMDB %s: %s (dựng lại bằng python -m src.context.build_cmdb)", path, exc)
        return []


def make_cmdb(mapping_store: Any = None, cmdb_hosts: Path | str | None | _UseDefaultHosts = USE_DEFAULT_HOSTS) -> Any:
    """`SimulatedCMDB` có danh sách host ↔ IP, dùng chung cho CLI, API và harness để `is_approved_resolver` giống nhau ở mọi luồng.

    Không truyền `cmdb_hosts`: đọc biến `ALERTSENSE_CMDB_HOSTS` nếu có, không thì `DEFAULT_CMDB_HOSTS`. Truyền đường dẫn: dùng đúng nó
    (kể cả khi bằng đường dẫn mặc định). Truyền None: tắt (mọi IP ra None). Danh sách chỉ có scenario dev (build_cmdb) và tra theo
    scenario, nên val / test không khớp IP nào.
    """
    from src.agents.triage.guard import EncryptedMappingStore
    from src.context import SimulatedCMDB

    mapping = mapping_store if mapping_store is not None else EncryptedMappingStore()
    if isinstance(cmdb_hosts, _UseDefaultHosts):
        cmdb_hosts = os.getenv(CMDB_HOSTS_ENV) or DEFAULT_CMDB_HOSTS
    return SimulatedCMDB(mapping, records=load_cmdb_records(cmdb_hosts, mapping))


def default_environment(
    norm_dir: Path | str = "data/normalized",
    clusters_path: Path | str = "clusters/dev.jsonl",
    *,
    fact_extractor: Any = None,
    skills: bool | None = None,
    cmdb_hosts: Path | str | None | _UseDefaultHosts = USE_DEFAULT_HOSTS,
) -> Environment:
    """Môi trường chạy thật: AlertStore theo `ALERTSENSE_ALERT_STORE` (mặc định file đã chuẩn hóa) + CMDB giả lập cùng khóa giả danh với ingest."""
    from dotenv import load_dotenv

    load_dotenv()  # ALERTSENSE_PSEUDONYM_KEY nằm trong .env; load_ait cũng nạp như vậy
    try:
        from src.tools.opensearch_store import open_alert_store
    except ModuleNotFoundError as exc:
        if exc.name not in {"src.tools.store", "src.tools.opensearch_store"}:
            raise
        raise RuntimeError("chưa có src/tools/store.py (NormalizedStore của Quân)") from exc
    store = open_alert_store(norm_dir, clusters_path)  # ALERTSENSE_ALERT_STORE=file | opensearch
    return build_environment(store, cmdb=make_cmdb(cmdb_hosts=cmdb_hosts), norm_dir=norm_dir, fact_extractor=fact_extractor,
                             skills=skills)


def build_environment(
    store: AlertStore,
    *,
    cmdb: Any,
    norm_dir: Path | str,
    policies: Mapping[str, Mapping[str, Any]] | None = None,
    context_tag: str = CONTEXT_TAG,
    check_tools: bool = True,
    fact_extractor: Any = None,
    templates: Mapping[str, Mapping[str, Any]] | None = None,
    classifier_llm: Any = None,
    skills: bool | None = None,
) -> Environment:
    if check_tools:
        ensure_tools_loaded()

    def alert_of(cluster: Mapping[str, Any]) -> Mapping[str, Any]:
        wanted = cluster["representative_doc_id"]
        for alert in store.alerts_in_cluster(cluster["cluster_id"]):
            if alert["doc_id"] == wanted:
                if alert["host"] != cluster["key"]["host"]:
                    # Cụm gom khi guard còn sinh token cũ (HOST_001) còn alert đã chuẩn hóa lại bằng token mới:
                    # tool tìm host sẽ không thấy gì, mọi slot thành UNRESOLVED và mọi cụm ra NEEDS_EVIDENCE.
                    raise ValueError(
                        f"cụm {cluster['cluster_id']} có host {cluster['key']['host']!r} nhưng alert đại diện có host "
                        f"{alert['host']!r}: hai bên dùng token giả danh khác nhau. Gom cụm lại từ data/normalized "
                        f"(python -m src.pretriage.cluster --split dev --out-dir out/clusters_check) rồi chạy với "
                        f"--clusters out/clusters_check/dev.jsonl"
                    )
                return alert
        raise KeyError(f"cụm {cluster['cluster_id']}: không thấy alert đại diện {wanted}")

    def toolbox_for(cluster: Mapping[str, Any]) -> ContextToolbox:
        return ContextToolbox(ToolContext(store=store, scenario=cluster["scenario"], split=cluster["split"], cmdb=cmdb))

    return Environment(
        clusters=_Clusters(store),
        alert_of=alert_of,
        toolbox_for=toolbox_for,
        record_store=CompositeRecordStore(
            # Verifier đọc cùng nguồn với tool: OpenSearchStore có record_store(), NormalizedStore thì đọc file.
            {"alerts-": store.record_store() if hasattr(store, "record_store") else NormalizedRecordStore(norm_dir),
             "cmdb": CmdbRecordStore(cmdb)}
        ),
        policies=dict(policies) if policies is not None else load_policies(),
        context_tag=context_tag,
        fact_extractor=fact_extractor,
        templates=dict(templates) if templates is not None else load_templates(),
        # Bộ trích bằng LLM đã bật thì Classifier dùng cùng LLM; chế độ tất định (mặc định) không gọi LLM nào.
        classifier_llm=classifier_llm if classifier_llm is not None else getattr(fact_extractor, "llm", None),
        skills=skills,
    )
