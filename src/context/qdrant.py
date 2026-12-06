"""Load the simulated, versioned threat-intelligence snapshot into Qdrant."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from src.agents.triage.guard.mapping_store import EncryptedMappingStore
from src.agents.triage.guard.service import is_internal_ip, pseudonymize_ip
from src.context.cmdb import is_guarded_ip

CONTEXT_TAG = "context-v2"
DEFAULT_COLLECTION = "alertsense-ti-global-context-v2"
VECTOR_SIZE = 128
_NAMESPACE = uuid.UUID("c1c6701d-b361-4f4e-9f20-734f2cdfc86b")
_REQUIRED_FIELDS = {
    "id",
    "indicator_type",
    "indicator",
    "category",
    "classification",
    "confidence",
    "description",
    "source",
    "context_tag",
}
# Nhãn đáp án attack/noise chỉ để báo cáo eval; không trả cho agent và không đưa vào vector.
EVAL_ONLY_FIELDS = frozenset({"classification"})


def _normalize_indicator(indicator_type: str, indicator: str) -> tuple[str, str]:
    kind = indicator_type.casefold()
    value = indicator.strip()
    if not kind or not value:
        raise ValueError("indicator_type và indicator không được để trống")
    if kind == "domain":
        return "domain", value.rstrip(".").casefold()
    if kind in {"ip", "ipv4", "ipv6"}:
        if is_guarded_ip(value):
            return "ip", value
        try:
            parsed = ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError(f"IOC IP không hợp lệ: {value}") from exc
        if kind == "ipv4" and parsed.version != 4:
            raise ValueError(f"IOC phải là IPv4: {value}")
        if kind == "ipv6" and parsed.version != 6:
            raise ValueError(f"IOC phải là IPv6: {value}")
        return "ip", str(parsed)
    return kind, value


def _vectorize(text: str, size: int = VECTOR_SIZE) -> list[float]:
    """Build a stable lexical feature vector; exact IOC matching uses payload filters."""
    vector = [0.0] * size
    tokens = re.findall(r"[a-z0-9._:-]+", text.casefold())
    for token in tokens:
        digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
        index = int.from_bytes(digest[:4], "big") % size
        vector[index] += 1.0 if digest[4] & 1 else -1.0
    norm = math.sqrt(sum(value * value for value in vector))
    return [value / norm for value in vector] if norm else vector


def load_snapshot(
    directory: str | Path,
    context_tag: str = CONTEXT_TAG,
    mapping_store: EncryptedMappingStore | None = None,
) -> list[dict[str, Any]]:
    """Read a global JSONL snapshot; IOC entries must not disclose scenario labels.

    IP nội bộ được đưa về dạng đã qua guard (`NET_….x.y`) bằng `mapping_store`, để khớp với
    `src_ip` / `dst_ip` của alert đã pseudonymize. Snapshot có IP nội bộ mà thiếu store thì báo lỗi.
    """
    if context_tag != CONTEXT_TAG:
        raise ValueError(f"Snapshot phải được đóng băng với tag {CONTEXT_TAG}")
    docs = []
    seen_ids: set[str] = set()
    seen_iocs: set[tuple[str, str]] = set()
    for path in sorted(Path(directory).glob("*.jsonl")):
        with path.open(encoding="utf-8") as source:
            for line_number, line in enumerate(source, start=1):
                if not line.strip():
                    continue
                try:
                    doc = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"{path}:{line_number}: JSON không hợp lệ") from exc
                missing = sorted(_REQUIRED_FIELDS - set(doc))
                if missing:
                    raise ValueError(f"{path}:{line_number}: thiếu field {missing}")
                if "scenario" in doc:
                    raise ValueError(f"{path}:{line_number}: TI snapshot không được gắn scenario")
                if doc["context_tag"] != context_tag:
                    raise ValueError(f"{path}:{line_number}: context_tag không khớp {context_tag}")
                if not isinstance(doc["indicator_type"], str) or not isinstance(doc["indicator"], str):
                    raise ValueError(f"{path}:{line_number}: indicator_type/indicator phải là chuỗi")
                if not doc["indicator"].strip():
                    raise ValueError(f"{path}:{line_number}: indicator không được để trống")
                doc["indicator_type"], doc["indicator"] = _normalize_indicator(doc["indicator_type"], doc["indicator"])
                if doc["indicator_type"] == "ip" and is_internal_ip(doc["indicator"]):
                    if mapping_store is None:
                        raise ValueError(f"{path}:{line_number}: IOC IP nội bộ cần mapping store để pseudonymize")
                    doc["indicator"] = pseudonymize_ip(doc["indicator"], mapping_store)
                if not isinstance(doc["category"], str) or not doc["category"].strip():
                    raise ValueError(f"{path}:{line_number}: category không được để trống")
                if doc["classification"] not in {"attack", "noise"}:
                    raise ValueError(f"{path}:{line_number}: classification phải là attack/noise")
                if doc["source"] != "synthetic-lab":
                    raise ValueError(f"{path}:{line_number}: chỉ cho phép IOC giả lập")
                if not 0 <= float(doc["confidence"]) <= 1:
                    raise ValueError(f"{path}:{line_number}: confidence ngoài khoảng [0, 1]")
                if doc["id"] in seen_ids:
                    raise ValueError(f"IOC id bị trùng: {doc['id']}")
                ioc_key = (doc["indicator_type"].casefold(), doc["indicator"])
                if ioc_key in seen_iocs:
                    raise ValueError(f"IOC bị lặp trong snapshot: {doc['indicator']}")
                seen_ids.add(doc["id"])
                seen_iocs.add(ioc_key)
                docs.append(doc)
    if not docs:
        raise ValueError(f"Không tìm thấy JSONL TI snapshot trong {directory}")
    return docs


class QdrantRestClient:
    """Small stdlib-only Qdrant REST client; errors are surfaced with response details."""

    def __init__(self, url: str | None = None, api_key: str | None = None, timeout: float = 30.0):
        self.url = (url or os.getenv("QDRANT_URL") or "http://localhost:6333").rstrip("/")
        self.api_key = api_key or os.getenv("QDRANT_API_KEY")
        self.timeout = timeout

    def request(
        self, method: str, path: str, body: dict[str, Any] | None = None, *, expected_status: int | None = None
    ) -> dict[str, Any] | None:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["api-key"] = self.api_key
        req = urllib.request.Request(f"{self.url}{path}", data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            if expected_status == exc.code:
                return None
            detail = exc.read().decode("utf-8", errors="replace")[:500]
            raise RuntimeError(f"Qdrant {method} {path}: HTTP {exc.code}: {detail}") from exc
        except OSError as exc:
            raise RuntimeError(f"Không kết nối được Qdrant tại {self.url}: {exc}") from exc
        return json.loads(raw) if raw else {}

    def wait_until_ready(self, timeout: float = 60.0, poll_interval: float = 1.0) -> None:
        if timeout <= 0 or poll_interval <= 0:
            raise ValueError("timeout và poll_interval phải > 0")
        deadline = time.monotonic() + timeout
        last_error = None
        while True:
            try:
                self.request("GET", "/collections")
                return
            except RuntimeError as exc:
                last_error = exc
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError(f"Qdrant chưa sẵn sàng sau {timeout:g}s: {last_error}") from last_error
            time.sleep(min(poll_interval, remaining))


def _ensure_collection(client: QdrantRestClient, collection: str) -> None:
    quoted = urllib.parse.quote(collection, safe="")
    info = client.request("GET", f"/collections/{quoted}", expected_status=404)
    if info is None:
        client.request(
            "PUT",
            f"/collections/{quoted}",
            {"vectors": {"size": VECTOR_SIZE, "distance": "Cosine"}},
        )
    else:
        vectors = info.get("result", {}).get("config", {}).get("params", {}).get("vectors", {})
        if vectors and (vectors.get("size") != VECTOR_SIZE or vectors.get("distance") != "Cosine"):
            raise RuntimeError(f"Collection {collection} tồn tại nhưng cấu hình vector không tương thích")

    for field, field_type in (
        ("context_tag", "keyword"),
        ("indicator_type", "keyword"),
        ("indicator", "keyword"),
        ("classification", "keyword"),
    ):
        client.request(
            "PUT",
            f"/collections/{quoted}/index",
            {"field_name": field, "field_schema": field_type},
        )


def load_to_qdrant(
    docs: list[dict[str, Any]],
    client: QdrantRestClient,
    collection: str = DEFAULT_COLLECTION,
    batch_size: int = 128,
) -> int:
    if batch_size < 1:
        raise ValueError("batch_size phải >= 1")
    if not docs:
        raise ValueError("Không có TI documents để nạp")
    _ensure_collection(client, collection)
    quoted = urllib.parse.quote(collection, safe="")
    for offset in range(0, len(docs), batch_size):
        batch = docs[offset : offset + batch_size]
        points = []
        for doc in batch:
            if doc.get("context_tag") != CONTEXT_TAG:
                raise ValueError(f"IOC {doc.get('id')} chưa được gắn tag {CONTEXT_TAG}")
            text = " ".join(str(doc[field]) for field in ("indicator_type", "indicator", "category", "description"))
            point_id = str(uuid.uuid5(_NAMESPACE, f"{CONTEXT_TAG}:{doc['id']}"))
            points.append(
                {
                    "id": point_id,
                    "vector": _vectorize(text),
                    "payload": {**doc, "document_text": text, "synthetic": True},
                }
            )
        client.request(
            "PUT",
            f"/collections/{quoted}/points?wait=true",
            {"points": points},
        )
    return len(docs)


def lookup_ioc(
    client: QdrantRestClient,
    indicator: str,
    *,
    indicator_type: str = "ip",
    collection: str = DEFAULT_COLLECTION,
    context_tag: str = CONTEXT_TAG,
    limit: int = 10,
) -> list[dict[str, Any]]:
    """Exact-match IOC lookup; never infers an attack verdict from vector similarity.

    Nhận IP đã qua guard (`NET_….x.y`) hoặc IP public. Payload trả về bỏ `EVAL_ONLY_FIELDS`.
    """
    if context_tag != CONTEXT_TAG:
        raise ValueError(f"Không hỗ trợ context tag: {context_tag}")
    if limit < 1:
        raise ValueError("limit phải >= 1")
    normalized_type, normalized_indicator = _normalize_indicator(indicator_type, indicator)
    must = [
        {"key": "context_tag", "match": {"value": context_tag}},
        {"key": "indicator_type", "match": {"value": normalized_type}},
        {"key": "indicator", "match": {"value": normalized_indicator}},
    ]
    quoted = urllib.parse.quote(collection, safe="")
    response = client.request(
        "POST",
        f"/collections/{quoted}/points/scroll",
        {"filter": {"must": must}, "limit": limit, "with_payload": True, "with_vector": False},
    )
    points = response.get("result", {}).get("points", [])
    return [
        {**point, "payload": {k: v for k, v in point.get("payload", {}).items() if k not in EVAL_ONLY_FIELDS}}
        for point in points
    ]


def main() -> None:
    from dotenv import load_dotenv

    load_dotenv()
    snapshot_dir = Path(os.getenv("ALERTSENSE_TI_DIR", "context/ti"))
    collection = os.getenv("ALERTSENSE_QDRANT_COLLECTION", DEFAULT_COLLECTION)
    docs = load_snapshot(snapshot_dir, mapping_store=EncryptedMappingStore())
    client = QdrantRestClient()
    client.wait_until_ready()
    count = load_to_qdrant(docs, client, collection=collection)
    print(f"Đã nạp {count} IOC giả lập vào Qdrant collection={collection}, tag={CONTEXT_TAG}")


if __name__ == "__main__":
    main()
