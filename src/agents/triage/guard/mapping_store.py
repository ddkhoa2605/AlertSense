"""Encrypted, persistent pseudonym mapping. Set ALERTSENSE_PSEUDONYM_KEY to a Fernet key."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import threading
from collections.abc import Callable, Generator
from contextlib import contextmanager
from pathlib import Path
from typing import TypeVar

from cryptography.fernet import Fernet, InvalidToken

T = TypeVar("T")

# Số ký tự hex của token (48 bit). Với 10 nghìn định danh, xác suất va chạm ~2e-7,
# và va chạm vẫn bị phát hiện, không âm thầm gộp hai định danh.
TOKEN_HEX_LEN = 12
# Token do guard cấp: dạng HMAC hiện tại, hoặc dạng tuần tự cũ (USER_001) trong dữ liệu chưa ingest lại.
PSEUDONYM_TOKEN = re.compile(rf"(?:USER|EMAIL|PHONE|HOST)_(?:[A-F0-9]{{{TOKEN_HEX_LEN}}}|\d{{3,}})")


class EncryptedMappingStore:
    def __init__(self, path: str | Path | None = None, key: str | bytes | None = None):
        raw = key or os.getenv("ALERTSENSE_PSEUDONYM_KEY")
        if not raw:
            raise ValueError("Thiếu ALERTSENSE_PSEUDONYM_KEY (Fernet key); không được lưu mapping dạng plaintext")
        raw_key = raw.encode() if isinstance(raw, str) else raw
        self._fernet = Fernet(raw_key)
        self._token_key = hmac.new(
            base64.urlsafe_b64decode(raw_key),
            b"AlertSense pseudonym token v1",
            hashlib.sha256,
        ).digest()
        self.path = Path(path or os.getenv("ALERTSENSE_PSEUDONYM_MAP", "data/private/pseudonym_map.enc"))
        self._lock = threading.RLock()
        self._mapping: dict[str, str] = {}
        self._original: dict[str, str] = {}
        # Chiều ngược token -> mapping key: kiểm va chạm và reveal trong O(1).
        self._by_token: dict[str, str] = {}
        self._dirty = False
        self._batch_depth = 0
        self._load()

    @staticmethod
    def _key(kind: str, value: str) -> str:
        return f"{kind.upper()}:{value.casefold()}"

    def _token_for(self, mapping_key: str) -> str:
        kind, _, _ = mapping_key.partition(":")
        digest = hmac.new(self._token_key, mapping_key.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{kind}_{digest[:TOKEN_HEX_LEN].upper()}"

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            payload = json.loads(self._fernet.decrypt(self.path.read_bytes()))
            stored = payload.get("mapping", {})
            self._original = payload.get("original", {})
        except (InvalidToken, ValueError, json.JSONDecodeError) as exc:
            raise RuntimeError("Không thể giải mã pseudonym map; kiểm tra key và file") from exc

        # Token tính lại từ key, nên map cũ (token tuần tự hoặc HMAC dài hơn) được chuyển sang dạng hiện tại.
        self._mapping = {mapping_key: self._token_for(mapping_key) for mapping_key in stored}
        self._by_token = {token: mapping_key for mapping_key, token in self._mapping.items()}
        if len(self._by_token) != len(self._mapping):
            raise RuntimeError("Phát hiện va chạm HMAC trong pseudonym map")
        if self._mapping != stored:
            self._save()

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"mapping": self._mapping, "original": self._original}
        blob = self._fernet.encrypt(json.dumps(payload, ensure_ascii=False).encode())
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_bytes(blob)
        os.chmod(tmp, 0o600)
        tmp.replace(self.path)
        self._dirty = False

    def flush(self) -> None:
        """Ghi map ra đĩa nếu có định danh mới chưa ghi."""
        with self._lock:
            if self._dirty:
                self._save()

    @contextmanager
    def batch(self) -> Generator[EncryptedMappingStore]:
        """Gom các lần ghi: trong khối này map chỉ được ghi một lần khi thoát khối ngoài cùng.

        Ngoài khối batch, mỗi định danh mới được ghi ngay (an toàn khi gọi lẻ).
        Ingest nhiều alert nên bọc cả vòng lặp: `with store.batch(): ...`.
        """
        with self._lock:
            self._batch_depth += 1
        try:
            yield self
        finally:
            with self._lock:
                self._batch_depth -= 1
                if self._batch_depth == 0:
                    self.flush()

    def pseudonymize(self, kind: str, value: str) -> str:
        with self._lock:
            k = self._key(kind, value)
            token = self._mapping.get(k)
            if token is None:
                token = self._token_for(k)
                if token in self._by_token:
                    raise RuntimeError("Phát hiện va chạm HMAC trong pseudonym map")
                self._mapping[k] = token
                self._by_token[token] = k
                self._original[k] = value
                self._dirty = True
                if self._batch_depth == 0:
                    self._save()
            return token

    def apply_to_original(self, token: str, fn: Callable[[str], T]) -> T | None:
        """Áp `fn` lên giá trị gốc của token ngay trong store và chỉ trả kết quả của `fn`.

        Dùng cho tool phía server cần suy ra thuộc tính từ giá trị gốc (ví dụ vai trò tài sản theo
        quy tắc CMDB) mà không đưa giá trị gốc ra prompt, log hay API. Token không có trong map thì
        trả None. `fn` không được trả lại chính giá trị gốc; caller giữ ranh giới này, giống `reveal`.
        """
        with self._lock:
            key = self._by_token.get(token)
            if key is None:
                return None
            original = self._original.get(key, key.split(":", 1)[1])
        return fn(original)

    def reveal(self, token: str, *, role: str) -> str:
        if role.upper() != "TIER2":
            raise PermissionError("Chỉ Tier-2 được phép xem giá trị gốc")
        with self._lock:
            key = self._by_token.get(token)
            if key is None:
                raise KeyError(token)
            return self._original.get(key, key.split(":", 1)[1])
