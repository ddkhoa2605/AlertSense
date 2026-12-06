"""Vô hiệu hóa khi `config_fingerprint` đổi (docs/context_registry.md mục 7): mục chuyển NEEDS_REVIEW, không còn hiệu lực tới khi duyệt lại
kèm fingerprint mới. Kiểm và ghi trong cùng một khóa của kho."""

from __future__ import annotations

from src.context_registry.store import InMemoryRegistryStore


def invalidate_changed(store: InMemoryRegistryStore, item_id: str, current_fingerprint: dict[str, str], actor: str = "system:invalidation") -> bool:
    return store.invalidate_if_fingerprint_changed(item_id, current_fingerprint, actor)
