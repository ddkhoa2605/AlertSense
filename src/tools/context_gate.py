"""Điểm nối Registry cho câu hỏi "alert APT có được mirror/kho đã duyệt xác nhận không" (M5).

Không runtime (mặc định) hoặc kind ở LEGACY: trả đúng kết quả `allowlisted_mirror` như trước, không gọi gì thêm.
SHADOW: legacy QUYẾT ĐỊNH; Registry chạy song song và chỉ ghi diff vào runtime. ACTIVE chưa được hỗ trợ.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from typing import Any

from src.context_registry import runtime as rt_mod
from src.context_registry.cutover import decide
from src.context_registry.identity import resolve_traffic_ip
from src.context_registry.lifecycle import Request, _path_within
from src.tools.allowlist import _host_matches, _is_plain_path, allowlisted_mirror, explain_dns_blockers
from src.tools.blockers import DNS_TLD_SIGNATURES

KIND = "package_repository"


def mirror_authorized(alert: Mapping[str, Any]) -> bool:
    legacy_result = allowlisted_mirror(alert) is not None
    runtime = rt_mod.get()
    if runtime is None or runtime.mode(KIND) == "LEGACY":
        return legacy_result
    if runtime.mode(KIND) != "SHADOW":  # không thể xảy ra (runtime từ chối ACTIVE lúc dựng); nếu bị sửa sau đó thì giữ đúng legacy, không làm tool ERROR
        return legacy_result
    url = alert.get("url")
    observed = {"src_ip": alert.get("src_ip"), "dst_ip": alert.get("dst_ip"), "http_hostname": alert.get("http_hostname"), "sensor": alert.get("host"), "url": url if isinstance(url, str) and _is_plain_path(url) else None}
    detail: dict[str, Any] = {"observed": observed}  # chỉ giá trị đã có trong alert (đã giả danh); dùng để sinh fixture what-if

    def registry() -> bool:
        ok, info = runtime.cached((rt_mod._cluster.get(), KIND, alert.get("doc_id")), lambda: _registry_authorizes(runtime, alert))  # noqa: SLF001
        detail.update(info)
        return ok

    def sink(diff: dict[str, Any]) -> None:
        runtime.record({"kind": KIND, "doc_id": alert.get("doc_id"), **diff, **detail})

    if runtime.decides:
        # CHẾ ĐỘ WHAT-IF (chỉ đánh giá, gắn nhãn): kết quả Registry quyết định; lỗi Registry thì KHÔNG đóng (fail-safe), không rơi về legacy.
        try:
            decided = bool(registry())
            error = None
        except Exception as exc:  # noqa: BLE001
            decided, error = False, repr(exc)
        category = "SAME" if decided == legacy_result else "WHATIF_OPENED" if decided else "WHATIF_BLOCKED"
        try:
            sink({"legacy": legacy_result, "registry": decided, "category": "REGISTRY_ERROR" if error else category, "error": error})
        except Exception:  # noqa: BLE001, S110
            pass
        return decided
    return decide("SHADOW", lambda: legacy_result, registry, sink)


def _registry_authorizes(runtime: rt_mod.ShadowRuntime, alert: Mapping[str, Any]) -> tuple[bool, dict[str, Any]]:
    host, dst, src = alert.get("http_hostname"), alert.get("dst_ip"), alert.get("src_ip")
    if not (isinstance(host, str) and isinstance(dst, str) and isinstance(src, str)):
        return False, {"reason": "INCOMPLETE_ALERT"}  # thiếu Host/dst/src: không thể nói context nào còn thiếu
    missing = {"missing_context": [{"kind": KIND, "claim_natural_key": f"apt:{host}:/", "reason": "UNAPPROVED_OR_NOT_REGISTERED"}]}
    event_time = datetime.fromisoformat(str(alert["@timestamp"]).replace("Z", "+00:00"))
    sensor = alert.get("host")
    ident = resolve_traffic_ip(runtime.store, runtime.environment, src, event_time, runtime.as_of, sensor)
    if ident.state != "RESOLVED":
        return False, {"identity_state": ident.state, "missing_context": [{"kind": "asset_identity", "claim_natural_key": src, "reason": f"{ident.state}_IDENTITY"}]}
    try:
        ip = ipaddress.ip_address(dst)
    except ValueError:
        return False, {"identity_state": "RESOLVED", "reason": "DST_NOT_PUBLIC_IP"}
    url = alert.get("url")
    plain = isinstance(url, str) and _is_plain_path(url)  # cùng điều kiện với legacy: cấm "..", "%", "//", "?", "#", "\\", URL tuyệt đối
    path = url if plain else None
    refs: list[str] = []
    for item_id in runtime.store.item_ids(runtime.environment, KIND):
        item = runtime.store.get(item_id, runtime.as_of)
        if item is None:
            continue
        claim = item["claim"]
        if not _host_matches(host, tuple(claim["hostnames"])) or not any(ip in ipaddress.ip_network(n, strict=False) for n in claim["networks"] if n != "unknown"):
            continue
        scoped = item["scope"].get("paths") or claim.get("paths")  # máy chủ nhiều kho: claim.paths cũng bắt buộc, không chỉ scope.paths
        if claim.get("personal_archive") and not scoped:
            continue
        if scoped and not (path is not None and any(_path_within(path, p) for p in scoped)):
            continue
        request = Request(host_id=ident.host_id, identity_state="RESOLVED", observation_point=sensor, path=path if item["scope"].get("paths") else None, event_time=event_time)
        if runtime.store.effective(item_id, request, runtime.as_of).authorized:
            refs.append(f"{item_id}@v{item['version']}")
    if refs:
        return True, {"identity_state": "RESOLVED", "context_refs": refs}
    return False, {"identity_state": "RESOLVED", **missing}


# --- dns_resolver (và dns_domain trong what-if) --------------------------------------------------------------------------------
#
# Câu hỏi: alert DNS TLD có ĐƯỢC GIẢI THÍCH là lành tính không (`explain_dns_blockers`). Luật cũ cần ĐỒNG THỜI miền đã duyệt VÀ resolver nội bộ đã duyệt.
# Registry MVP chỉ có `dns_resolver`; miền (`dns_domain`) là kind dành sẵn, hoãn khỏi MVP. Vì luật cần cả hai, what-if dùng mục `dns_domain` trong fixture
# (duyệt GIẢ LẬP) làm giả định rõ ràng; SHADOW chỉ ghi, không bao giờ đổi kết quả.

DNS_KIND = "dns_resolver"
_DOMAIN_KIND = "dns_domain"


def explain_dns(blockers: Sequence[Mapping[str, Any]], legacy: Callable[[], set[str]]) -> set[str]:
    legacy_set = legacy()
    runtime = rt_mod.get()
    if runtime is None or runtime.mode(DNS_KIND) != "SHADOW":
        return legacy_set
    try:
        registry_set = runtime.cached(
            (rt_mod._cluster.get(), DNS_KIND, tuple(sorted(a["doc_id"] for a in blockers))), lambda: (True, {"explained": sorted(_registry_dns(runtime, blockers))})  # noqa: SLF001
        )[1]["explained"]
        registry_set = set(registry_set)
        error = None
    except Exception as exc:  # noqa: BLE001 - shadow/what-if không được làm sập tool
        registry_set, error = set(), repr(exc)
    for a in blockers:
        if a.get("suricata_signature") not in DNS_TLD_SIGNATURES:
            continue
        doc = a["doc_id"]
        in_legacy, in_registry = doc in legacy_set, doc in registry_set
        category = "SAME" if in_legacy == in_registry else ("WHATIF_OPENED" if in_registry else "WHATIF_BLOCKED") if runtime.decides else ("REGISTRY_WOULD_OPEN" if in_registry else "REGISTRY_WOULD_BLOCK")
        try:
            runtime.record({"kind": DNS_KIND, "doc_id": doc, "legacy": in_legacy, "registry": in_registry, "category": "REGISTRY_ERROR" if error else category, "error": error,
                            "observed": {"dst_ip": a.get("dst_ip"), "sensor": a.get("host"), "dns_queries": a.get("dns_queries"), "src_ip": a.get("src_ip")}})
        except Exception:  # noqa: BLE001, S110
            pass
    if runtime.decides:
        return registry_set  # lỗi Registry thì rỗng: không giải thích gì (fail-safe), không rơi về legacy
    return legacy_set


def _registry_dns(runtime: rt_mod.ShadowRuntime, blockers: Sequence[Mapping[str, Any]]) -> set[str]:
    def is_resolver(dst: str, alert: Mapping[str, Any]) -> bool | None:
        event_time = datetime.fromisoformat(str(alert["@timestamp"]).replace("Z", "+00:00"))
        ident = resolve_traffic_ip(runtime.store, runtime.environment, dst, event_time, runtime.as_of, alert.get("host"))
        if ident.state != "RESOLVED":
            return None  # AMBIGUOUS / UNKNOWN: không biết, không phải resolver đã duyệt
        for item_id in runtime.store.item_ids(runtime.environment, DNS_KIND):
            item = runtime.store.get(item_id, runtime.as_of)
            if item is None or ident.host_id not in item["scope"].get("hosts", ()):
                continue
            request = Request(host_id=ident.host_id, identity_state="RESOLVED", observation_point=alert.get("host"), event_time=event_time)
            if runtime.store.effective(item_id, request, runtime.as_of).authorized:
                return True
        return False

    is_resolver.wants_alert = True  # type: ignore[attr-defined]
    return explain_dns_blockers(list(blockers), is_resolver, _registry_domains(runtime), DNS_TLD_SIGNATURES)


def _registry_domains(runtime: rt_mod.ShadowRuntime) -> tuple[tuple[str, tuple[str, ...]], ...]:
    out = []
    for item_id in runtime.store.item_ids(runtime.environment, _DOMAIN_KIND):
        item = runtime.store.get(item_id, runtime.as_of)
        if item is not None and runtime.store.effective(item_id, Request(), runtime.as_of).authorized:
            out.append((item_id, tuple(item["claim"]["domains"])))
    return tuple(out)


# --- known_application_behavior ----------------------------------------------------------------------------------------------
#
# Câu hỏi q7 của web_scan: mọi URL lỗi của cụm có giải thích được bằng hành vi bình thường của ứng dụng không. Nguồn cũ là mẫu ghim trong code
# (`facts._APP_BEHAVIOR_URLS`, đúng một ứng dụng của một môi trường). Registry thay bằng mục `known_application_behavior` do người duyệt khai theo host.
# Phần an toàn của nguồn cũ (URL có `..`, `%`, đường dò tìm) KHÔNG đổi và được kiểm TRƯỚC khi hỏi cổng này.
# Giới hạn dữ liệu: alert đã chuẩn hóa không có method và status, nên `endpoint.method` và `status_codes` chưa được kiểm.

APP_KIND = "known_application_behavior"
_GLOB_SEGMENT = "[^/?#%]+"
_GLOB_REST = "[^?#%]+"


def _path_pattern_regex(pattern: str) -> Any:
    import re

    out = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**", i):
            out.append(_GLOB_REST)
            i += 2
        elif pattern[i] == "*":
            out.append(_GLOB_SEGMENT)
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$")


def note_alert_hosts(alerts: Any) -> None:
    runtime = rt_mod.get()
    if runtime is not None:
        runtime.note_hosts(alerts)


def app_url_explained(url: str, doc_id: str | None, legacy_result: bool) -> bool:
    runtime = rt_mod.get()
    if runtime is None or runtime.mode(APP_KIND) != "SHADOW":
        return legacy_result
    host = runtime.doc_hosts.get(doc_id or "")
    key = (rt_mod._cluster.get(), APP_KIND, doc_id, url)  # noqa: SLF001
    try:
        registry_result = runtime.cached(key, lambda: (_registry_app(runtime, url, host), {}))[0]
        error = None
    except Exception as exc:  # noqa: BLE001
        registry_result, error = False, repr(exc)
    wired = runtime.decides and APP_KIND in runtime.wired
    if wired:
        category = "SAME" if registry_result == legacy_result else "WHATIF_OPENED" if registry_result else "WHATIF_BLOCKED"
    else:
        category = "SAME" if registry_result == legacy_result else "REGISTRY_WOULD_OPEN" if registry_result else "REGISTRY_WOULD_BLOCK"
    try:
        runtime.record({"kind": APP_KIND, "doc_id": doc_id, "legacy": legacy_result, "registry": registry_result, "category": "REGISTRY_ERROR" if error else category,
                        "error": error, "observed": {"url": url, "host": host}})
    except Exception:  # noqa: BLE001, S110
        pass
    return registry_result if wired else legacy_result


def _registry_app(runtime: rt_mod.ShadowRuntime, url: str, host: str | None) -> bool:
    if host is None:
        return False  # không biết URL đến từ host nào thì không có mục nào áp dụng (fail-safe)
    path, _, query = url.partition("?")
    params = set(query.split("&")) if query else set()
    for item_id in runtime.store.item_ids(runtime.environment, APP_KIND):
        item = runtime.store.get(item_id, runtime.as_of)
        if item is None:
            continue
        endpoint = item["claim"]["endpoint"]
        if not _path_pattern_regex(endpoint["path_pattern"]).match(path):
            continue
        if not set(endpoint.get("required_params", ())) <= params:
            continue
        request = Request(host_id=host, identity_state="RESOLVED", observation_point=host)  # host của log là chính host ứng dụng
        if runtime.store.effective(item_id, request, runtime.as_of).authorized:
            return True
    return False


# --- sensor_declaration -------------------------------------------------------------------------------------------------------


def coverage_registry(base: Any) -> Any:
    """Coverage registry cho `assess`. Mặc định (không runtime what-if, hoặc fixture không `wire` sensor_declaration) là `base` như cũ.
    What-if có `wire: sensor_declaration`: phần KHAI BÁO (inventory: cảm biến nào cần) lấy từ mục `sensor_declaration` còn hiệu lực trong Registry;
    phần operational / data vẫn là bằng chứng đo (`base.layers`). Không có mục nào được duyệt thì không có inventory: declared thiếu, coverage UNRESOLVED (fail-safe)."""
    import dataclasses

    from src.tools.coverage import Inventory

    runtime = rt_mod.get()
    if runtime is None or not runtime.decides or "sensor_declaration" not in runtime.wired:
        return base
    inventories = []
    for item_id in runtime.store.item_ids(runtime.environment, "sensor_declaration"):
        item = runtime.store.get(item_id, runtime.as_of)
        if item is None or not runtime.store.effective(item_id, Request(), runtime.as_of).authorized:
            continue
        for zone in item["scope"].get("zones", ()):
            inventories.append(Inventory(f"registry:{item_id}:{zone}", zone, frozenset(s["source_id"] for s in item["claim"]["sources"]),
                                         "Registry: sensor_declaration (duyệt GIẢ LẬP trong what-if)", f"context item {item_id}"))
    return dataclasses.replace(base, inventories=tuple(inventories))
