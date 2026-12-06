"""Đọc, kiểm tra, giả danh hoá và ghi CSV tài sản + allowlist (6.9). CLI: `scripts/import_assets.py`.

Ba bước tách rời để không ghi gì khi file còn lỗi:
1. `read_assets` / `read_allowlist`: kiểm tra MỌI dòng, gom hết lỗi (kèm `file:dòng`) rồi mới báo.
   Thông báo lỗi không bao giờ chứa hostname / IP gốc, chỉ số dòng và tên cột.
2. `pseudonymize_assets` / `pseudonymize_allowlist`: đổi host / IP sang token bằng đúng cơ chế guard dùng cho
   alert (`EncryptedMappingStore.pseudonymize("HOST", …)`, `pseudonymize_ip`), nên khớp `alert["host"]`, `src_ip`.
3. `write`: ghi trong một transaction của caller (all-or-nothing); trigger audit ghi từng dòng.
"""

from __future__ import annotations

import csv
import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time
from pathlib import Path

import psycopg

from src.agents.triage.guard.mapping_store import PSEUDONYM_TOKEN, EncryptedMappingStore
from src.agents.triage.guard.service import pseudonymize_ip

ASSET_COLUMNS = ("host", "ip", "asset_role", "criticality", "owner", "zone", "crown_jewel")
ALLOWLIST_COLUMNS = ("kind", "entity", "reason", "owner", "expires")
CRITICALITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
KINDS = ("authorized_scanner", "trusted_admin", "monitoring")
_TRUE = {"true", "yes", "y", "1", "x"}
_FALSE = {"false", "no", "n", "0", ""}
# Tên máy như Wazuh agent name / FQDN: chữ, số, `.`, `-`, `_`; không khoảng trắng.
_HOSTNAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
CIDR_HINT = (
    "không nhận dải CIDR: IP nội bộ sau guard chỉ giữ hai octet cuối (NET_….x.y) nên không so khớp được theo dải; "
    "hãy liệt kê từng IP, mỗi IP một dòng"
)


class ImportValidationError(ValueError):
    """File có lỗi; `errors` là danh sách `file:dòng: mô tả`, không chứa giá trị nhạy cảm."""

    def __init__(self, errors: list[str]):
        super().__init__(f"{len(errors)} lỗi")
        self.errors = errors


@dataclass(frozen=True)
class AssetRow:
    host: str
    ips: tuple[str, ...]
    asset_role: str
    criticality: str
    owner: str | None
    zone: str
    crown_jewel: bool
    line: int = 0


@dataclass(frozen=True)
class AllowlistRow:
    kind: str
    entity_type: str
    entity: str
    reason: str
    owner: str | None
    expires_at: datetime | None
    line: int = 0


@dataclass
class TableResult:
    inserted: int = 0
    updated: int = 0
    unchanged: int = 0
    deleted: int = 0


@dataclass
class ImportResult:
    tables: dict[str, TableResult] = field(default_factory=dict)


def sha256_file(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# ---------------------------------------------------------------- đọc CSV


def _read(path: Path, columns: tuple[str, ...]) -> tuple[list[tuple[int, dict[str, str]]], list[str]]:
    name = path.name
    try:
        with path.open(encoding="utf-8-sig", newline="") as source:
            reader = csv.DictReader(source)
            header = [h.strip() for h in reader.fieldnames or ()]
            missing = [c for c in columns if c not in header]
            if missing:
                return [], [f"{name}:1: thiếu cột {', '.join(missing)} (cần đủ: {','.join(columns)})"]
            reader.fieldnames = header
            rows = []
            for row in reader:
                values = {k: (v or "").strip() for k, v in row.items() if k is not None}
                if any(values.values()):  # bỏ dòng trống
                    rows.append((reader.line_num, values))
            return rows, []
    except UnicodeDecodeError:
        return [], [f"{name}: không phải UTF-8 (lưu lại file CSV dạng UTF-8)"]
    except FileNotFoundError:
        return [], [f"{name}: không tìm thấy file"]


def _parse_ip(value: str) -> tuple[str | None, str | None]:
    """(IP dạng chuẩn, lỗi). Lỗi không chứa giá trị gốc."""
    if "/" in value:
        return None, CIDR_HINT
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None, "không phải địa chỉ IPv4 / IPv6 hợp lệ"
    if ip.version == 6 and ip.ipv4_mapped:
        return None, "IPv6 dạng ánh xạ IPv4 (::ffff:…): ghi thẳng địa chỉ IPv4"
    return str(ip), None


def _check_host(value: str) -> str | None:
    if not value:
        return "thiếu host"
    if PSEUDONYM_TOKEN.fullmatch(value) or value.upper().startswith("NET_"):
        return "host đã là token; nhập tên máy gốc, script tự giả danh hoá"
    if not _HOSTNAME.fullmatch(value):
        return "host không hợp lệ (chỉ chữ, số, '.', '-', '_', không khoảng trắng)"
    return None


def _owner(value: str, where: str, errors: list[str]) -> str | None:
    if "@" in value:
        errors.append(f"{where}: owner là tên nhóm phụ trách, không ghi email cá nhân")
    return value or None


def read_assets(path: str | Path) -> list[AssetRow]:
    """Đọc CSV tài sản. Lỗi ở bất kỳ dòng nào ⇒ `ImportValidationError` với mọi lỗi."""
    path = Path(path)
    rows, errors = _read(path, ASSET_COLUMNS)
    result: list[AssetRow] = []
    seen_host: dict[str, int] = {}
    seen_ip: dict[str, int] = {}
    for line, r in rows:
        where = f"{path.name}:{line}"
        before = len(errors)
        host = r["host"]
        if problem := _check_host(host):
            errors.append(f"{where}: {problem}")
        elif (first := seen_host.get(host.casefold())) is not None:
            errors.append(f"{where}: host trùng với dòng {first} (không phân biệt hoa thường)")
        else:
            seen_host[host.casefold()] = line

        ips: list[str] = []
        for index, raw in enumerate(filter(None, (p.strip() for p in r["ip"].split(";"))), start=1):
            ip, problem = _parse_ip(raw)
            if problem:
                errors.append(f"{where}: cột ip, giá trị thứ {index}: {problem}")
            elif ip in seen_ip and seen_ip[ip] != line:
                errors.append(f"{where}: cột ip, giá trị thứ {index}: IP đã gán cho host ở dòng {seen_ip[ip]}")
            elif ip not in ips:
                ips.append(ip)
                seen_ip[ip] = line

        criticality = r["criticality"].upper()
        if criticality not in CRITICALITIES:
            errors.append(f"{where}: criticality không hợp lệ (chọn {', '.join(CRITICALITIES)})")
        if not r["asset_role"]:
            errors.append(f"{where}: thiếu asset_role")
        if not r["zone"]:
            errors.append(f"{where}: thiếu zone")
        crown = r["crown_jewel"].casefold()
        if crown not in _TRUE | _FALSE:
            errors.append(f"{where}: crown_jewel không hợp lệ (true / false, để trống = false)")
        owner = _owner(r["owner"], where, errors)
        if len(errors) == before:
            result.append(
                AssetRow(host, tuple(ips), r["asset_role"], criticality, owner, r["zone"], crown in _TRUE, line)
            )
    if errors:
        raise ImportValidationError(errors)
    return result


def _parse_expires(value: str) -> tuple[datetime | None, str | None]:
    if not value:
        return None, None
    if not _DATE.fullmatch(value):
        return None, "expires phải dạng YYYY-MM-DD"
    try:
        day = date.fromisoformat(value)
    except ValueError:
        return None, "expires không phải ngày hợp lệ"
    return datetime.combine(day, time.max, tzinfo=UTC), None  # hết hiệu lực sau cuối ngày đó (UTC)


def read_allowlist(
    path: str | Path, now: datetime | None = None, warnings: list[str] | None = None
) -> list[AllowlistRow]:
    """Đọc CSV allowlist. Mục đã hết hạn chỉ là cảnh báo (nạp lại file cũ vẫn chạy); lỗi khác ⇒ dừng."""
    path = Path(path)
    now = now or datetime.now(UTC)
    rows, errors = _read(path, ALLOWLIST_COLUMNS)
    result: list[AllowlistRow] = []
    seen: dict[tuple[str, str, str], int] = {}
    for line, r in rows:
        where = f"{path.name}:{line}"
        before = len(errors)
        kind = r["kind"].casefold()
        if kind not in KINDS:
            errors.append(f"{where}: kind không hợp lệ (chọn {', '.join(KINDS)})")

        entity, entity_type = r["entity"], "host"
        if not entity:
            errors.append(f"{where}: thiếu entity")
        elif "/" in entity:
            errors.append(f"{where}: entity: {CIDR_HINT}")
        else:
            ip, problem = _parse_ip(entity)
            if ip is not None:
                entity, entity_type = ip, "ip"
            elif re.fullmatch(r"[0-9.]+|[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*", entity):
                errors.append(f"{where}: entity: {problem}")  # trông như IP nhưng sai
            elif problem := _check_host(entity):
                errors.append(f"{where}: entity: {problem}")

        if not r["reason"]:
            errors.append(f"{where}: thiếu reason (ghi lý do được tin cậy, để người duyệt kiểm lại)")
        expires_at, problem = _parse_expires(r["expires"])
        if problem:
            errors.append(f"{where}: {problem}")
        owner = _owner(r["owner"], where, errors)

        if len(errors) == before:
            key = (kind, entity_type, entity.casefold())
            if key in seen:
                errors.append(f"{where}: trùng mục ở dòng {seen[key]} (cùng kind và entity)")
                continue
            seen[key] = line
            if expires_at is not None and expires_at < now and warnings is not None:
                warnings.append(f"{where}: mục đã hết hạn, vẫn nạp nhưng không bao giờ khớp")
            result.append(AllowlistRow(kind, entity_type, entity, r["reason"], owner, expires_at, line))
    if errors:
        raise ImportValidationError(errors)
    return result


# ---------------------------------------------------------------- giả danh hoá (cơ chế của guard D1.1)


def pseudonymize_assets(rows: list[AssetRow], store: EncryptedMappingStore) -> list[AssetRow]:
    with store.batch():
        return [
            AssetRow(
                store.pseudonymize("HOST", r.host),
                tuple(sorted({pseudonymize_ip(ip, store) for ip in r.ips})),
                r.asset_role,
                r.criticality,
                r.owner,
                r.zone,
                r.crown_jewel,
                r.line,
            )
            for r in rows
        ]


def pseudonymize_allowlist(rows: list[AllowlistRow], store: EncryptedMappingStore) -> list[AllowlistRow]:
    with store.batch():
        return [
            AllowlistRow(
                r.kind,
                r.entity_type,
                pseudonymize_ip(r.entity, store) if r.entity_type == "ip" else store.pseudonymize("HOST", r.entity),
                r.reason,
                r.owner,
                r.expires_at,
                r.line,
            )
            for r in rows
        ]


# ---------------------------------------------------------------- ghi Postgres

_UPSERT_ASSET = """
INSERT INTO assets (host, ips, asset_role, criticality, owner, zone, crown_jewel, source_file_sha256)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
ON CONFLICT (host) DO UPDATE SET
    ips = EXCLUDED.ips, asset_role = EXCLUDED.asset_role, criticality = EXCLUDED.criticality,
    owner = EXCLUDED.owner, zone = EXCLUDED.zone, crown_jewel = EXCLUDED.crown_jewel,
    source_file_sha256 = EXCLUDED.source_file_sha256, imported_at = now()
WHERE (assets.ips, assets.asset_role, assets.criticality, assets.owner, assets.zone, assets.crown_jewel)
      IS DISTINCT FROM
      (EXCLUDED.ips, EXCLUDED.asset_role, EXCLUDED.criticality, EXCLUDED.owner, EXCLUDED.zone, EXCLUDED.crown_jewel)
RETURNING (xmax = 0)
"""

_UPSERT_ALLOW = """
INSERT INTO allowlist (kind, entity_type, entity, reason, owner, expires_at, source_file_sha256)
VALUES (%s, %s, %s, %s, %s, %s, %s)
ON CONFLICT (kind, entity_type, entity) DO UPDATE SET
    reason = EXCLUDED.reason, owner = EXCLUDED.owner, expires_at = EXCLUDED.expires_at,
    source_file_sha256 = EXCLUDED.source_file_sha256, imported_at = now()
WHERE (allowlist.reason, allowlist.owner, allowlist.expires_at)
      IS DISTINCT FROM (EXCLUDED.reason, EXCLUDED.owner, EXCLUDED.expires_at)
RETURNING (xmax = 0)
"""


def _count(result: TableResult, row: tuple | None) -> None:
    if row is None:
        result.unchanged += 1
    elif row[0]:
        result.inserted += 1
    else:
        result.updated += 1


def write(
    conn: psycopg.Connection,
    *,
    assets: list[AssetRow] | None,
    allowlist: list[AllowlistRow] | None,
    sha256: dict[str, str],
    replace: bool,
) -> ImportResult:
    """Ghi các dòng đã giả danh hoá. Caller mở transaction (và rollback khi dry-run / lỗi).

    Mặc định upsert (theo host / theo kind + entity); `replace` xoá hết dòng cũ của bảng có file rồi nạp lại.
    """
    out = ImportResult()
    if assets is not None:
        res = out.tables["assets"] = TableResult()
        if replace:
            res.deleted = conn.execute("DELETE FROM assets").rowcount
        for r in assets:
            row = conn.execute(
                _UPSERT_ASSET,
                (r.host, list(r.ips), r.asset_role, r.criticality, r.owner, r.zone, r.crown_jewel, sha256["assets"]),
            ).fetchone()
            _count(res, row)
    if allowlist is not None:
        res = out.tables["allowlist"] = TableResult()
        if replace:
            res.deleted = conn.execute("DELETE FROM allowlist").rowcount
        for r in allowlist:
            row = conn.execute(
                _UPSERT_ALLOW,
                (r.kind, r.entity_type, r.entity, r.reason, r.owner, r.expires_at, sha256["allowlist"]),
            ).fetchone()
            _count(res, row)
    return out
