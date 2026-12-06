"""CMDB giả lập `context-v2`.

Hai phần tách biệt:
- Quy tắc vai trò (`context/cmdb_roles.csv`, commit, đóng băng): gán vai trò / criticality / zone theo
  mẫu tên host. Một quy tắc cho mọi scenario, chỉnh trên tên host dev; host chưa gặp rơi vào dòng `*`.
- Quy tắc tài khoản (`context/cmdb_user_roles.csv`): loại tài khoản / criticality theo mẫu username.
- Inventory HOST token (tuỳ chọn, dựng từ normalized dev); chỉ raw dev mới có thể bổ sung ánh xạ IP.
  File chứa token phụ thuộc key nên không commit.

Mọi hàm chỉ nhận token đã qua guard (`HOST_…`, `USER_…`, `NET_….x.y`) và không bao giờ trả giá trị gốc.
"""

from __future__ import annotations

import csv
import fnmatch
import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.agents.triage.guard.mapping_store import TOKEN_HEX_LEN, EncryptedMappingStore
from src.agents.triage.guard.service import pseudonymize_ip

CONTEXT_TAG = "context-v2"
DEFAULT_RULES_PATH = Path("context/cmdb_roles.csv")
DEFAULT_USER_RULES_PATH = Path("context/cmdb_user_roles.csv")
CRITICALITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
RULE_COLUMNS = ("pattern", "asset_role", "criticality", "owner", "zone", "crown_jewel", "synthetic", "context_tag")
USER_RULE_COLUMNS = ("pattern", "account_type", "criticality", "owner", "privileged", "synthetic", "context_tag")
RECORD_COLUMNS = ("scenario_scope", "host", "ip", "synthetic", "context_tag")
# A4b: ba cột TUỲ CHỌN `assurance`, `authorized_role`, `provenance`. File thiếu chúng (mọi file dựng từ dữ liệu) là INFERRED.
ASSURANCE_LEVELS = ("OBSERVED", "INFERRED", "AUTHORIZED")
AUTHORIZABLE_ROLES = ("dns_resolver",)
_HOST_TOKEN = re.compile(rf"HOST_(?:[A-F0-9]{{{TOKEN_HEX_LEN}}}|\d{{3,}})")
_USER_TOKEN = re.compile(rf"USER_(?:[A-F0-9]{{{TOKEN_HEX_LEN}}}|\d{{3,}})")
_GUARDED_IP = re.compile(rf"(?:NET_A|NET_[A-F0-9]{{{TOKEN_HEX_LEN}}})\.(\d{{1,3}})\.(\d{{1,3}})")


@dataclass(frozen=True)
class RoleRule:
    pattern: str
    asset_role: str
    criticality: str
    owner: str
    zone: str
    crown_jewel: bool


@dataclass(frozen=True)
class UserRule:
    pattern: str
    account_type: str
    criticality: str
    owner: str
    privileged: bool


def is_guarded_ip(value: str) -> bool:
    match = _GUARDED_IP.fullmatch(value)
    return bool(match) and all(0 <= int(octet) <= 255 for octet in match.groups())


def _check_tag(row: dict[str, str], where: str) -> None:
    if row["context_tag"] != CONTEXT_TAG:
        raise ValueError(f"{where}: context_tag phải là {CONTEXT_TAG}")
    if row["synthetic"].casefold() != "true":
        raise ValueError(f"{where}: chỉ chấp nhận dữ liệu giả lập")


def _read_csv(path: str | Path, columns: tuple[str, ...]) -> list[tuple[int, dict[str, str]]]:
    with Path(path).open(encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source)
        names = list(reader.fieldnames or ())
        duplicated = sorted({n for n in names if names.count(n) > 1})
        if duplicated:  # DictReader lấy cột sau đè cột trước: hai cột `assurance` mâu thuẫn sẽ thành được duyệt
            raise ValueError(f"{path}: cột trùng {duplicated}")
        missing = sorted(set(columns) - set(names))
        if missing:
            raise ValueError(f"{path}: thiếu cột {missing}")
        rows = list(enumerate(reader, start=2))
    for line_number, row in rows:
        if None in row or any(value is None for value in row.values()):  # dòng thiếu ô (None) hoặc thừa ô (khoá None)
            raise ValueError(f"{path} dòng {line_number}: số ô không khớp tiêu đề")
    return rows


def load_role_rules(path: str | Path = DEFAULT_RULES_PATH) -> tuple[RoleRule, ...]:
    """Đọc quy tắc theo thứ tự; dòng khớp đầu tiên thắng, dòng cuối phải là `*`."""
    rules = []
    for line_number, row in _read_csv(path, RULE_COLUMNS):
        where = f"{path} dòng {line_number}"
        _check_tag(row, where)
        if not row["pattern"] or not row["asset_role"] or not row["zone"]:
            raise ValueError(f"{where}: pattern, asset_role, zone không được để trống")
        if row["criticality"] not in CRITICALITIES:
            raise ValueError(f"{where}: criticality không hợp lệ")
        if row["crown_jewel"].casefold() not in {"true", "false"}:
            raise ValueError(f"{where}: crown_jewel phải là true/false")
        rules.append(
            RoleRule(
                pattern=row["pattern"].casefold(),
                asset_role=row["asset_role"],
                criticality=row["criticality"],
                owner=row["owner"],
                zone=row["zone"],
                crown_jewel=row["crown_jewel"].casefold() == "true",
            )
        )
    if not rules or rules[-1].pattern != "*":
        raise ValueError(f"{path}: dòng cuối phải là quy tắc mặc định `*` để mọi host đều có hồ sơ")
    return tuple(rules)


def classify_host(hostname: str, rules: tuple[RoleRule, ...]) -> RoleRule:
    """Áp quy tắc lên tên host gốc (chữ thường, `_` coi như `-`)."""
    name = hostname.strip().casefold().replace("_", "-")
    for rule in rules:
        if fnmatch.fnmatchcase(name, rule.pattern):
            return rule
    raise ValueError("Bộ quy tắc thiếu dòng mặc định `*`")


def load_user_rules(path: str | Path = DEFAULT_USER_RULES_PATH) -> tuple[UserRule, ...]:
    """Đọc quy tắc tài khoản theo thứ tự; dòng khớp đầu tiên thắng, dòng cuối phải là `*`."""
    rules = []
    for line_number, row in _read_csv(path, USER_RULE_COLUMNS):
        where = f"{path} dòng {line_number}"
        _check_tag(row, where)
        if not row["pattern"] or not row["account_type"]:
            raise ValueError(f"{where}: pattern, account_type không được để trống")
        if row["criticality"] not in CRITICALITIES:
            raise ValueError(f"{where}: criticality không hợp lệ")
        if row["privileged"].casefold() not in {"true", "false"}:
            raise ValueError(f"{where}: privileged phải là true/false")
        rules.append(
            UserRule(
                pattern=row["pattern"].casefold(),
                account_type=row["account_type"],
                criticality=row["criticality"],
                owner=row["owner"],
                privileged=row["privileged"].casefold() == "true",
            )
        )
    if not rules or rules[-1].pattern != "*":
        raise ValueError(f"{path}: dòng cuối phải là quy tắc mặc định `*` để mọi tài khoản đều có hồ sơ")
    return tuple(rules)


def classify_user(username: str, rules: tuple[UserRule, ...]) -> UserRule:
    """Áp quy tắc lên username gốc (chữ thường, bỏ `<>` bao ngoài)."""
    name = username.strip().strip("<>").strip().casefold()
    for rule in rules:
        if fnmatch.fnmatchcase(name, rule.pattern):
            return rule
    raise ValueError("Bộ quy tắc tài khoản thiếu dòng mặc định `*`")


def read_host_rows(path: str | Path) -> list[tuple[int, dict[str, str]]]:
    """Mở file host ↔ IP ĐÚNG MỘT LẦN và kiểm hình dạng (cột, số ô mỗi dòng). Lỗi đọc file là OSError, sai định dạng là ValueError.

    Tách khỏi `tokenize_host_rows` để người gọi chỉ coi lỗi ĐỌC là "danh sách thiếu", còn lỗi token hoá (ghi mapping, khoá) vẫn nổi lên.
    """
    return _read_csv(path, RECORD_COLUMNS)


def load_host_records(path: str | Path, mapping_store: EncryptedMappingStore) -> list[dict[str, Any]]:
    """Đọc bản ghi host ↔ IP; host và IP nội bộ được đưa về token giống alert đã qua guard."""
    return tokenize_host_rows(read_host_rows(path), mapping_store, path)


def tokenize_host_rows(
    rows: list[tuple[int, dict[str, str]]], mapping_store: EncryptedMappingStore, path: str | Path
) -> list[dict[str, Any]]:
    """Kiểm nội dung từng dòng (thẻ context, ô trống, IP, host lặp) và đưa host / IP về token. Không đọc file."""
    records = []
    seen: set[tuple[str, str]] = set()
    for line_number, row in rows:
        where = f"{path} dòng {line_number}"
        _check_tag(row, where)
        if not row["scenario_scope"] or not row["host"]:
            raise ValueError(f"{where}: scenario_scope và host không được để trống")
        host = row["host"] if _HOST_TOKEN.fullmatch(row["host"]) else mapping_store.pseudonymize("HOST", row["host"])
        ips = set()
        for value in (part.strip() for part in row["ip"].split(";")):
            if not value:
                continue
            if is_guarded_ip(value):
                ips.add(value)
                continue
            try:
                normalized = str(ipaddress.ip_address(value))
            except ValueError as exc:
                raise ValueError(f"{where}: IP không hợp lệ: {value}") from exc
            ips.add(pseudonymize_ip(normalized, mapping_store))
        key = (row["scenario_scope"], host)
        if key in seen:
            raise ValueError(f"{where}: host bị lặp trong scope {row['scenario_scope']}")
        seen.add(key)
        record = {"scenario_scope": row["scenario_scope"], "host": host, "ips": sorted(ips)}
        records.append(record | _authorization(row, where))
    return records


def _authorization(row: dict[str, str], where: str) -> dict[str, str]:
    """Mức bảo đảm và vai trò được phê duyệt của một dòng. `authorized_role` chỉ hợp lệ khi AUTHORIZED, và AUTHORIZED phải có provenance."""
    assurance = row.get("assurance") or "INFERRED"
    role, provenance = row.get("authorized_role") or "", (row.get("provenance") or "").strip()
    if assurance not in ASSURANCE_LEVELS:
        raise ValueError(f"{where}: assurance phải là một trong {ASSURANCE_LEVELS}")
    if role and (role not in AUTHORIZABLE_ROLES or assurance != "AUTHORIZED"):
        raise ValueError(f"{where}: authorized_role chỉ nhận {AUTHORIZABLE_ROLES} và chỉ khi assurance là AUTHORIZED")
    if assurance == "AUTHORIZED" and not provenance:
        raise ValueError(f"{where}: AUTHORIZED bắt buộc có provenance")
    return {"assurance": assurance, "authorized_role": role}


class SimulatedCMDB:
    """Tra cứu tài sản giả lập theo HOST / USER token; không trả giá trị gốc."""

    def __init__(
        self,
        mapping_store: EncryptedMappingStore,
        rules: tuple[RoleRule, ...] | None = None,
        records: Iterable[dict[str, Any]] = (),
        user_rules: tuple[UserRule, ...] | None = None,
    ):
        self.mapping = mapping_store
        self.rules = rules if rules is not None else load_role_rules()
        self.user_rules = user_rules if user_rules is not None else load_user_rules()
        self.records = list(records)

    def _rule_for(self, host: str) -> RoleRule | None:
        if not _HOST_TOKEN.fullmatch(host or ""):
            raise ValueError("CMDB chỉ nhận HOST token đã qua guard")
        return self.mapping.apply_to_original(host, lambda name: classify_host(name, self.rules))

    def asset_lookup(self, entity: str) -> dict[str, Any] | None:
        """Hồ sơ của host (`HOST_…`) hoặc tài khoản (`USER_…`); None nếu token không có trong mapping store."""
        if _USER_TOKEN.fullmatch(entity or ""):
            return self._user_lookup(entity)
        host = entity
        rule = self._rule_for(host)
        if rule is None:
            return None
        return {
            "host": host,
            "asset_role": rule.asset_role,
            "criticality": rule.criticality,
            "owner": rule.owner,
            "zone": rule.zone,
            "crown_jewel": rule.crown_jewel,
            "default_profile": rule.pattern == "*",
            "context_tag": CONTEXT_TAG,
            "synthetic": True,
        }

    def _user_lookup(self, user: str) -> dict[str, Any] | None:
        rule = self.mapping.apply_to_original(user, lambda name: classify_user(name, self.user_rules))
        if rule is None:
            return None
        return {
            "user": user,
            "account_type": rule.account_type,
            "criticality": rule.criticality,
            "owner": rule.owner,
            "privileged": rule.privileged,
            "default_profile": rule.pattern == "*",
            "context_tag": CONTEXT_TAG,
            "synthetic": True,
        }

    def blast_radius(self, host: str, inventory: Iterable[str]) -> dict[str, Any] | None:
        """Đếm tài sản KHÁC cùng zone giả lập trong `inventory`, theo criticality.

        `inventory` là các HOST token của cùng scenario (ví dụ host phân biệt trong index OpenSearch
        của scenario đó). Zone gán theo vai trò, không phải subnet đo được từ mạng.
        """
        asset = self.asset_lookup(host)
        if asset is None:
            return None
        peers = []
        for other in sorted(set(inventory) - {host}):
            profile = self.asset_lookup(other)
            if profile is not None and profile["zone"] == asset["zone"]:
                peers.append(profile)
        return {
            "host": host,
            "zone": asset["zone"],
            "peer_count": len(peers),
            "by_criticality": {level: sum(p["criticality"] == level for p in peers) for level in CRITICALITIES},
            "crown_jewel_peers": sum(p["crown_jewel"] for p in peers),
            "context_tag": CONTEXT_TAG,
            "synthetic": True,
        }

    def host_for_ip(self, ip: str, scenario: str) -> str | None:
        """HOST token của IP (đã qua guard) theo bản ghi của scenario; None nếu không có bản ghi."""
        hosts = {r["host"] for r in self.records if r["scenario_scope"] == scenario and ip in r["ips"]}
        if len(hosts) > 1:
            raise ValueError(f"CMDB có nhiều host khớp ip={ip}, scenario={scenario}")
        return next(iter(hosts), None)

    def is_approved_resolver(self, scenario: str, ip_token: str) -> bool | None:
        """True chỉ khi bản ghi cùng scenario ghi AUTHORIZED với `authorized_role=dns_resolver` (A4b). Không có phê duyệt: False nếu vai trò suy
        từ tên host rõ ràng không phải resolver, còn lại None (không biết). Vai trò suy từ tên host không bao giờ tự thành phê duyệt."""
        if not is_guarded_ip(ip_token):
            raise ValueError("CMDB chỉ nhận IP token đã qua guard")
        host = self.host_for_ip(ip_token, scenario)
        if host is None:
            return None
        for r in self.records:
            if r["scenario_scope"] == scenario and r["host"] == host and r.get("assurance") == "AUTHORIZED" and r.get("authorized_role") == "dns_resolver":
                return True
        rule = self._rule_for(host)
        if rule is None or rule.asset_role in {"dns_server", "network_appliance"}:
            return None
        return False
