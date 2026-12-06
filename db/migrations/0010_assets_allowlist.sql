-- 6.9: tài sản và allowlist của khách hàng, nạp từ CSV bằng scripts/import_assets.py.
-- Dữ liệu thật của khách nên không đặt trong context/ (CMDB giả lập context-v2, đóng băng).
-- Chỉ lưu giá trị đã qua guard D1.1, giống alert: host là HOST token, IP nội bộ là NET_….x.y.
-- IP công khai / IPv6 guard không che (alert giữ nguyên) nên được lưu nguyên dạng chuẩn để so khớp src_ip.
-- Script chạy bằng user chủ (như migration); app chỉ đọc. Nguồn dữ liệu cho tool allowlist_ip / tài sản (D2.2).
--
-- Số 0008 / 0009 thuộc PR khác đang mở; migrate.py chạy mọi file chưa chạy theo thứ tự tên nên khoảng trống không sao.

-- =====================================================================
-- 1. Kiểm dạng token
-- =====================================================================
CREATE FUNCTION is_host_token(v text) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
    SELECT v ~ '^HOST_([0-9A-F]{12}|[0-9]{3,})$'
$$;

-- IP dạng guard trả về cho alert: NET_A / NET_<12 hex> + hai octet cuối, hoặc IP công khai / IPv6 ở dạng chuẩn.
-- IP nội bộ dạng gốc (10/8, 172.16/12, 192.168/16) và dải CIDR bị từ chối.
CREATE FUNCTION is_guarded_ip(v text) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE SET search_path = public AS $$
DECLARE
    addr inet;
BEGIN
    IF v IS NULL THEN
        RETURN NULL;
    END IF;
    IF v ~ '^NET_(A|[0-9A-F]{12})\.(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])$' THEN
        RETURN true;
    END IF;
    IF v !~ '^[0-9a-f.:]+$' THEN
        RETURN false;
    END IF;
    BEGIN
        addr := v::inet;
    EXCEPTION WHEN invalid_text_representation THEN
        RETURN false;
    END;
    RETURN host(addr) = v
       AND masklen(addr) = CASE family(addr) WHEN 4 THEN 32 ELSE 128 END
       AND NOT (addr << inet '10.0.0.0/8' OR addr << inet '172.16.0.0/12' OR addr << inet '192.168.0.0/16');
END
$$;

CREATE FUNCTION all_guarded_ips(v text[]) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = public AS $$
    SELECT coalesce(bool_and(is_guarded_ip(x)), true) FROM unnest(v) AS x
$$;

-- =====================================================================
-- 2. Bảng
-- =====================================================================
CREATE TABLE assets (
    id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host               text NOT NULL,
    ips                text[] NOT NULL DEFAULT '{}',
    asset_role         text NOT NULL,
    criticality        text NOT NULL,
    owner              text,
    zone               text NOT NULL,
    crown_jewel        boolean NOT NULL DEFAULT false,
    source_file_sha256 text NOT NULL,
    imported_at        timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_assets_host UNIQUE (host),
    CONSTRAINT ck_assets_host_token CHECK (is_host_token(host)),
    CONSTRAINT ck_assets_ips_guarded CHECK (all_guarded_ips(ips)),
    CONSTRAINT ck_assets_asset_role CHECK (btrim(asset_role) <> ''),
    CONSTRAINT ck_assets_criticality CHECK (criticality IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    CONSTRAINT ck_assets_zone CHECK (btrim(zone) <> ''),
    CONSTRAINT ck_assets_source_sha256 CHECK (source_file_sha256 ~ '^[0-9a-f]{64}$')
);

CREATE TABLE allowlist (
    id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind               text NOT NULL,
    entity_type        text NOT NULL,
    entity             text NOT NULL,
    reason             text NOT NULL,
    owner              text,
    expires_at         timestamptz,
    source_file_sha256 text NOT NULL,
    imported_at        timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_allowlist_entry UNIQUE (kind, entity_type, entity),
    CONSTRAINT ck_allowlist_kind CHECK (kind IN ('authorized_scanner', 'trusted_admin', 'monitoring')),
    CONSTRAINT ck_allowlist_entity_type CHECK (entity_type IN ('ip', 'host')),
    CONSTRAINT ck_allowlist_entity CHECK (
        (entity_type = 'ip' AND is_guarded_ip(entity)) OR (entity_type = 'host' AND is_host_token(entity))
    ),
    CONSTRAINT ck_allowlist_reason CHECK (btrim(reason) <> ''),
    CONSTRAINT ck_allowlist_source_sha256 CHECK (source_file_sha256 ~ '^[0-9a-f]{64}$')
);

-- Tra allowlist theo thực thể (tool hỏi "IP này có phải máy quét được duyệt?")
CREATE INDEX ix_allowlist_entity ON allowlist (entity, kind);

-- =====================================================================
-- 3. Audit (hàm audit_row của 0002 / 0005); script chạy không có actor ⇒ actor_role = 'system'
-- =====================================================================
CREATE TRIGGER trg_assets_audit AFTER INSERT OR UPDATE OR DELETE ON assets
    FOR EACH ROW EXECUTE FUNCTION audit_row('host');
CREATE TRIGGER trg_allowlist_audit AFTER INSERT OR UPDATE OR DELETE ON allowlist
    FOR EACH ROW EXECUTE FUNCTION audit_row('kind', 'entity_type', 'entity');

-- =====================================================================
-- 4. Quyền (0005): app chỉ đọc; ghi bằng user chủ qua scripts/import_assets.py
-- =====================================================================
GRANT SELECT ON assets, allowlist TO alertsense_app;
GRANT EXECUTE ON FUNCTION is_host_token(text), is_guarded_ip(text), all_guarded_ips(text[]) TO alertsense_app;
