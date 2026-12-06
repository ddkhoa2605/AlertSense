-- Chạy một lần khi volume Postgres còn trống.
-- DB "alertsense" (dữ liệu ứng dụng) đã được tạo qua POSTGRES_DB;
-- Langfuse cần một DB riêng để migration của nó không đụng bảng của nhóm.
CREATE DATABASE langfuse;
