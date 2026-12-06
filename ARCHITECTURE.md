# Kiến trúc AlertSense

Tài liệu kiến trúc đầy đủ nằm ở [docs/architecture.md](docs/architecture.md):

- Sơ đồ thành phần hiện trạng MVP (vẽ theo code `src/`)
- Sơ đồ thành phần đích 13/12 (theo plan nhóm M1–M8)
- Luồng dữ liệu một cụm: nguồn → pre-triage → triage → routing → analyst → feedback → policy
- Bảng thành phần, hợp đồng `contracts/` và chênh lệch MVP → đích

File này chỉ là lối vào. Khi tài liệu mâu thuẫn với code thì code thắng (xem [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md)).
