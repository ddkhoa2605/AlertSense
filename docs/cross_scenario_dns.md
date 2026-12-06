# DNS đủ câu truy vấn (#189 / #209) và hai chế độ context: kết quả ghép thử (04/12)

**Trạng thái: chưa merge.** Ghép thử #209 (`078cd7b`) và #189 (`640701b`) lên nhánh đợt A trên máy local, re-normalize
dev / val ở thư mục tạm. Không đổi nhánh nào trên GitHub. Các số dưới đây là bản **local, chưa phải R0**. Cấu hình D
(tất định, không LLM), `--scope all`, `--classifier off`. Không đọc dữ liệu test.

## 1. Kết quả

| Bản chạy | dev NE | dev gợi ý đóng (benign) | dev TP / 56 attack | attack bị đóng | val NE / 75 | val gợi ý đóng, mọi cụm |
|---|---:|---:|---:|---:|---:|---:|
| `AIT_ADS_ONLY`, trước DNS (A4b) | 4.126 (81,9%) | 864 | 48 | 0 | 49 | 278 |
| `AIT_ADS_ONLY`, sau #209 + #189 + R48 | 4.126 (81,9%) | 864 | 48 | 0 | 49 | 278 |
| `CONTEXT_APPROVAL_WHAT_IF` (giả định duyệt 2 mirror) | 3.779 (75,0%) | 1.211 | 48 | 0 | 49 | 280 |
| Độ nhạy: what-if + giả định duyệt `oath.cloud` và resolver | 3.453 (68,5%) | 1.537 | 48 | 0 | 49 | 280 |

- **Mặc định: 0 cụm đổi quyết định.** Từ A4b, `oath.cloud` là `INFERRED` và không resolver nào `AUTHORIZED`, nên có đủ
  danh sách câu truy vấn cũng chưa giải thích được alert nào. Con số "164 BTP" ghi ở #189 đo trước A4b, không còn đúng
  cho chế độ mặc định.
- **What-if mirror:** dev +347 cụm benign được gợi ý đóng (343 `tls_noise`, 4 `infra_noise`), val +2 cụm không nhãn.
- **Dòng độ nhạy không phải một chế độ đánh giá.** Nó coi mọi `dst_ip` nội bộ nhận câu hỏi `*.oath.cloud` là resolver đã
  duyệt (6 cặp scenario / IP, chỉ 2 cặp có sẵn trong CMDB). Nó cho thấy đường DNS chạy trọn từ raw tới routing: dev thêm
  326 cụm benign (324 `tls_noise`, 2 `suricata_mixed`), val 0. Đây là trần có điều kiện; muốn hưởng phải có bằng chứng
  phê duyệt riêng cho miền và cho từng resolver.

## 2. Chuỗi raw → normalized → tool → slot → verifier → routing

| Chặng | Kiểm |
|---|---|
| raw | dev / val: mọi gói có `data.dns.query` đều đúng 1 câu, đọc đủ (russellmitchell 18, shaw 114, santos 25.793 alert) |
| normalized | 0 alert lệch cặp tên–kiểu; `dns_query` luôn bằng câu đầu của list. So với bản A1d chỉ đổi `dns_queries`, `dns_rrtypes`, `untrusted_fields` (và `dns_queries_status` ở R48) |
| guard | token hoá và quét injection trên từng phần tử của list |
| tool | `allowlisted_dns` đòi list không rỗng, cùng độ dài, mọi câu thuộc miền đã duyệt; test mới đi từ raw qua guard tới tool |
| slot → verifier → routing | chỉ đi hết được ở dòng độ nhạy (326 cụm tới gợi ý đóng) |

Dữ liệu dev / val **không có** gói nhiều câu, list rỗng, gói hỏng hay quá trần. Các nhánh đó chỉ được kiểm bằng test tổng
hợp.

## 3. R48: `null` phải nói được vì sao

#189 trả `dns_queries: null` cho mọi trường hợp không đủ dữ liệu. R48 thêm `dns_queries_status`, không đổi hành vi tool:

| Giá trị | Nghĩa | `dns_queries` |
|---|---|---|
| `COMPLETE` | đủ mọi câu | list |
| `EMPTY` | `dns.query: []` | null |
| `ABSENT` | không có `dns` hoặc `dns.query` | null |
| `MALFORMED` | sai kiểu, phần tử hỏng, dạng lai | null |
| `TRUNCATED` | quá 32 câu, bỏ cả list | null |

Chỉ `COMPLETE` đi cùng list, và list đó không rỗng (`check` chéo trong `contracts.py`). Vắng trường (normalized cũ) nghĩa là không biết.
`EMPTY` không trả `[]` để không nơi dùng nào đọc list rỗng thành "mọi câu đều đã duyệt".

Cùng patch R48 sửa một lỗi đã có trên `main`: câu đầu có `rrname` không phải chuỗi vẫn được chép vào `dns_query`, làm guard
ném lỗi và dừng ingest; nay trường đó là null. Dev / val không có gói như vậy.

## 4. Hash để khoá (sha256 của nội dung normalized đã giải nén)

| Scenario | Có R48 | Không R48 (chỉ #209 + #189) |
|---|---|---|
| russellmitchell | `146cee593d3fc7eff66137b2df81db4653efa2eae90ab16ffa94d48177bd0b78` | `b59f7927d2907cecc2f339ce2c7776ef76fde2b269f68c94bc1425fe10f2cb38` |
| shaw | `2ccdcba4f2020768f7ad35b6783f48d7254f12b9cca9e70ea49b8b4ed13c2491` | `11f22ce02e17057d5e78b45452a34c7995d06afdc13c9e8c8d4e48ff844ca520` |
| santos | `ff4fc587a1b055f3757ba382c1f6d3669f27b10d42cd1fc60d42aa58f1e5b34d` | `6993cdc7a11072a6104c51877de356640074f5b0ceb6ddf26db7de1956a590cf` |

Số alert, cụm và nhãn ở mọi chặng không đổi. Hash phụ thuộc khoá giả danh và mapping của máy này; sau khi merge, người
chạy R0 re-normalize rồi sinh lại `docs/manifest_ait.json`.

`transitions_*.csv` (cụm kèm source alert ID) và patch R48: `docs/evidence/cross_scenario_a/`.

## 5. Thứ tự merge (chốt 04/12) và việc cần người khác

1. #209 (đã được Hạnh và Quân approve), qua CI hiện hành.
2. #189: còn `CHANGES_REQUESTED` của Dương dù đã có commit sửa; Dương hoàn tất review rồi merge.
3. PR đợt A: rebase lên `main` mới, gộp xung đột A1d với #189 ở 4 file (giữ cả trường TLS và hai list DNS), chạy lại test và transitions rồi mới merge.
4. R48 thành commit / PR riêng; Hạnh thêm kiểm tra nhãn what-if trong `compare` trước khi dùng kết quả để quyết release.
5. Re-normalize dev / val trên đúng commit đã merge, khoá hash, Hạnh chạy R0, rồi mới chốt candidate freeze. Không trộn số của hai phiên bản dữ liệu.

Nếu #189 không được duyệt kịp trước freeze 08/12 thì R0 chạy trên normalize ổn định đã xác định, ghi DNS / R48 là phần chưa vào bản freeze.

| Ai | Việc |
|---|---|
| Dương | review lại #189; xem schema / coverage DNS, R48, tương thích tool và guard |
| Hạnh | R0 sau khi khoá normalize; xác nhận `src/evaluation/whatif.py` (thuộc phần eval); `compare` từ chối thư mục có `context_mode.json` |
| Quân | review matcher mirror và điều kiện `AUTHORIZED` cho Canonical / OISF; trường mới trong mapping OpenSearch |
| Chủ hạ tầng / nhóm | bằng chứng phê duyệt hai mirror; riêng cho `oath.cloud` và từng resolver. Không lấy nhãn benign hay tên miền quen thuộc làm phê duyệt |
