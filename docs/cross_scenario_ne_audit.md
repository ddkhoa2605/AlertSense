# Audit NE sau A2 + A4b: đường đóng nào khôi phục được (04/12)

Chỉ đọc và mô phỏng, **không đổi code hay policy**. Thiết kế trên dev; val chỉ đếm. Chưa phải R0.

## 1. 347 cụm dev mất đường đóng ở A4b (đều benign)

| Family | Cụm | Nguyên nhân duy nhất | Quan hệ của alert chặn với cụm |
|---|---:|---|---|
| tls_noise | 343 | alert APT tới `canonical_ubuntu` **và** `oisf_suricata_ppa`, chưa AUTHORIZED | đều do client tự gửi tới đầu mút thứ ba |
| infra_noise | 4 | cùng hai mirror, trong và quanh cụm | |

- Cả 5.672 alert chặn có đường dẫn kho APT. Mỗi cụm TLS cần **cả hai** mirror.
- Chạy pipeline thử với hai mục nâng lên AUTHORIZED (bản chép tạm): dev NE 81,9% → 75,0%, gợi ý đóng benign 864 → 1.211,
  recall TP attack 48 / 56 không đổi, 0 attack bị đóng; val thêm 2 gợi ý đóng (cụm không nhãn).
- Không có evidence nào trong raw thay được phê duyệt: Host, đường dẫn, User-Agent do client đặt; chỉ `dst_ip` thuộc dải
  nhà cung cấp công bố, chính là nội dung của mục allowlist.

## 2. `tls_noise` còn NE trên dev (3.671 cụm)

| Nhóm | Cụm | Cần gì |
|---|---:|---|
| Alert chặn chỉ là nền, có DNS TLD | 1.710 | danh sách query đầy đủ (#189 / #209) **và** phê duyệt miền, resolver, mirror |
| Có alert chặn ngoài nền (31101, 5715, `.ga`, HTTP / SMTP bất thường…) | 1.416 | giữ NE |
| Alert chặn chỉ APT | 371 | 343 ở mục 1; 28 tới `ppa.launchpad.net/ondrej/php` (PPA cá nhân, giữ chặn) |
| Truy vấn không chạy được (cửa sổ, thiếu IP) | 96 | không có dữ liệu |
| Nguồn BROAD | 78 | giữ |

- **Đường giải thích DNS hiện không thể chạy**: toàn bộ 13.253 alert DNS chặn trong normalized thiếu `dns_queries`.
- Trần của đường DNS với miền duy nhất có căn cứ (`oath.cloud`): 247 cụm (thêm 77 cụm vượt trần 20 alert), tính theo câu
  query đầu, chưa chạy pipeline. Phần còn lại hỏi các miền không có nguồn công bố chủ sở hữu (`avct.cloud`, `cpx.to`…).
- Resolver của shaw (nơi nhận phần lớn query) không phải agent trong dữ liệu.

## 3. Sửa kết luận A7: độ phủ client

Mọi client TLS đều dùng địa chỉ riêng (không có client bên ngoài). Chia theo khả năng quan sát, đếm cụm TLS-only:

| Lớp client | russellmitchell | shaw | santos |
|---|---:|---:|---:|
| a. Agent có hostname (đã ánh xạ) | 332 | 0 | 0 |
| b. Là `agent.ip` nhưng agent chỉ gửi log Suricata | 0 | 803 | 2.324 |
| c. Không bao giờ là `agent.ip`, chỉ cảm biến khác thấy | 843 | 1.722 | 0 |

Báo cáo A7 trước ghi "0 client santos ánh xạ được" và "AIT-ADS không có trường nối giao diện với host". Điều đó chỉ đúng
với cách dựng ánh xạ đòi hostname. Với lớp b, `agent.ip` chính là IP client. Nhưng agent đó không có log máy (chỉ
`eve.json` / `fast.log`), nên truy hồi theo host không thêm được quan sát nào. Plan v11 loại ánh xạ học từ cảm biến, nên
nhận lớp b là đổi luật.

Ứng viên A7 trên dev (mô phỏng, chưa qua verifier / routing):

| Chấp nhận lớp | Nếu có `dns_queries` | Chỉ cụm không dính DNS (hiện tại) |
|---|---:|---:|
| a | 109 | 28 |
| a + b | 374 | 60 |
| a + b + c | 2.130 | 440 |

Cột giữa là trần: giả định mọi alert DNS qua kiểm khi có đủ query. Lớp b và c đóng cụm chỉ dựa trên quan sát mạng.
Rủi ro C2 qua TLS 443 không có tín hiệu khác vẫn nguyên.

## 4. Phần A2 làm mất

| Nhóm | Kết quả kiểm |
|---|---|
| 20 cụm tls / infra thành BROAD | 3 đến 50 `dst_ip` thật; không do cộng IP với host, không do chiều trả về |
| 17 cụm web_scan (shaw) | 15: dữ liệu phủ đủ cửa sổ nhưng host im trong 60 phút (alert kế tiếp sau ít nhất 1,4 giờ); 2: cửa sổ vượt dữ liệu |

15 cụm chỉ khôi phục được nếu đổi luật Admissibility (coi nguồn log còn sống khi có alert trước và sau). Luật này dùng
chung cho mọi family; lợi ích tối đa 0,3 điểm NE.

## 5. Ngoài family

NE benign ngoài family chủ yếu là đăng nhập Dovecot / PAM (9701: 92; 9705: 39; 5503: 38; 2501: 36) và ClamAV chưa
suppress (52507: 60). Chưa đo khả năng giải thích từng nhóm.

## Cần người xác nhận

| Ai | Việc |
|---|---|
| Khoa | báo hai chế độ (AIT-ADS-only và có context được phê duyệt)? ai phê duyệt hai mirror; có đổi luật ánh xạ A7 cho lớp b, c không |
| Khoa / Hạnh | #189 / #209 (`dns_queries`) trước R0 hay sau |
| Quân | mục allowlist nếu được nâng `AUTHORIZED` |
