# Correlation: gom cụm thành sự cố, sắp tactic theo kill-chain (D2.1)

Correlation nối các cụm thuộc cùng một đợt tấn công thành **sự cố**, để routing biết một cụm trông vô hại có nằm
trong chuỗi tấn công nhiều bước không (MVP 6.6; routing quy tắc 2: sự cố ≥ 2 tactic ATT&CK thì Tier-2). Tất định,
không gọi LLM.

| | |
| --- | --- |
| Code | `src/correlation/tactics.py` (bảng tactic), `src/correlation/engine.py` (`correlate`) |
| Lệnh | `python -m src.correlation --split dev` → `incidents/dev.jsonl` + `reports/d2.1_incidents_dev.md`; thêm `--db` để nạp bảng `incidents`, `incident_clusters` |
| Dùng ở | API triage và eval harness (tính lúc khởi động, khoảng 1 giây trên dev), truyền `incident_tactics` vào routing |
| Test | `tests/test_correlation/` |

## Cách gom

1. **Tactic của cụm** lấy từ `rule.mitre` của các alert trong cụm qua bảng `TECHNIQUE_TACTIC`, cộng chữ ký Suricata
   quét (`ET SCAN`, Nmap) là trinh sát.
2. **Cụm có tín hiệu** (ít nhất một tactic) nối với nhau khi chung thực thể (host, IP nguồn hoặc user, trong cùng
   kịch bản) và cách nhau không quá 2 giờ. Nối bắc cầu.
3. **Cụm không có tín hiệu** gắn vào sự cố sớm nhất chung thực thể và nằm trong `[first - 2 giờ, last + 2 giờ]`
   của sự cố, nhưng không làm cầu nối và không kéo dài sự cố.
4. Tactic của sự cố là hợp tactic của các cụm tín hiệu, sắp theo thứ tự kill-chain ATT&CK.

## Quyết định

| # | Vấn đề | Chọn | Lý do |
| --- | --- | --- | --- |
| K1 | ATT&CK gán một kỹ thuật cho nhiều tactic (T1078 thuộc 4 tactic) | Mỗi kỹ thuật một tactic chính, bảng tự soạn | Đếm đủ tactic thì mọi lần đăng nhập đã là "chuỗi 4 tactic" và quy tắc 2 đưa mọi cụm lên Tier-2 |
| K2 | Kỹ thuật bắn trên hoạt động thường ngày | Không tính T1078 (Valid Accounts) và T1021 (Remote Services) | Dev có 28.344 alert Dovecot đăng nhập thành công mang T1078; đó là nhiễu nền, không phải bước tấn công |
| K3 | Wazuh gắn nhãn MITRE lệch nghĩa | Rule 5706 (dò cổng SSH) tính là trinh sát, không phải lateral movement | `docs/label_definitions.md` ca 1 |
| K4 | Kỹ thuật chưa có trong bảng | Bỏ qua, liệt kê trong báo cáo để bổ sung | Không đoán tactic; dev hiện không có kỹ thuật nào ngoài bảng |
| K5 | Nối theo host làm máy bận (máy mail) gộp mọi thứ nhiều ngày thành một sự cố | Chỉ cụm có tín hiệu được nối và kéo dài sự cố; cụm nhiễu chỉ gắn vào | Có test: đăng nhập liên tục giữa hai đợt tấn công cách 6 giờ không biến chúng thành một chuỗi |
| K6 | Thực thể khác kịch bản trùng token | Thực thể gồm cả kịch bản | Mỗi kịch bản AIT-ADS là một testbed riêng |
| K7 | "≥ 2 tactic nối tiếp" (MVP 6.6) | Đếm số tactic khác nhau của sự cố; tactic lưu theo thứ tự kill-chain | Routing chỉ cần số lượng; thứ tự để hiển thị chuỗi |
| K8 | Sự cố tính lúc nào | Lúc khởi động API / eval, trên toàn tập cụm; `--db` ghi bảng khi cần | Nhanh (khoảng 1 giây trên dev); tránh lệch giữa file và DB |
| K9 | Bỏ T1078 làm chuỗi "dò mật khẩu → đăng nhập thành công" (TP-CRITICAL, `label_definitions.md` mục 2) chỉ có một tactic, không chạm quy tắc 2 (review #109) | Không tính T1078 có điều kiện; chặn chuỗi này ở policy `mail_auth` (slot "đăng nhập thành công sau thất bại", A2.2) | Đo trên dev: nếu tính T1078 là Initial Access khi sự cố đã có Credential Access, 24 / 28 sự cố chỉ có Credential Access thành 2 tactic, và cả 24 toàn cụm BENIGN (đăng nhập sai rồi đúng của user thật, ca 8). Hiện chưa gây hại: rule đăng nhập thành công nằm ngoài family nên không bao giờ được gợi ý đóng |
| K10 | Nối theo user có thể nối hai host không liên quan chỉ vì cùng `root` / `www-data` trong 2 giờ | Giữ nối theo user | Hướng sai là thêm Tier-2, không bỏ sót; dev chưa thấy hậu quả. Có test ghi lại hành vi này |

## Kết quả trên dev (5.039 cụm)

> **Thiết kế trên dev, đo trên dev.** Bảng `TECHNIQUE_TACTIC`, danh sách kỹ thuật nhiễu, cửa sổ 2 giờ và quy tắc 5706
> đều viết sau khi xem dev, nên các số dưới đây chứng minh bảng khớp dev, không chứng minh tổng quát. Khi có nhãn
> validation, chạy `python -m src.correlation --split val` **chỉ để đo**; kỹ thuật chưa có trong bảng của val được ghi
> lại, không phải lý do để sửa bảng ngay.

- 32 sự cố; **2 sự cố có ≥ 2 tactic**, đều là chuỗi tấn công thật: `inc-russellmitchell-9` (24/01 03:56–04:38) và
  `inc-shaw-15` (29/01 14:38–15:21), cùng đi Reconnaissance → Initial Access → Privilege Escalation → Discovery.
- Hai sự cố này chứa 55 / 56 cụm MALICIOUS của dev và 28 cụm BENIGN.
- Eval D trên 53 cụm family (`python -m src.evaluation run --config D --split dev`): 0 FN; gợi ý đóng 35 / 35 đúng; FP
  reduction 85,4% (trước correlation 90,2%: 2 cụm benign trùng chuỗi tấn công giờ lên Tier-2 thay vì gợi ý đóng).
- Hệ quả cho routing: cả 9 cụm TP của dev vào Tier-2 (`high_severity`), và 3 / 7 cụm NEEDS_EVIDENCE mang
  `high_severity` thay vì `needs_evidence` (UI hiện dữ liệu còn thiếu theo `verdict.label`, `docs/routing.md` Q13).
  Đường TP → Tier-1 (quy tắc 6) không còn được thử trên dev, nên ngưỡng `tier2_min_rule_level`,
  `out_of_family_min_confidence` phải hiệu chỉnh trên validation.

## Giới hạn

- Bảng tactic soạn từ kỹ thuật có trong dev; validation / test có thể có kỹ thuật mới (báo cáo sẽ liệt kê).
- Cửa sổ 2 giờ cố định; chưa có trọng số theo thực thể (một IP quét toàn mạng nối nhiều host).
- Chuỗi "dò mật khẩu → đăng nhập thành công" chưa bắt được qua quy tắc 2 (K9); cần policy `mail_auth`.
- API tính sự cố lúc khởi động trên toàn tập cụm (khoảng 1 giây với 5.039 cụm dev); trỏ `clusters_path` vào tập lớn
  hơn thì khởi động chậm theo.
- LLM tóm tắt sự cố (MVP 6.6) chưa làm.
