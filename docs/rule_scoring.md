# Chấm điểm rule trên dev (A1.4, L4)

**Trạng thái: bản nháp của Khoa (A), 17/11, sửa 18/11 sau khi kiểm lại family (mục 3, 5). Chờ Dương (D1.5) chấm độc lập rồi họp 30 phút chốt cột `final_*`.**
Đầu ra cho A1.5 (`docs/families.md`), A1.8 (`policies/web_scan.yaml`), D1.8 (suppression list).

- Bảng: [`docs/rule_scoring.csv`](rule_scoring.csv) (có điểm nháp của A); bản trống cho Dương: [`docs/rule_scoring_D.csv`](rule_scoring_D.csv).
- Sinh bằng `python -m src.analysis.rule_scoring` từ `labels/dev/l1.csv` (B1.6) và `clusters/dev.jsonl` (B1.4). Chạy lại khi L1 hoặc cụm đổi: cột số liệu tính lại, cột điểm người chấm giữ nguyên. Test `test_committed_sheet_in_sync_with_dev_data` đỏ nếu quên chạy lại.
- **Chỉ dùng dev** (russellmitchell, shaw). Script từ chối cụm không thuộc dev.

## 1. Đơn vị chấm

Một dòng là một nhóm **cụm** theo `key.rule_id`; riêng rule 86601 tách theo chữ ký đầu tiên của cụm (chữ ký nhiều alert nhất). Dev có 33 nhóm, nằm trong khoảng 30–40 của plan.

Tính theo cụm, không theo alert, vì sản phẩm triage cụm. Hai số này có thể lệch rất xa: rule 31101 có 99,4% alert là tấn công nhưng chỉ 8 / 40 cụm (20%) là MALICIOUS. Cột `malicious_clusters` của `stats/rules_dev.csv` (B1.6) với 86601 cũng không dùng được để chấm: một cụm 86601 thường có nhiều chữ ký (3.774 / 3.852 cụm dev), nên chữ ký vô hại vẫn bị đếm là "có trong cụm MALICIOUS" (ví dụ `TLS invalid record type`: 0 alert tấn công nhưng 2 / 2 cụm MALICIOUS).

## 2. Bốn tiêu chí (1–3 điểm, tổng 4–12)

Plan A1.4 nêu bốn tiêu chí; đặc tả MVP mục 8 ghi "năm tiêu chí, ưu tiên rule có nhãn lẫn" nhưng không liệt kê, kế hoạch dữ liệu (L4) cũng chỉ nêu bốn ý tương ứng. Bảng này dùng bốn tiêu chí của plan và đưa "ưu tiên nhãn lẫn" vào tiêu chí 2.

| Tiêu chí | Ai chấm | 3 | 2 | 1 |
| --- | --- | --- | --- | --- |
| `s_volume` Khối lượng | Tự động | ≥ 30 cụm | 5–29 cụm | < 5 cụm |
| `s_mix` Nhãn theo cụm | Tự động | Lẫn: có cả cụm MALICIOUS và BENIGN (điều tra hơn được baseline R) | Chỉ MALICIOUS (cần bắt, nhưng R đã bắt được) | Chỉ BENIGN (thuộc suppression hơn là family) |
| `question` Câu hỏi quyết định | Người chấm | Có 1–2 câu trả lời dứt khoát TP / benign | Có câu hỏi nhưng phải kết hợp nhiều câu | Không có câu phân biệt (chữ ký giao thức không payload, log thường lệ) |
| `tool` Tool trả lời được | Người chấm | `log_search` / `related_alerts` trên trường đã có trong NormalizedAlert | Cần CMDB / TI giả lập (D1.2) | Cần dữ liệu không có: trường chưa parse, payload, AMiner. Không tính `full_log`: là trường untrusted, không được làm tham số query (R7) |

Tổng = `s_volume + s_mix + question + tool`. Điểm cao chưa đủ để chọn: rule được chọn phải ghép được vào family theo 4 điều kiện của A1.5 (cùng thực thể trung tâm, cùng câu hỏi, cùng slot quyết định, cùng chiều suy luận).

## 3. Kết quả nháp (cột A)

**13 rule được chọn** (`selected = yes`): `web_scan` 8, `privilege_escalation` 5.

| Family | Rule chọn | Slot quyết định (gợi ý cho A1.5, A1.8) |
| --- | --- | --- |
| `web_scan` | 31101, 31151, 30305, 30306, 31104, 31122, 31516, 86601 `ET SCAN Possible Nmap User-Agent Observed` | Cần **2 slot**: `user_agent` (chỉ áp cho rule có trường UA: 31101, 31151, 31104, 31122, 31516, Nmap UA) và "cùng nguồn đang quét" qua `related_alerts` (áp cho mọi rule; 30305, 30306 không có UA / url) |
| `privilege_escalation` | 5304, 5402, 5403, 5501, 5502 | Với 5501 / 5502: slot theo `rule_id` "phiên mở qua `su` / `sudo` hay `sshd`" (trường `process`). Với 5304 / 5402 / 5403: người thực hiện (`src_user`), host đã có bước tấn công trước chưa |

- Phủ **39 / 56 cụm tấn công** của dev. Phần còn lại: 5706 (11 cụm, mục 4) và chữ ký giao thức Suricata do nmap gây ra (6 cụm), xử lý bằng template ngoài family (A2.1).
- Ba rule có **đủ cả hai lớp nhãn** trên dev: 31101, 5501, 5502. Các rule chọn còn lại chỉ có cụm MALICIOUS: test benign cho chúng (A1.8) phải tự tạo, và FP thật chỉ đo được trên validation.
- **`mail_auth` hoãn** (plan A1.5: "nếu đủ dữ liệu"): cả 5 rule (9701, 5503, 5551, 9705, 9751) có 0 cụm MALICIOUS trên dev, nên không viết được test TP; 9701 thiếu `src_ip` / `user`; chiều suy luận lệch nhau (9701 là đăng nhập thành công, các rule kia là thất bại). Các rule này dùng template ngoài family; 9701 thành ứng viên suppression nếu D1.8 xác nhận validation cũng 0 cụm tấn công.
- Rule chọn + ứng viên suppression phủ **97,1% cụm benign** của dev, trên ngưỡng 60% của B1.6b; phụ thuộc gần hết vào suppression (mục 4), cần D1.8 duyệt.
- DNS (`ET INFO Observed DNS Query to .cloud / .biz / .to TLD`, `.ga`) để ngoài family theo MVP 6.4; dev không có cụm dnsteal.

## 4. Những điểm đã kiểm trên dữ liệu dev

| # | Phát hiện | Hệ quả |
| --- | --- | --- |
| 1 | **Suppression TLS invalid phải xét MỌI chữ ký của cụm.** Cụm có mọi chữ ký là `TLS invalid handshake / record/traffic`: 3.715 cụm, 0 MALICIOUS (74,6% benign dev). Cụm chỉ cần "có chứa" chữ ký đó: 3.771 cụm, **5 MALICIOUS** (nmap, ca 4 của `label_definitions.md`) | A1.5 ghi điều kiện "mọi chữ ký"; D1.8 duyệt đúng điều kiện này |
| 2 | **Dovecot 9701 không có `src_ip` / `user` sau chuẩn hoá**, chỉ có `full_log` (untrusted). 9701 là nguồn nhiễu lớn nhất (28.344 alert, 92 cụm) | `mail_auth` chưa có tool nào trả lời "đăng nhập từ IP lạ / user lạ". **Hạnh (B1.3)** cần parse `rip` / `user` của dovecot; chưa có thì `tool = 1` và giá trị của `mail_auth` thấp |
| 3 | **5706 (sshd scan): 11 / 11 cụm MALICIOUS nhưng cả 11 chỉ nhờ luật R2** của L1, không có `event_label` | Baseline R bắt được hết, điều tra ít giá trị; nhãn phụ thuộc R2 (đã sửa ở PR #86). Để ngoài family |
| 4 | **Chữ ký tấn công của Suricata chỉ có ở russellmitchell** (Nmap UA, SMTP invalid, TLS SSLv2) | Policy viết từ dev có thể không tổng quát; kiểm lại trên validation (chỉ đo metric) |
| 5 | **31101: russellmitchell 7 / 7 cụm MALICIOUS, shaw 1 / 33.** Shaw có request đi qua gateway / NAT (`docs/data_notes.md` mục 2) | Đây là rule "nhãn lẫn" đáng giá nhất; câu hỏi quyết định phải dựa vào User-Agent và hành vi, không chỉ `src_ip` |
| 6 | 30305, 31151: một nửa số cụm MALICIOUS chỉ nhờ luật R1 nmap | Test case của `web_scan` (A1.8) nên có cả cụm nhận diện qua User-Agent Nmap |
| 7 | 5715 (sshd auth success): 0 MALICIOUS ở dev nhưng là bước "đăng nhập thành công sau dò" (CRITICAL) ở kịch bản khác | Không chọn vì dev không có ca dương để viết test; ghi cho A2.1 |
| 8 | ID rule su / sudo lấy từ dev: 5304 (su), 5402 (sudo lên root), 5403 (lần đầu sudo) | Dùng cho selector `privilege_escalation` (A1.5 yêu cầu không đoán ID) |
| 9 | **31101: User-Agent tách khá tốt nhưng không đủ.** 32 / 32 cụm BENIGN có UA trình duyệt, 5 / 8 cụm MALICIOUS có UA máy quét, **3 / 8 có UA `-`** | `web_scan` cần slot thứ hai "cùng nguồn đang quét" |
| 10 | **5501 / 5502 tách theo `process`:** cụm MALICIOUS là phiên mở / đóng qua `su` / `sudo`, cụm BENIGN đều qua `sshd`, cùng một user. Mọi cụm 5502 đi cặp với cụm 5501 cùng host, cùng nhãn | Slot theo `rule_id` cho 5501 / 5502 |
| 11 | **Chỉ 31101, 5501, 5502 có đủ hai lớp nhãn trên dev**; mọi rule khác baseline R (nhãn đa số của rule) đúng 100% trên dev | Dev phân biệt được C / D với R rất ít; kết luận ablation phải dựa trên validation / test, báo cáo riêng nhóm rule nhãn lẫn (MVP 10.1) |

## 5. Gom family có làm giảm chất lượng đánh giá không

So family policy với câu hỏi theo từng rule chính là phép ablation D với C (MVP 10.1), nên gom family không làm lệch đánh giá. Với dữ liệu dev, gom family tốt hơn: mỗi rule chỉ có 1–8 cụm MALICIOUS, policy riêng từng rule sẽ khớp theo 1–2 ví dụ; gom lại thì `web_scan` có 30 cụm MALICIOUS và 32 cụm BENIGN để thử entailment, và ít policy phải duyệt hơn.

Ba rủi ro và cách chặn:

| Rủi ro | Hậu quả với chỉ số | Cách chặn |
| --- | --- | --- |
| Rule không có trường cho slot quyết định (30305, 30306 thiếu UA) | UNRESOLVED → NEEDS_EVIDENCE giả, FP reduction giảm không vì agent kém | Khai báo `rule_ids` cho slot; thêm slot thứ hai áp cho mọi rule |
| Một rule lấn át family (32 / 32 cụm BENIGN của `web_scan` là 31101 ở shaw) | Chỉ số family thực chất là chỉ số 31101 | Báo cáo theo rule (B2.1) và theo kịch bản |
| Mất sắc thái riêng của rule (5501 / 5502 `su` với `sshd`) | Sai nhãn ở rule có tín hiệu riêng | Dòng entailment điều kiện theo `rule_id` (plan 3.4) |

Để so D với C công bằng, cấu hình C phải có template theo rule cho đúng các rule này (A2.1); nếu C chỉ dùng câu hỏi chung thì phép so lệch về phía D.

## 6. Quy trình chốt

1. Dương điền `D_question`, `D_tool` trong `docs/rule_scoring_D.csv` **trước khi mở cột A**.
2. Chép cột D sang `docs/rule_scoring.csv` (cùng khoá `rule_id`, `signature`), chạy lại `python -m src.analysis.rule_scoring` để tính `D_total`.
3. Họp 30 phút: các dòng lệch ≥ 2 điểm ở `question` hoặc `tool` thì bàn trước; ghi `final_question`, `final_tool`, sửa `family`, `selected`, `note`.
4. Chạy lại script, chạy `pytest tests/test_analysis`, commit.

## 7. Việc cần người khác

| Người | Việc | Vì sao |
| --- | --- | --- |
| Dương (D1.5) | Chấm độc lập `docs/rule_scoring_D.csv`, họp chốt | Plan A1.4 |
| Dương (D1.8) | Duyệt suppression theo điều kiện "mọi chữ ký của cụm" cho TLS invalid; ClamAV 52507, SELinux 80730, APT User-Agent; Dovecot 9701 (nếu validation 0 cụm tấn công) | Mục 4.1, mục 3; phủ benign phụ thuộc phần này |
| Hạnh (B1.3) | Parse `rip` / `user` của dovecot (9701, 9705) vào `src_ip` / `user` | Mục 4.2; điều kiện để mở lại `mail_auth` |
| Hạnh (B1.6b) | Đo độ phủ benign với family nháp này | Plan B1.6b |
