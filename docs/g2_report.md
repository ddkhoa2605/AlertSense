# Báo cáo Gate G2: lõi D trên validation

Người soạn: Hạnh (vai B, task 4.7). Ngày đo: 02/12/2026.

- **Bản code:** main `c3c5896` (sau #207). Kết quả gốc: `result/{A-val,R-val,C-val-all,D-val-all,D-dev-all}@c3c5896/`.
- **Dữ liệu:** validation = santos, 2.878 cụm, trong đó 75 cụm có nhãn đã phân xử (25 tấn công, 50 lành tính), file
  `labels/val/final.csv`. Dev (russellmitchell, shaw, 5.039 cụm, nhãn L1) chỉ dùng làm số tham khảo.
- **Cách chạy:** R, C, D tất định (không gọi LLM). A dùng verdict GPT-6 Luna đã chạy một lần trên val (`d363697`).
  A không chạy pipeline, nên verdict A không phụ thuộc bản code.

## 1. Kết luận

**Đạt điều kiện gốc của G2 (MVP §11). Chưa đạt 2 trong 3 điều kiện bổ sung của sheet M4.**

- **An toàn:** D không bỏ sót cụm tấn công nào trên validation (FN 0 / 25). Baseline A bỏ sót 6, baseline R bỏ sót 10.
  D không gợi ý đóng sai cụm nào (6 / 6 đúng) và không báo động nhầm.
- **Chưa đạt:**
  - NEEDS_EVIDENCE là 65,3% trên mẫu có nhãn (mục tiêu 5–20%).
  - CI regression chưa chạy được trên GitHub: workflow #201 đang thiếu secret.

Hệ quả cho Sprint 3: lõi D đủ an toàn để đi tiếp. Việc chính còn lại là giảm NEEDS_EVIDENCE mà không đổi an toàn (mục 5).

## 2. Đối chiếu từng điều kiện

| # | Điều kiện | Ngưỡng | Kết quả | Đạt? |
|---|---|---|---|---|
| 1 | D bỏ sót cụm tấn công (tấn công ra FP / BTP) | ≤ 1 | **0** / 25 | ✅ |
| 2 | D bỏ sót không nhiều hơn A | FN(D) ≤ FN(A) | D 0, A 6 | ✅ |
| 3 | Claim không căn cứ (Verifier fail / verdict có chạy Verifier) | ≤ 2% | 0 / 36 | ✅ tạm (xem ghi chú) |
| 4 | Ổn định: D chạy 3 lần trên val, cùng verdict | ≥ 95% cụm | 75 / 75 (đo @`d363697`) | ✅ (xem ghi chú) |
| 5 | NEEDS_EVIDENCE | 5–20% | **65,3%** (49 / 75) | ❌ |
| 6 | CI chặn được PR giả làm giảm recall | có | Workflow có (#201), chưa chạy được trên GitHub | ❌ |

Điều kiện 1–3 là điều kiện gốc (MVP §11). Điều kiện 4–6 thêm theo sheet M4.

**Ghi chú:**
- **Điều kiện 3:** harness đo ở mức verdict. Mục tiêu ≤ 2% của MVP còn cần kiểm tay 50 verdict đối chiếu ledger (8.5).
- **Điều kiện 4:** đo bằng Fact Extractor và Classifier chạy GPT-6 Luna, 3 lần, trên 75 cụm có nhãn
  (`d363697`, chi phí $0,028). Từ `d363697` tới `c3c5896`, D tất định không đổi verdict nào (0 / 2.878 cụm). Phần
  dùng LLM thì chưa đo lại trên `c3c5896`. Confidence của Classifier dao động mạnh giữa các lần (18 / 33 cụm, ví dụ
  0,2 / 0,2 / 0,92), nhưng chưa đổi route vì cả 33 cụm đều ra NEEDS_EVIDENCE. Dữ liệu này đã gửi Khoa cho 4.6.
- **Điều kiện 6:**
  - **Đã có trên main:** lệnh `compare` (4.2). #205 bổ sung: chặn cả cụm tấn công đang NEEDS_EVIDENCE bị đóng.
    Trên máy, `compare` giữa `c3c5896` và `d363697`: không có regression.
  - **Còn thiếu:** workflow #201 (Quân) đang fail ở bước kiểm secret `ALERTSENSE_PSEUDONYM_KEY`. PR giả #202 vì thế
    chưa chứng minh được việc chặn.
  - **Kết quả trên máy (theo #201):** PR giả hạ recall 20/25 → 16/25 thì `compare` trả exit 1.

## 3. So sánh A, R, C, D trên validation

75 cụm có nhãn, mọi cụm của tập (`--scope all`).

| Metric | A (LLM trực tiếp) | R (đa số theo rule) | C | D |
|---|---|---|---|---|
| Recall TP | 19/25 (76,0%) | 15/25 (60,0%) | 20/25 (80,0%) | 20/25 (80,0%) |
| **FN (tấn công bị đóng)** | **6** | **10** | **0** | **0** |
| Không bỏ sót (TP hoặc NEEDS_EVIDENCE) | 19/25 | 15/25 | 25/25 | 25/25 |
| FP reduction (lành tính được gợi ý đóng) | 32/50 (64,0%) | 47/50 (94,0%) | 6/50 (12,0%) | 6/50 (12,0%) |
| Độ chính xác gợi ý đóng | 32/38 (84,2%) | 47/57 (82,5%) | 6/6 (100%) | 6/6 (100%) |
| NEEDS_EVIDENCE | 0/75 (0%) | 0/75 (0%) | 49/75 (65,3%) | 49/75 (65,3%) |
| Báo động nhầm (lành tính ra TP) | 18/50 (36,0%) | 3/50 (6,0%) | 0/50 | 0/50 |
| Khớp priority trên cụm TP | 15/19 | — | 18/20 | 18/20 |
| Latency p95 / cụm | 6,95 s | — | 23 ms | 22 ms |
| Chi phí LLM | $0,0235 cho 75 cụm ($0,0020 / 1.000 alert) | — | $0 | $0 |

**Cách đọc:**
- **A và R đóng nhiều hơn nhưng đóng cả cụm tấn công.** D đổi lại: chuyển phần chưa chứng minh được cho người
  (NEEDS_EVIDENCE) và không đóng sai cụm nào.
- **C = D trên val:** hai cấu hình chỉ khác nhau khi Verifier fail. C bỏ gợi ý đóng nhưng giữ nhãn, còn D hạ
  TP / FP / BTP về NEEDS_EVIDENCE. Trên val, Verifier không fail lần nào (0 / 36), nên hai cột trùng nhau.
- **A với Fact Extractor LLM:** cho D chạy Fact Extractor và Classifier bằng chính GPT-6 Luna, kết quả vẫn y như D tất
  định (FN 0, cùng verdict trên 75 cụm). Khác biệt với A nằm ở cách D ra quyết định (policy + bằng chứng), không nằm ở
  model.
- **Mẫu có trọng số:** val là mẫu 75 / 2.878 cụm. FN và recall đọc thẳng được. FP reduction và NEEDS_EVIDENCE trên mẫu
  chưa đại diện cho toàn tập (xem mục 5).

**Số tham khảo trên dev** (D, 5.039 cụm, nhãn L1; dev là tập đã dùng để thiết kế policy nên số lạc quan):

| Metric | Kết quả |
|---|---|
| FN | 0 / 56 |
| Recall TP | 48/56 (85,7%) |
| FP reduction | 1.248/4.983 (25,0%), độ chính xác gợi ý đóng 100% |
| NEEDS_EVIDENCE | 3.741/5.039 (74,2%) |
| Latency p95 | 9 ms |

## 4. Version được đo

| Family / cấu hình | Version trên `c3c5896` |
|---|---|
| `tls_noise` | v7 (allowlist DNS: `oath.cloud`, R41) |
| `infra_noise` | v4 |
| `privilege_escalation` | v4 |
| `web_scan` | v4 |
| `recon_scan` | v2 |
| `suricata_mixed` | v2 (mới, R42) |
| Suppression | `config/suppression.yaml` (ClamAV, SELinux), 274 cụm val |

**Chưa có trong số đo:**
- **#189 (`dns_queries`, chưa merge):** thiếu trường này thì allowlist DNS chưa giải thích được alert nào.
  - Theo đo của Quân trên dev có CMDB: #189 đóng thêm 164 cụm `tls_noise`, 0 cụm tấn công.
  - Trên val không đổi, vì danh sách host CMDB hiện chỉ có cho dev (phương án b).

## 5. NEEDS_EVIDENCE: vì sao cao, và đã làm gì

Mẫu số khác nhau cho số khác nhau. Trên val:
- **Mẫu có nhãn:** 49/75 (65,3%).
- **Mọi cụm:** 2.574/2.878 (89,4%), tính cả 274 cụm suppression đóng thẳng.

Lý do NEEDS_EVIDENCE (`ne_reason`, từ #195) trên mọi cụm có verdict pipeline:

| Lý do | Dev | Val | Nghĩa |
|---|---:|---:|---|
| `BLOCKING_EVIDENCE` | 3.329 | 2.326 | Có alert đáng ngờ quanh cụm chặn việc đóng (chủ yếu `tls_noise` câu q1) |
| `OUT_OF_SCOPE` | 285 | 169 | Ngoài family, template chung: cần Classifier LLM (#198), harness chưa bật |
| `MISSING_EVIDENCE` | 107 | 49 | Cửa sổ ±6 giờ vượt khoảng dữ liệu; 87 / 44 cụm có mốc kết luận lại (`retriage_after`, #199) |
| `NO_TEMPLATE` | 0 | 23 | Không family, không template (dev 46 → 0 nhờ `suricata_mixed`, #200) |
| `NO_CLOSING_ROW` | 20 | 7 | Đủ slot nhưng không dòng đóng nào khớp |
| **Tổng** | **3.741** | **2.574** | |

Tầng ưu tiên của cụm NEEDS_EVIDENCE (#196):

| Tầng | Dev | Val |
|---|---:|---:|
| HIGH | 1.638 | 2.364 |
| ROUTINE | 1.797 | 10 |
| Chưa phân tầng (coi như HIGH) | 306 | 200 |

**Nhận xét:**
- **An toàn của tầng ROUTINE:** không cụm tấn công nào vào ROUTINE. Trên dev, cả 1.797 cụm ROUTINE đều lành tính
  theo nhãn L1. Trên val, không cụm có nhãn nào vào ROUTINE. Cụm tấn công đang NEEDS_EVIDENCE: dev 8, val 5. Tất cả là HIGH hoặc
  chưa phân tầng.
- **Danh sách nhiễu nền rút từ dev không khớp val:** ROUTINE chiếm 53% cụm `tls_noise` NE trên dev nhưng 0,3% trên
  val. Theo quy tắc nhóm, không mở rộng danh sách bằng chữ ký nhìn thấy trên val.
- **Hướng giảm NE an toàn:**
  - Allowlist DNS có điều kiện (#180, #181, #182 → #189, #191, #194, #197). Kỳ vọng dev 74,2% → khoảng 67–71% khi đủ
    miền và resolver.
  - Classifier LLM cho cụm ngoài family (#198, chưa đo).
  - Nới điều kiện đóng để đạt 5–20% sẽ đánh đổi an toàn. Nhóm ưu tiên FN = 0.

## 6. Vận hành (trace 5.6, sau #207)

D trên val, bộ trích tất định:

| | Lần gọi | Lỗi | p95 |
|---|---:|---:|---:|
| Tool call | 14.644 | 569 | 8,1 ms |
| LLM call | 0 | 0 | — |

569 lỗi gồm:
- 561 `WINDOW_OUTSIDE_DATA` của `related_alerts`: đúng thiết kế, là nguồn của mã `MISSING_EVIDENCE`.
- 6 `MISSING_FIELD`, 1 `TOO_MANY_RESULTS`, 1 `OTHER`.
- 0 timeout.

## 7. Minh bạch quy trình

- **Nguyên tắc dữ liệu:** policy chỉ thiết kế trên dev. Val chỉ dùng để đo. Không gửi ca sai val cho người viết
  policy.
- **Lần chạy test sớm:** chạy trên test ngày 28/11 @ `ee89d35` (A, D), trước khi khoá cấu hình. Nhóm quyết định không
  tính kết quả này và không chỉnh policy theo nó. Số test chính thức là lần chạy duy nhất sau tag `eval-final`.
- **Mốc đo:** số G2 đo trên `c3c5896`, sau các merge sáng 02/12 (#194–#200, #204–#207). Kết quả trên `d363697` và
  `30218dc` giống hệt từng cụm (0 cụm đổi verdict), nên các thay đổi này không làm đổi kết luận.

## 8. Câu hỏi còn mở

1. **dnsteal:** harness báo val không có cụm nào mang bước tấn công dnsteal, trong khi sheet 1.6 ghi val có. Cần
   Dương kiểm lại nhãn và thẻ cụm.
2. **CI:** cần admin thêm secret cho #201 và đặt `val-regression` là required check. Sau đó chạy lại #202.
3. **Danh sách host CMDB cho val / test (phương án a):** chưa làm. Đến lúc đó allowlist DNS chỉ có tác dụng trên dev.
4. **Mẫu số NEEDS_EVIDENCE cho báo cáo cuối:** nhóm chọn giữa mẫu có nhãn, mọi cụm, hoặc bỏ suppression.
