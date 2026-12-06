# B-Relation v1: kết quả audit R1 trên dev

Chạy 04/12/2026. Định nghĩa: `docs/b_relation_definitions.md`. Đầu vào: `result/D-dev-all@d866627` (R0), normalized và nhãn
theo `docs/manifest_ait.json`, ứng viên T2 theo `docs/b_relation_t2_lock.json`.

## 1. Kết luận

**Dừng ở R1: gate G2 không đạt.** 657.942 / 744.161 cặp (cụm, blocker) của `tls_noise` NE là `UNRESOLVED` (88,4%; tính theo
alert phân biệt 13.116 / 13.688 = 95,8%). Định nghĩa mục 8 yêu cầu dừng để đánh giá lại dữ liệu khi quá nửa. Không viết R2,
không mở đường đóng mới (R3).

| Gate | Kết quả | Ghi chú |
|---|---|---|
| G1 hiệu quả | đạt: N = 460 (russellmitchell) + 1.270 (shaw) = 1.730 ≥ 250 | N chỉ đóng được dưới chính sách tinh chỉnh detector |
| G2 coverage | **không đạt** | mục 3 |
| G3 an toàn có nhãn | 0 attack trong TR, nhưng **không có thông tin** | không attack có nhãn nào của dev đạt tiền lọc ở cả ba family |
| G4 phản ví dụ | 6 ca bị giữ ngoài TR, 3 ca lọt vào TR | mục 4 |
| G5 rà tay | 30 / 30 cụm mẫu khớp cách phân lớp | tác giả tự rà, chưa có người thứ hai |
| G6 sản phẩm | chưa đặt ra | chỉ xét sau G1–G5 |

N đạt ngưỡng không bù được G2 và G3. Không thấy attack trong TR ở đây không phải bằng chứng an toàn.

## 2. Waterfall (`tls_noise`)

| Dòng | Nội dung | russellmitchell | shaw | Tổng |
|---:|---|---:|---:|---:|
| 1 | slot không chạy được | 53 | 47 | 100 |
| 2 | điều kiện riêng của cụm không đạt | 38 | 36 | 74 |
| 3 | có `ATTACK_SIGN` | 100 | 498 | 598 |
| 4 | có `SUSPICIOUS_DNS` | 0 | 415 | 415 |
| 5 | có `SAME_FLOW` / `SAME_SESSION` | 0 | 0 | 0 |
| 6 | `UNRESOLVED` hoặc `TELEMETRY_MISSING` | 153 | 3 | 156 |
| 7 | mọi blocker `EXPLAINED` | 0 | 0 | 0 |
| 8 | **TR** | 579 | 1.494 | 2.073 |
| 9 | còn lại (T3) | 216 | 39 | 255 |
| | cụm NE | 1.139 | 2.532 | 3.671 |

Mọi cụm trong các bảng trên có nhãn benign; không cụm attack nào thuộc quần thể `tls_noise` NE.

| Cột gate | russellmitchell | shaw | Tổng |
|---|---:|---:|---:|
| `TR_total` | 579 | 1.494 | 2.073 |
| `T2_repo` | 119 | 224 | 343 |
| `TR ∩ T2_repo` | 119 | 224 | 343 |
| `N = TR \ T2_repo` | 460 | 1.270 | 1.730 |

- Cả 343 cụm `T2_repo` cần đúng hai mirror đã khai báo (`canonical_ubuntu` và `oisf_suricata_ppa`). Đây là what-if, không
  mirror nào được cấp `AUTHORIZED`.
- TR gồm 371 cụm chỉ có blocker APT và 1.702 cụm có blocker DNS. Cụm cần giải thích DNS không vào `T2_repo` vì allowlist
  không khai báo resolver.

`infra_noise` (85 cụm: 7 dòng 1, 78 dòng 2) và `suricata_mixed` (46 cụm: 3 dòng 1, 43 dòng 2) không cụm nào qua được điều
kiện riêng của cụm, nên đổi cách xét blocker không giúp hai family này.

## 3. Vì sao G2 không đạt

| `tls_noise` NE | russellmitchell | shaw |
|---|---:|---:|
| cặp (cụm, blocker) | 270.822 | 473.339 |
| `UNRESOLVED` | 246.204 | 411.738 |
| cặp không phải `ATTACK_SIGN` | 24.419 | 62.138 |
| trong đó `UNRESOLVED` | 716 (2,9%) | 537 (0,9%) |

- Gần như toàn bộ `UNRESOLVED` là thiếu IP đích / cổng (657.348 / 657.942 cặp không có đủ cặp IP).
- Theo alert phân biệt: 11.901 / 13.116 là rule Wazuh 31101 (web log 400), 917 là 31151. Alert web log chỉ có IP nguồn.
- Phần lớn các cặp này là `ATTACK_SIGN`, và cụm chứa chúng rơi dòng 3 trước khi xét `UNRESOLVED`. Số cụm bị loại **chỉ** vì
  thiếu dữ liệu (dòng 6) là 156.
- `auth_session` không so được cặp nào (0 / 744.161). `flow_id` so được 86.149 cặp. Ánh xạ host↔IP chưa tính.

Hai quan sát cuối cho thấy cách đếm của G2 bị các đợt quét web chi phối. Đó là nhận xét **sau khi đã thấy số**: gate giữ
nguyên. Muốn đổi cách đếm (ví dụ bỏ cặp `ATTACK_SIGN` khỏi G2, hoặc thêm ánh xạ host↔IP cho web log) phải tăng version định
nghĩa, ghi lý do và báo cả hai kết quả.

## 4. G4: phản ví dụ

Fixture tự dựng ở `tests/test_analysis/test_relation_counterexamples.py`.

| Ca | Rơi dòng |
|---|---|
| DNS exfil kiểu TXT từ cùng client | 4 |
| DNS exfil hơn 6 tên phân biệt | 4 |
| Chữ ký tấn công ở flow khác, cùng máy | 3 |
| Bước tấn công trước đó trong ±6 giờ (web log) | 3 |
| Truy vấn DNS bị cắt | 6 |
| Blocker thiếu cổng | 6 |
| DNS exfil ít truy vấn, kiểu A, tên ngắn | **8 (TR)** |
| Tên mã hoá dài nhưng dưới ngưỡng 32 / 100 | **8 (TR)** |
| HTTP mang User-Agent APT tới máy chủ lạ ở đầu mút khác | **8 (TR)** |

Ba ca cuối là rủi ro còn lại của lớp `BACKGROUND`: nếu một chính sách tinh chỉnh detector đóng TR, ba loại này đi qua.

## 5. G5: rà tay 30 cụm TR

Lấy 30 cụm đầu theo `sha256(cluster_id)`; đọc alert của cụm và của blocker trong normalized dev. Người rà là tác giả code,
nên đây là kiểm logic, không phải review độc lập.

- Cả 30 cụm có nhãn benign. Alert của cụm là TLS invalid từ máy chủ công khai về một client nội bộ.
- Blocker chỉ gồm alert APT User-Agent (đích thuộc dải Canonical) và DNS TLD `.cloud` / `.biz` / `.to` tới resolver nội bộ.
  Đầu mút chung luôn là IP của client. Không thấy blocker bị xếp sai lớp.
- 4 cụm thuộc `T2_repo`.
- Blocker APT gồm cả `ppa.launchpad.net/ondrej/php`, một PPA không có trong allowlist.
- Blocker DNS gồm `matomo.cloud` (miền cho thuê subdomain) và `mozit.cloud`, đều không có trong allowlist; có tên dưới
  `oath.cloud` dài 56 ký tự. Một số cụm có 18 alert DNS và 5 tên phân biệt, sát ngưỡng 20 / 6.

## 6. Giới hạn

- Val chưa chạy: định nghĩa mục 9 đòi Dương review khóa flow, vai server, danh sách `ATTACK_SIGN` và ngưỡng **trước khi** chạy
  val; dev cũng đã dừng ở G2.
- R0 và R1 chạy khi danh sách host CMDB trên máy còn tag `context-v1` nên bị bỏ qua. Dựng lại bản `context-v2` rồi chạy lại:
  R0 dev không đổi verdict, slot, route hay priority nào; `summary.json` và file từng cụm của R1 giống từng byte.
- Chưa tính ghi chú `shared_infra` và ánh xạ host↔IP (cần nhánh A7).
- Audit chỉ khẳng định đã đọc hết snapshot, không khẳng định quan sát được mọi hoạt động của client.

## 7. Tái lập

```bash
python -m src.analysis.relation_audit --split dev --predictions result/D-dev-all@d866627/predictions.jsonl \
    --manifest docs/manifest_ait.json --out result/relation_audit/dev
```

| File | Nội dung |
|---|---|
| `docs/evidence/b_relation_r1/summary_dev.json` | bảng capability, waterfall, phân bố quan hệ × lớp và khoảng cách, mẫu G5, hash đầu vào |
| `docs/evidence/b_relation_r1/clusters_dev.csv` | mỗi cụm: dòng, tiền lọc, `T2_repo`, số blocker |

File từng cụm đầy đủ kèm source alert ID nặng khoảng 200 MB nên không commit; lệnh trên sinh lại nó, sha256
`88d52269c601005eb6673376aac1a52691557bcab856cd29e43e0970bc1ad964`.

## 8. Cần người khác làm

| Ai | Việc |
|---|---|
| Khoa | quyết: dừng B-Relation ở đây, hay mở `blocker_relation_v2` với lý do ghi trước khi đếm lại |
| Dương | review định nghĩa mục 3 và 5; ý kiến về ánh xạ host↔IP cho web log và thêm `proto` vào normalize |
| Hạnh | dựng lại `cmdb_hosts_dev.csv` theo `context-v2` trên máy chạy eval; audit nhãn (A1c) |
| Chủ hạ tầng | hai mirror `canonical_ubuntu`, `oisf_suricata_ppa` có được phê duyệt không; resolver nào cần khai báo |
