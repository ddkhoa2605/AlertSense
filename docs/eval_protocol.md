# Protocol đánh giá cho đợt sửa cross-scenario (A1a)

Cập nhật 04/12/2026. Freeze 08/12, test mở 09/12. Mức tiếp xúc dữ liệu: `docs/test_exposure.md`.

## 1. Dữ liệu

| Tập | Scenario | Dùng để | Nhãn |
|---|---|---|---|
| dev | russellmitchell, shaw | thiết kế, đo | `labels/dev/l1.csv`: 5.039 cụm, 56 MALICIOUS |
| val | santos | chỉ đo, không chỉnh policy | `labels/val/final.csv`: mẫu 75 / 2.878 cụm, 25 MALICIOUS |
| test | fox, harrison, wardbeck, wheeler, wilson | một lần, sau freeze | không mở trước 09/12 |

Số đếm từng chặng, khóa `W:<rule.id>` / `S:<signature_id>`, độ phủ trường quan hệ và hash đầu vào nằm trong
`docs/manifest_ait.json`:

```bash
python -m src.evaluation.manifest --raw-dir data/ait_ads --out docs/manifest_ait.json
```

| Scenario | Alert raw | Bỏ do `location` bản sao | Normalized | Cụm | Cụm có nhãn |
|---|---:|---:|---:|---:|---:|
| russellmitchell | 41.488 | 14.030 | 27.458 | 1.679 | 1.679 |
| shaw | 68.539 | 26.146 | 42.393 | 3.360 | 3.360 |
| santos | 126.513 | 53.993 | 72.520 | 2.878 | 75 |

Chênh lệch 110.027 alert raw dev so với 69.851 alert AlertSense (báo cáo cross-scenario) là do bỏ bản sao theo
`location` (`/var/log/suricata/fast.log`, `/var/log/mail.info`). Không chặng nào khác làm mất alert.

## 2. Mốc so sánh

| Mốc | Định nghĩa | Trạng thái 04/12 | Dùng để |
|---|---|---|---|
| H0 | tái lập số lịch sử tại `c3c5896` | chưa chạy (A1c, Hạnh) | tham chiếu, không làm gate |
| R0 | chạy lại sau audit dữ liệu / nhãn và sau normalize giữ trường TLS (A1d) | **đã chạy** tại `d866627`: `result/D-dev-all@d866627`, `result/D-val-all@d866627`; audit nhãn chưa làm | mốc duy nhất của gate |
| B210 | hash cố định cho ablation #210, ghi rõ có hay không #189 / #209 | #189 / #209 và R48 (#214) đã merge trước R0 | chỉ báo cáo |

### R0 (04/12)

Cấu hình D, `--scope all`, `--classifier off`, chế độ `AIT_ADS_ONLY`, code `d866627`. Normalize lại dev / val sau khi merge
đợt A, #189, #209, R48; hash normalized, cụm và nhãn ở `docs/manifest_ait.json`. Cụm gom lại giống từng byte bản đã commit.

| | dev | val (chỉ đo) |
|---|---:|---:|
| NEEDS_EVIDENCE trên cụm có nhãn | 4.126 / 5.039 (81,9%) | 49 / 75 |
| Gợi ý đóng trên benign (gồm suppression) | 864 / 4.983 | 6 / 50 |
| Recall TP trên attack | 48 / 56 | 20 / 25 |
| Attack bị gợi ý đóng | 0 | 0 |
| Gợi ý đóng, mọi cụm | 864 / 5.039 | 278 / 2.878 |

Số trước đợt A trong báo cáo cross-scenario (NE 74,2%, gợi ý đóng benign 1.248) đo trên code và normalize cũ, không so trực
tiếp với R0. NE tăng vì context chưa được phê duyệt không còn được dùng để đóng (A4b).

Phần audit dữ liệu / nhãn của A1c chưa làm: R0 dùng nhãn hiện tại (`labels/dev/l1.csv`, `labels/val/final.csv`). Audit làm
đổi nhãn hay universe thì chạy lại R0.

Quy tắc:

- Candidate chỉ so với R0, cùng label version, cùng universe cụm, cùng bản normalized, `--scope all`.
- Audit làm đổi universe hay nhãn (ví dụ sửa luật R3) thì chạy lại R0 trước khi so.
- Bật `dns_queries` đầy đủ (#189 / #209 / R48): đã đo riêng, 0 cụm đổi quyết định ở chế độ mặc định; đã nằm trong R0.
- Cross-dev (russellmitchell ↔ shaw) là kiểm độ bền, không phải môi trường chưa thấy.
- Ô scenario × family × class thiếu support ghi "chưa đo được".

## 3. Phạm vi context

Chế độ **AIT-ADS-only**: context chỉ suy từ dữ liệu AIT-ADS bằng cùng một quy trình cho mọi scenario. Thuộc tính
"được phê duyệt" là UNKNOWN. Không lấy cấu hình kẻ tấn công hay nhãn làm context.

### Hai chế độ báo cáo (quyết định 04/12)

| Chế độ | Ý nghĩa | dev NE | Dùng để |
|---|---|---:|---|
| `AIT_ADS_ONLY` (mặc định) | mirror, miền DNS, resolver giữ `INFERRED` | 81,9% (R0) | số chính, R0 và gate |
| `CONTEXT_APPROVAL_WHAT_IF` | **giả định** hai mirror Canonical / OISF được duyệt (`config/context_whatif.yaml`) | 75,0% (đo local trước R0) | chỉ để báo tiềm năng, in tách |

```bash
python -m src.evaluation.whatif run --config D --split dev --scope all --classifier off
```

- What-if không phải phê duyệt: mỗi thư mục lượt chạy có `context_mode.json` (`is_authorization: false`) và dòng đầu `score.md`
  ghi chế độ; không ghi vào `result/` hay thư mục đang chứa lượt chạy mặc định; chỉ chạy dev / val. `compare` từ chối thư mục
  mang dấu này (ở nó hoặc thư mục cha) ở cả hai vế.
- Chỉ được đổi tên thành "authorized production context" khi có phê duyệt thật, provenance, phạm vi áp dụng và cách khớp
  endpoint đủ tin cậy. Không đổi `assurance` trong `config/allowlist.yaml` chỉ dựa trên kết quả audit.

## 4. Freeze và chạy test

- Khoá trước khi chạy: policy, tham số, chọn dữ liệu, nhãn, metric, builder context, schema, nguồn và quy trình.
- Builder context chạy cho test chỉ sau khi đã khoá; hash context test ghi sau khi chạy.
- Chạy lại chỉ khi lỗi hạ tầng, cùng cấu hình và seed. Không chọn lần chạy tốt nhất, không thêm lần lặp sau khi
  thấy lỗi.
- Mục chưa merge được ghi vào danh sách risk accepted (mục 5).
- Chỉ freeze sau khi có R0 và kết quả E2E trên đúng phiên bản dữ liệu đã khoá.

## 5. Risk accepted

Điền khi freeze.

| Mục | Trạng thái |
|---|---|
| Chữ ký TLS invalid vẫn bị loại khỏi blocker theo chữ ký (`NOISE_SIGNATURE_PATTERNS`) | giữ trong đợt A |
| A3 (bỏ suy luận host-only của privilege_escalation) | đã đo (`docs/cross_scenario_a8_a3.md`), chưa merge; risk accepted (04/12) |
| A4 (suppression 52507 / 80730) | đã đo (`docs/cross_scenario_a4.md`), chưa merge; risk accepted (04/12) |
| A4b (context legacy không tham gia quyết định đóng) | đã merge (#212), đo ở `docs/cross_scenario_a4b.md`; Hạnh, Quân, Dương chưa review phần của mình |
| A7 (tinh chỉnh detector TLS) | chuyển sang đợt B; được nghiên cứu shadow riêng ba lớp client sau việc DNS; không gợi ý đóng chỉ dựa trên quan sát mạng; santos không coi là holdout độc lập (`docs/cross_scenario_a7.md`) |
| Val không đo được `dnsteal` (mẫu không chứa) | xem `docs/test_exposure.md` mục 3 |

### Checklist freeze (trạng thái 04/12)

| Mục | Trạng thái |
|---|---|
| R0 cùng label version / universe / normalize với candidate | R0 đã khoá (mục 2); audit nhãn chưa làm (Hạnh) |
| Dòng đóng kiểm cả giá trị, evidence và requirement | xong cho tls_noise, infra_noise, web_scan (A2); `web_scan` v6 thêm `source_peer_breadth` NARROW cho 31101 |
| A4b | đã merge (#212) |
| A7 | không có trong freeze |
| A3, A4 | đã đo, không merge trong đợt A; risk accepted |
| Recall theo family và workload so R0 | chưa: chờ candidate |
| Ô R25 (46 ô dự thảo ở 5 policy, thêm 1 ô `web_scan` q9) | chưa hoàn tất: 43 / 47; còn T1, T2, I2, W9 (Dương, 04/12: chưa duyệt cho kết luận đóng, đòi điều kiện bao phủ dữ liệu), xem `docs/r25_review.md` mục 2.3 |
| Coverage gate B (`tls_noise` v9, `infra_noise` v6, `suricata_mixed` v3, 05/12) | dòng đóng bằng bằng chứng âm tính đòi `observation_coverage` VERIFIED; `config/coverage.yaml` rỗng nên chưa gợi ý đóng nào theo các dòng này; VERIFIED đòi declared + operational + data. Ablation riêng (so với v6): dev benign đóng 863 → 819 (+44 NE), recall TP, báo động nhầm, bỏ sót không đổi; val không đổi trên mẫu có nhãn, đóng mọi cụm 278 → 274 (`docs/coverage_survey.md` mục 4). Baseline `d866627` giữ nguyên |
| R0 sau `web_scan` v6 (W5) | đo trên bản làm việc trước commit (gốc `ca7a3e1`): dev đổi 1 cụm benign (đóng → NEEDS_EVIDENCE), val không đổi; phải khoá lại R0 sau khi merge |

## 6. Cần người khác làm

| Ai | Việc |
|---|---|
| Hạnh | A1b (trường mới của `Prediction`, `--scenario`, compare thành gate với `transitions.csv`), A1c (audit dữ liệu / nhãn, H0, ablation); mục 3 của `test_exposure.md` |
| Quân, Hạnh | điền phần "chưa xác nhận" về lần chạy test 28/11 |
| Dương, Hạnh, Quân, chủ hạ tầng | việc DNS và mirror: `docs/cross_scenario_dns.md` mục 5 |
