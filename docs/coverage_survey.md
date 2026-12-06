# Khảo sát bao phủ dữ liệu và coverage gate B (05/12)

Viết cho: nhóm AlertSense (Khoa, Hạnh, Quân, Dương). Trạng thái: Draft, chờ review. Chỉ đọc dev (`russellmitchell`, `shaw`); không dùng val hay test để thiết kế.

## 1. Vấn đề

Dòng đóng của `tls_noise`, `infra_noise`, `suricata_mixed` dựa vào việc **không tìm thấy** hoạt động khác quanh cụm (±6 giờ). Có ba tình huống khác hẳn nhau:

| Tình huống | Không thấy alert nghĩa là | Dùng làm căn cứ đóng? |
|---|---|---|
| Cảm biến hoạt động, quan sát được đối tượng cần kiểm, không có tấn công | không có hoạt động khác | có, làm một phần bằng chứng |
| Cảm biến hoạt động nhưng không quan sát được đối tượng cần kiểm | chưa biết | không |
| Cảm biến ngừng hoặc mất dữ liệu | chưa biết | không |

Dữ liệu dev không phân biệt được ba tình huống này. Đây là vấn đề khả năng quan sát (observability), không phải bộ câu hỏi hay khả năng suy luận của LLM.

## 2. Kết quả khảo sát

Kết luận (đã sửa theo review 05/12): **trên dev, chưa phát hiện được ca mất dữ liệu nào bằng các tín hiệu có sẵn trong alert. Do thiếu nguồn telemetry độc lập nên không thể xác nhận dữ liệu đã được thu thập đầy đủ.** Hai câu này khác nhau.

| Tín hiệu | Kết quả trên dev | Dùng được không |
|---|---|---|
| Cửa sổ vượt khoảng dữ liệu đã thu | 100 / 3.715 cụm TLS ở ±6 giờ, 0 trong 44 cụm đang đóng. Tool đã trả UNRESOLVED cho các ca này | đã có sẵn |
| Khoảng trống của toàn bộ luồng alert | lớn nhất 55 phút; không cụm nào có khoảng trống từ 60 phút trong cửa sổ | không loại được gì |
| Cảm biến Suricata im lặng | im quá 120 phút trong cửa sổ ±6h ở 2.213 / 3.715 cụm và 31 / 44 cụm đang đóng | không: im lặng là bình thường |
| Nhịp tim định kỳ (ClamAV 52507, mỗi giờ) | chỉ 3 host (russellmitchell), 4 host (shaw); khoảng cách lớn nhất 60 phút | chạy được nhưng không gắn với cảm biến cần kiểm |
| Alert sức khoẻ agent (ossec) | không có; mọi alert đến từ một agent `wazuh-client` | không có |
| **Hai bản sao cùng một nguồn log** (eve.json / fast.log; mail.log / mail.info) | khớp theo giờ ở 76/76 và 63/63 giờ (russellmitchell), 100/101 và 102/102 giờ (shaw). **Một giờ lệch**: shaw 2022-01-26 12:00, fast.log nhiều hơn eve.json 16 alert, toàn bộ trong giây 12:13:36 (TLS invalid, 8 mỗi chữ ký) | **có**: tín hiệu data coverage tính được |

Chi tiết:
- Luồng Suricata theo chu kỳ ngày và có đợt bùng phát; im 1 đến 15 giờ là thường (cảm biến `HOST_8ADB3DBF165A` im 702 và 832 phút). Không phân biệt được im lặng với mất dữ liệu.
- Cả 44 cụm `tls_noise` đang đóng thuộc russellmitchell, qua 3 cảm biến (`HOST_CAB53070F95C` 24 cụm, `HOST_AAD2DB3C730E` 10, `HOST_8ADB3DBF165A` 10). Không cảm biến nào có nhịp tim.
- Trong 88 IP đối tác của 44 cụm đó, 68 IP chỉ được Suricata nhìn thấy; 24 / 44 cụm có mọi đối tác thuộc loại này.
- Bản sao eve.json / fast.log: normalize giữ eve.json và bỏ fast.log như bản sao theo `location`, nên 16 alert kia **không có trong `data/normalized`**. Đây là một ca mất dữ liệu có thật mà so hai bản sao phát hiện được. Nó rơi vào nhiễu TLS invalid của shaw, không phải dấu hiệu tấn công, và không thuộc 44 cụm đang đóng.

Giới hạn: một ca lệch không cho biết tần suất mất dữ liệu ngoài dev. Các ca tổng hợp (cắt dữ liệu rồi xem tool có phát hiện) chỉ kiểm khả năng phát hiện dạng thiếu dữ liệu được mô phỏng, chưa chứng minh hiệu quả ở môi trường thật.

Script đo: `scripts/coverage_survey/`.

## 3. Quyết định (Khoa, 05/12): B trước, A sau, C giao Hạnh

### B: coverage gate

Dòng đóng của ba family đòi thêm `observation_coverage: VERIFIED` (câu q10, template `related_alerts/observation_coverage`). Dòng đóng và `when` giữ nguyên, không đổi thành NEEDS_EVIDENCE cố định: có bằng chứng bao phủ thì đóng như trước.

**Ba lớp bao phủ, tách riêng** (`config/coverage.yaml`, `src/tools/coverage.py`):

| Lớp | Trả lời | Mục trong file |
|---|---|---|
| declared | những nguồn nào cần để trả lời các câu hỏi của dòng đóng | `inventories` |
| operational | từng nguồn có hoạt động trong cửa sổ không | `attestations`, `layer: operational` |
| data | dữ liệu của nguồn có về đủ và truy vấn được không | `attestations`, `layer: data` |

| Trạng thái | Giá trị slot | Kết quả |
|---|---|---|
| declared + operational + data phủ trọn cửa sổ cho **mọi** nguồn trong inventory, và dữ liệu đã thu tới hết cửa sổ | VERIFIED | đóng được nếu các điều kiện khác đạt |
| **chỉ có declared** | UNRESOLVED | MISSING_EVIDENCE; lỗi ghi "chỉ có declared coverage" và liệt kê lớp thiếu |
| thiếu một lớp của một nguồn, hết hạn, phủ một phần, cửa sổ vượt dữ liệu đã thu | UNRESOLVED | MISSING_EVIDENCE |
| bằng chứng chủ động về gián đoạn | NOT_VERIFIED (dành sẵn, v0 chưa sinh) | BLOCKING_EVIDENCE |

AUTHORIZED chỉ có nghĩa người có thẩm quyền ký **mục đó**. Mục declared không chứng minh hoạt động hay dữ liệu đầy đủ; hai điều đó cần mục riêng (`provenance` và `evidence` bắt buộc ở từng mục).

**Review 1: nguồn cần phủ.** v0 trước chỉ kiểm cảm biến đã ghi alert của cụm; sai, vì các câu hỏi của dòng đóng dùng nhiều nguồn hơn:

| Câu | Dùng nguồn nào |
|---|---|
| q1 (`related_ip_activity`) | alert của mọi host liên quan tới mọi IP của cụm, cả chiều nguồn và đích |
| q2 (`source_peer_breadth`) | alert Suricata (đích) và alert của mọi host khác |
| q3, q4, q7 | alert của chính cụm, và 24 giờ trước cụm (q7) |

Nguồn im lặng không để lại alert nào nên không thể suy từ alert. Bản hiện tại: **nguồn cần phủ là inventory khai báo của kịch bản**; mọi cảm biến của cụm phải nằm trong inventory, và mọi nguồn trong inventory phải có operational và data phủ trọn cửa sổ. Giới hạn: chưa gắn nguồn với phạm vi mạng (token đã pseudonymize nên chưa tính được từ dữ liệu), nên inventory là khai báo của người, không phải suy ra "nguồn nào thấy IP nào".

**Review 3: cửa sổ ±6 giờ khi realtime.** Cửa sổ sau cụm (`last_ts + 6h`) dùng dữ liệu chưa tồn tại lúc cụm vừa xong. Tool hiện **ném lỗi khi cửa sổ vượt dữ liệu đã thu thập** (như `suspicious_alerts_around_cluster`), kể cả khi mục phê duyệt có hạn dài hơn: phê duyệt không biến phần chưa có thành đã quan sát. Cụm chờ (MISSING_EVIDENCE, `retriage_after` = `last_ts + 6h` cho cả q1 và q10) và chỉ được kết luận lại khi dữ liệu tới; vì vậy một dòng đóng realtime luôn trễ ít nhất 6 giờ so với cụm. Cũng chưa có gì ngăn mục operational / data được ký **trước** khi cửa sổ kết thúc: người phê duyệt phải ký sau cửa sổ (ghi vào hướng dẫn review).

**Review 4: ngoại lệ `web_scan` 31101.** Nhận định trước ("căn cứ đóng độc lập, nên không bị cổng") **quá mạnh**. Dòng đóng của 31101 gồm:

| Điều kiện | Loại bằng chứng | Nguồn |
|---|---|---|
| `request_explained: APP_BEHAVIOR` (q7) | dương: mọi URL của cụm khớp hành vi ứng dụng | alert của cụm |
| `scanner_signature: NONE`, `scan_breadth: NARROW`, `probe_paths: NO_PROBE` | đọc nội dung cụm | alert của cụm |
| `scan_activity_same_source: NONE` (q2) | **âm**: không có alert quét khác trong ±60 phút | log của host Apache |
| `source_host_breadth: NARROW` (q5) | **âm**, bỏ alert Suricata | log của các host |
| `source_peer_breadth: NARROW` (q9) | **âm**, gồm đích của alert Suricata | log Suricata và host khác |
| `web_followup: NONE` (q8) | **âm** và dùng dữ liệu SAU cụm (60 phút) | log SSH và web của mọi host |

Vậy q9 là bằng chứng âm trên nguồn Suricata mà không có kiểm bao phủ nào; NARROW không phải bằng chứng đã quan sát đủ. Q2, q5, q8 cũng là bằng chứng âm trên log host. Có một căn cứ dương (q7) nhưng nó không thay được ba điều kiện âm. **Quyết định (Khoa, 05/12): (a) chấp nhận rủi ro MVP cho 31101 và ghi rõ; không thêm `observation_coverage` vào dòng đóng này.** Policy không đổi.

Rủi ro đã chấp nhận, để người đọc kết quả biết:
- Dòng đóng 31101 vẫn gợi ý đóng dựa trên bốn bằng chứng âm (q2, q5, q8, q9) mà không kiểm cảm biến / log host có hoạt động và dữ liệu về đủ. Nguồn im lặng hoặc mất log có thể khiến một cụm tấn công trông như "không có hoạt động khác".
- q9 NARROW và `web_followup: NONE` không phải bằng chứng đã quan sát đủ. q8 dùng dữ liệu sau cụm (60 phút), nên dòng đóng chỉ nên dùng khi dữ liệu đã tới hết cửa sổ.
- Dev: 11 cụm 31101 đang đóng (sau v6), đều benign; dev không có cụm tấn công nào khớp dòng đóng, nhưng đó là bằng chứng yếu cho an toàn, không phải bằng chứng bao phủ.
- Giảm nhẹ hiện có: gợi ý đóng chỉ là gợi ý, analyst Tier-1 vẫn xác nhận; đóng cần thêm q7 (mọi URL khớp hành vi Nextcloud, chỉ trong phạm vi môi trường đã xác nhận, W7).
- Mở lại quyết định này khi Coverage Registry có operational / data coverage do hệ thống xác minh, hoặc khi có ca 31101 bị đóng nhầm.

**Review 7: attention.** Giữ attention HIGH hiện tại (mặc định fail-safe khi chưa hỏi q8) cho tới khi có thiết kế routing riêng; không hạ ROUTINE dựa trên nhãn benign của dev. Hướng nghiên cứu: gom các cụm cùng nguyên nhân thiếu bao phủ thành **một công việc xác minh**. Trên dev, 44 cụm chỉ còn thiếu bao phủ (russellmitchell) gom được như sau:

| Cảm biến | Số cụm | Cửa sổ cần xác minh (±6 giờ quanh các cụm) |
|---|---:|---|
| `HOST_CAB53070F95C` | 24 | 2022-01-23 10:28 .. 01-24 00:16 (14 giờ) |
| `HOST_AAD2DB3C730E` | 10 | 2022-01-22 05:09 .. 01-23 00:01 (19 giờ) |
| `HOST_8ADB3DBF165A` | 10 | 2022-01-24 07:01 .. 01-24 22:15 (15 giờ) |

Với inventory, việc xác minh thuộc kịch bản và cửa sổ, không thuộc từng cụm: một công việc "xác minh operational + data của mọi nguồn trong inventory của russellmitchell trong 2022-01-22 05:09 .. 01-24 22:15" mở được cả 44 cụm một lần. Khoá gom đề xuất: (kịch bản, nguồn thiếu, lớp thiếu, khoảng thời gian). Chưa làm: cần thiết kế routing (Quân).

**Ranh giới với Context Registry.** Coverage không phải context do người phê duyệt: context (mirror, miền, máy quét) là quyết định chính sách, còn operational và data coverage là sự kiện kỹ thuật nên về lâu dài phải do hệ thống xác minh (heartbeat, stats, so bản sao log) và người chỉ ký lớp declared. `config/coverage.yaml` hiện là khẳng định của người kèm `evidence`, chỉ là giải pháp tạm. Chưa đưa Context Registry vào pipeline; việc đó chờ chốt ranh giới này.

### A: Coverage Registry (chưa làm)

Dùng cùng ba lớp ở trên làm khung; slot dùng chung cho các family cần bằng chứng âm tính (không hardcode theo TLS, T1, T2, I2, W9). Việc làm sau khi nền tảng này xong: lớp operational và data do hệ thống xác minh, phạm vi mạng của từng nguồn, ca kiểm thử gián đoạn, mở lại dòng đóng khi có căn cứ.

### C: giao Hạnh

| Việc | Đã biết |
|---|---|
| So hai bản sao nguồn log trước normalize, xác minh nguyên nhân chênh 16 alert (shaw, 2022-01-26 12:13:36) | tính được từ raw; normalize bỏ fast.log nên 16 alert không có trong dữ liệu |
| Khảo sát sự kiện `stats` trong eve.json | không có trong alert; cần đọc raw |
| Keepalive agent, ingestion metrics | không có alert ossec; một agent `wazuh-client` cho mọi alert |

## 4. Tác động trên R0 (ablation tách riêng)

R0 chạy lại trên bản có gate (cấu hình D, `--scope all`, `--classifier off`, AIT_ADS_ONLY). **Baseline R0 `result/D-*-all@d866627` giữ nguyên, không ghi đè.** Ba mốc, cụm có nhãn:

| Chỉ số | Baseline `d866627` | v6 riêng (#220) | v6 + gate | **Gate riêng** (so với v6) |
|---|---:|---:|---:|---:|
| Dev: NEEDS_EVIDENCE | 4.126 | 4.127 | 4.171 | **+44** |
| Dev: benign được gợi ý đóng | 864 | 863 | 819 | **−44** |
| Dev: recall TP | 48/56 | 48/56 | 48/56 | 0 |
| Dev: báo động nhầm / bỏ sót | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| Val: NEEDS_EVIDENCE | 49 | 49 | 49 | 0 |
| Val: benign được gợi ý đóng | 6 / 50 | 6 / 50 | 6 / 50 | 0 |
| Val: recall TP | 20/25 | 20/25 | 20/25 | 0 |
| Val: gợi ý đóng, mọi cụm | 278 | 278 | 274 | **−4** |

Gate riêng đổi đúng 44 cụm `tls_noise` benign trên dev và 4 cụm ngoài mẫu có nhãn trên val; `cl-shaw-2458` (v6) không nằm trong số này. Không slot cũ nào đổi; `observation_coverage` UNRESOLVED ở mọi cụm 3 family. v6 riêng lấy từ lần chạy trước khi merge #220 trên cùng code. Val chỉ dùng để đo.

## 5. Việc tiếp theo

| Ưu tiên | Việc | Ai |
|---|---|---|
| P0 | review q10 và template; quyết (a) / (b) cho `web_scan` 31101; khoá lại R0 sau merge | Khoa, Dương; Hạnh |
| P1 | thiết kế Coverage Registry: operational / data do hệ thống xác minh, phạm vi mạng; thiết kế routing gom cụm thiếu bao phủ thành một việc xác minh | Khoa, Dương, Hạnh; Quân |
| P1 | so bản sao log, stats eve.json | Hạnh |
| P2 | kiểm trên nhiều kịch bản; đo mức giảm NE khi bổ sung bao phủ; không dùng nhãn val / test để dựng điều kiện đóng | nhóm |

Chưa đánh dấu hoàn thành R25, T1, T2, I2, W9. Sau khi nền tảng coverage xong, trọng tâm chuyển sang cung cấp evidence, giảm NE và cải thiện hiệu quả investigation.
