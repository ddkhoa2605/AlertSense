# R25: kết quả đợt duyệt 04/12

**Trạng thái: CHƯA HOÀN TẤT.** 43 / 47 ô xong (46 ô của bảng đề xuất và ô mới `web_scan` q9 x 31101). Sau review của Quân và Dương
trên PR #220 (04/12), I4 đã xong; còn **T1, T2, I2, W9** vì Dương chưa duyệt chúng cho kết luận đóng (mục 2.3).

Ba việc duyệt khác nhau, ghi riêng ở từng ô:

| Loại | Nghĩa là | Ai |
|---|---|---|
| Nội dung câu hỏi | câu chữ và phạm vi rule của câu (ô R25) | Khoa |
| Template | truy vấn trả đúng dữ kiện, đủ dữ liệu, giới hạn được nêu | Dương (Quân với allowlist mirror) |
| Dùng evidence ra verdict | dòng entailment dùng câu đó để đóng, chặn hay nâng TP | Khoa, kèm người sở hữu quyết định bị ảnh hưởng |

Còn điều kiện không có nghĩa là bỏ câu hay rule khỏi `approved_for_rules`: policy giữ nguyên, `provenance` giữ theo nguồn câu
chữ thực tế. Thay đổi verdict logic duy nhất là siết đường đóng của W5 (mục 3.1).

## 1. Ô đã duyệt (43)

“Theo policy hiện hành” nghĩa là dòng entailment đang chạy được giữ. Đợt này không duyệt riêng template nào cho các ô dưới.

| Policy | Mã | Câu x rule | Số ô | Dùng cho verdict |
|---|---|---|---:|---|
| `tls_noise` | T3, T4 | q3, q4 x 86601 | 2 | điều kiện đóng, theo policy hiện hành |
| `tls_noise` | T5 | q7 x 86601 | 1 | chỉ đọc |
| `infra_noise` | I1, I3 | q1, q3 x 86601 | 2 | điều kiện đóng, theo policy hiện hành |
| `infra_noise` | I4 | q4 x 86601 | 1 | điều kiện đóng, trong phạm vi kiểm nhiễu đã biết (mục 2.3) |
| `privilege_escalation` | P1 | q4 x 5501 | 1 | **chỉ đọc, không tham gia điều kiện đóng** |
| `privilege_escalation` | P2–P5 | q5, q7, q9, q10 | 11 | dòng ghi chú NEEDS_EVIDENCE hoặc chỉ đọc |
| `recon_scan` | S1 | q1 x 5706 | 1 | giữ TP LOW **tạm thời**, theo định nghĩa ở mục 3.2 |
| `recon_scan` | S2–S5 | q3–q6 x 5706 | 4 | dòng ghi chú hoặc chỉ đọc |
| `web_scan` | W5 | q5 x 8 rule | 8 | TP và điều kiện đóng; đóng 31101 đòi thêm q9 (mục 3.1) |
| `web_scan` | W6 | q6 x 4 rule | 4 | điều kiện đóng và ghi chú, theo policy hiện hành |
| `web_scan` | W7 | q7 x 31101 | 1 | điều kiện đóng, **chỉ trong phạm vi MVP** (mục 4) |
| `web_scan` | W8 | q8 x 7 rule | 7 | giữ `web_followup: NONE`; UNRESOLVED không phải NONE |

## 2. Ô chưa xong (4)

| Mã | Câu x rule | Nội dung câu hỏi | Template | Dùng cho verdict | Còn thiếu |
|---|---|---|---|---|---|
| T1 | `tls_noise` q1 x 86601 | duyệt | không nêu | **dòng đóng chưa được duyệt** | Dương chọn (c): chỉ gợi ý đóng khi có bằng chứng bao phủ dữ liệu; nhóm thống nhất cách kiểm |
| T2 | `tls_noise` q2 x 86601 | duyệt hướng bổ sung điều kiện bảo vệ | **chưa duyệt cho kết luận đóng** | điều kiện đóng và chặn BROAD đang chạy | điều kiện bao phủ dữ liệu, hoặc giữ UNRESOLVED |
| I2 | `infra_noise` q2 x 86601 | như T2 | như T2 | như T2 | như T2 |
| W9 | `web_scan` q9 x 31101 | duyệt (Khoa, 04/12) | như T2 | điều kiện đóng, chỉ siết | như T2 |

Trong YAML, q9 ghi `approved_by: khoa`, `provenance: llm_draft` (nguồn câu chữ). Khoa duyệt nội dung ô không thay cho review
template của Dương.

Cho tới khi chốt, các dòng đóng liên quan T1, T2, I2 vẫn chạy trên `main` (từ trước PR #220). Muốn tắt hay siết trong lúc chờ là
một thay đổi verdict riêng, phải quyết và chạy lại R0 dev + val.

### 2.3 Kết quả review 04/12 (PR #220)

| Người | Nội dung |
|---|---|
| Quân | approve; xác nhận I4 đúng cả ba điểm (chỉ `AUTHORIZED` có provenance, thu hồi có hiệu lực ngay, không hardcode). Thu hồi chỉ ảnh hưởng lần triage sau; ghi vào `docs/routing.md` |
| Dương, T1 | đề xuất **(c)**, chưa duyệt dòng đóng. Gợi ý đóng từng cụm có analyst xác nhận là quyết định khác D1.8 nhưng chưa đủ căn cứ coi là an toàn tương đương. Chỉ gợi ý đóng khi có bằng chứng nguồn dữ liệu bao phủ đủ cửa sổ và các phía IP cần kiểm; không xác nhận được thì giữ NEEDS_EVIDENCE. "6 cụm trong giờ tấn công" không đồng nghĩa 6 cụm chạm IP kẻ tấn công |
| Dương, T2 / I2 / W9 | chưa duyệt template cho kết luận đóng. Đếm không hợp nhất IP với tên máy nên có thể đếm thừa (thiên về chặn đóng, an toàn). Nhưng NARROW chỉ nói về peer quan sát được, mốc alert đầu / cuối không phát hiện khoảng trống telemetry ở giữa. Cần điều kiện bao phủ dữ liệu đáng tin cậy, hoặc giữ UNRESOLVED khi chưa xác nhận; không diễn giải NARROW là đã quan sát đủ |
| Dương, I4 | logic template phù hợp **trong phạm vi kiểm nhiễu đã biết**; không chứng minh từng alert vô hại, vẫn cần các điều kiện bảo vệ còn lại |
| Dương, PR | approve PR #220 vì W5 siết đường đóng và có regression; "approve PR không đồng nghĩa R25 đã hoàn tất" |

Hai điểm Dương nêu và cách xử lý:
1. Tên tool của I4 là `log_search/alerts_not_known_noise_in_cluster` (không phải `related_alerts/...`); đã sửa ở tài liệu này và ghi chú YAML.
2. Mỗi slot trích tối đa 2 evidence (`MAX_EVIDENCE_PER_SLOT`, `src/agents/triage/facts.py`) trong khi BROAD cần 3 peer phân biệt. Phép đếm vẫn đúng
   (ledger có đủ record) nhưng analyst phải mở ledger mới kiểm lại được kết luận BROAD. **Giới hạn đã biết; chưa đổi cách trình bày.**
   Hướng xử lý chờ quyết: nâng trần cho slot dạng đếm, hoặc thêm một record tóm tắt kèm danh sách peer.

### 2.1 Câu đã hỏi Dương (đã trả lời 04/12, xem 2.3)

**T1 (phạm vi D1.8).** D1.8 không duyệt *suppression* cho khối cụm TLS-only vì 7 cụm / 28 alert chạm IP kẻ tấn công trong giờ tấn
công. `tls_noise` không suppress mà *gợi ý đóng* từng cụm sau ba điều kiện, analyst vẫn xác nhận. Đo lại trên dev (R0 `d866627`):
3.715 cụm, không cụm nào mang nhãn tấn công; 40 cụm (318 alert) có alert trong cửa sổ thời gian tấn công; trong 44 cụm đang gợi ý
đóng có 6 cụm (14 alert) như vậy, không alert nào mang `event_label` tấn công. Cửa sổ thời gian không phải phép đếm "chạm IP kẻ
tấn công" của D1.8 nên hai bộ số không so trực tiếp được.
Trả lời một trong ba: (a) D1.8 không bao trùm gợi ý đóng; (b) bao trùm, phải tắt dòng đóng; (c) cần thêm điều kiện, nêu điều kiện.

**T2, I2, W9 (template `related_alerts/peer_breadth_by_source`).** Đếm `dst_ip` của alert Suricata cộng `host` của alert khác;
ngưỡng BROAD từ 3. Giới hạn đã biết:
- IP và tên máy không hợp nhất, nên tổng là cận trên (lệch về phía BROAD).
- Ra UNRESOLVED khi alert Suricata thiếu `dst_ip`, hoặc cửa sổ vượt dữ liệu đã thu và mới thấy dưới 3 đối tác.
- "Dữ liệu đã thu" suy từ mốc alert đầu và cuối; **khoảng trống bên trong không phát hiện được**, nên NARROW không bảo đảm đủ telemetry.

Xác nhận template, hay nêu điều kiện cần thêm.

**I4 (template `log_search/alerts_not_known_noise_in_cluster`).** Alert APT chỉ coi là nhiễu đã biết khi đích thuộc mirror
`AUTHORIZED` trong allowlist; không hardcode theo dataset. Hai mirror trong config mặc định đang `INFERRED`, nên `infra_noise` hiện
không đóng cụm nào. Test: `tests/test_tools/test_allowlist.py` (mục A4b).

### 2.2 Câu đã hỏi Quân (đã trả lời 04/12)

**I4.** Allowlist mirror dùng để đóng có đúng hợp đồng của R30 / #169 không: chỉ `AUTHORIZED` có provenance mới giải thích alert,
thu hồi có hiệu lực ngay, `matching_mirror` chỉ để hiển thị.

Trả lời của Quân (PR #220, 04/12): đúng cả ba, đối chiếu với `related_alerts.py` và `allowlist.py`. Lưu ý: thu hồi chỉ ảnh hưởng
**lần triage sau**; verdict đã lưu vẫn hiện trong queue cho tới khi cụm được triage lại. Quân ghi việc này vào `docs/routing.md`.

### 2.4 Cổng bao phủ (05/12)

Điều kiện Dương nêu cho T1, T2, I2, W9 (bằng chứng bao phủ dữ liệu, hoặc giữ NEEDS_EVIDENCE) được triển khai tạm bằng coverage gate B (`docs/coverage_survey.md`, PR Draft): dòng đóng của `tls_noise`, `infra_noise`, `suricata_mixed` đòi `observation_coverage: VERIFIED` (declared + operational + data, cho mọi nguồn trong inventory; `config/coverage.yaml` rỗng nên các dòng đó chưa gợi ý đóng cụm nào). Việc này **chưa làm T1, T2, I2, W9 xong**: ô mới q10 x 86601 (3 policy) chờ Khoa xác nhận câu chữ và Dương review template `observation_coverage` cùng cách kiểm bao phủ. W9 (`web_scan` q9) **không bị cổng**: Khoa chọn (a) chấp nhận rủi ro MVP cho dòng đóng 31101 (05/12), vì q9 là bằng chứng âm trên nguồn Suricata và không phải bằng chứng đã quan sát đủ; rủi ro ghi ở `docs/coverage_survey.md`, Review 4. Quyết định này không làm W9 xong: Dương vẫn chưa duyệt template cho kết luận đóng.

## 3. Phát hiện từ regression (`tests/test_triage/test_r25_regressions.py`)

### 3.1 W5: đã sửa theo phương án B (`web_scan` v6)

Lỗi: nguồn của cụm Apache 31101 còn gửi alert Suricata tới ba đích khác trong ±10 phút. `hosts_touched_by_source` bỏ mọi alert
86601 nên `source_host_breadth: NARROW` và cụm **được gợi ý đóng**. Tái hiện cả với chữ ký Nmap. Hai ca đỏ trên v5, xanh trên v6.

| Phương án | Thay đổi | Kết luận |
|---|---|---|
| A | q5 dùng `peer_breadth_by_source` cho mọi dòng | không chọn: đổi cả nghĩa các dòng TP “nguồn quét nhiều host” |
| **B** | thêm q9 / slot `source_peer_breadth`, chỉ vào dòng đóng 31101; q5 giữ cho TP | **đã làm**; 31101 dùng 8 / 8 câu |
| C | giữ nguyên, chấp nhận rủi ro | không chọn: đường đóng nhầm đã biết còn mở |

R0 chạy lại trên bản làm việc (chưa commit, gốc `ca7a3e1`), so với `result/D-*-all@d866627`:

| Chỉ số (cụm có nhãn) | Dev cũ | Dev mới | Val cũ | Val mới |
|---|---:|---:|---:|---:|
| NEEDS_EVIDENCE | 4.126 / 5.039 | 4.127 / 5.039 | 49 / 75 | 49 / 75 |
| Recall TP | 48 / 56 | 48 / 56 | 20 / 25 | 20 / 25 |
| Benign được gợi ý đóng | 864 / 4.983 | 863 / 4.983 | 6 / 50 | 6 / 50 |
| Báo động nhầm (benign ra TP) | 0 | 0 | 0 | 0 |
| Bỏ sót (tấn công ra FP / BTP hoặc bị đóng) | 0 | 0 | 0 | 0 |
| Gợi ý đóng, mọi cụm | 864 | 863 | 278 | 278 |

Đổi đúng một cụm: dev `cl-shaw-2458` (benign), gợi ý đóng → NEEDS_EVIDENCE. Không slot cũ nào đổi. Val chỉ dùng để đo.

### 3.2 S1: định nghĩa TP và hai đường báo nhầm

**Định nghĩa:** TP LOW của `recon_scan` là có kết nối quét sshd (5706) và cùng nguồn có thêm alert quét / tấn công web
(`is_scan_alert`: rule quét web hoặc chữ ký Nmap) trong ±60 phút quanh cụm. Định nghĩa này **chưa loại trừ** máy quét được phép.
Câu chữ do Claude soạn theo yêu cầu "làm rõ định nghĩa TP"; Khoa đổi thì ô S1 mở lại.

| Ca (test) | Hệ thống trả | Đúng mong muốn? |
|---|---|---|
| Một kết nối 5706, sau đó đăng nhập được, không có alert quét khác | NEEDS_EVIDENCE | có |
| Lỗi web 400 từ cùng nguồn nằm ngoài ±60 phút | NEEDS_EVIDENCE | có |
| 5706 cộng **một** lỗi web 400 thường trong ±60 phút | TP LOW | không: rủi ro còn lại |
| Máy quét được phép (5706 cộng alert quét khác) | TP LOW | không: theo `docs/label_definitions.md` đây là BTP |

Dev không đo được hai ca sau vì cả 11 cụm 5706 đều là tấn công. Muốn sửa cần tool đọc `authorized_scanner` có phê duyệt (Dương,
Quân) và quyết xem một lỗi 31101 đơn lẻ có đủ tính là "quét" không. Cả hai đổi verdict nên chưa làm.

## 4. W7: phạm vi Nextcloud

Dòng đóng 31101 đòi mọi URL là ảnh thu nhỏ Nextcloud (`facts._APP_BEHAVIOR_URLS`). Duyệt cho MVP **trong môi trường Nextcloud đã
được xác nhận**. Môi trường khác thì dòng đóng không khớp, cụm ở lại NEEDS_EVIDENCE. Hướng tổng quát hoá:
`known_application_behavior`, tức khai báo mẫu hành vi theo môi trường, có người phê duyệt và provenance như allowlist, thay vì
ghim trong code. Chưa làm.

## 5. Để đóng R25

| Ai | Việc |
|---|---|
| Khoa, Dương | T1: thống nhất cách kiểm "nguồn dữ liệu bao phủ đủ cửa sổ và các phía IP" khả thi trên dữ liệu hiện có; quyết dòng đóng `tls_noise` trong lúc chờ |
| Khoa, Dương | T2 / I2 / W9: điều kiện bao phủ dữ liệu cho `peer_breadth_by_source` (hoặc giữ UNRESOLVED), kèm cách trình bày bằng chứng vượt trần 2 evidence |
| Quân | xong: approve I4; tự ghi vào `docs/routing.md` việc triage lại cụm `infra_noise` khi mirror bị thu hồi |
| Hạnh | khoá lại R0 sau khi `web_scan` v6 được merge |

Thay đổi nào đụng template hoặc entailment và ảnh hưởng verdict thì chạy lại R0 trên cả dev và val trước khi cập nhật trạng thái.
Chỉ ghi "R25 hoàn tất" khi T1, T2, I2, W9 xong.
