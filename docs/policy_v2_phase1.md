# Policy v2 pha 1: báo cáo duyệt (A2.2, bước 2.3)

> **Cập nhật 26/11:** policy đã lên v3 (task 2.2c: thêm q5 `web_scan` và 3 dòng TP khi nguồn chạm >= 3 host, q4 `privilege_escalation` chỉ để analyst đọc; dòng BTP 5501 vẫn chưa quay lại). Số liệu và ô R25 mới: [`policy_v3_phase2.md`](policy_v3_phase2.md). Tài liệu này giữ nguyên số đo của v2.

Chủ: Khoa. Claude soạn nháp và sửa theo review 23/11, rồi **duyệt ủy quyền và chuyển ra chạy cùng ngày** theo chỉ dẫn của Khoa ("tự cân nhắc và xem xét làm
luôn"). **Đang chạy:** `policies/web_scan.yaml` và `policies/privilege_escalation.yaml` (version 2). Căn cứ từng ô duyệt: mục 8. Pha 1 chỉ dùng
6 query template hiện có; câu cần tool mới để pha 2 (mục 6).

## 1. Phạm vi

| Family | Rule | Có ở v1 | Thêm ở v2 pha 1 |
|---|---|---|---|
| `web_scan` | 31101, 31151, 31104, 31122, 31516, 30305, 30306 + chữ ký Nmap của 86601 | 31101 | 6 rule + chữ ký Nmap |
| `privilege_escalation` | 5304, 5402, 5403, 5501, 5502 | 5402, 5501 | 5304, 5403, 5502 |

Dev có 89 cụm thuộc 12 rule + chữ ký Nmap (v1: 53): thêm 36 cụm (27 tấn công, 9 benign). 30 cụm đang rơi vào template `generic`, 6 cụm Nmap
đang không có template.

## 2. Đo trên dev (pipeline thật, config D, 89 cụm, Verifier bật)

Dữ liệu: `data/normalized` dev sinh bằng `load_ait --split dev`, `clusters/dev.jsonl`, `labels/dev/l1.csv`. **Không đụng validation / test.**

| Rule | Nhãn dev | Cụm | Verdict của agent |
|---|---|---|---|
| 31101 | BENIGN | 32 | BTP đóng được: 32 |
| 31101 | MALICIOUS | 8 | TP HIGH 2, TP LOW 3, NEEDS_EVIDENCE 3 |
| 31151 | MALICIOUS | 4 | TP HIGH 2, TP LOW 2 |
| 31104, 31122, 31516 | MALICIOUS | 2 + 2 + 2 | TP HIGH cả 6 |
| 30305, 30306 | MALICIOUS | 4 + 2 | TP HIGH cả 6 |
| 86601 (Nmap) | MALICIOUS | 6 | TP LOW 4, NEEDS_EVIDENCE 2 |
| 5304, 5402, 5403 | MALICIOUS | 2 + 2 + 1 | TP CRITICAL cả 5 |
| 5501 | BENIGN / MALICIOUS | 9 / 2 | NEEDS_EVIDENCE 9 (không đóng, D4b) / TP CRITICAL 2 |
| 5502 | BENIGN / MALICIOUS | 9 / 2 | NEEDS_EVIDENCE 9 (không đóng độc lập, D4) / TP CRITICAL 2 |

| Chỉ số | Kết quả |
|---|---|
| Tấn công bị đóng nhầm (FN) | 0 / 39 (34 TP, 5 NEEDS_EVIDENCE) |
| Benign báo thành TP | 0 / 50 (32 BTP đóng được, 18 NEEDS_EVIDENCE) |
| **Chuyển cho người** | 5 / 39 cụm tấn công (13%), 18 / 50 cụm benign (36%): 23 / 89 (26%) tổng. Cả 18 cụm benign thuộc `privilege_escalation` (không đóng) |
| Verifier | pass 89 / 89 |
| CRITICAL bị hạ | 0 (9 / 9 giữ CRITICAL) |
| Priority | HIGH 14 / 14, LOW 9 / 11 (2 cụm LOW bị nâng HIGH, D2) |

**0 FN và 0 báo động thừa trên dev không phải bằng chứng**: dòng entailment được thiết kế sau khi nhìn chính dữ liệu này. Mỗi rule chỉ có 1–8 cụm
tấn công. 32 lần đóng BTP chỉ dựa trên **một rule** (31101), nên độ chính xác khi đóng chưa được kiểm chứng ở rule nào khác.
Số thật là số đo validation ở bước 4.3 của Hạnh. Số cụm chuyển cho người là tải của analyst; D3 và D4 đều làm nó thay đổi.

## 3. Quyết định cần Khoa duyệt

| # | Quyết định | Lý do và kiểm chứng | Rủi ro |
|---|---|---|---|
| D1 | Chỉ **31101** có dòng gợi ý đóng; `privilege_escalation` không có dòng đóng nào (D4, D4b) | Dev chỉ có cụm benign đủ căn cứ ở 31101. Test vét cạn mọi tổ hợp slot chặn việc đóng ở rule khác | FP reduction chỉ đến từ 1 rule là **giới hạn của dữ liệu dev** (AIT lệch hẳn về tấn công), không phải đặc tính của các rule còn lại: trên production 31122 (lỗi 500 do bug), 31516, 31104 (bot internet quét nền) có rất nhiều benign. Không được hiểu là các rule đó ít FP |
| D2 | 31104, 30305, 30306 có FOUND thì TP HIGH | Ba rule tự nó là tín hiệu tấn công web, không có UA / URL để tách dirb khỏi nmap (`docs/families.md` mục 3; phương án "mặc định HIGH" của A1.8). 2 cụm nmap ở 30305 bị nâng LOW → HIGH | Mức khẩn đang chỉ dựa trên **loại rule**: public server bị bot bắn 31104 hằng ngày sẽ sinh hàng loạt HIGH và analyst học cách bỏ qua. `scan_volume` (pha 2) chỉ tách được công cụ, không tách được tác động. Cần thêm câu về **kết quả** (HTTP status, hoạt động trên máy đích sau đó) và độ quan trọng của asset. Status code **chưa có** trong `NormalizedAlert` (chỉ có `user_agent`, `url`), nên cần Hạnh thêm trường hoặc tool đọc `full_log`, không phải "không cần tool mới". **Điều kiện kích hoạt:** khi Hạnh chạy validation (4.3), đo tỉ lệ HIGH đến từ 31104 / 30305 / 30306; nếu nhóm này chiếm phần lớn số HIGH thì HTTP status lên ưu tiên đầu của pha 2 |
| D3 | Nmap không có hoạt động khác từ cùng nguồn vẫn NEEDS_EVIDENCE | Như v1: máy quét được phép cũng dùng Nmap, allowlist chưa có. **Đã kiểm vòng tròn: không có.** Bằng chứng FOUND của 4 cụm Nmap đến từ rule Apache 31101, 30305, 31151, 31516, không có rule 86601 (tool loại alert cùng rule của cụm) | (a) Tách nội bộ / bên ngoài (review) cần `asset_lookup/ip_profile`: bằng chứng phải đi qua ledger nên không thể suy từ khoá cụm. Và **cả 29 alert ET SCAN của dev đều nội bộ → nội bộ**, nên luật "ngoài thì LOW, nội bộ thì NEEDS_EVIDENCE" sẽ lật cả 6 cụm dev: không nên làm trước khi có dữ liệu ngoài dev. (b) TP LOW của Nmap phụ thuộc q2 tìm thấy alert Apache **trên host của cụm** (host Suricata là cảm biến): đúng ở 4 / 6 cụm dev vì cảm biến cùng máy với web server; cảm biến tách riêng ở production thì q2 luôn NONE và mọi cụm Nmap thành NEEDS_EVIDENCE (an toàn nhưng ngập hàng đợi). **Phải xác nhận topology cảm biến trước khi go-live** (mục 7) và báo vận hành về tải |
| D4 | **5502 không còn dòng BTP độc lập** (đổi so với bản đầu) | 5502 (đóng phiên) là đuôi của phiên đã được 5501 xét, không mang thêm thông tin, và 6 cụm dev không đủ làm căn cứ. Gắn 5502 vào phiên 5501 để kế thừa verdict cần liên kết giữa các cụm (Correlation của Dương), không làm được ở pha 1 | Dev mất 6 lần đóng (BTP 43 → 37) |
| D4b | **Đã bỏ dòng BTP của 5501** (Khoa quyết 23/11), chờ Dương làm `related_alerts/auth_failures_before_on_host` | "Host không bị quét trong 60 phút" chỉ xét alert quét / tấn công web, không xét **đăng nhập thất bại**: chuỗi dò mật khẩu SSH rồi 5501 vẫn có thể bị đóng. Dev không có alert dò SSH nào (không có rule 5710 / 5712 / 5720) nên không kiểm chứng được; PAM không có `src_ip` (0 / 11 cụm) nên không giới hạn được theo nguồn nội bộ; kéo "bị quét" lên 24h làm 3 / 18 cụm benign thành FOUND mà không bắt được brute-force | Dev mất thêm 5 lần đóng (BTP 37 → 32, NEEDS_EVIDENCE 13 → 18). Khi tool xong, thêm lại dòng BTP cho 5501 kèm điều kiện "không có chuỗi thất bại từ cùng nguồn hoặc cùng user" (pha 2). Slot `session_via` vẫn được hỏi để người đọc thấy su / sudo hay sshd |
| D5 | Cụm 86601 thuộc `web_scan` khi có chữ ký Nmap **và mọi chữ ký còn lại** là Nmap hoặc 1 trong **7** chữ ký đi kèm có căn cứ (R24). **Đã cắt 2 chữ ký HTTP** (23/11) | Bản đầu cho cụm Nmap lẫn ET EXPLOIT / MALWARE vào `web_scan` và có thể ra TP LOW, che chữ ký nguy hiểm hơn. Bắt "mọi chữ ký phải khớp Nmap" thì loại nhầm Nmap thật. **Căn cứ từng chữ ký (đã tra tài liệu, sửa lại con số "4 / 9" đã báo trước đó):** 4 do Nmap gây ra (`families.md`, `families.yaml`: SSLv2 header, record type, SMTP no welcome, HTTP chunk len); 2 nhiễu TLS đồng xuất hiện trong cụm Nmap (`families.md` mục 6: điều kiện "có chứa TLS invalid" đã nhầm 5 cụm Nmap, ca 4); 1 SMTP invalid reply đồng xuất hiện với Nmap UA (`label_definitions.md` ca 10). **Cắt** `HTTP unable to match response to request` và `HTTP gzip decompression failed`: không có căn cứ nào, và anomaly tầng HTTP có thể là dấu vết tấn công web thật. Chuỗi chính xác neo `^...$`, test chặn metacharacter | Dev không có cụm Nmap lẫn (6 / 6 thuần) nên số đo không đổi. Chữ ký phát sinh mới thì cụm rơi xuống template / NEEDS_EVIDENCE: hành vi mong muốn, đừng nới danh sách để "cứu" cụm. Phương án thêm chữ ký vào khoá cụm là việc của Hạnh (`src/pretriage`) và đổi toàn bộ cụm |
| D8 | **Bỏ web q1 × 86601** khỏi phạm vi; 86601 có dòng entailment riêng (dòng 3) (review 23/11) | Cụm 86601 vào family vì đã có chữ ký Nmap, và ở **6 / 6 cụm dev** alert có chữ ký Nmap trùng 100% với alert có User-Agent Nmap, nên q1 luôn FOUND: đếm một tín hiệu hai lần. Chỉ gỡ q1 thì dòng "NMAP + FOUND" không khớp 86601 và cả 4 cụm TP LOW thành NEEDS_EVIDENCE, nên thêm dòng `rule_id: 86601` + `scan_activity_same_source: FOUND` → TP LOW | Số đo dev không đổi (4 TP LOW, 2 NEEDS_EVIDENCE) và Verifier vẫn pass 89 / 89: TP của 86601 nay đứng bằng bằng chứng độc lập của q2. 22 ô thay vì 23 |
| D6 | `check_policy` coi 86601 là rule hợp lệ khi có bộ chọn chữ ký | Không liệt kê 86601 trong `rule_ids` (liệt kê sẽ kéo mọi cụm Suricata vào family) | Đã thêm test phủ định ở cả 3 vị trí (slot, câu hỏi, `when.rule_id`), test chồng chéo (Nmap + DNS: family từ chối, template DNS nhận) và test độc lập thứ tự policy |
| D7 | Duyệt theo cặp **câu × rule**, không theo câu (đổi so với bản đầu, R25) | Bản nháp đầu báo "3 câu chờ duyệt" là **thiếu**: `q2` của web và `q2`, `q3` của priv không có `applies_to_rule_ids` nên cũng bị mở rộng ngầm sang rule mới. Nay mỗi câu ghi `approved_for_rules` (phạm vi v1) và loader liệt kê mọi ô chưa duyệt | Câu chữ `q1` của priv **có sửa** ("mở hoặc đóng"): duyệt lại từ đầu; test `test_unchanged_questions_equal_the_active_v1_questions` nêu tường minh ba ngoại lệ |

## 4. Bảng câu × rule mới (22 ô, **đã duyệt ủy quyền 23/11**, căn cứ ở mục 8)

Cột "dev" là trạng thái câu hỏi trên các cụm dev thật của rule; **không ô nào có tham số rỗng** (không có UNRESOLVED do thiếu trường). `approved_for_rules` ghi các rule đã duyệt; loader từ chối policy và nêu đúng ô nếu một ô bị thu hồi hoặc một câu được mở rộng sang rule mới.

| Câu (tool) | Rule | Dev | Ghi chú cần xem trước khi duyệt |
|---|---|---|---|
| web q1 (`scanner_signature_in_cluster`) | 31151 | FOUND 4 | |
| | 31104 | NONE 2 | rule không có UA công cụ: NONE là bình thường |
| | 31122 | FOUND 2 | |
| | 31516 | FOUND 1, NONE 1 | |
| | ~~86601~~ | (bỏ, D8) | tautology với chữ ký Nmap đã chọn cụm |
| web q2 (`same_source_scan_alerts`) | 31151, 31104, 31122, 31516 | FOUND 4, 2, 2, 2 | |
| | 30305, 30306 | FOUND 4, 2 | chỉ có `src_ip`, không UA / URL |
| | 86601 | FOUND 4, NONE 2 | **Duyệt có điều kiện**: `host` là cảm biến, câu chỉ tìm thấy alert Apache khi cảm biến cùng máy với web server (đúng 4 / 6 cụm dev). Ghi giới hạn trong YAML (chú thích cạnh câu) và kiểm topology production trước go-live (mục 7) |
| web q4 (`distinct_urls_in_cluster`) | 31151, 31104, 31516 | FOUND 4, 2, 2 | |
| priv q1 (`session_process`) | 5501, 5502 | FOUND 11, 11 | Câu chữ đổi. **v1:** "Phiên PAM được mở bằng su / sudo hay bằng sshd?" → **v2:** "Phiên PAM được mở hoặc đóng bằng su / sudo hay bằng sshd?". Rủi ro thấp: priv không còn dòng đóng nên q1 chỉ mang tính thông tin |
| priv q2 (`user_profile`, `$alert.user`) | 5304, 5403 | FOUND 2, 1 | **Đã kiểm trên dev:** `$alert.user` = `src_user` (người gõ su / sudo), khác `dst_user`, ở cả 2 cụm 5304, 2 cụm 5402 và 1 cụm 5403. 5304 không có `src_ip` nhưng câu không dùng nó |
| | 5502 | FOUND 11 | PAM đóng phiên **không có `src_user`**: `$alert.user` là `dst_user`, tức tài khoản của phiên, không phải người thực hiện. Câu hỏi "loại tài khoản" vẫn có nghĩa nhưng khác ngữ nghĩa với 5304 / 5403 |
| priv q3 (`scan_alerts_before_on_host`) | 5304, 5403, 5502 | FOUND 2, 1; 5502: NONE 9, FOUND 2 | 3 / 9 cụm 5502 NONE rơi vào cửa sổ không có log nên slot UNRESOLVED (D2 của `contracts_decisions.md`), không đóng |

## 5. Lệch so với plan 2.3

| Plan | Thực tế | Lý do |
|---|---|---|
| Mỗi rule ≥ 1 ca TP + 1 ca benign **từ dev** | ≥ 1 ca TP từ cụm dev thật (ghi cụm) và ≥ 1 ca không-TP; ca không-TP của 31151, 31104, 31122, 31516, 30305, 30306, 5304, 5403 là **tổng hợp** (`synthetic_*`) | Dev không có cụm benign nào của các rule đó. Ca tổng hợp chỉ chứng minh "không dấu hiệu thì không đóng" |
| 13 rule + `mail_auth` chốt 26/11 | Chưa chốt `mail_auth` | Việc của 2b.1; mail vẫn dùng template |
| Câu TI, `scan_volume`, `escalation_chain` | Chưa có | Cần tool của Dương (2.2) |

17 ca v1 chuyển sang bộ ca v2: không ca nào đổi nhãn, priority hay gợi ý đóng (kiểm lúc chuyển: chỉ ca v1 `btp_5501_ssh_no_attack` đổi nhãn BTP → NEEDS_EVIDENCE do D4b, có chủ ý); 7 ca web_scan chỉ đổi `matched_row`. Bộ ca v2 nay nằm ở `tests/web_scan/` và `tests/privilege_escalation/` (thay thư mục v1).

## 6. Pha 2 (chờ Dương và Hạnh, bump version lần nữa)

| Việc | Cần | Ghi chú |
|---|---|---|
| Thêm lại dòng BTP cho 5501 kèm điều kiện "không có chuỗi đăng nhập thất bại" (D4b) | `related_alerts/auth_failures_before_on_host(host, before, window)` | Cùng họ với `login_success_after_fail` của mail-auth |
| Kết quả tấn công và độ quan trọng của asset cho mức HIGH (D2) | HTTP status trong `NormalizedAlert` (Hạnh) hoặc tool đọc `full_log`; `asset_lookup/host_profile` | Song song với `scan_volume` |
| `scan_volume` tách LOW / HIGH ở 30305, 30306 | `log_search/alerts_in_cluster_count` | Bỏ quá mức ở D2 |
| Tách nguồn nội bộ / bên ngoài cho Nmap (D3) | `asset_lookup/ip_profile`, và dữ liệu có Nmap từ ngoài (dev chỉ có nội bộ) | Cần số đo ngoài dev trước khi đổi luật |
| `source_reputation` (TI) | `ti_lookup/ioc_by_ip` | TI khớp không có nghĩa tấn công |
| `escalation_chain`, `target_account` | `priv_events_before_on_host`; hàm trích mới + `user_profile` theo `dst_user` | |
| `source_class` (máy quét được phép) | `asset_lookup/allowlist_ip` | **Không nằm trong 4 tool của 2.2**: hỏi Dương |

Mỗi lần bump version thì feedback cũ không còn tính cho `policy_suggest`.

## 7. Đã chuyển ra chạy (23/11) và việc còn lại

Đã làm: `approved_for_rules` và `approved_by` cho 22 ô (mục 8); chuyển hai file YAML ra `policies/` (đổi `tests:` về `tests/<family>/*.json`); thay thư mục
ca v1 bằng bộ ca v2; xoá `policies/drafts/` và `tests/drafts/`; cập nhật các test ghim v1 (`test_pipeline.py` 5 test, `test_policy_entailment.py` 4 test);
đổi `test_policy_v2_drafts.py` thành `test_policy_v2.py` chạy trên policy đang chạy; sửa nhãn ca demo 5501 trong `src/agents/triage/demo.py`.
Kiểm: `pytest tests/` 1261 pass, `ruff check src/ tests/` sạch, `python scripts/demo_run.py --sweep` (89 cụm, "không có cụm sai chiều nguy hiểm").

Còn lại, **không làm được trong repo**:

| Việc | Ai | Vì sao |
|---|---|---|
| Xác nhận topology production: cảm biến Suricata cùng máy hay tách riêng khỏi web server | Vận hành, Dương | Tách riêng thì q2 × 86601 luôn NONE và mọi cụm Nmap thành NEEDS_EVIDENCE: an toàn nhưng tăng tải hàng đợi. Làm **trước khi deploy** |
| Xác nhận hợp đồng R22, R23, R24, R25 | Hạnh, Quân | Đổi hợp đồng ở phần của họ (chọn cụm; UI duyệt policy C3.2 nên hiện ô câu × rule) |
| Chạy validation với policy v2 (4.3); đo tỉ lệ HIGH từ 31104 / 30305 / 30306 (điều kiện kích hoạt của D2) | Hạnh | Số trên dev không phải bằng chứng tổng quát hoá |
| Cập nhật `docs/demo_script_mvp.md` dòng 121 ("chỉ 2 family, 3 rule") | Quân | Nay 2 family, 12 rule + chữ ký Nmap |
| Tool pha 2 (mục 6) | Dương, Hạnh | |

Hệ quả cần biết: policy nâng version 1 → 2 nên feedback cũ gắn `policy_version = 1` không còn tính cho `policy_suggest`; API `triage` giờ nhận thêm các rule của
family (kiểm phạm vi `OutOfFamilyError` dùng `select_family`, tự mở rộng theo policy).

## 8. Duyệt ủy quyền 23/11: căn cứ từng ô

Khoa giao Claude cân nhắc và duyệt thay. `approved_by: khoa` ghi người chịu trách nhiệm, không phải người bấm duyệt; muốn thu hồi một ô thì bớt rule khỏi
`approved_for_rules`. Đã **duyệt cả 22 ô**, trong đó 4 ô kèm điều kiện hoặc ngữ nghĩa cần biết:

| Ô | Quyết định | Căn cứ |
|---|---|---|
| web q1 × 31151, 31104, 31122, 31516 | Duyệt | Tham số `cluster_id` luôn có; kết quả dev hợp lý (31104 NONE vì rule không có UA công cụ, không có dòng đóng nên NONE không gây hại) |
| web q1 × 86601 | **Không duyệt, gỡ khỏi phạm vi** (D8) | Tautology với chữ ký Nmap đã chọn cụm (6 / 6 cụm dev); thay bằng dòng riêng của 86601 |
| web q2 × 31151, 31104, 31122, 31516, 30305, 30306 | Duyệt | `src_ip`, `host` luôn có; FOUND ở mọi cụm tấn công dev |
| web q2 × 86601 | **Duyệt có điều kiện** | `host` là cảm biến; đúng khi cảm biến cùng máy với web server (4 / 6 cụm dev). Hướng ngược lại ra NONE = NEEDS_EVIDENCE nên an toàn. Điều kiện: kiểm topology trước deploy (mục 7); giới hạn ghi trong YAML |
| web q4 × 31151, 31104, 31516 | Duyệt | URL luôn có; không ảnh hưởng dòng đóng (chỉ 31101 đóng) |
| priv q1 × 5501, 5502 | Duyệt | Đã đọc câu chữ mới ("mở hoặc đóng"): đổi vì 5502 là đóng phiên; priv không còn dòng đóng nên q1 chỉ mang tính thông tin |
| priv q2 × 5304, 5403 | Duyệt | Đã kiểm: `$alert.user` = `src_user` (người gõ su / sudo), khác `dst_user`, trên 5 cụm dev |
| priv q2 × 5502 | **Duyệt, khác ngữ nghĩa** | PAM đóng phiên không có `src_user`: `$alert.user` là tài khoản của phiên. Chỉ để người đọc, không quyết định verdict |
| priv q3 × 5304, 5403, 5502 | Duyệt | `host` là agent thật; cửa sổ không có log ra UNRESOLVED nên không đóng |

Quyết định khác trong lượt này: cắt 2 chữ ký HTTP khỏi danh sách đi kèm (D5); giữ D2 và D3 như đã nêu; D4b bỏ dòng BTP của 5501 (đã áp dụng).
Việc **không** làm: không xác nhận được topology production, không chạy validation hay test, không đụng `labels/test/`, không commit.
