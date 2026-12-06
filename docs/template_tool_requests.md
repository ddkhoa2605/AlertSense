# Template ngoài family v2: câu hỏi cần tool mới (A2.1, review 22/11)

Chủ: Khoa (nội dung câu hỏi), Dương (tool). Bản v2 đầy đủ của 3 template nằm ở `templates/drafts/` và **chưa chạy được** vì cần các
query template ở mục 2. Bản đang chạy (`templates/*.json`) chỉ dùng 6 query template hiện có nên chỉ nâng được lên TP, không đủ căn
cứ FP / BTP. Khi một query template xong và đăng ký, Khoa chuyển câu hỏi tương ứng từ draft sang bản chạy; loader kiểm tên và tham
số bằng `src.tools.base.spec`. Test `tests/test_triage/test_template_drafts.py` đối chiếu bảng mục 2 với draft để hai bên không lệch.

## 1. Dữ kiện đã kiểm trên dữ liệu dev (russellmitchell, shaw; không đụng validation / test)

| Điều | Kết quả | Hệ quả cho câu hỏi |
|---|---|---|
| Dovecot **9701** | Đăng nhập **thành công**; 42.516 alert thô, không có `srcip`, không có user (chỉ `full_log`) | Không thuộc `mail-auth` (cái đó là đăng nhập thất bại). Rule này đi `generic`; câu hỏi chỉ có nghĩa khi B1.3 parse `rip` / `user` |
| Dovecot 9705, 9751 | Có `srcip`, `srcuser`, `dstip` | Hỏi được theo IP nguồn và user |
| PAM 5503, 5551 | Có `srcip`, `srcuser`, `dstuser` | Như trên |
| Suricata DNS (5 chữ ký) | `src_ip` = máy **client** nội bộ, `dest_ip` = resolver / gateway nội bộ, cổng 53; `host` = **cảm biến** | Câu hỏi theo `host` của Suricata là hỏi về cảm biến, không phải về client; hỏi theo `src_ip` |
| Trường DNS | Chỉ có truy vấn (`dns.query[].rrname`, `rrtype`); **không có câu trả lời, NXDOMAIN, flow** | Không hỏi được "kết nối tới IP được phân giải", beaconing, tỉ lệ NXDOMAIN. Chỉ hỏi được thứ suy ra từ alert Suricata khác |
| `rrname` / SNI | **Không có** trong `NormalizedAlert` (`contracts/normalized_alert.json` không có trường DNS / SNI) | Câu hỏi theo domain cần Hạnh thêm trường (hoặc tool đọc `full_log`) |
| Cụm Suricata (86601) trên dev | 3.852 cụm; **3.720 có đúng 2 chữ ký**, chỉ 78 có 1; khoá cụm là (rule, host, src_ip), không có chữ ký | Cụm lẫn chữ ký là chuyện thường: chọn template theo chữ ký phải xử lý cụm lẫn (xem `select_template`) |
| 32 cụm DNS / SNI (`dns-suricata`) | **32 / 32** đều lẫn chữ ký khác (TLS invalid...) | Tool theo domain chỉ được đọc alert mang chữ ký DNS / SNI của cụm |
| 6 cụm Nmap | Từ 23/11 thuộc family `web_scan` (policy v2 có bộ chọn `(?i)nmap`, xem `docs/policy_v2_phase1.md`), không còn rơi vào template; không có cụm Suricata nào khác kề (cùng khoá, ±60 phút) một cụm Nmap | Câu "cảm biến có thấy nguồn quét không" tự tìm thấy chính cụm Nmap và không mang thông tin ở 3.846 cụm còn lại: bỏ khỏi bản chạy |
| Chiều lưu lượng Suricata | ET POLICY: nội bộ → ngoài (826); SURICATA TLS: ngoài → nội bộ và nội bộ → ngoài (cùng 11.394), nội bộ → nội bộ (2.068); ET INFO / ET DNS / ET SCAN: nội bộ → nội bộ; SURICATA HTTP: ngoài → nội bộ (21) | `src_ip` không mặc định là kẻ tấn công; phải xác định chiều trước |
| Category / chữ ký có trên dev | Generic Protocol Command Decode 24.887 (97%), Not Suspicious Traffic 826, Potentially Bad Traffic 136, Web Application Attack 27 (= Nmap), Misc 2. **Không có** EXPLOIT, WEB_SERVER, MALWARE, TROJAN, CNC | Chưa tách theo nhóm tấn công được và chưa hiệu chuẩn được trên dev |
| Protocol anomaly | Chữ ký SMTP (3 / 3 cụm), TLS SSLv2 header (3 / 3), TLS invalid record type (2 / 2), HTTP chunk len (1 / 2) xuất hiện trong cụm tấn công; TLS invalid record/traffic xuất hiện trong 5 / 3.771 cụm tấn công (`stats/rules_dev.csv`, tính theo từng chữ ký nên cụm lẫn đếm ở nhiều dòng) | Không tự đóng theo tiền tố `SURICATA`; chỉ pre-triage suppression theo điều kiện chặt (M3) mới được đóng |
| Cụm tấn công mail trên dev | **0** cụm MALICIOUS ở cả 5 rule (`docs/rule_scoring.md`) | Mọi ngưỡng ở mục 2 là đề xuất chưa hiệu chuẩn; không viết được test TP từ dev |

## 2. Query template mới

Quy ước: tool chỉ trả dữ kiện (`Hits`), không diễn giải; tham số chỉ là placeholder cho phép hoặc hằng; không bao giờ nhận trường
untrusted làm tham số, nên mọi thứ lấy từ nội dung log (domain, user) dùng `cluster_id` và tool tự đọc. Cửa sổ chỉ nhận `m` / `h`
(`parse_window`), nên 30 ngày = `720h`, 7 ngày = `168h`.

| Query template | Tham số | Trả về | Phụ thuộc / ghi chú | Dùng ở |
|---|---|---|---|---|
| `related_alerts/login_success_after_fail` | `src_ip, host, from, window` | Alert đăng nhập **thành công** (sshd accepted, PAM mở phiên, Dovecot 9701 khi đã parse) có `src_ip` bằng tham số trên `host` trong [`from`, `from` + `window`]; `field = rule.id` | Dovecot 9701 chỉ khớp được sau B1.3 (parse `rip`) | mail-auth q1 |
| `log_search/login_success_for_cluster_users` | `cluster_id, window` | Alert đăng nhập thành công của **bất kỳ user nào bị thử trong cụm**, từ bất kỳ IP, sau `first_ts` của cụm trong `window`; `field = rule.id` | Tool tự lấy tập user từ cụm (không nhận user làm tham số) | mail-auth q2 |
| `log_search/distinct_users_in_cluster` | `cluster_id` | Một record cho mỗi user phân biệt (untrusted); `total_hits` = số alert | Như `distinct_urls_in_cluster` | mail-auth q3 |
| `alert_history/prior_auth_success` | `cluster_id, window` | Cặp (user, `src_ip`) của cụm đã có đăng nhập thành công **trước** `first_ts` trong `window`; `field = rule.id` | Dữ liệu chỉ có trong khoảng kịch bản; `host_alert_count_in_window` phải phản ánh cửa sổ thật để NONE không bị hiểu nhầm (D2) | mail-auth q4 |
| `alert_history/host_rule_history` | `host, rule_id, before, window` | Số alert cùng rule trên host theo ngày trong cửa sổ | Đã có trong plan 2.2; **Dương xác nhận tên và tham số** | generic q3 |
| `alert_history/cluster_triage_history` | `rule_id, host, src_ip, before, window, label` | Quyết định cuối của analyst trên cụm trước đó cùng (rule, host, `src_ip`); `label = "benign"` trả FP / BTP, `label = "tp"` trả TP; `field = human_label` | Đọc bảng `feedback` (C2.2): `ToolContext` chưa có DB, **Quân / Dương** quyết định cách cấp. Tách hai nhãn để câu benign không bị FOUND khi tập quyết định có TP | generic q4, q5; mail-auth q5; dns-suricata q6 |
| `asset_lookup/host_profile` | `host` | `criticality`, vai trò (server, DC, public) từ CMDB | Không dùng cho Suricata (host là cảm biến) | generic q6 |
| `asset_lookup/ip_profile` | `ip` | Mạng của IP (nội bộ, VPN, ngoài) và vai trò máy nếu CMDB có | Chưa rõ CMDB ánh xạ IP → máy | mail-auth q7, dns-suricata q7 |
| `ti_lookup/ioc_by_ip` | `ip` | IOC khớp trong TI | Đã có trong plan 2.2 (T-D3) | mail-auth q6, generic q7 |
| `ti_lookup/domains_in_cluster` | `cluster_id` | Domain của cụm khớp TI / blocklist (untrusted) | Cần `rrname` / SNI (mục 1) | dns-suricata q1 |
| `asset_lookup/domain_allowlist_in_cluster` | `cluster_id` | Domain của cụm khớp allowlist nội bộ hoặc top list phổ biến, **ở mức tên miền đăng ký** (untrusted) | Cần nguồn allowlist / top list trong `context/` (D1.3); chỉ khớp tên miền đăng ký để subdomain tuỳ ý của kẻ tấn công không lọt | dns-suricata q2 |
| `log_search/suspicious_dns_names_in_cluster` | `cluster_id` | Tên trong cụm thoả điều kiện cố định: một nhãn dài ≥ 30 ký tự, hoặc nhãn dạng hex / base32 dài ≥ 20, hoặc ≥ 20 subdomain khác nhau của cùng tên miền đăng ký | **Ngưỡng là đề xuất, chưa hiệu chuẩn**: Dương kiểm trên dev trước khi dùng. Chỉ có truy vấn, không có NXDOMAIN | dns-suricata q3 |
| `related_alerts/suricata_alerts_after` | `src_ip, from, window` | Alert Suricata khác (chữ ký khác chữ ký của cụm) từ cùng `src_ip` tới IP ngoài trong [`from`, `from` + `window`]; `field = suricata_signature` | Đây là thứ gần nhất với "outcome" mà dữ liệu cho phép: có alert mới nếu có, **không có alert không chứng minh không có kết nối** (không có flow) | dns-suricata q4 |
| `related_alerts/other_scan_activity_of_source` | `src_ip, host, from, to, margin, cluster_id` | Alert quét (Nmap, quét web) cùng `src_ip` trên `host` trong [`from` − `margin`, `to` + `margin`], **loại mọi alert thuộc `cluster_id` theo `doc_id`**; `field = rule.id` | Thay `same_source_scan_alerts` cho Suricata: tool cũ loại theo `rule_id`, mà rule của cụm Suricata (86601) cũng là rule của chữ ký Nmap, nên hoặc tự tìm thấy chính cụm (truyền rule khác) hoặc loại luôn thứ cần tìm (truyền 86601). Loại theo cụm thì cả hai lỗi biến mất | suricata-sensor q8, dns-suricata q8 |
| `asset_lookup/authorized_scanner` | `ip` | IP có trong danh sách máy quét / công cụ bảo mật được phép (Nessus, Qualys, ASM, pentest) | Cần danh sách trong `context/` (Dương); chưa có | suricata-sensor q3 |
| `related_alerts/victim_events_after` | `ip, from, window` | Alert của **máy sở hữu `ip`** (agent Wazuh của chính nó, mọi rule) trong [`from`, `from` + `window`]; `field = rule.id` | Cần ánh xạ IP → máy (CMDB); máy không có agent thì NONE không có nghĩa gì, `host_alert_count_in_window` phải là 0 để Admissibility chặn (D2) | suricata-sensor q7 |
| `related_alerts/domain_spread` | `cluster_id, window, min_clients` | Các client nội bộ **khác** có alert truy vấn cùng domain trong `window`, chỉ trả khi có ít nhất `min_clients` client; `field = src_ip` | `min_clients` đề xuất 3, chưa hiệu chuẩn. Chỉ đếm client có alert (không phải mọi client) | dns-suricata q5 |

## 3. Luật tổng hợp (đã có trong code, `classifier.py`)

Template định nghĩa câu hỏi; tổ hợp câu trả lời thành nhãn do code áp sau khi LLM đề xuất (R22):

| Điều kiện | Kết quả |
|---|---|
| Nhãn FP / BTP nhưng không có câu `benign` nào trả FOUND | Hạ về NEEDS_EVIDENCE |
| Nhãn FP / BTP nhưng có câu `malicious` trả FOUND (mâu thuẫn) | Hạ về NEEDS_EVIDENCE |
| Nhãn FP / BTP nhưng còn câu bắt buộc UNKNOWN (lỗi tool, hết ngân sách, thiếu tham số) | Hạ về NEEDS_EVIDENCE |
| Câu `context` | Không tính là bằng chứng cho nhãn nào; chỉ dùng chọn `priority` của TP |
| NONE của câu `malicious` | Không phải bằng chứng lành tính |
| Mọi nhãn ngoài family | Không bao giờ `close_suggestion_allowed` |

## 4. Thiếu trường: UNKNOWN, không phải NONE

Câu có placeholder rỗng (ví dụ rule không có `src_ip`) **không gọi tool**: `planner._fill_params` giữ `params = None`, ledger không có
entry, câu trả lời là UNKNOWN và nếu bắt buộc thì vào `unanswered_required` (D6, test `test_unrunnable_question_is_not_counted_against_budget`).
Vì vậy không cần trạng thái `NOT_APPLICABLE` mới ở hợp đồng. Ngược lại, nếu rule **không bao giờ** có trường đó thì câu hỏi không nên
bắt buộc (nếu không mọi cụm của rule đó bị chặn FP / BTP vĩnh viễn): bản v2 chỉ đặt `required` cho câu có trường ở mọi rule của template.

## 5. Ưu tiên khi cụm lẫn nhiều chữ ký (R23)

97% cụm 86601 trên dev có từ 2 chữ ký, và thường là một chữ ký có thông tin cộng với cặp nhiễu TLS. Trong mỗi mức khớp,
`select_template` chọn template có `priority` nhỏ nhất (hòa thì `template_id` nhỏ hơn). Một template khớp khi mẫu của nó khớp BẤT KỲ
chữ ký nào của cụm.

| Template | priority | Khớp | Dev (cụm, nhãn L1) |
|---|---|---|---|
| `protocol-anomaly` | 2 | `^SURICATA` trừ cặp nhiễu TLS invalid record/traffic và handshake | SMTP + TLS: 3 (3 MALICIOUS); HTTP: 7 (1 MALICIOUS) |
| `dns-suricata` | 3 | 5 chữ ký DNS / SNI | 32 (đều lẫn TLS), 32 BENIGN |
| `policy-info` | 4 | `^ET (POLICY\|INFO) ` | chỉ policy: 66; policy + TLS: 19; BENIGN cả |
| `suricata-sensor` | 100 (mặc định) | rule 86601, không có mẫu chữ ký | **[27/11, task 2b] Cụm TLS thuần nay đi FAMILY `tls_noise`, không còn thuộc template này**: selector runtime chọn đúng 3.715 cụm, **tất cả BENIGN** (hai cụm MALICIOUS trong số 3.717 của bảng này lẫn chữ ký khác nên R24 giữ chúng ngoài family). Còn lại cho template: ET SCAN khác: 2 |

Lý do thứ tự: chữ ký SMTP / TLS SSLv2 / TLS invalid record type nằm trong cụm tấn công của dev nên không được để DNS hoặc policy
nuốt; DNS là hướng C2 nên đáng chú ý hơn policy (APT User-Agent); cặp nhiễu TLS không khớp template chữ ký nào. Nmap thuộc family
`web_scan` (khi 2.3 thêm bộ chọn) nên thắng tất cả vì `select_family` chạy trước `select_template`. Cụm hiếm có cả SMTP và DNS (không có
trên dev) sẽ đi `protocol-anomaly`. Số liệu dev nhỏ (3 + 3 + 2 cụm cho nhóm đầu), nên thứ tự là đề xuất chưa hiệu chuẩn.
