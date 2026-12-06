# Family và ứng viên suppression (A1.5)

**Trạng thái: bản nháp của Khoa (A), 18/11. Chờ Dương chấm L4 (A1.4) và họp chốt; chốt `families.md` hạn 20/11.**
Người dùng: Hạnh (B1.6b đo độ phủ), Dương (D1.8 duyệt suppression), Khoa (A1.8 viết `policies/web_scan.yaml`), Quân (UI policy).

- Bản máy đọc được: [`docs/families.yaml`](families.yaml): selector, slot, câu hỏi, ứng viên suppression. Hạnh chạy B1.6b trên file này.
  **[27/11] File này CHƯA có family `tls_noise`**, nên mọi số độ phủ sinh từ nó (18,4% / 94,3% ở mục 1 và 7, và các assertion trong
  `tests/test_analysis/test_families.py`) vẫn theo nguồn đo cũ. Nguồn runtime đúng là `policies/*.yaml` (`load_policies`), xem
  `policies/tls_noise.yaml`. Việc đồng bộ nguồn đo với policy đang chạy là **task 2b.3 của Hạnh** (`--by-path`).
- Kiểm lại bất cứ lúc nào: `python -m src.analysis.family_coverage` và `pytest tests/test_analysis`.
- Đầu vào: [`docs/rule_scoring.csv`](rule_scoring.csv) (A1.4), `clusters/dev.jsonl` (B1.4), `labels/dev/l1.csv` (B1.6), `context/` (D1.2).
- **Task 3.2 chỉ dùng dev** (russellmitchell, shaw), theo tiêu chí sheet. Không mở validation/test. Bản nháp `docs/families.yaml` còn yêu cầu validation ở điều kiện (2); đây là khác biệt phạm vi cần Khoa đồng bộ trước khi chốt chung.

## 1. Kết quả và những điều cần nhóm biết

| | |
| --- | --- |
| Family | `web_scan` (7 rule + chữ ký Nmap), `privilege_escalation` (5 rule), `tls_noise` (86601 chỉ có chữ ký TLS invalid, 2b 27/11). `mail_auth` **chốt có điều kiện** (4 rule 9705, 9751, 5503, 5551; chưa có policy, xem mục 5 và `stats/family_candidates_dev.md`). DNS ngoài family |
| Phủ cụm tấn công | **39 / 56** do family; 17 / 56 còn lại ở 5706 và chữ ký giao thức nmap, xử lý bằng template ngoài family (A2.1) |
| Phủ cụm benign (B1.6b) | Family + hai rule D1.8 đã duyệt (ClamAV, SELinux): **18,4%** (918 / 4.983), **dưới ngưỡng 60%**, phải báo nhóm. Con số 94,3% trước đây gồm cả TLS invalid và APT, chưa được duyệt (mục 7) |

**Sáu điều cần nhóm quyết hoặc biết:**

0. **[Cập nhật 27/11, task 2b] Khối TLS invalid giờ do family `tls_noise` xử lý, không còn chờ suppression.** 3.715 cụm
   TLS-only vào family mới (`policies/tls_noise.yaml`, **v3**), nên chúng không còn chờ quyết định suppression. Nhưng family
   này **chưa đạt mục tiêu giảm `NEEDS_EVIDENCE`**: pipeline thật trên dev chỉ đóng **47 / 3.715** cụm (1,3%), còn 3.668 cụm
   giữ lại. Lý do: sau ba vòng siết, mọi alert không phải hai chữ ký TLS đều tính là đáng ngờ — kể cả cập nhật gói APT và
   truy vấn DNS (User-Agent giả được; DNS có thể là kênh rút dữ liệu, mà AIT-ADS có kịch bản dnsteal) — và trên dev gần như
   mọi IP đều có một trong hai thứ đó trong ±6 giờ. Việc chặn đường là **thiếu tool tra allowlist miền / mirror** để kiểm
   nội dung hai nhóm alert đó (dữ liệu đã nạp ở #137, chưa có query template). Hai con số 18,4% và 94,3% dưới đây là bối
   cảnh của hướng suppression, không còn là hiện trạng. Chi tiết, bảng số liệu theo cửa sổ và các giới hạn:
   `BuildPhase/report/updated.md` (ngoài repo, cùng chỗ với `question_template_report.md`).

1. **Độ phủ benign gần như hoàn toàn nhờ suppression.** Chỉ family phủ **1,0%** (50 cụm); 3.715 cụm TLS invalid một mình là 74,6% benign của dev. Với hai rule D1.8 đã duyệt (ClamAV, SELinux), độ phủ là **918 / 4.983 = 18,4%**, thấp hơn 60%; cần báo Hạnh/nhóm theo B1.6b. TLS không được duyệt vì không đạt điều kiện 3 (mục 6).
2. **TLS invalid có alert trùng giờ tấn công.** 1.095 / 3.715 cụm chạm IP attacker; **7 cụm / 28 alert** nằm trong giờ tấn công, còn 1.088 cụm ngoài giờ. Vì vậy selector TLS hiện tại không đạt điều kiện 3. Rào chắn loại mọi cụm chạm IP attacker vẫn cho kết quả giả định **3.599 / 4.983 = 72,2%**, nhưng chưa được duyệt/triển khai (mục 6–7).
3. **Dovecot 9701 không suppress.** Dù 92 cụm dev đều benign và không trùng IP/host attacker trong giờ tấn công, đây là rule đăng nhập nên vi phạm điều kiện 4. Quyết định D1.8 là **không duyệt**; muốn đổi phải sửa tiêu chí qua chủ sở hữu.
4. **CMDB không có danh sách máy quét được duyệt.** `context/cmdb_roles.csv` chỉ có vai trò host. Câu "nguồn có được duyệt quét không" (và giá trị `AUTHORIZED_SCANNER` trong ví dụ plan 3.4) chưa trả lời được. Hoặc Dương (D1.2) thêm allowlist, hoặc bỏ giá trị này khỏi policy `web_scan`.
5. **Plan 3.4 mâu thuẫn với C6.** Ví dụ plan cho `post_scan_success = FOUND` → TP-CRITICAL. Trên dev, su / sudo xảy ra **39–42 phút sau** khi quét kết thúc, ở cả hai kịch bản. Theo `label_definitions.md` (C6), bước đến sau không nâng priority, và agent lúc triage không thấy được. Policy `web_scan` vì vậy chỉ cho **HIGH** (wpscan, dirb) hoặc **LOW** (nmap), không nâng lên CRITICAL từ bước sau.
6. **Dev không có ca benign cho su / sudo** (9 cụm tấn công, 0 benign ở 5304, 5402, 5403). Policy `privilege_escalation` không đo được báo nhầm trên dev: test benign phải tự tạo (A1.8) và kiểm FP trên validation (chỉ đo).

## 2. Cách gom: bốn điều kiện của A1.5

Rule vào cùng family khi đủ cả bốn: **cùng thực thể trung tâm, cùng bộ câu hỏi, cùng slot quyết định, cùng chiều suy luận**. Thiếu một thì tách hoặc để ngoài family.

| Điều kiện | `web_scan` | `privilege_escalation` |
| --- | --- | --- |
| Thực thể trung tâm | Một IP nguồn quét một host web | Một tài khoản đổi sang tài khoản khác trên một host |
| Cùng bộ câu hỏi | Có dấu vết công cụ quét, nguồn có quét nơi khác, TI, độ rộng | Loại tài khoản, host vừa bị tấn công, chuỗi su / sudo |
| Cùng slot quyết định | `scan_activity_same_source`, `scanner_signature` | `host_recently_attacked`, `actor_class` |
| Cùng chiều suy luận | Có quét cùng nguồn trên cùng host → tấn công | Host vừa bị tấn công + đổi tài khoản → leo thang |
| Ngoại lệ trong family | 30305 / 30306 không có UA / url; 31122 chỉ vài alert → slot áp theo `rule_id` | 5501 / 5502 là phiên, không phải su / sudo trực tiếp → slot `session_via` theo `rule_id` |

### Selector: chỉ `rule_ids` và chữ ký Suricata, không `rule_groups`

Đã chạy từng nhóm Wazuh trên dev để xem nó bắt rule nào. Dùng nhóm sẽ bắt cả rule không thuộc family:

| Nhóm Wazuh | Rule thật sự bị bắt (số cụm) | Vấn đề |
| --- | --- | --- |
| `web` | 31101, 31151, 31104, 31122, 31516, 30305, 30306, **31509** (3) | 31509 là đăng nhập CMS, 0 cụm tấn công |
| `attack` | 31101, 31104, 31516, **31509** (3) | như trên, và thiếu 31151, 31122, 30305, 30306 |
| `web_scan` | chỉ 31151 | quá hẹp |
| `pam` | 5501, 5502, **5503** (38), **5551** (3) | bắt cả đăng nhập thất bại |
| `sudo`, `su` | 5402, 5403 / 5304 | khớp đúng, nhưng dev chỉ có đúng ba rule này; chưa kiểm trên tập khác (có thể kéo thêm rule sudo thất bại) |

Chữ ký Suricata: `(?i)nmap` khớp đúng `ET SCAN Possible Nmap User-Agent Observed` (6 cụm, cả 6 là tấn công). `(?i)wpscan` khớp **0 cụm** trên dev nên không đưa vào selector (đặc tả MVP 6.4 có nhắc WPScan; kiểm lại trên validation khi có).

## 3. Family `web_scan`

**Rule:** 31101, 31151, 31104, 31122, 31516 (có UA, url), 30305, 30306 (chỉ có `src_ip`), chữ ký Nmap của 86601. Dev: 62 cụm, 30 tấn công, 32 benign (toàn bộ 32 là 31101 ở shaw).

### Slot và câu hỏi (nháp cho A1.8)

| Câu | Slot (giá trị) | Tool, query (đề xuất) | Áp cho |
| --- | --- | --- | --- |
| q1 Cụm có dấu vết công cụ quét đã biết (UA Nmap Scripting Engine / WPScan, URL `/nmaplowercheck`)? | `scanner_signature` (NMAP, WPSCAN, NONE) | `log_search`, `scanner_signature_in_cluster` | 31101, 31151, 31104, 31122, 31516, 86601 |
| q2 Cùng IP nguồn có alert quét / tấn công web khác **trên cùng host** trong ±60 phút? | `scan_activity_same_source` (FOUND, NONE) | `related_alerts`, `same_source_scan_alerts` | cả 8 |
| q3 IP nguồn có trong threat intel là máy quét / tấn công web? | `source_reputation` (KNOWN_MALICIOUS, KNOWN_NOISE, UNKNOWN) | `ti_lookup`, `ioc_by_ip` | cả 8 |
| q4 Nguồn chạm từ 4 URL khác nhau trở lên trong cụm? | `scan_breadth` (WIDE, NARROW) | `log_search`, `distinct_urls_in_cluster` | 31101, 31151, 31104, 31516 |
| q5 Cụm có từ 5 alert cùng nguồn trở lên? | `scan_volume` (REPEATED, SINGLE) | `log_search`, `alerts_in_cluster_count` | 31122, 30305, 30306 |
| ~~q6 Nguồn có trong danh sách máy quét được duyệt?~~ | `source_class` | `asset_lookup`, `allowlist_ip` | **Bị chặn** (điều 4, mục 1) |

Số câu mỗi rule (3–5, plan A1.5): 31101, 31151, 31104, 31516 có 4 (q1–q4); 31122 có 4 (q1, q2, q3, q5); 30305 và 30306 có 3 (q2, q3, q5); chữ ký Nmap có 3 (q1, q2, q3). Test kiểm điều này.

### Kiểm chứng slot trên dev

| Slot | Kết quả trên dev | Ghi chú |
| --- | --- | --- |
| `scan_activity_same_source` (31101) | **8 TP, 0 FP, 0 FN, 32 TN** khi giới hạn cùng host và ±60 phút | Bỏ giới hạn host: 2 FP. Bỏ giới hạn thời gian: **10 FP** (nguồn của 31101 benign ở shaw đi qua gateway và có alert ở rule khác). **Slot phải có host và cửa sổ thời gian** |
| `scanner_signature` (31101) | 8 / 8 cụm tấn công có dấu vết (5 qua UA, 3 qua URL `/nmaplowercheck`), 0 / 32 cụm benign | **Phần nmap vòng tròn với nhãn:** luật R1 của L1 cũng dựa vào chữ "nmap" trong `full_log`. Chỉ phần WPScan có bằng chứng độc lập (nhãn `event_label` của AIT) |
| `scan_breadth` (≥ 4 URL) | 4 / 8 cụm tấn công, 0 / 32 benign (benign tối đa 3 URL) | Cụm 3 URL không tách được: ngưỡng 4 cho độ chính xác 100% nhưng bỏ sót một nửa |
| `source_reputation` | IOC tấn công chỉ khớp russellmitchell; shaw chỉ có IOC nhiễu | TI khớp không có nghĩa tấn công (1.998 alert có IP kẻ tấn công vẫn là benign, `context_simulated.md`). Báo tách có / không có IOC |

UA đơn lẻ không đủ: `dirb` dùng UA mặc định giống trình duyệt, 3 / 8 cụm tấn công của 31101 có UA `-`, và 30305 / 30306 không có UA. Đó là lý do cần slot thứ hai (`scan_activity_same_source`).

### Khung entailment (gợi ý, A1.8 chốt)

| Điều kiện | Verdict |
| --- | --- |
| `scan_activity_same_source = FOUND` và (`scanner_signature = WPSCAN` hoặc `scan_breadth = WIDE`) | TP, **HIGH** (wpscan, dirb) |
| `scan_activity_same_source = FOUND` và `scanner_signature = NMAP` | TP, **LOW** (service_scan) |
| `scan_activity_same_source = NONE` và `scanner_signature = NONE` (đủ độ phủ log) | BTP, gợi ý đóng được |
| còn lại | NEEDS_EVIDENCE |

**Lỗ hổng đã thấy:** các rule không có UA / url (30305, 30306) mà cụm là `dirb` sẽ ra LOW thay vì HIGH, vì không phân biệt được với nmap chỉ bằng `src_ip`. Dev: 30305 có 2 cụm `dirb` (HIGH, 7 alert mỗi cụm) và 2 cụm nmap (LOW, 12 alert mỗi cụm), chỉ tách được bằng số alert, không bằng trường nào của alert. A1.8 cần quyết định: mặc định HIGH cho các rule này, hoặc dùng `scan_volume`.

## 4. Family `privilege_escalation`

**Rule:** 5304 (su thành công), 5402 (sudo lên root), 5403 (lần đầu sudo), 5501 (PAM mở phiên), 5502 (PAM đóng phiên). Dev: 27 cụm, 9 tấn công, 18 benign (toàn bộ 18 là phiên `sshd`).

| Câu | Slot (giá trị) | Tool, query (đề xuất) | Áp cho |
| --- | --- | --- | --- |
| q1 Phiên PAM mở / đóng bằng su, sudo hay sshd? | `session_via` (SU_SUDO, SSH, OTHER) | `log_search`, `session_process` | 5501, 5502 |
| q2 Tài khoản thực hiện là loại gì? | `actor_class` (PRIVILEGED_ADMIN, SERVICE_ACCOUNT, LOCAL_ACCOUNT, MAILBOX_USER) | `asset_lookup`, `user_profile` | cả 5 |
| q3 Trong 60 phút trước, host có alert quét / tấn công web không? | `host_recently_attacked` (FOUND, NONE) | `related_alerts`, `scan_alerts_before_on_host` | cả 5 |
| q4 Trong 10 phút trước, cùng host có su / sudo / đổi user không? | `escalation_chain` (FOUND, NONE) | `related_alerts`, `priv_events_before_on_host` | cả 5 |
| q5 Tài khoản đích có phải root (đặc quyền)? | `target_account` (PRIVILEGED_ADMIN, OTHER) | `asset_lookup`, `user_profile` | 5304, 5402, 5403 |

Mỗi rule có 4 câu.

### Kiểm chứng slot trên dev

| Slot | Kết quả | Ghi chú |
| --- | --- | --- |
| `session_via` (5501, 5502) | Cụm tấn công: 4 / 4 là `su` hoặc `sudo`. Cụm benign: 18 / 18 là `sshd`. **Tách hoàn toàn** | Là lý do cần slot theo `rule_id` cho 5501 / 5502 |
| `host_recently_attacked` | **9 / 9 cụm tấn công FOUND, 18 / 18 cụm benign NONE** | Cụm benign cũng nằm trên cùng host (intranet-server) nhưng không rơi vào 60 phút sau quét, nên không báo nhầm. Cụm tấn công có 5.188–7.634 alert quét cùng host trong 60 phút trước |
| `escalation_chain` | FOUND ở 5402, 5403, 5502 (su / sudo trước đó 2–18 giây); NONE ở 5304 và 5501 (bước đầu chuỗi) | Không dùng làm điều kiện bắt buộc: bước đầu chuỗi luôn NONE |
| `actor_class` | Chỉ `root` là `PRIVILEGED_ADMIN`; user thường là `LOCAL_ACCOUNT` hoặc `MAILBOX_USER` (D1.2: 1 / 4 / 15) | **Không phân biệt được admin hợp lệ với kẻ tấn công**: không có danh sách admin trong CMDB. Slot chỉ có ích khi người thực hiện là tài khoản dịch vụ |

### Khung entailment (gợi ý)

| Điều kiện | Verdict |
| --- | --- |
| `host_recently_attacked = FOUND` | TP, **CRITICAL** (leo thang thành công sau tấn công; `label_definitions.md` mục 2) |
| `session_via = SU_SUDO` và `host_recently_attacked = NONE` | NEEDS_EVIDENCE (dev không có ca) |
| `session_via = SSH` và `host_recently_attacked = NONE` | BTP |
| còn lại | NEEDS_EVIDENCE |

Dòng thứ hai và thứ ba **chưa có ca dev để viết test**: phải tự tạo benign su / sudo của admin hợp lệ (điều 6, mục 1).

## 5. Ngoài family

Dùng template của A2.1; rule ngoài family không được gợi ý đóng.

| Rule / chữ ký | Dev (cụm) | Lý do |
| --- | --- | --- |
| **`mail_auth` chốt có điều kiện** (2b.1, 26/11): 9705, 9751, 5503, 5551 | 85 benign, 0 tấn công, 100% có `src_ip` | Chốt theo bảng xếp hạng 2b.1 (`stats/family_candidates_dev.md`, #151); độ tin cậy vừa. Điều kiện: (1) dev không có cụm tấn công mail nên không viết được test TP từ dev (A1.8), family chỉ chứng minh không đóng nhầm benign, test TP phải tự dựng; (2) cần tool `related_alerts/login_success_after_fail` (Dương, chưa có), thiếu thì mọi cụm mail ra NEEDS_EVIDENCE; (3) 9701 **không** vào `mail_auth`: D1.8 không duyệt suppression (thuộc nhóm đăng nhập), và là đăng nhập thành công, ngược chiều với các rule thất bại; nếu nhóm quyết đưa vào thì 177 cụm và phải xét lại. Đổi ý nếu Dương không kịp tool trước 05/12 hoặc validation có cụm tấn công mail |
| 5706 (sshd quét) | 11 tấn công | Cả 11 chỉ nhờ luật R2 của L1; baseline R đã bắt hết; quét SSH, không phải web |
| Chữ ký Suricata do nmap gây ra (SMTP no server welcome, TLS SSLv2, HTTP invalid chunk) | 6 tấn công | Ca 4: không có payload; phát hiện nằm ở chữ ký Nmap UA |
| 5715 (sshd đăng nhập thành công) | 9 benign | 0 cụm tấn công trên dev; là bước CRITICAL ở kịch bản khác, ghi cho A2.1 |
| 31509 (đăng nhập CMS) | 3 benign | Nhóm `attack` của Wazuh nhưng không phải quét |
| 2501 (syslog auth failure) | 36 benign | Không có `src_ip` / `user` |
| DNS (`ET INFO ... DNS Query`, `.ga`) | cụm Suricata lẫn chữ ký | DNS ngoài family (MVP 6.4); dev không có cụm dnsteal |
| Unusual Port 445 | 2 benign | Chưa đủ dữ liệu dev |

Chưa gán: 3.805 cụm benign Suricata = 24 cụm lẫn chữ ký (TLS invalid kèm chữ ký khác, HTTP, APT lẫn chữ ký khác) + 3.715 cụm TLS invalid thuần (D1.8 #149 không duyệt suppression, mục 6) + 66 cụm APT (chưa duyệt). Số 24 chỉ còn đúng khi tính TLS và APT vào suppression. Mọi cụm tấn công đều đã thuộc family hoặc ngoài family có lý do.

## 6. Ứng viên suppression (giao Dương, D1.8)

Bốn điều kiện dùng cho task 3.2 theo sheet: (1) ≥ 99% benign trên dev; (2) 0 cụm tấn công ở dev; (3) không có alert từ IP / máy kẻ tấn công trong giờ tấn công; (4) không thuộc nhóm DNS / đăng nhập / leo thang. Dữ liệu chỉ gồm dev (`russellmitchell`, `shaw`). Lưu ý: bản nháp `docs/families.yaml` bổ sung validation vào điều kiện (2); chưa kiểm tra validation và không tuyên bố đã đạt yêu cầu rộng hơn đó.

| Ứng viên (`id`) | Cụm dev | Tấn công | (1) benign | (3) attacker IP/host trong giờ tấn công | (4) nhóm | Quyết định |
| --- | ---: | ---: | --- | --- | --- | --- |
| `clamav_update` (52507) | 861 | 0 | 100% | 0 | clamd, freshclam | **Duyệt** |
| `selinux_permission_check` (80730) | 7 | 0 | 100% | 0 (1 cụm chạm host attacker ngoài giờ) | audit | **Duyệt** |
| `tls_invalid_only` (86601, **mọi** chữ ký là TLS invalid handshake / record-traffic) | 3.715 | 0 | 100% | **7 cụm / 28 alert**; 1.095 cụm chạm IP attacker tổng cộng, 1.088 ngoài giờ | IDS | **Không duyệt**: trượt (3). **[27/11] Chuyển sang family `tls_noise`**: điều kiện (3) được hỏi theo từng cụm, nên khối này không cần suppression nữa |
| `dovecot_auth_success` (9701) | 92 | 0 | 100% | 0 | **đăng nhập** | **Không duyệt**: trượt (4) |
| `apt_user_agent` (86601, mọi chữ ký là APT User-Agent) | 66 | 0 | 100% | 0 (5 cụm / 31 alert chạm IP và 3 cụm chạm host, đều ngoài giờ) | IDS | **Chưa duyệt**: ngoài task; đích mirror chưa xác nhận |

**Chỉ xét MỌI chữ ký của cụm.** Cụm 86601 thường có nhiều chữ ký (3.774 / 3.852 cụm dev). Điều kiện "có chứa TLS invalid" bao 3.771 cụm và **nhầm 5 cụm tấn công** của nmap (ca 4); điều kiện "mọi chữ ký" bao 3.715 cụm, 0 cụm tấn công. Test `test_tls_invalid_must_use_all_signatures_not_any` giữ điều này.

**Cách kiểm điều kiện (3):** đối chiếu `src_ip` / `dst_ip` và host đã map trong dữ liệu dev với attacker indicators, rồi kiểm các nhãn thời gian tấn công trong `labels/dev/l1.csv`. TLS có 7 cụm / 28 alert trùng cửa sổ này; vì thế không thể ghi 0. Rào chắn loại mọi cụm chạm IP attacker sẽ loại 1.095 cụm TLS và 5 cụm APT, nhưng đây chỉ là kịch bản giả định, chưa phải rule được duyệt. Pre-triage đọc `config/suppression.yaml` và áp dụng rào chắn trước khi đánh dấu cụm.

### Đo trên mẫu validation (task 3.4)

Đối chiếu `clusters/val.jsonl` với `labels/val/sheet_D.csv` theo `cluster_id` trên hai rule đã duyệt từ dev:

| Rule | Cụm có nhãn BENIGN trong phiếu D | Cụm có nhãn MALICIOUS trong phiếu D | Cụm không có nhãn trong phiếu D |
| --- | ---: | ---: | ---: |
| ClamAV 52507 | 6 | 0 | 279 |
| SELinux 80730 | 1 | 0 | 0 |

Đây chỉ là phép đo trên phiếu D, không chứng minh ClamAV không có cụm tấn công trong toàn bộ validation.
Giữ nguyên quyết định dựa trên dev; không điều chỉnh suppression theo validation. Cần Hạnh và Khoa xác nhận
phạm vi nhãn và cách xử lý các cụm chưa có nhãn trước khi kết luận task 3.4.

Rule 591 ("Log file rotated", ví dụ trong MVP) **không xuất hiện trên dev** (0 alert), nên không đưa vào danh sách.

## 7. Độ phủ benign trên dev (B1.6b)

Chạy sau khi chuẩn hóa IP trong normalized dev về cùng dạng token với cluster data: `python -m src.analysis.family_coverage --norm-dir data/normalized`. Không chạy trực tiếp trên đầu vào hiện tại chưa pseudonymize; kết quả attacker-IP coverage sẽ sai.

| Kịch bản | Benign được phủ | Tỉ lệ |
| --- | ---: | ---: |
| Chỉ family | 50 | 1,0% |
| Family + các rule D1.8 đã duyệt (ClamAV, SELinux) | 918 | **18,4%** |
| Family + toàn bộ đề xuất A1.5 (gồm TLS, APT; chưa được D1.8 duyệt) | 4.699 | 94,3% |
| + Dovecot 9701 (không được duyệt) | 4.791 | 96,1% |
| Toàn bộ đề xuất A1.5 với rào chắn mọi IP attacker (giả định) | 3.599 | 72,2% |
| Rào chắn + Dovecot 9701 (không được duyệt) | 3.691 | 74,1% |

Tổng benign dev: 4.983; cụm tấn công do family phủ: 39 / 56. Kịch bản hiện được duyệt chỉ phủ 18,4%, nên cần báo Hạnh/nhóm theo B1.6b. Các số >60% là đề xuất hoặc giả định chưa được duyệt. Lưu ý cho Hạnh: đầu vào normalized dev hiện lưu IP chưa pseudonymize còn cluster data dùng token; cần chuẩn hóa cùng dạng trước khi chạy `family_coverage`, nếu không phép so khớp attacker IP cho coverage sai.

## 8. Điều chỉnh đề xuất cho buổi họp chốt A1.4

Phát hiện khi làm A1.5, ảnh hưởng điểm trong `rule_scoring.csv`:

| Dòng | Điểm hiện tại | Điều chỉnh đề xuất | Lý do |
| --- | --- | --- | --- |
| Nmap UA (86601) | T = 2 ("cần CMDB allowlist") | Xem lại | CMDB hiện **không có** allowlist máy quét. Câu quyết định thực tế là q2 và q3 (T = 3) |
| 5304 / 5402 / 5403 | T = 2 ("cần CMDB để biết admin") | Xem lại | CMDB chỉ có `root` là đặc quyền, nên câu "user có phải admin" **không trả lời được** kể cả khi có CMDB; câu trả lời được là `host_recently_attacked` (T = 3) |
| 5501, 5502 | Q = 3, T = 3 | Giữ | Có bằng chứng: `session_via` và `host_recently_attacked` tách hoàn toàn trên dev |

Chưa sửa điểm trong CSV vì Dương chưa chấm; bàn ở buổi họp.

## 9. Việc cần người khác

| Người | Việc | Vì sao |
| --- | --- | --- |
| Dương (D1.5) | Chấm L4 độc lập, họp chốt | Hạn 17/11 đã qua; `families.md` chốt trước 20/11 |
| Dương (D1.8) | Đã ghi quyết định dev-only ở mục 6 và `config/suppression.yaml` | Task 3.2 theo tiêu chí sheet; validation chưa kiểm |
| Dương (D1.2) | Thêm allowlist máy quét vào CMDB, hoặc xác nhận bỏ `AUTHORIZED_SCANNER` | Điều 4, mục 1 |
| Dương (D1.3) | Xác nhận tên query_template ở mục 3 và 4, và hỗ trợ cửa sổ ±60 phút kèm `host` cho `related_alerts` | Slot `scan_activity_same_source` chỉ đúng khi có host và cửa sổ |
| Hạnh (B1.6b) | Chạy `family_coverage` trên `docs/families.yaml`, ghi `stats/coverage_benign_dev.md` | Plan B1.6b |
| Hạnh (B1.3) | Parse `rip` / `user` của Dovecot | Điều kiện mở lại `mail_auth` |
| Khoa (A1.5) | Đồng bộ `docs/families.yaml` với số liệu TLS (7 cụm / 28 alert trong giờ tấn công), quyết định Dovecot và phạm vi validation của điều kiện (2) | `families.yaml` vẫn có trạng thái/số liệu cũ; không thuộc phần sửa của D1.8 |
| Hạnh (B1.6b) | Sửa/chuẩn hóa đầu vào IP cho `family_coverage`, chạy lại coverage và báo nhóm vì rule đã duyệt hiện chỉ đạt 18,4% | Raw IP trong normalized dev không khớp token trong cluster data |
| Khoa (A1.8) | `check_policy` cần chấp nhận `86601` khi selector có `suricata_signatures`; bỏ `post_scan_success` → CRITICAL khỏi ví dụ | Chi tiết: mục 1 điều 5 |
