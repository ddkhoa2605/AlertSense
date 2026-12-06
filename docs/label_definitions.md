# Định nghĩa nhãn và priority (A1.2)

**Trạng thái: đề xuất của Khoa (A), bản 15/11. Cả nhóm chốt trong họp sáng 16/11, trước vòng hiệu chuẩn.**
**Cập nhật 17/11** (sau review PR #81 công cụ gán nhãn và đối chiếu `main`): C6 xét lân cận theo cặp IP (C12), kappa chính tính trên 3 nhãn (C13), cách dùng ca biên khi thẻ cụm đã ẩn danh (mục 5), thêm `online_cracking` vào mức HIGH (theo B1.6), làm rõ trần UNCERTAIN, cập nhật mục 7.
**Cập nhật 24/11** (task 1.2, sau vòng hiệu chuẩn 1, `reports/c1.5_round1_patterns.md`, review của Hạnh ở PR #122): mục 4.1 và ca 7 đổi "dùng tài khoản kẻ tấn công đã dùng" thành "thuộc phiên / chuỗi tiến trình do kẻ tấn công mở"; ca 4 xét cả `dst_ip`, C6 không áp cho nhãn chính; ca 8 thêm cách nhận trên thẻ token.
Người dùng: Hạnh, Quân, Dương (gán nhãn L2, L3, phân xử).

File này **bổ sung** cho hướng dẫn gán nhãn ở mục 5 và 6 của `Final_plan/AlertSense - Kế hoạch dữ liệu và hướng dẫn gán nhãn.md` (gọi tắt là KHDL). Cây quyết định, phiếu gán nhãn và quy trình kiểm soát chất lượng giữ nguyên theo KHDL. File này trả lời câu hỏi mở cuối cùng của KHDL mục 8: ánh xạ nhãn gán tay sang nhãn sản phẩm và priority. Nguồn khác: đặc tả MVP (`Final_plan/MVP.md`) mục 4, 6.3, 6.4, 7.3, 7.5, 8; `Final_plan/plan.md`. Ca biên lấy từ dev (russellmitchell, shaw), không dùng kịch bản test.

## 1. Nhãn gán tay và nhãn sản phẩm

Người gán trả lời theo KHDL mục 5: nhãn chính MALICIOUS / BENIGN / UNCERTAIN, nhãn phụ TP / FP / BTP. Nhãn gán cho **cụm** (cluster v1).

| Nhãn sản phẩm | Định nghĩa một câu | Từ phiếu gán nhãn |
| --- | --- | --- |
| **TP** | Cụm có ít nhất một alert do hoạt động tấn công gây ra, kể cả trinh sát không thành công. | `primary_label = MALICIOUS` |
| **BTP** | Hành vi rule mô tả có thật xảy ra nhưng hợp lệ (đăng nhập thành công của người dùng, ClamAV cập nhật, admin dùng sudo). | `BENIGN` + `sub_label = BTP` |
| **FP** | Rule bắt nhầm: hành vi rule mô tả không xảy ra (chữ ký "SQL injection" khớp vào URL bình thường). | `BENIGN` + `sub_label = FP` |
| **NEEDS_EVIDENCE** | Chỉ agent dùng: chưa đủ bằng chứng, chuyển người kèm danh sách dữ liệu còn thiếu. | Không có; người gán không dùng |

Định nghĩa FP / BTP lấy nguyên từ KHDL mục 5.2 và khớp đặc tả MVP mục 7.3. Phân biệt FP / BTP chỉ cần đọc log: hành vi có xảy ra không. Không cần tra CMDB. Trong AIT-ADS phần lớn cụm benign là BTP; metric gộp FP + BTP nên chỗ lệch FP / BTP không ảnh hưởng recall.

**Mặc định cho chữ ký bất thường giao thức của Suricata (C10):** các chữ ký `SURICATA ...` như `TLS invalid`, `SMTP invalid`, `HTTP invalid` mô tả một gói lỗi định dạng mà Suricata đã thấy thật, và `full_log` thường không có payload để phân xử. Khi cụm là BENIGN, mặc định `sub_label = BTP`. Quy tắc này không áp cho cụm MALICIOUS (ca 4).

**Đã quyết, không cần chốt lại:**
- (Sửa 17/11 theo C13.) Kappa tính trên **nhãn chính gồm 3 giá trị MALICIOUS / BENIGN / UNCERTAIN** (KHDL 5.5 định nghĩa nhãn chính có UNCERTAIN), ngưỡng ≥ 0,7 (KHDL mục 5; `plan.md` G1). Không bỏ cặp có UNCERTAIN: bỏ đi thì người hay chọn UNCERTAIN làm kappa cao giả (C13). Báo cáo thêm kappa 2 nhãn trên các cặp cả hai cùng kết luận MALICIOUS / BENIGN, kèm tỉ lệ UNCERTAIN của từng người. Hai người chỉ dùng đúng một nhãn thì kappa không xác định (báo "không xác định", không tính là đạt). Kappa nhãn phụ và kappa priority chỉ báo cáo.
- Cụm lẫn: một alert do tấn công là đủ MALICIOUS, cờ `mixed = yes` (KHDL 5.2).
- Chỉ nằm trong khung giờ tấn công là chưa đủ để MALICIOUS (KHDL 5.2).
- Cụm vẫn UNCERTAIN sau phân xử bị loại khỏi metric chính, báo cáo riêng (KHDL 6.1 bước 8).

**Đề xuất bổ sung cho UNCERTAIN (C4):** đặt trần 3% số cụm của tập, tính trên **nhãn cuối sau phân xử** của cả tập; cảnh báo trên từng phiếu trong lúc gán chỉ là tín hiệu sớm. Vượt trần thì Hạnh, Quân và Dương họp chung để phân xử lại. `label_report.md` báo recall theo hai cách: tính các cụm này là TP, và tính là benign.

## 2. Priority

KHDL và phiếu gán nhãn (KHDL 5.5) chưa có priority. Đề xuất thêm cột `priority` vào phiếu, chỉ điền khi `MALICIOUS` (C9).

- TP: bắt buộc. FP, BTP: `null`.
- NEEDS_EVIDENCE (chỉ agent): mức cao nhất trong các giả thuyết TP còn mở (C3).
- **Cửa sổ xét priority (C6):** chỉ dùng alert của chính cụm và các alert cùng host trong **1 giờ trước** thời điểm cụm đóng (`last_ts`). Đây là phần phía trước của khung "cùng host ± 1 giờ" mà thẻ cụm đã hiện (KHDL 5.1), nên người gán không cần thêm dữ liệu. Không dùng alert xảy ra sau `last_ts`, vì agent lúc triage không thấy được. Bước tấn công đến sau không nâng priority; việc nối chuỗi do Correlation đảm nhận.
- **"Cùng host" xét theo cặp IP (C12).** `host` của alert Suricata (rule 86601) là cảm biến (ingest B1.3 tra theo `agent.ip`), nên không dùng trường `host` cho Suricata. Alert lân cận của một cụm là alert trong 1 giờ trước `last_ts` thỏa một trong hai điều kiện:
  - (a) cặp {`src_ip`, `dst_ip`} trùng một cặp xuất hiện trong cụm, không phân biệt chiều (ca 4: máy mail trả lời nmap vẫn cùng cặp với kẻ tấn công);
  - (b) trường `host` trùng host của một IP thuộc các cặp đó (tra IP → host trong CMDB `context/cmdb.csv`, D1.2), để thấy syslog / PAM của máy nạn nhân vốn không có IP.
  Không lấy mọi alert có chứa một IP của cụm: IP kẻ tấn công nằm trong cụm, lấy theo IP lẻ sẽ kéo cả bước tấn công trên host khác vào cửa sổ, trái C6. Không cần biết bên nào là kẻ tấn công: ở dev, IP nội bộ hay IP có Wazuh agent đều không tách được (kẻ tấn công `172.19.131.174` ở russellmitchell là một agent IP). Cụm không phải Suricata dùng cùng quy tắc: cặp lấy từ `src_ip` của alert và IP của `host` (tra CMDB). Chưa có CMDB thì chỉ dùng (a). IP đã pseudonymize (`NET_x.y.z`) vẫn so được vì token nhất quán. Agent (A1.6) dùng cùng quy tắc cho các câu hỏi "trong 60 phút trước", để người gán và agent thấy cùng một lượng thông tin.

Xét từ trên xuống, dừng ở mức khớp đầu tiên. Mỗi bước tấn công trong KHDL 5.4 thuộc đúng một mức.

| Mức | Điều kiện quan sát được | Bước tấn công |
| --- | --- | --- |
| **CRITICAL** | Đã xâm nhập hoặc hậu xâm nhập: thực thi lệnh qua webshell, reverse shell, bẻ mật khẩu sau khi đã chiếm host, leo thang đặc quyền thành công, đăng nhập thành công sau dò mật khẩu, dừng dịch vụ, rút dữ liệu. | webshell_cmd, crack_passwords, attacker_change_user, escalated_sudo (event_label `escalated_sudo_command`), service_stop, dnsteal; reverse shell (chỉ có trong time_label) |
| **HIGH** | Tấn công chủ động vào một dịch vụ cụ thể từ bên ngoài, chưa thấy thành công: quét web, thử khai thác, dò mật khẩu trực tuyến. | wpscan, dirb, online_cracking (dò mật khẩu trực tuyến; event_label của santos, thêm 17/11 theo B1.6) |
| **LOW** | Chỉ có trinh sát: quét mạng, quét cổng, quét dịch vụ, gói dò lẻ. | service_scan; dns_scan (có trong event_label của shaw, chỉ ở AMiner) |

`crack_passwords` là CRITICAL vì ở cả hai kịch bản dev, khung giờ bẻ mật khẩu bắt đầu ngay sau webshell và trước leo thang đặc quyền, tức là đã ở giai đoạn hậu xâm nhập. KHDL 5.4 ghi Wazuh / Suricata không thấy bước này và bước webshell_cmd (0 cụm), nên hai bước chỉ có để người gán không phải đoán. Bảng khớp với ví dụ policy `privilege_escalation` của đặc tả MVP 7.5 (`host_compromised: FOUND` → TP-CRITICAL).

## 3. Chấm nhãn của agent so với nhãn người

Cụm UNCERTAIN đã bị loại (mục 1) không tham gia chấm.

| Nhãn người | Agent trả TP | Agent trả NEEDS_EVIDENCE | Agent trả FP / BTP |
| --- | --- | --- | --- |
| MALICIOUS | Bắt được | Bắt được (chuyển cho người, không phải FN; đặc tả MVP 10.3); đếm riêng | **Bỏ sót (FN)** |
| BENIGN | Báo động thừa | Không tính vào FP reduction; đếm riêng | Đúng; tính vào FP reduction |

- Recall và cổng C11 tính NEEDS_EVIDENCE trên cụm MALICIOUS là bắt được. Tỉ lệ NEEDS_EVIDENCE luôn báo riêng để không che abstain cao (đặc tả MVP 10.3).
- Mức priority của một cụm bỏ sót là priority do người gán (dùng cho C11).
- **Priority** chỉ chấm trên các cụm người gán MALICIOUS mà agent trả TP hoặc NEEDS_EVIDENCE. Báo weighted kappa, ma trận nhầm lẫn 3×3, và **riêng số cụm CRITICAL bị agent hạ xuống LOW**, vì đây là lỗi nguy hiểm nhất và kappa không thể hiện được.

## 4. Quy tắc bổ sung khi gán nhãn

1. **Host đã bị chiếm (C5).** Theo KHDL 5.2, alert trên host đã bị chiếm chỉ là MALICIOUS khi nội dung khớp kỹ thuật của một bước tấn công, hoặc thuộc phiên / chuỗi tiến trình do kẻ tấn công mở. Phiên mới, xác thực bình thường là BENIGN kể cả khi tài khoản từng bị kẻ tấn công dùng. Alert thường lệ trên host đó là BENIGN, ghi "host từng bị xâm nhập" vào `note`.
2. **Không dùng `rule.level` để chọn nhãn.** Level chỉ dùng cho routing (đặc tả MVP mục 4).

## 5. Mười một ca biên (dev)

Số liệu đếm từ `alerts_csv` của AIT (`{russellmitchell,shaw}_alerts.txt`) và `{russellmitchell,shaw}_wazuh.json`. Chỉ tính alert Wazuh và Suricata: bỏ AMiner và bản sao fast.log 20100–20162 (KHDL 2.1). Rule ID đã kiểm trong `*_wazuh.json`; các rule chưa ghi ID sẽ điền khi có `stats/rules_dev.csv` (B1.6). KHDL 5.3 đã có ví dụ minh họa; các ca dưới đây là cụm thật cho vòng hiệu chuẩn, mỗi ca có một đáp án.

Tên host lấy từ cột `host` của CSV AIT, trừ ca 8. Cột này có thể khác `predecoder.hostname` mà sản phẩm dùng (ca 8), nên tên host sẽ được đối chiếu lại khi có thẻ cụm thật.

**Thẻ cụm đã ẩn danh** (D1.1): thẻ hiện `HOST_008`, `USER_013`, `NET_002.230.122` thay cho tên và IP thật ở bảng dưới. File này **không ghi token cố định**, vì token hiện phụ thuộc thứ tự nạp dữ liệu (đang chờ D1.1 chốt cách sinh token). Trên thẻ, tìm ca biên theo scenario + rule_id + khoảng thời gian. Buổi hiệu chuẩn trên dev dùng bảng tra token → giá trị thật **chỉ của dev** do Dương xuất qua quyền Tier-2; thẻ và phiếu của tập test chỉ có token.

| # | Ca | Ví dụ dev | Nhãn chính / phụ | Priority | Lý do |
| --- | --- | --- | --- | --- | --- |
| 1 | Quét dịch vụ chạm host nhưng không có bước tiếp theo (C1) | russellmitchell: rule 5706 `sshd: insecure connection attempt (scan)`, 1 alert trên mỗi host trong 10 host, nguồn là IP kẻ tấn công (192.168.230.122, 172.19.131.174); AIT gán `-`. shaw: 1 alert trên inet-dns | MALICIOUS / TP, bước service_scan | LOW | Trinh sát thật. Luật sửa Nmap hiện dựa trên User-Agent nên có thể không bắt ca này (mục 7). |
| 2 | Nmap User-Agent trên nhiều host | russellmitchell: rule 86601 `ET SCAN Possible Nmap User-Agent Observed`, 27 alert trên 5 cảm biến; intranet_server bị dirb, wpscan ngay sau | MALICIOUS / TP, bước service_scan | LOW trên cả 5 host | Chỉ có trinh sát trong cụm; dirb, wpscan đến sau không nâng priority (C6). |
| 3 | wpscan, dirb sinh hàng nghìn lỗi 4xx từ một nguồn | russellmitchell intranet_server: rule 31101 `Web server 400 error code` 2.939 (wpscan) + 4.123 (dirb); rule 31151 227 + 321 | MALICIOUS / TP, bước wpscan, dirb | HIGH | Quét web chủ động. Webshell xuất hiện sau không nâng cụm này lên CRITICAL. |
| 4 | Chữ ký Suricata thường là nhiễu nhưng lần này do nmap gây ra | russellmitchell trong lúc quét dịch vụ: `TLS invalid SSLv2 header` 4, `TLS invalid record/traffic` 4, `SMTP invalid reply` 4, `SMTP no server welcome message` 4 → AIT gán `service_scan`; phần lớn có `src_ip` là chính máy mail (172.19.130.4) trả lời nmap. Ví dụ dev `cl-russellmitchell-1327`: 8 alert, `src_ip` máy mail, `dst_ip` là 192.168.230.122 (4) và 172.19.131.174 (4), hai IP kẻ tấn công của ca 1 | MALICIOUS / TP, bước service_scan | LOW | Liên hệ với kẻ tấn công chỉ thấy qua `dst_ip`: **xét cả `src_ip` và `dst_ip`**. Cửa sổ C6 chỉ giới hạn bằng chứng khi chọn priority, **không áp cho nhãn chính** (bước quét thấy sau `last_ts` vẫn dùng được để nhận ra cụm là phản hồi cho nmap). Suricata TLS invalid là ứng viên suppression (đặc tả MVP 6.4) nên **không được suppress vô điều kiện** (D1.8). |
| 5 | Kẻ tấn công đổi user rồi sudo lên root | shaw intranet_server: `User successfully changed UID` 1, `First time user executed sudo` 1, `Successful sudo to ROOT executed` 2 | MALICIOUS / TP, bước attacker_change_user, escalated_sudo | CRITICAL | Leo thang đặc quyền thành công. |
| 6 | Phiên PAM thường lệ ngoài giờ tấn công | russellmitchell intranet_server: `PAM: Login session opened` 6 và `closed` 3, cách bước leo thang hơn 12 giờ | BENIGN / BTP | null | Phiên đăng nhập có thật và hợp lệ. |
| 7 | Alert thường lệ trên host đã bị chiếm trước đó (C5) | shaw intranet_server: `PAM: Login session opened/closed` khoảng 4 giờ sau leo thang, AIT gán `-` | Phiên mới, xác thực bình thường là BENIGN / BTP, kể cả khi tài khoản từng bị kẻ tấn công dùng. Chỉ MALICIOUS khi alert thuộc chuỗi tiến trình hoặc phiên do kẻ tấn công mở (ví dụ `sudo` vài giây sau khi `www-data` `su` sang user đó, cùng phiên) | null | Quy tắc mục 4.1. Ví dụ dev: `cl-shaw-2376` (sudo ngay sau su, 29/01 15:21) là MALICIOUS; `cl-shaw-2498`, `cl-shaw-2499` (phiên PAM / SSH mới, 29/01 19:30) là BENIGN / BTP. Ghi "host từng bị xâm nhập" vào `note`. |
| 8 | Chuỗi đăng nhập sai trên máy mail, trông giống dò mật khẩu | shaw collinsbecker-mail (`predecoder.hostname`; CSV AIT ghi butcherrowe_mail): rule 5503 `PAM: User login failed` 168, rule 5551 `Multiple failed logins in a small period of time` 17, ngày 25–28/01, trước mọi bước tấn công. Nguồn `rhost` 10.70.34.215 (không phải kẻ tấn công 10.70.33.202), qua dovecot, 3 user (michael.sutton 162, jamie.fuller 20, diana.delgado 3). AIT gán `-` | BENIGN / BTP | null | Các lần đăng nhập sai có thật xảy ra, từ nguồn trong testbed và trùng tên user thật. Nếu gặp ca tương tự mà nguồn là IP / host kẻ tấn công thì là MALICIOUS / TP-HIGH; đăng nhập thành công sau đó là TP-CRITICAL. Nhận trên thẻ token: kịch bản `shaw`, rule 5503 / 5551 / 9751 (dovecot), ngày 25–28/01, nguồn có đuôi `.34.215` (token giữ hai octet cuối), khác nguồn kẻ tấn công đuôi `.33.202`. |
| 9 | Alert rơi vào giờ tấn công nhưng không liên quan | russellmitchell trong giờ dnsteal: `Dovecot Authentication Success` 276 (mail), `TLS invalid` 100 (webserver), rule 52507 `ClamAV database update` 6 | BENIGN / BTP | null | Trùng giờ chưa đủ (KHDL 5.2). TLS invalid là BTP theo C10. |
| 10 | Cụm lẫn do các chữ ký Suricata dùng chung rule 86601 | Toàn bộ 9.186 alert Suricata của russellmitchell là rule 86601. Với khóa `(rule.id, host, src.ip)` (đặc tả MVP 6.3), Nmap UA, TLS invalid, SMTP invalid cùng host và cùng nguồn rơi vào một cụm. Suricata cũng ghi cả hai chiều của một luồng (514 alert mỗi chiều) | MALICIOUS / TP, `mixed = yes`, nếu cụm có alert tấn công | Mức cao nhất trong cụm | Viết lại ví dụ khi biết B1.4 đặt `host` và khóa cho Suricata thế nào (mục 7). |
| 11 | Rút dữ liệu qua DNS (dnsteal) | Dev có 0 cụm dnsteal (đặc tả MVP 8). Có ở validation và test (đặc tả MVP 8) | MALICIOUS / TP, bước dnsteal, kể cả trước khung giờ tấn công; truy vấn tới domain .biz hợp lệ (ví dụ neustar.biz) là BENIGN (KHDL 5.3) | CRITICAL | Rút dữ liệu là hậu xâm nhập. Ở dev người gán sẽ không gặp ca này. |

## 6. Đề xuất cần nhóm chốt (16/11)

| Mã | Câu hỏi | Đề xuất | Phương án không chọn | Lý do |
| --- | --- | --- | --- | --- |
| C1 | Quét cổng / dịch vụ không thành công là gì? (KHDL 8, câu hỏi mở) | MALICIOUS / TP-LOW | BENIGN / FP | Trinh sát thật; gán FP sẽ dạy hệ thống bỏ qua bước đầu của chuỗi tấn công. |
| C3 | Priority của NEEDS_EVIDENCE | Mức cao nhất trong các giả thuyết TP còn mở | `null` | Tier-2 cần biết cụm nào phải xem trước. |
| C4 | Bổ sung cho UNCERTAIN | Trần 3%; vượt thì B, C, D họp chung phân xử lại; báo recall hai cách | Chỉ báo cáo riêng như KHDL | Không để phần bị loại che ca khó. |
| C5 | Alert trên host đã bị chiếm | Theo KHDL 5.2: chỉ MALICIOUS khi nội dung khớp kỹ thuật tấn công hoặc dùng tài khoản kẻ tấn công | Mọi alert trên host đã bị chiếm là MALICIOUS | Nhãn phản ánh cụm; liên kết chuỗi do Correlation đảm nhận. |
| C6 | Cửa sổ xét priority | Cụm và alert cùng host (theo C12) trong 1 giờ trước `last_ts`; bước sau không nâng priority | 2 giờ, hoặc cho bước sau nâng priority | Khớp phần thẻ cụm đã hiện; người gán và agent thấy cùng một lượng thông tin. |
| C9 | Thêm cột `priority` vào phiếu (KHDL 5.5) | Có, chỉ điền khi MALICIOUS | Không gán priority tay | Cần ground truth để đo priority của agent. |
| C10 | Sub_label của chữ ký bất thường giao thức Suricata khi BENIGN | BTP | FP | Gói lỗi có thật xảy ra; log không đủ để phân xử nên cần quy tắc cố định. |
| C12 | "Cùng host" trong cửa sổ C6, nhất là với Suricata (chốt 17/11) | Theo cặp {`src_ip`, `dst_ip`} không phân biệt chiều, cộng `host` của IP trong cặp (mục 2) | Mọi alert chứa một IP của cụm (bản 15/11); hoặc chỉ IP máy nạn nhân | IP lẻ kéo cả bước tấn công trên host khác; dữ liệu không tách được IP nạn nhân với IP kẻ tấn công. |
| C13 | Kappa có tính cặp UNCERTAIN không (chốt 17/11) | Có: kappa chính trên 3 nhãn; kappa 2 nhãn báo thêm | Bỏ cặp có UNCERTAIN (bản 15/11) | Bỏ cặp UNCERTAIN làm kappa cao giả khi một người hay chọn UNCERTAIN; KHDL 5.5 coi UNCERTAIN là nhãn chính. |
| C11 | Cổng G2 khi có cụm TP-LOW (ảnh hưởng của C1) | Bỏ sót ≤ 1 cụm HIGH + CRITICAL và tổng số bỏ sót không nhiều hơn baseline A; recall LOW báo riêng | Bỏ sót ≤ 1 cụm ở mọi mức | Bỏ sót một cụm trinh sát không nặng bằng bỏ sót một cụm leo thang đặc quyền. Đây là sửa cổng G2 trong `plan.md`, cần cả nhóm đồng ý. |

Mã C2, C7, C8 của bản trước đã bỏ: C2 và C8 trái với định nghĩa FP / BTP của KHDL; C7 đã được KHDL và `plan.md` quyết.

## 7. Việc cần người khác xác nhận

| Người | Việc | Vì sao |
| --- | --- | --- |
| Quân (C1.3, PR #81) | Phần lân cận của thẻ cụm lọc theo C12 (cặp IP + `host` của IP trong cặp), không theo mọi IP của cụm | C12; review PR #81 mục 5 |
| Quân (C1.3, PR #81) | `compare` tính kappa chính trên 3 nhãn, báo kappa 2 nhãn và tỉ lệ UNCERTAIN từng người; kappa không xác định khi chỉ có một nhãn; trần UNCERTAIN đưa vào `warnings` | C13, C4 |
| Dương (D1.2) | `context/cmdb.csv` có cột IP của từng host (cùng dạng đã pseudonymize với NormalizedAlert) | Điều kiện (b) của C12 |
| Dương (D1.1) | Xuất bảng token → giá trị thật **chỉ cho dev** để hiệu chuẩn; chốt cách sinh token không phụ thuộc thứ tự nạp | Mục 5; cùng host phải ra cùng token trên máy mọi người |
| Hạnh (B1.4) | Đã trả lời trên `main` (B1.3): `host` của Suricata là cảm biến, tra theo `agent.ip`. Còn mở: khóa cụm có thêm `data.alert.signature` không? Hai chiều của một luồng gộp hay tách? | Nếu `host` giống nhau, Suricata của mọi cảm biến cùng nguồn gộp vào một cụm; quyết định ca 4, 9, 10 |
| Hạnh (B1.3) | Cột `host` của CSV AIT khác `predecoder.hostname` ở ít nhất một chỗ (ca 8: butcherrowe_mail và collinsbecker-mail). Kiểm `build_wazuh_table.py` ghép nhãn theo khóa nào | Ghép sai host thì nhãn L1 gắn sai cụm |
| Hạnh (B1.6, PR #86) | Đã có luật R2 cho rule 5706. Còn sửa: (1) tập IP kẻ tấn công đang lẫn IP máy nạn nhân (ở russellmitchell có máy mail của ca 4 và intranet-server), chỉ lấy IP từ bước do kẻ tấn công khởi phát (wpscan, dirb, Nmap UA) và in danh sách vào report; (2) thêm điều kiện `time_label = service_scans` để bắt ca 1 ở shaw (alert 5706 trên inet-dns, hiện ra BENIGN); (3) không commit L1 của val / test trước khi gán mù xong | Ca 1, ca 4; KHDL 5.1 (người gán không thấy silver label) |
| Hạnh (B1.3) | `user` lấy người thực hiện (`srcuser`), không lấy `dstuser`: hiện sudo `jhall → root` ra `root`, su ra `data:jhall` | Ca 5 (attacker_change_user, escalated_sudo) là CRITICAL; nhận sai người thì không đánh giá được |
| Dương (D1.8) | Không đưa Suricata TLS / SMTP invalid vào suppression vô điều kiện | Ca 4 |
| Cả nhóm | Chốt C11 (cổng G2) | Sửa `plan.md` G2 |

## 8. Xác nhận đã đọc

- [ ] Hạnh (B)
- [ ] Quân (C)
- [ ] Dương (D)
