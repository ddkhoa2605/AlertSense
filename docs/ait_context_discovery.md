# AIT Context Discovery & Feasibility Study (05/12)

Viết cho: nhóm AlertSense (Khoa, Hạnh, Quân, Dương). Đây là nghiên cứu: **không sửa production code, policy, routing, allowlist hay CMDB**. Số what-if là giả định, không phải phê duyệt và không phải R0. Chỉ dùng dev (`russellmitchell`, `shaw`); không mở test, không đo val. Cần coverage gate B (PR #226) để chạy lại các script what-if.

## 0. Kết luận

| # | Kết luận | Mức chắc |
|---|---|---|
| 1 | Từ nguồn chính thức dựng được **ứng viên** cho 9 / 10 loại context (trừ scanner), nhưng chỉ ở mức quan sát hoặc xác minh từ cấu hình. Chưa có context nào do người có thẩm quyền phê duyệt, nên **không có AUTHORIZED nào được cấp** (mục 4) | cao |
| 2 | Cả hai mirror trong allowlist **có trong cấu hình thật, nhưng chỉ thu được ở một host**: `gather/monitoring/configs/etc/apt/` có `sources.list` (archive và security.ubuntu.com, bionic) và `suricata_repo.list` (`ppa.launchpad.net/oisf/suricata-stable`). `monitoring` lại là host không có alert nào; với 6 host Ubuntu có alert, khai báo chỉ là suy luận cùng image. `suricata_use_ppa: yes` (nhóm `servers`, `facts.json` thực) hỗ trợ cho OISF. Kho `ondrej/php` được khai báo cho đúng `cloud_share` (playbook) và **chưa có trong allowlist** (mục 5) | cao |
| 3 | Hạ tầng DNS dev là hai máy dnsmasq xếp tầng: `inet-firewall` (resolver nội bộ, authoritative cho miền nội bộ, chuyển tiếp) và `inet-dns` (chuyển tiếp lên 8.8.8.8, authoritative cho miền ngoài). Không tìm được căn cứ môi trường nào cho các miền `.cloud` / `.biz` / `.to` mà policy đang chặn (mục 6) | cao |
| 4 | **Ứng dụng đám mây của cả hai scenario dev là ownCloud, không phải Nextcloud** (W7 và prompt LLM đang ghi Nextcloud). Triển khai ứng dụng không chứng minh request nào hợp lệ; URL preview chỉ xuất hiện ở shaw (mục 7) | cao |
| 5 | Có thể có **bằng chứng operational và data coverage từ AIT-LDS** (metadata cảm biến gốc): Suricata `stats.log` liên tục (khoảng cách lớn nhất 10 giây, 0 lần mất nhịp, 0 lần khởi động lại) và alert trong AIT-ADS **khớp từng giờ** với `eve.json` gốc trong cửa sổ replay, trừ một giờ (shaw, cảm biến vpn, 20 alert). Sensor `mail` không hoạt động đủ cửa sổ dù được khai báo (mục 8) | cao |
| 6 | Trên dev, **từng context riêng lẻ gần như không mở được cụm nào**: mỗi mirror riêng +0, DNS riêng +15; cần cả bó. Gói đầy đủ (coverage + mirror + `ondrej` + DNS) mở thêm 688 cụm so với gate không có gì: NEEDS_EVIDENCE 4.171 → 3.483, benign đóng 819 → 1.507; so với R0 `d866627` là −643 NE (81,9% → 69,1%) (mục 10) | trung bình: giả định |
| 7 | Phần lớn NE còn lại (3.039 cụm `tls_noise`) **không do thiếu context**: blocker là bất thường giao thức, `.ga`, web 4xx, đăng nhập. Context không giải quyết được phần đó (mục 10) | cao |
| 8 | An toàn: 0 attack bị gợi ý đóng, recall TP 48/56 và 0 báo động nhầm ở mọi biến thể. **Bằng chứng này yếu**: ba family bị ảnh hưởng không có cụm tấn công có nhãn nào trên dev (mục 11) | thấp |

Đề xuất MVP Context Registry ở mục 14: bốn nhóm (kho APT theo bó, vai trò DNS, hạ tầng cảm biến + bằng chứng coverage do hệ thống đo, ánh xạ host ↔ IP), phê duyệt theo bó, có hạn, có phạm vi host. Chưa làm: scanner, vai trò người dùng.

## 1. Phạm vi, ràng buộc và những gì không dùng

| Ràng buộc | Cách tuân thủ |
|---|---|
| Không mở test, không dùng val để thiết kế | chỉ `russellmitchell`, `shaw`. Nhãn dev chỉ dùng ở bước đánh giá sau khi tiêu chí cố định (mục 10) |
| Không dùng nhãn tấn công, danh tính, lịch trình hay kịch bản tấn công làm context | không mở `labels/`, `rules/`, `dataset.yaml`, `processing/` của AIT-LDS, không mở `attacktimes.py`, không mở playbook tấn công của `kyoushi-environment` |
| Không đổi baseline `AIT_ADS_ONLY` | các lượt what-if ghi ở thư mục riêng, đánh dấu `WHAT_IF.json`, không ghi đè `result/` |
| Không đưa cấu hình mô phỏng vào LLM khi có ground truth | không file nào đi vào prompt; báo cáo chỉ trích số liệu tổng hợp |
| Dữ liệu AIT-LDS | giấy phép CC BY-NC-SA 4.0 (phi thương mại); chỉ đọc metadata qua HTTP range, không lưu trong repo |

**File chứa ground truth** (đã thấy khi liệt kê, không dùng, không in): (a) `server_configs/<scenario>.yaml` có mục `attacker_0` (địa chỉ, nhật ký công cụ tấn công); (b) `gather/inet-dns/configs/dnsmasq.d/10-<scenario>.conf` có dòng chuyển tiếp có điều kiện một miền tới địa chỉ của bên tấn công; (c) `gather/attacker_0/` và `environment/.../attack_*` trong AIT-LDS. Mọi bộ trích context phải loại các mục này theo cấu trúc (nhóm `attacker`, dòng `server=/<miền>/<IP>` ngoài danh sách vai trò), không chỉ theo thói quen.

## 2. Nguồn dữ liệu đã kiểm tra

| Nguồn | Nội dung | Đã mở gì | Dùng cho |
|---|---|---|---|
| AIT-ADS (Zenodo 8263181, CC BY 4.0) | 96 MB; alert Wazuh + Suricata của 8 scenario, `labels.csv` | local `data/ait_ads/<dev>_wazuh.json`: russellmitchell 41.488 alert, shaw 68.539 (raw, trước normalize). Không mở `labels.csv` | alert, `agent.ip`, URL, DNS, APT |
| AIT-LDS v2.0 (Zenodo 5789064, CC BY-NC-SA 4.0) | log và cấu hình thu thập; russellmitchell 7,1 GB, shaw 17,6 GB | **chỉ dev**, qua HTTP range: danh mục mục zip (14.911 và 16.002 mục); `gather/<host>/logs/suricata/{stats.log,eve.json}` của 14 cảm biến; `gather/<host>/facts.json`; vài tệp cấu hình nhỏ (owncloud vhost, `config.php` bỏ mọi khoá bí mật, dnsmasq, apt.conf.d, `sources.list` và `sources.list.d` của `monitoring`, suricata.yaml). Không mở `labels/`, `rules/`, `processing/`, `dataset.yaml`, `gather/attacker_0/` | coverage, DNS, ứng dụng, cảm biến |
| `alert-data-set` (GitHub) | `README.md`, `ossec.conf`, `replay_logs.py`, `server_configs/russellmitchell.yaml`, `shaw.yaml` | đọc 5 tệp. Không mở `attacktimes.py`, `analyze.py`, `filter.py` | kho host, cách Wazuh replay |
| `kyoushi-environment` (GitHub) | bộ triển khai testbed (Ansible) | danh mục 569 tệp; mở ~14 tệp provisioning không liên quan tấn công: DNS, Suricata, ownCloud, audit, firewall, `moz_top500.yml` | khai báo cấu hình |
| Local | `data/normalized`, `clusters/dev.jsonl`, `data/private/cmdb_hosts_dev.csv` (`context-v1`, giả lập), `config/*.yaml`, kết quả R0 và gate | đọc; nhãn `labels/dev/l1.csv` chỉ ở bước đánh giá | baseline, what-if |

`servers.yml` của yêu cầu ban đầu tương ứng `server_configs/<scenario>.yaml` (kho host) và `processing/config/servers.yaml` trong zip (**không mở**: thuộc thư mục `processing/`). `facts.json` có ở `gather/<host>/` của mọi host.

## 3. Context inventory theo scenario dev

Ký hiệu nguồn gốc: **OBS** quan sát trong dữ liệu; **INF** suy luận; **CFG** khai báo trong cấu hình triển khai; **VER** xác minh từ cấu hình / facts thu ở lần chạy thật (`gather/`); **APR** do người có thẩm quyền phê duyệt (hiện không có).

| Loại context | russellmitchell | shaw | Nguồn gốc |
|---|---|---|---|
| Asset inventory | 21 host (không kể nhóm `attacker`): 8 `servers` (cloud-share, webserver, vpn, intranet-server, internal-share, monitoring, mail, inet-firewall), `inet-dns`, 2 mail ngoài, 4 nhân viên nội bộ, 3 từ xa, 3 người dùng ngoài | 25 host: 8 `servers`, `inet-dns`, 3 mail ngoài, 5 nhân viên nội bộ, 5 từ xa, 3 người dùng ngoài | CFG (`server_configs`), VER (`facts.json`) |
| Ánh xạ host ↔ IP | `agent.ip` của Wazuh khớp 100% IP trong `server_configs` (cả alert Suricata lẫn alert host). IP lưu lượng khớp một phần | `agent.ip` khớp 100%; **IP lưu lượng khác**: 440 / 516 alert APT có nguồn không nằm trong `server_configs` (địa chỉ qua NAT hoặc địa chỉ OpenStack) | OBS + CFG; shaw INF |
| Vùng mạng | `dmz` 172.19.128.0/17, `inet` 192.168.230.0/23, `lan` 10.143.0.0/17 (firewall facts); nhóm `dmz`, `intranet`, `internet`, `dnat`, `proxied`; SNAT cho dmz và lan | `firewall_cidrs` không có (`__UNDEFINED__`); nhóm giống; địa chỉ OpenStack khác địa chỉ trong `server_configs` | VER (russell), INF (shaw) |
| Vai trò DNS | `inet-firewall` (dnsmasq + maradns, resolver nội bộ), `inet-dns` (dnsmasq, upstream 8.8.8.8) | tương tự; địa chỉ resolver trong alert (172.24.248.1, 10.70.63.254) khác địa chỉ trong `server_configs` | VER |
| Kho APT | xem mục 5; `sources.list` thật chỉ thu ở `monitoring` | như russell | OBS / CFG / VER |
| Hành vi ứng dụng | ownCloud (`cloud_share`), WordPress (`intranet_server`), Horde + Exim (mail), Samba (`internal_share`), OpenVPN (`vpn`), Apache proxy (`webserver`) | như russell | CFG, VER (vhost `owncloud.conf`, `config.php` thực) |
| Giám sát / cảm biến | 7 cảm biến Suricata trong LDS (inet-firewall, webserver, vpn, cloud-share, intranet-server, internal-share, mail); `monitoring` chạy metricbeat / logstash, **không có alert nào** | 6 cảm biến có alert (không có mail, monitoring); `mail` có `stats.log` nhưng 0 alert | VER, OBS |
| Scanner được phép | **UNKNOWN**: cấu hình không khai báo máy quét hay công cụ bảo mật | **UNKNOWN** | không có |
| Vai trò người dùng | nhóm `employee`, `internal_employee`, `remote_employee`, `ext_user`; tài khoản quản trị / sudo khai báo (`server_ssh_users`, `server_default_sudo`) | như russell | CFG; tên tài khoản là dữ liệu cá nhân (cần pseudonymize) |
| Declared sensor coverage | Suricata chạy trên nhóm `servers` (`audit/main.yml`, `group_vars/servers/suricata.yml`); `monitoring` thuộc nhóm nhưng không có alert | như russell | CFG, VER |
| CMDB hiện tại | 10 host, `context-v1`, giả lập, bị bỏ qua khi chạy R0 (thẻ không phải `context-v2`) | 6 host, như trên | không phải nguồn |

## 4. Bằng chứng và provenance

Quy tắc áp dụng: **không context nào được tự động cấp AUTHORIZED** chỉ vì xuất hiện trong dataset hay trong cấu hình mô phỏng. Cấu hình triển khai nói "đã làm gì", không nói "được tin". Mức tối đa của một ứng viên khi chưa có người duyệt là VER.

| Context | Bằng chứng | Mức hiện có | Cấp AUTHORIZED? | Còn thiếu |
|---|---|---|---|---|
| Host ↔ IP (`agent.ip`) | 100% alert khớp `server_configs` ở cả hai scenario | VER cho agent; OBS cho lưu lượng | không (không cần: là ánh xạ, không phải quyết định) | IP lưu lượng shaw: cần địa chỉ OpenStack từ `facts.json` |
| Vùng mạng | `firewall_cidrs`, nhóm Ansible | VER (russell), INF (shaw) | không | người xác nhận vùng; shaw |
| Resolver nội bộ | `dnsmasq.d`, `dns_upstream_server`, alert DNS: vpn → `inet-firewall` → `inet-dns` | VER | **cần người duyệt** | quyết định "resolver nào được coi là đã duyệt" |
| `canonical_ubuntu` | `sources.list` của `monitoring` (bionic, archive và security.ubuntu.com); 252 + 430 alert APT tới hai host đó, đích trong 91.189.88.0/21 | VER (1 host, không có alert), OBS (6 host có alert), INF (cùng image) | cần người duyệt | `sources.list` của 6 host có alert không được thu thập |
| `oisf_suricata_ppa` | `suricata_repo.list` của `monitoring` (`ppa.launchpad.net/oisf/suricata-stable`); `suricata_use_ppa: yes` trong `facts.json`; 48 + 72 alert tới `/oisf/suricata-stable/` | VER (tên kho, trên `monitoring`; việc dùng PPA ở nhóm `servers`), OBS | cần người duyệt | `suricata_repo.list` của host có alert |
| `ondrej/php` | `playbooks/deploy/owncloud/main.yml`: `apt_repository: ppa:ondrej/php`, host `cloud_share`; 10 + 14 alert | CFG | cần người duyệt; **PPA cá nhân** | phạm vi host; quyết định tin kho cá nhân |
| ownCloud và URL preview | vhost và `config.php` (`log_type: owncloud`, `/var/www/owncloud`); 64 alert preview ở shaw | VER (ứng dụng), OBS (request) | cần người duyệt, **phạm vi hẹp** | hành vi từng request chưa được chứng minh |
| Miền DNS TLD | 18 + 110 alert tới 3 + 7 miền; không miền nào có trong danh sách duyệt web của môi trường | OBS | không | chủ sở hữu miền: không có trong cấu hình |
| Scanner | không có | UNKNOWN | không | nguồn danh sách (Nessus, Qualys, pentest) |
| Cảm biến operational | `stats.log`: 14 cảm biến, nhịp 8 đến 10 giây | VER (đo) | **không cần người duyệt**: là sự kiện kỹ thuật | cơ chế chạy trong sản xuất |
| Cảm biến data | so `eve.json` với AIT-ADS theo giờ | VER (đo) | như trên | như trên |

## 5. Hai mirror và kho PPA

Đối chiếu từng mục allowlist với cấu hình và alert (dev).

| | `canonical_ubuntu` | `oisf_suricata_ppa` | `ondrej/php` (chưa có trong allowlist) |
|---|---|---|---|
| Khai báo trong môi trường? | **Có, chỉ ở `monitoring`**: `sources.list` thu thập ghi `archive.ubuntu.com` và `security.ubuntu.com` (bionic). Provisioning không đặt mirror (mặc định image). Các host khác không thu `sources.list` | **Có**: `suricata_repo.list` của `monitoring` ghi `ppa.launchpad.net/oisf/suricata-stable`; `suricata_use_ppa: yes` cho nhóm `servers` (`facts.json`); `audit/main.yml` tắt cho Debian (mail) | **Có**, cho đúng `cloud_share` (`owncloud/main.yml`, `apt_repository`); không thu `sources.list` của host này |
| Áp dụng cho host nào | mọi máy Ubuntu có alert APT (russell: inet-firewall, webserver, vpn, cloud-share, intranet-server, internal-share) | máy Ubuntu thuộc `servers` (6 / 6 cảm biến Ubuntu ở russell có alert tới kho này); không phải mail (Debian) | khai báo chỉ `cloud_share` |
| Alert APT dev | russell 252, shaw 430 | russell 48, shaw 72 | russell 10, shaw 14 |
| Đích | 100% trong 91.189.88.0/21 | 100% trong 91.189.88.0/21 (`91.189.95.85`) | cùng đích với OISF (`ppa.launchpad.net`) |
| Phân biệt được kho cá nhân? | chỉ theo tên host và dải IP | đòi `paths` (đã có `/oisf/suricata-stable/`) | đòi `paths` `/ondrej/php/` |
| Kho khác trong cấu hình | | | `artifacts.elastic.co/packages/7.x/apt` (`monitoring`, https): chưa có trong allowlist, không có alert APT |
| Nguồn gốc | VER (1 host) + OBS + INF | VER (1 host) + OBS | CFG + OBS |
| Kết luận | **VER trên 1 host, INFERRED cho 6 host còn lại** | **VER** (tên kho và việc dùng PPA); phạm vi host INF | **CFG**, cần quyết định tin PPA cá nhân |

Hai phát hiện phụ:
1. **Gán host bị lệch bởi NAT.** Ở russell, 5 alert `ondrej/php` mang nguồn `inet-firewall` trong khi cấu hình chỉ khai báo `cloud_share`; số alert (5 và 5) cho thấy cùng một request được thấy hai lần, trước và sau SNAT. Một entry "áp dụng cho host X" phải nêu cả điểm quan sát; allowlist hiện không có trường host. Ở shaw, 440 / 516 alert APT mang nguồn ngoài `server_configs` (địa chỉ NAT hoặc OpenStack): host gốc là UNKNOWN nếu chưa dùng `facts.json`.
2. **Allowlist không có hạn dùng.** Mục `AUTHORIZED` có hiệu lực cho tới khi bị xóa (`config/allowlist.yaml` không có `valid_to`), khác lớp coverage (có `valid_to`).

## 6. Hạ tầng DNS

| Thành phần | Vai trò (theo `dnsmasq.d`, `facts.json`, alert) | Nguồn gốc |
|---|---|---|
| `inet-firewall` | resolver nội bộ: dnsmasq nghe cho client, `server=/<miền nội bộ>/127.0.0.1` (maradns làm authoritative cho `company`, `dmz`, `intranet`), mọi miền khác chuyển tiếp lên `inet-dns`. Alert DNS: vpn → `inet-firewall` | VER |
| `inet-dns` | chuyển tiếp: authoritative cho miền ngoài và miền mail ngoài (maradns), `server=8.8.8.8` cho phần còn lại. Alert DNS: `inet-firewall` → `inet-dns` | VER |
| Chuyển tiếp có điều kiện tới một miền ngoài | có trong `10-<scenario>.conf` của `inet-dns`: **ground truth**, không dùng | loại bỏ |
| Resolver public (8.8.8.8) | upstream cấu hình; alert của client tới đây không thấy trong dev | VER |

Đối chiếu CMDB: `cmdb_hosts_dev.csv` có `HOST_FC9BE0D32F87` (IP khớp `inet-dns`) và `HOST_CAB53070F95C` (khớp `inet-firewall`) ở russellmitchell; shaw chỉ có `inet-dns` (IP `172.27.183.254` khớp), thiếu `inet-firewall` (IP trong alert shaw là địa chỉ OpenStack khác). Tức CMDB ánh xạ được resolver ở russell, **không ánh xạ được ở shaw**. Chưa có vai trò "forwarder" hay "authoritative" trong CMDB; chỉ có `dns_resolver` khi `AUTHORIZED`.

Căn cứ cho miền DNS: các miền policy đang chặn (`oath.cloud`, `matomo.cloud`, `neustar.biz`, `neuweb.biz`, `cpx.to`, `avct.cloud`, ...) là miền của bên thứ ba sinh ra khi trình duyệt tải trang. Danh sách duyệt web của môi trường (`moz_top500.yml`, 423 miền đăng ký) **không chứa miền nào trong số này**. Cấu hình môi trường vì vậy **không là căn cứ** để duyệt miền; cần chủ sở hữu miền và người duyệt. Danh sách duyệt web cũng là cấu hình sinh hành vi giả lập, không có trong môi trường thật: không dùng làm context.

## 7. `known_application_behavior` và W7

| Câu hỏi | Kết quả |
|---|---|
| Ứng dụng là gì? | **ownCloud** ở cả hai scenario: vhost `cloud.dmz.<công ty>` với `DocumentRoot /var/www/owncloud`, `config.php` có `log_type: owncloud`, `facts.json` có `owncloud_version`, `owncloud_fqdn`. Policy `web_scan` v6, `facts.py` và prompt LLM đang gọi là **Nextcloud** |
| Mẫu `/remote.php/dav/files/<user>/<tệp>?...preview=1` có phải của ownCloud? | endpoint WebDAV dùng chung với dòng Nextcloud; khớp về cấu trúc. Chưa kiểm phiên bản thực |
| Request preview xuất hiện ở đâu? | **chỉ shaw**: 64 alert 31101 (32 cặp: cùng request thấy ở log proxy `webserver` và log backend `cloud-share`), User-Agent Firefox trên Ubuntu (nhân viên). **russellmitchell: 0**. Dòng đóng q7 chỉ có tác dụng ở shaw trên dev |
| Triển khai có chứng minh mọi request hợp lệ? | không. Ví dụ `/remote.php/dav/files/<nạn nhân>/...?preview=1` cũng là cách đọc tệp của người khác nếu có quyền; code đã loại `..`, `%` và đường dò, nhưng đó là heuristic, không phải xác minh |

Đề xuất `known_application_behavior`: đổi tên trong prompt và tài liệu thành "WebDAV preview của ownCloud / Nextcloud"; mỗi mục khai báo (ứng dụng, phiên bản, host, mẫu URL, phương thức, mã trạng thái, vai trò người dùng); **phạm vi host** (`cloud_share` và proxy trước nó); phê duyệt của chủ ứng dụng; có hạn. Không suy "ứng dụng có triển khai" thành "mọi request tới nó là lành tính".

## 8. Declared, operational và data coverage

### 8.1 Cảm biến gốc và Wazuh replay

AIT-ADS không phải đầu ra trực tiếp của cảm biến: **một agent Wazuh duy nhất (`wazuh-client`) replay log của mọi host** (`ossec.conf` liệt kê từng `/var/log/replay/<host>/logs/...`; `replay_logs.py` phát lại theo dấu thời gian trong cửa sổ cố định: russellmitchell 2022-01-21 đến 01-25, shaw 2022-01-25 đến 01-31; `syscheck`, `rootcheck`, `active-response` tắt). Hệ quả:
- Alert Suricata (rule 86601) do Wazuh giải mã `eve.json` của cảm biến gốc. Cảm biến gốc là Suricata chạy trên từng máy thuộc nhóm `servers`.
- Wazuh không có keepalive theo máy gốc: `agent.ip` bị gán theo host được replay. Không có alert ossec nào trong dữ liệu.
- Mất dữ liệu có thể xảy ra ở hai nơi: cảm biến gốc, và bước replay / ingest của Wazuh.

### 8.2 Bằng chứng operational (stats.log)

| Scenario | Cảm biến | Số bản `stats` | Khoảng cách lớn nhất | Khoảng cách > 120 giây | Khởi động lại | Khoảng stats |
|---|---|---:|---:|---:|---:|---|
| russellmitchell | cloud-share, inet-firewall, internal-share, intranet-server, vpn, webserver | 51.142 đến 51.145 | 9 giây | 0 | 0 | 01-20T13:16 → 01-25T06:57 |
| russellmitchell | **mail** | 24.873 | 8 giây | 0 | 0 | **01-23T06:25** → 01-25T06:57 |
| shaw | cloud-share, inet-firewall, internal-share, intranet-server, vpn, webserver | 72.997 đến 73.003 | 9 đến 10 giây | 0 | 0 | 01-24T13:36 → 01-31T07:51 |
| shaw | **mail** | 13.043 | 8 giây | 0 | 0 | **01-30T06:25** → 01-31T07:50 |

Cảm biến chạy liên tục trong cả hai scenario, kể cả những giờ luồng alert im vài giờ: **im lặng của luồng alert là bình thường, không phải mất dữ liệu**. Ngoại lệ là `mail` (Suricata phiên bản cũ): **được khai báo nhưng không hoạt động trước 01-23 06:25 (russellmitchell) và trước 01-30 06:25 (shaw)**, tức mới có cảm biến trong khoảng 43% (41 giờ trên 96) và 12% (18 giờ trên 144) cửa sổ replay. Đây là ví dụ thực của "declared không phải operational". `monitoring` thuộc nhóm `servers` nhưng không có cảm biến Suricata thu được.

### 8.3 Bằng chứng data (eve.json gốc so với AIT-ADS)

| Scenario | Cảm biến | Alert `eve.json` gốc, trong cửa sổ replay | Alert trong AIT-ADS | Chênh |
|---|---|---:|---:|---:|
| russellmitchell | 7 cảm biến | 9.186 | 9.186 | **0**, khớp từng giờ ở cả 7 cảm biến |
| shaw | inet-firewall, internal-share, intranet-server, cloud-share, webserver, mail | 11.394 + 60 + 39 + 41 + 41 + 0 | cùng số | 0 |
| shaw | **vpn** | 5.137 | 5.117 | **20**, một giờ (2022-01-26 12:00: 174 gốc, 154 ADS) |

Ngoài cửa sổ replay, `eve.json` gốc có thêm alert (ví dụ inet-firewall russellmitchell 5.724 so với 5.022); đó là phần replay không đưa vào, không phải mất dữ liệu. Chênh 20 alert của shaw vpn là mất dữ liệu **sau cảm biến** (cảm biến ghi đủ, ADS thiếu); nguyên nhân là UNKNOWN. Nó liên quan tới chênh 16 alert `eve.json` / `fast.log` đã nêu ở PR #226 (giao Hạnh): bản `fast.log` được replay giữ 16 alert mà bản `eve.json` được replay thiếu, nên hai bản sao cùng nguồn là tín hiệu data coverage dùng được.

### 8.4 Hệ quả cho Registry

| Lớp | Câu hỏi | Nguồn khả thi | Ai xác minh |
|---|---|---|---|
| declared | nguồn nào cần để trả lời câu hỏi đóng | nhóm `servers`, `suricata_use_ppa`, `suricata_address_groups` | CFG → người duyệt |
| operational | nguồn có hoạt động trong cửa sổ | `stats.log` (khoảng cách, khởi động lại, ngày bắt đầu) | **hệ thống** |
| data | dữ liệu có về đủ | số alert theo giờ ở cảm biến gốc so với hệ thống nhận; hai bản sao cùng nguồn | **hệ thống** |

Operational và data coverage là sự kiện kỹ thuật, nên do hệ thống đo; người chỉ duyệt lớp declared. Trong sản xuất không có AIT-LDS: cần stats của Suricata, health của agent và số liệu ingest từ chính hạ tầng.

## 9. Context hỗ trợ family và câu hỏi nào

| Context | Family | Câu hỏi / slot | Vai trò trong verdict |
|---|---|---|---|
| Kho APT (bó canonical + OISF + `ondrej`) | `infra_noise`; `tls_noise` (blocker APT); `suricata_mixed` | `infra_noise#q4` (`cluster_unverified_noise`); `*#q1` qua `is_known_noise` | giải thích alert chặn, mở dòng đóng |
| DNS: miền + resolver | `tls_noise` dòng đóng 2; `suricata_mixed` | `q8` (`blockers_breakdown`); `suricata_mixed#q5` | giải thích blocker DNS TLD |
| Cảm biến: declared / operational / data | `tls_noise`, `infra_noise`, `suricata_mixed` | `q10` (`observation_coverage`) | điều kiện đóng (gate B) |
| Host ↔ IP | mọi family dùng IP | nhiều slot; B-Relation | nền để gán blocker cho host |
| ownCloud preview | `web_scan` 31101 | `q7` (`request_explained`) | điều kiện đóng |
| Vai trò người dùng | `privilege_escalation` | `q5` (`actor_class`) | chỉ ghi chú; family không có dòng đóng |
| Scanner được phép | `recon_scan` | `q1` | hiện TP LOW cho cả máy quét hợp lệ |

## 10. R0, gate và what-if

### 10.1 Cách đo

Bản phân loại và số đo dùng **dev**, cấu hình D, `--scope all`, `--classifier off`, AIT_ADS_ONLY, code `main` + coverage gate B (PR #226); baseline R0 `d866627` giữ nguyên. Các lượt what-if (`scripts/ait_context_study/ctx_runner.py`) giả định: (i) coverage: mọi nguồn có operational và data đủ cả dataset; (ii) mirror: mục được nêu là `AUTHORIZED`, thêm `ondrej/php` với `paths` `/ondrej/php/`; (iii) DNS: miền sẵn có trong allowlist (`yahoo_oath`) và hai resolver (`inet-dns`, `inet-firewall`) là `AUTHORIZED`. **Không giả định nào là phê duyệt.** Mỗi lượt tải CMDB `context-v2` tạm (khác R0, nơi CMDB bị bỏ qua), nên lượt `none` là mốc so sánh, không phải R0. Các số what-if trước coverage gate B (`docs/cross_scenario_dns.md`, 3.779 / 75,0%) **không còn đúng** và không được dùng.

### 10.2 Các biến thể (cụm có nhãn, 5.039 cụm)

| Biến thể | NEEDS_EVIDENCE | Benign đóng | Recall TP | Attack bị đóng nhầm | Báo động nhầm |
|---|---:|---:|---|---:|---:|
| R0 `d866627` (tham chiếu) | 4.126 | 864 | 48/56 | 0 | 0 |
| `none`: gate, không context, không coverage | 4.171 | 819 | 48/56 | 0 | 0 |
| chỉ context (mirror, `ondrej`, DNS) | 4.171 | 819 | 48/56 | 0 | 0 |
| chỉ coverage | 4.127 | 863 | 48/56 | 0 | 0 |
| coverage + `canonical_ubuntu` | 4.127 | 863 | 48/56 | 0 | 0 |
| coverage + `oisf_suricata_ppa` | 4.127 | 863 | 48/56 | 0 | 0 |
| coverage + `ondrej/php` | 4.127 | 863 | 48/56 | 0 | 0 |
| coverage + `canonical` + `oisf` | 3.780 | 1.210 | 48/56 | 0 | 0 |
| coverage + `canonical` + `oisf` + `ondrej` | 3.744 | 1.246 | 48/56 | 0 | 0 |
| coverage + DNS | 4.112 | 878 | 48/56 | 0 | 0 |
| coverage + tất cả | **3.483** | **1.507** | 48/56 | 0 | 0 |

### 10.3 Tác động riêng lẻ, theo nhóm, không đếm trùng

Cụm mở thêm so với "chỉ coverage" (không tính cụm đã đóng bởi suppression):

| Context hoặc nhóm | Cụm mở thêm | Ghi chú |
|---|---:|---|
| `canonical_ubuntu` riêng | **0** | cụm APT dùng cả kho Canonical lẫn PPA; một kho không đủ |
| `oisf_suricata_ppa` riêng | **0** | như trên |
| `ondrej/php` riêng | **0** | như trên |
| bó mirror (canonical + oisf) | 347 | 343 `tls_noise`, 4 `infra_noise` |
| bó mirror + `ondrej` | 383 | thêm 36 so với bó hai kho |
| DNS (miền + resolver) riêng | 15 | chỉ `tls_noise` |
| **tất cả** | **644** | = 383 (chỉ cần mirror) + 15 (chỉ cần DNS) + **246 (cần cả hai)** |
| coverage riêng (tham chiếu) | 44 | `tls_noise`; đó là 44 cụm bị gate chặn |

Phụ thuộc giữa các context: (a) mọi dòng đóng của `tls_noise`, `infra_noise`, `suricata_mixed` đều đòi coverage nên **context đứng một mình không mở được cụm nào**; (b) các kho APT là **bó đồng thời cần**: không kho nào đứng riêng; (c) 246 cụm cần cả bó mirror lẫn DNS. Hệ quả: đơn vị duyệt nên là bó, và hàng đợi duyệt xếp theo tác động của bó, không theo từng mục.

### 10.4 Phân loại từng cụm đúng một nhóm (dev, theo tập biến thể)

| Nhóm | `tls_noise` | `infra_noise` | Ghi chú |
|---|---:|---:|---|
| đang đóng (không cần thêm) | 0 | 0 | |
| **chỉ thiếu coverage** | 44 | 0 | đóng khi coverage đủ |
| **thiếu coverage + context** (cần mirror) | 371 | 12 | `tls_noise` 343 + 28, `infra_noise` 4 + 8, tuỳ bó (canonical + oisf, hay thêm `ondrej`) |
| thiếu coverage + context (chỉ DNS) | 15 | 0 | |
| thiếu coverage + context, **chỉ khi kết hợp** | 246 | 0 | mirror và DNS cùng cần |
| **còn blocker khác** | **3.039** | 73 | context không giải quyết (10.5) |
| còn blocker khác, chưa kể `suricata_mixed` / `web_scan` / `recon_scan` / `privilege_escalation` | | | 46 / 51 / 11 / 27 |
| `web_scan` đóng sẵn | | | 11 cụm 31101 (không qua gate) |

Không có nhóm "chỉ thiếu context" vì mọi dòng đóng của ba family đã đòi coverage; nhóm đó chỉ nhìn được ở R0 `d866627` trước gate, nơi context what-if là phần duy nhất đổi.

### 10.5 Blocker còn lại sau khi có mọi context giả định

Trong 3.002 cụm `tls_noise` / `infra_noise` còn blocker (đã truy vấn ±6 giờ), các tổ hợp lớn nhất:

| Tổ hợp blocker quanh cụm | Cụm | Context nào giải quyết |
|---|---:|---|
| APT + DNS TLD | 1.320 | mirror + miền DNS **ngoài** allowlist (cả `oath.cloud` lẫn các miền khác) |
| APT + DNS TLD + `.ga` đáng ngờ | 301 | `.ga` không có đường giải thích |
| APT + bất thường giao thức | 230 | không |
| DNS TLD + web 4xx + đăng nhập (5715) | 202 | không |
| chỉ DNS TLD | 160 | miền DNS ngoài allowlist |
| APT + `.ga` | 115 | không |

Phần lớn NE không phải thiếu context: là hoạt động mà policy cố ý không giải thích (`.ga`, bất thường giao thức, web, đăng nhập). Tối đa lý thuyết của context (với mọi miền DNS được duyệt, mọi mirror) vẫn dừng ở nhóm APT + DNS khoảng 1.320 + 160 cụm, nhưng cần duyệt miền không có căn cứ môi trường (mục 6).

## 11. Phản ví dụ

Chạy `scripts/ait_context_study/counterexamples.py` (pipeline thật; cụm APT đóng được, đổi đúng một chỗ).

| Ca | Kết quả | Vì sao |
|---|---|---|
| C0 đối chứng: mirror duyệt + coverage đủ | BTP, đóng | |
| C1 host hợp lệ bị chiếm, có alert quét cùng IP | NEEDS_EVIDENCE (BLOCKING) | q1 thấy alert khác quanh IP |
| C2 Host header đúng, đích giả | NEEDS_EVIDENCE | mirror đòi cả Host header và đích |
| C3 PPA cá nhân của bên khác | NEEDS_EVIDENCE | PPA đòi `paths` |
| C4 context bị thu hồi (mirror INFERRED) | NEEDS_EVIDENCE | thu hồi có hiệu lực ở lần triage sau |
| C5 thiếu coverage | NEEDS_EVIDENCE (MISSING) | |
| C6 coverage hết hạn trước cuối cửa sổ | NEEDS_EVIDENCE (MISSING) | |
| C7 chỉ có declared | NEEDS_EVIDENCE (MISSING) | |
| C8 nguồn im lặng trong inventory | NEEDS_EVIDENCE (MISSING) | |

Các ca dưới đây giữ **context đã AUTHORIZED và coverage đã VERIFIED** (như C0) nhưng vẫn có bằng chứng tấn công quanh cụm. Mục đích: kiểm hệ thống không đóng nhầm khi mọi điều kiện context đều đạt.

| Ca | Kết quả | Vì sao |
|---|---|---|
| C9 lỗi web 31101 từ cùng IP (`infra_noise`) | NEEDS_EVIDENCE (BLOCKING) | q1 thấy alert khác quanh IP |
| C10 quét tới IP của cụm, chiều ngược | NEEDS_EVIDENCE (BLOCKING) | q1 tra cả chiều đích |
| C11 đăng nhập SSH thành công cùng IP | NEEDS_EVIDENCE (BLOCKING) | như trên |
| C12 lỗi web cùng IP (`tls_noise`) | NEEDS_EVIDENCE (BLOCKING) | |
| C13 quét tới IP của cụm (`tls_noise`) | NEEDS_EVIDENCE (BLOCKING) | |

Năm ca này **không phải bằng chứng an toàn đầy đủ**: chúng là ca tổng hợp viết sau khi biết cơ chế, và chỉ phủ các dạng bằng chứng mà q1 tra được (alert khác quanh IP của cụm trong ±6 giờ). Không phủ tấn công không để lại alert, tấn công ngoài cửa sổ, hay tấn công qua IP không thuộc cụm.

Chưa kiểm hoặc không kiểm được bằng context:

| Mối nguy | Tình trạng |
|---|---|
| **Host hợp lệ bị chiếm mà không để lại alert nào**: lưu lượng APT tới mirror đã duyệt, hoạt động khác không ai thấy | **không phân biệt được** với C0; context xác nhận đích, không xác nhận toàn vẹn host. Chặn bằng q1 và coverage chỉ giảm, không loại bỏ |
| **Scanner vượt phạm vi cấp phép** | `recon_scan` không đọc danh sách scanner (TP LOW cho cả máy quét hợp lệ); không có nguồn danh sách; phạm vi cấp phép (mạng, thời gian) chưa có trong schema |
| **Tài khoản quản trị bị chiếm quyền** | `privilege_escalation` không có dòng đóng, nên context vai trò chỉ để đọc; chưa có ca kiểm thử riêng |
| **Context hết hạn** | allowlist không có hạn dùng (mục 5): mục AUTHORIZED giữ hiệu lực vô hạn |
| **Dữ liệu quan sát thiếu** | ca C5 đến C8 và gate B; chỉ kiểm cảm biến, chưa kiểm phạm vi mạng của cảm biến |
| **Thiếu attack có nhãn** để đo an toàn | ba family (`tls_noise`, `infra_noise`, `suricata_mixed`) có 0 cụm tấn công có nhãn khớp tiền lọc trên dev: "0 attack bị đóng nhầm" ở mục 10 **không chứng minh an toàn** |

## 12. Context chưa đủ bằng chứng

| Context | Trạng thái | Cần gì để nâng |
|---|---|---|
| Scanner được phép | UNKNOWN | nguồn danh sách từ chủ hạ tầng |
| Miền DNS `.cloud` / `.biz` / `.to` (ngoài `oath.cloud`) | UNKNOWN | chủ sở hữu và bản ghi công bố; không có căn cứ môi trường |
| Kho `canonical_ubuntu` cho 6 host có alert | INFERRED (VER chỉ ở `monitoring`) | `sources.list` của chính các host đó; không thu trong `gather/` |
| Phiên bản ownCloud, hành vi request | VER một phần | phiên bản, danh sách request hợp lệ do chủ ứng dụng |
| Vùng mạng shaw, địa chỉ lưu lượng | INF | `facts.json` (địa chỉ OpenStack) cho ánh xạ IP |
| Vai trò `mail` Suricata | VER: hoạt động muộn | nhận diện ngày bắt đầu từ `stats.log` |
| Phạm vi mạng mà từng cảm biến thấy | UNKNOWN | topology, `suricata_home_nets` |
| Vai trò người dùng quản trị / sudo | CFG; dữ liệu cá nhân | pseudonymize, người duyệt |

## 13. Giới hạn và rủi ro

- **Dev là môi trường mô phỏng, một công ty.** Cấu hình tìm được là của testbed (Ansible); môi trường thật không có `server_configs` hay `facts.json` giống vậy. Giá trị tổng quát hóa là schema và quy trình, không phải các mục cụ thể.
- **Cấu hình mô phỏng có ground truth** (mục 1): bộ trích context phải loại theo cấu trúc; nếu không, context đầu vào sẽ lộ kẻ tấn công.
- **Cấu hình trong repo là bản `main` hiện tại**; dataset được sinh từ phiên bản cũ hơn. Chỉ `gather/<host>/facts.json` và `configs` trong zip là của đúng lần chạy; kết luận về `ondrej/php` và `suricata_use_ppa` lấy từ playbook (repo) cộng `facts.json` (zip) cho Suricata, chỉ từ playbook cho `ondrej`.
- **what-if giả định coverage đủ cho mọi nguồn**; thực tế `mail` không đủ cửa sổ (mục 8.2). Số 3.483 là cận trên.
- **Chỉ dev**, nơi ngưỡng và policy đã được chỉnh; số liệu không phải ước lượng tổng quát. Val và test không chạy (theo yêu cầu).
- **AIT-LDS là dữ liệu phi thương mại**; chế độ đánh giá dùng nó phải tách riêng (mục 14.4).
- **Quan hệ NAT** làm sai gán host (mục 5); shaw đặc biệt.

## 14. Đề xuất schema và phạm vi MVP Context Registry

### 14.1 Nguyên tắc rút ra từ khảo sát

1. Tách **context do người duyệt** (kho APT, miền DNS, vai trò resolver, hành vi ứng dụng, scanner) khỏi **bằng chứng quan sát do hệ thống đo** (operational, data coverage). Hai loại có vòng đời khác nhau.
2. Đơn vị duyệt là **bó** (mục 10.3): duyệt từng kho riêng không mở được cụm nào.
3. Mọi mục có **hạn dùng** và **phạm vi** (host, đường dẫn, điểm quan sát); allowlist hiện có không có cả hai.
4. Ứng viên sinh tự động từ cấu hình chỉ lên tới VER; **AUTHORIZED chỉ do người**.

### 14.2 Schema đề xuất

`context_item`:

| Trường | Ý nghĩa |
|---|---|
| `id`, `kind` | `apt_source`, `dns_resolver`, `dns_domain`, `app_behavior`, `sensor_inventory`, `asset`, `scanner` |
| `environment` | tập môi trường áp dụng (mã tổ chức / scenario) |
| `claim` | nội dung theo `kind` (ví dụ APT: `hostnames`, `networks`, `paths`) |
| `scope` | host áp dụng, điểm quan sát (sensor), đường dẫn |
| `provenance_class` | `OBSERVED`, `INFERRED`, `CONFIG_VERIFIED`, `APPROVED` |
| `evidence[]` | nguồn (file, băm, vị trí), thời điểm thu |
| `status` | `CANDIDATE`, `APPROVED`, `REVOKED`, `EXPIRED` |
| `approved_by`, `approved_at`, `expires_at` | bắt buộc khi `APPROVED`; `expires_at` mặc định 90 ngày |
| `bundle` | nhóm duyệt chung và các `requires` (mục 10.3) |
| `used_by` | family và câu hỏi dùng; tác động what-if |

`observation_evidence` (hệ thống ghi, người không duyệt): `source`, `layer` (`operational`, `data`), `window`, `metric` (số bản stats, khoảng cách lớn nhất, số alert gốc và số nhận), `verifier`, `computed_at`, `input_hash`.

Quy tắc: `AUTHORIZED` chỉ có khi `status: APPROVED` và chưa hết hạn; hết hạn hoặc thu hồi thì mọi cụm đóng nhờ mục đó vào hàng retriage; mỗi dòng đóng liệt kê `requires` (context + coverage).

### 14.3 Phạm vi MVP

| Trong MVP (đã chốt 05/12: asset identity, DNS resolver, package repository, declared sensor coverage, known application behavior; hoãn scanner và trusted admin) | Lý do (từ khảo sát) |
|---|---|
| `apt_source` theo bó, có phạm vi host và `paths` | 644 cụm dev phụ thuộc; bằng chứng VER / OBS đủ để lập ứng viên |
| `dns_resolver` + `dns_domain` | 15 cụm riêng, 246 cụm kết hợp; resolver có VER, miền cần chủ sở hữu |
| `sensor_inventory` + `observation_evidence` do hệ thống đo | bằng chứng LDS tính được; thay cho `config/coverage.yaml` do người khai |
| `asset` (host ↔ IP, điểm quan sát) | nền cho mọi gán host; sửa lệch NAT |
| `app_behavior` ownCloud preview, phạm vi `cloud_share` | thay hằng số `_APP_BEHAVIOR_URLS` |

Không trong MVP: `scanner` (không có nguồn), vai trò người dùng (dữ liệu cá nhân, chưa có ca đóng), vùng mạng (chưa quyết định nào dùng).

### 14.4 Chế độ đánh giá riêng cho metadata AIT-LDS

`AIT_LDS_METADATA`: dùng `stats.log` / `eve.json` / `facts.json` để sinh `observation_evidence` và ứng viên context; tách khỏi `AIT_ADS_ONLY`, không dùng cho R0 hay gate, ghi rõ nguồn và giấy phép CC BY-NC-SA 4.0. Loại theo cấu trúc: `labels/`, `rules/`, `dataset.yaml`, `processing/`, nhóm `attacker`, dòng chuyển tiếp DNS có điều kiện, playbook tấn công. Ứng viên sinh ra vẫn là `CANDIDATE`, chờ người duyệt.

## 15. Việc cần người khác hoặc quyết định

| Ai | Việc |
|---|---|
| Khoa | duyệt phạm vi MVP và đơn vị duyệt theo bó; quyết có tin PPA cá nhân `ondrej/php`; đổi tên Nextcloud thành ownCloud ở policy, `facts.py`, prompt |
| Dương | schema `context_item` và `observation_evidence`; bộ trích context loại ground truth theo cấu trúc; template đọc `stats.log` / số alert gốc |
| Hạnh | chênh 20 alert shaw vpn (2022-01-26 12:00) và 16 alert `eve` / `fast`; ánh xạ IP shaw bằng `facts.json`; chạy phần đo LDS trên mọi scenario sau freeze |
| Quân | UI duyệt theo bó, hết hạn, retriage khi thu hồi |
| Chủ hạ tầng | nguồn scanner được phép; chủ sở hữu miền DNS; sources.list thật |

Chưa làm: Context Registry vào pipeline, val, test, code production. Tái hiện: `scripts/ait_context_study/README.md`.

## 16. Quyết định của Khoa sau review (05/12)

| # | Quyết định | Hệ quả trong tài liệu và việc làm |
|---|---|---|
| 1 | Sửa giả định Nextcloud; tổng quát hóa W7 thành `known_application_behavior`, có context riêng theo ứng dụng, host, endpoint và điều kiện hành vi; task / PR riêng | mục 7 giữ làm khảo sát; việc thiết kế nằm ở issue riêng và `docs/context_registry.md` |
| 2 | **Chưa phê duyệt `ondrej/php`.** Lưu là context ứng viên (CFG trên `cloud_share`), cần xác nhận phạm vi và xử lý NAT; không thêm vào allowlist mặc định | mục 5 và 12: trạng thái `CANDIDATE` |
| 3 | `canonical_ubuntu` và `oisf_suricata_ppa` có bằng chứng cấu hình trực tiếp **chỉ trên `monitoring`**; không suy rộng thành AUTHORIZED cho 6 host Ubuntu hay toàn môi trường | mục 5: phạm vi `AUTHORIZED` nếu có chỉ là `monitoring` |
| 4 | Ưu tiên asset identity và ánh xạ host ↔ IP trước khi tích hợp Registry; Hạnh khảo sát `facts.json` cho 440 / 516 alert APT shaw chưa ánh xạ, NAT, trường hợp ánh xạ không duy nhất | mục 15; thứ tự MVP |
| 5 | Tách declared coverage (Registry quản lý) khỏi operational / data coverage (Coverage Store lưu kết quả hệ thống đo). Stats liên tục hoặc alert parity **không** là bằng chứng đầy đủ cho mọi nguồn investigation. Hạnh và Dương xác minh sensor `mail`, stats, 20 alert shaw vpn, 16 alert eve / fast | mục 8.4 là hướng; kết luận 5 của mục 0 chỉ nói về cảm biến Suricata, không phủ nguồn khác (web, auth, DNS log) |
| 6 | Dương review bộ trích context: allowlist trường dữ liệu, loại ground truth theo cấu trúc và ngữ nghĩa; không đưa raw config có thông tin attacker vào LLM | mục 1 và 14.4 |
| 7 | Duyệt theo bó, tính tác động theo dependency; Quân thiết kế UI, nhưng **từng mục** có scope, evidence, provenance, `approved_by`, `expires_at` và revoke riêng | mục 14.2 (bó chỉ gom để duyệt, không gộp hiệu lực) |
| 8 | Bổ sung phản ví dụ với context AUTHORIZED và coverage VERIFIED; không coi 0 attack bị đóng trên family không có attack có nhãn là bằng chứng an toàn | mục 11 (C9 đến C13), nêu rõ giới hạn |
| 9 | Giữ `AIT_ADS_ONLY` và baseline; định nghĩa `AIT_LDS_METADATA` riêng, ghi nguồn metadata và telemetry; **3.483 NE là cận trên trong các giả định đã thử, không phải kết quả vận hành** | mục 0, 10, 14.4; định nghĩa chi tiết ở `docs/context_registry.md` |
| 10 | MVP: asset identity, DNS resolver, package repository, declared sensor coverage, known application behavior. Hoãn authorized scanner và trusted admin | mục 14.3 |

Mục tiêu giữ nguyên: cơ chế Context Management tổng quát cho sản phẩm thực, không tối ưu allowlist riêng cho AIT. Số liệu và mục cụ thể của dev chỉ để rút schema và quy trình.

## 17. Cập nhật 05/12: thu bằng chứng gói apt (M0 của kế hoạch Context Registry)

Khoa tự thu phần `sources.list` / cấu hình kho; **không còn việc này cho Hạnh**. Kết quả: `docs/ait_context_apt_evidence.md` (bảng theo host và kho, sinh từ fixture) và fixture đã lọc `tests/fixtures/context_registry/apt_evidence_dev.json`, sinh bằng `scripts/ait_context_study/collect_apt_sources.py` (dev, HTTP range). Loại bằng chứng: `DECLARED_CONFIG` (tệp apt thu trên chính host), `CONFIG_PROVISIONING` (playbook nhắm đúng host), `CONFIG_GROUP_DEFAULT` (mặc định của nhóm `servers` trong `facts.json` của host; **không** phải cấu hình riêng của host), `OBSERVED` (alert APT mang địa chỉ duy nhất của host), `UNKNOWN`.

| Điểm | Kết quả |
|---|---|
| Tệp apt thu thập trên host | **chỉ `monitoring`** (cả hai scenario): `sources.list` (archive và security.ubuntu.com, bionic), `suricata_repo.list` (`ppa.launchpad.net/oisf/suricata-stable`), một kho `artifacts.elastic.co`. Hai kho đầu khớp hai mirror trong `config/allowlist.yaml` (mục 5) |
| Sáu host Ubuntu có alert ở russellmitchell (cloud-share, webserver, vpn, intranet-server, internal-share, inet-firewall) | không có tệp apt nào trong AIT-LDS hay ba tệp provisioning đã đọc. `canonical_ubuntu`: `OBSERVED` ở cloud-share, webserver, vpn, intranet-server, internal-share; `UNKNOWN` ở inet-firewall. `oisf_suricata_ppa`: `CONFIG_GROUP_DEFAULT` cả sáu, cộng `OBSERVED` ở năm host trừ inet-firewall |
| `inet-firewall` (máy cổng, ba địa chỉ) | alert mang địa chỉ của nó (144 canonical, 28 OISF, 5 `ondrej`) **không gán** cho host này: máy cổng (nhiều địa chỉ trong `server_configs`) thấy cả lưu lượng host phía sau NAT. Ghi riêng, không là bằng chứng |
| shaw | **440 alert APT có nguồn không gán được** (366 canonical, 60 OISF, 14 `ondrej`): địa chỉ NAT hoặc ngoài `server_configs`. Chỉ `intranet-server` và `vpn` có `OBSERVED`; các host Ubuntu còn lại không có `OBSERVED` (chỉ `CONFIG_GROUP_DEFAULT`, riêng `cloud-share` thêm `CONFIG_PROVISIONING` cho `ondrej`); host Debian và `inet-dns` là `UNKNOWN`. russellmitchell có 0 alert không gán được; chênh lệch này cho thấy IP trong `server_configs` của shaw không khớp `src_ip` của alert, nên ánh xạ theo IP chưa dùng được (cần `facts.json`, do Hạnh làm) |
| `ondrej/php` | `CONFIG_PROVISIONING` chỉ cho `cloud_share` (playbook); `OBSERVED` ở russellmitchell cloud-share |
| Host Debian (mail) | `suricata_use_ppa` bị `audit/main.yml` tắt: không tính cho kho OISF |
| Authorization | **luôn `NONE`**; không suy rộng bằng chứng từ `monitoring` hay từ nhóm sang từng host |

Kiểm tra trước khi lưu fixture: không mục `attacker`, không khoá, mật khẩu hay email (chỉ dòng `deb ...` công khai, loại dòng có `@`), chỉ host hạ tầng (không nhân viên, không người dùng ngoài; tên host mail trong AIT-LDS là hư cấu); giấy phép CC BY-NC-SA 4.0 và nguồn ghi trong chính fixture; fixture chỉ giữ trích đoạn URL kho, không bản sao tệp. Hệ quả cho tác động dev: **không đổi**, vẫn ở kịch bản A (mục 15 của `docs/context_registry.md`, PR #229), vì sáu host có alert không có bằng chứng trực tiếp.
