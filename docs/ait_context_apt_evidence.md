# Bằng chứng cấu hình gói apt (M0, dev)

Trích từ AIT-LDS v2.0 (CC BY-NC-SA 4.0, https://zenodo.org/records/5789064). Chỉ giữ các dòng `deb ...` công khai (URL kho) và vài cờ cấu hình, không bản sao tệp; dùng cho nghiên cứu / kiểm thử, không phân phối lại dữ liệu gốc. Ba tệp provisioning và `server_configs` đọc từ ait-aecid/kyoushi-environment và ait-aecid/alert-data-set (GPL-3.0), ghim commit; chỉ trích sự kiện cấu hình (tên kho, cờ), không sao chép mã.

Mỗi ô là danh sách **loại bằng chứng** đang có cho (host, kho); `authorization` luôn `NONE`. `DECLARED_CONFIG`: có tệp apt thu thập trên chính host; `CONFIG_PROVISIONING`: playbook nhắm đúng host đó; `CONFIG_GROUP_DEFAULT`: giá trị mặc định của nhóm `servers` ghi trong `facts.json` của host (không phải tệp apt, không phải cấu hình riêng); `OBSERVED`: alert APT mang nguồn là địa chỉ **duy nhất** của host (alert mang địa chỉ máy cổng / nhiều địa chỉ ghi riêng, không là bằng chứng của host đó); `UNKNOWN`: không có gì. **Không suy rộng bằng chứng từ host này sang host khác.** Tên host trong AIT-LDS là hư cấu.

## russellmitchell

| Host | OS | Nhóm | canonical_ubuntu | oisf_suricata_ppa | ondrej_php_ppa |
|---|---|---|---|---|---|
| cloud-share | Ubuntu bionic | dmz, proxied, servers | OBSERVED | CONFIG_GROUP_DEFAULT, OBSERVED | CONFIG_PROVISIONING, OBSERVED |
| davey-mail | Debian stretch | internet, mailserver | UNKNOWN | UNKNOWN | UNKNOWN |
| inet-dns | Ubuntu bionic | dnsservers, internet | UNKNOWN | UNKNOWN | UNKNOWN |
| inet-firewall | Ubuntu bionic | dnsservers, servers | UNKNOWN | CONFIG_GROUP_DEFAULT | UNKNOWN |
| internal-share | Ubuntu bionic | intranet, servers, share | OBSERVED | CONFIG_GROUP_DEFAULT, OBSERVED | UNKNOWN |
| intranet-server | Ubuntu bionic | intranet, servers | OBSERVED | CONFIG_GROUP_DEFAULT, OBSERVED | UNKNOWN |
| mail | Debian stretch | dmz, dnat, mailserver, proxied, servers | UNKNOWN | UNKNOWN | UNKNOWN |
| monitoring | Ubuntu bionic | intranet, servers | DECLARED_CONFIG | DECLARED_CONFIG, CONFIG_GROUP_DEFAULT | UNKNOWN |
| morris-mail | Debian stretch | internet, mailserver | UNKNOWN | UNKNOWN | UNKNOWN |
| vpn | Ubuntu bionic | dmz, dnat, servers | OBSERVED | CONFIG_GROUP_DEFAULT, OBSERVED | UNKNOWN |
| webserver | Ubuntu bionic | dmz, dnat, servers | OBSERVED | CONFIG_GROUP_DEFAULT, OBSERVED | UNKNOWN |

Alert APT không gán được cho host nào (địa chỉ NAT hoặc ngoài `server_configs`): canonical 0, oisf_ppa 0, ondrej_ppa 0, other 0
Alert APT mang địa chỉ máy cổng / nhiều địa chỉ (không gán cho host): canonical 144, oisf_ppa 28, ondrej_ppa 5, other 0

## shaw

| Host | OS | Nhóm | canonical_ubuntu | oisf_suricata_ppa | ondrej_php_ppa |
|---|---|---|---|---|---|
| butcherrowe-mail | Debian stretch | internet, mailserver | UNKNOWN | UNKNOWN | UNKNOWN |
| cloud-share | Ubuntu bionic | dmz, proxied, servers | UNKNOWN | CONFIG_GROUP_DEFAULT | CONFIG_PROVISIONING |
| collinsbecker-mail | Debian stretch | internet, mailserver | UNKNOWN | UNKNOWN | UNKNOWN |
| inet-dns | Ubuntu bionic | dnsservers, internet | UNKNOWN | UNKNOWN | UNKNOWN |
| inet-firewall | Ubuntu bionic | dnsservers, servers | UNKNOWN | CONFIG_GROUP_DEFAULT | UNKNOWN |
| internal-share | Ubuntu bionic | intranet, servers, share | UNKNOWN | CONFIG_GROUP_DEFAULT | UNKNOWN |
| intranet-server | Ubuntu bionic | intranet, servers | OBSERVED | CONFIG_GROUP_DEFAULT, OBSERVED | UNKNOWN |
| mail | Debian stretch | dmz, dnat, mailserver, proxied, servers | UNKNOWN | UNKNOWN | UNKNOWN |
| monitoring | Ubuntu bionic | intranet, servers | DECLARED_CONFIG | DECLARED_CONFIG, CONFIG_GROUP_DEFAULT | UNKNOWN |
| smith-mail | Debian stretch | internet, mailserver | UNKNOWN | UNKNOWN | UNKNOWN |
| vpn | Ubuntu bionic | dmz, dnat, servers | OBSERVED | CONFIG_GROUP_DEFAULT, OBSERVED | UNKNOWN |
| webserver | Ubuntu bionic | dmz, dnat, servers | UNKNOWN | CONFIG_GROUP_DEFAULT | UNKNOWN |

Alert APT không gán được cho host nào (địa chỉ NAT hoặc ngoài `server_configs`): canonical 366, oisf_ppa 60, ondrej_ppa 14, other 0
Alert APT mang địa chỉ máy cổng / nhiều địa chỉ (không gán cho host): canonical 0, oisf_ppa 0, ondrej_ppa 0, other 0

