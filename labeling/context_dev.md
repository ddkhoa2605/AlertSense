# Bối cảnh kịch bản cho người gán (dev)

Đọc trước khi gán (KHDL 5.1). Token giống thẻ cụm và phiếu. Giờ là UTC. Nguồn: nhãn L1 theo alert (`src.labeling.context`); chỉ có các bước sinh ra alert. IP kẻ tấn công = IP nguồn của alert không phải Suricata thuộc bước tấn công, hoặc User-Agent Nmap Scripting Engine.

Không dùng bảng để suy nhãn của một cụm chỉ vì trùng giờ: vẫn phải thấy nội dung alert khớp hành vi tấn công (`docs/label_definitions.md`). Host của alert Suricata là cảm biến, không phải máy bị tấn công.

## russellmitchell

**IP kẻ tấn công:** `NET_780C076D470B.131.174` ×7655, `NET_511B95BF7404.230.122` ×18, `NET_3F1EEFF4F663.0.10` ×1

- ⚠️ `NET_511B95BF7404.230.122` còn 16 alert **ngoài** các bước tấn công đã gán nhãn (ngày 24/01). IP này không tự quyết định nhãn: nhiều ngày khác nhau thường là lưu lượng thường của máy đó; cùng ngày tấn công thì xem nội dung alert có khớp hành vi tấn công không.
- ⚠️ `NET_780C076D470B.131.174` còn 1,010 alert **ngoài** các bước tấn công đã gán nhãn (ngày 21/01, 22/01, 23/01, 24/01). IP này không tự quyết định nhãn: nhiều ngày khác nhau thường là lưu lượng thường của máy đó; cùng ngày tấn công thì xem nội dung alert có khớp hành vi tấn công không.

| Bước | Từ | Đến | Alert | Máy bị tấn công (host) | Cảm biến Suricata | Cặp IP nguồn → đích |
| --- | --- | --- | --- | --- | --- | --- |
| service_scan | 2022-01-24 03:56 | 2022-01-24 03:57 | 91 | `HOST_AAD2DB3C730E` ×17, `HOST_A565476ACC6B` ×7, `HOST_EDF7B9BFA305` ×7, `HOST_02A7A0153109` ×4, `HOST_2FDC2AC18311` ×4, `HOST_FE60E3C34D20` ×4, `HOST_2B95C6729387` ×1, `HOST_8ADB3DBF165A` ×1, … (+2) | `HOST_8ADB3DBF165A` ×15, `HOST_02A7A0153109` ×12, `HOST_AAD2DB3C730E` ×6, `HOST_CAB53070F95C` ×5, `HOST_A565476ACC6B` ×3, `HOST_EDF7B9BFA305` ×3 | `NET_780C076D470B.131.174` → — ×28, `NET_511B95BF7404.230.122` → — ×18, `NET_780C076D470B.130.4` → `NET_780C076D470B.131.174` ×6, `NET_780C076D470B.131.174` → `NET_780C076D470B.130.106` ×6, `NET_780C076D470B.131.174` → `NET_780C076D470B.130.68` ×6, `NET_780C076D470B.131.174` → `NET_CDBF119CCD51.2.4` ×6, `NET_780C076D470B.131.174` → `NET_780C076D470B.130.4` ×5, `NET_780C076D470B.130.4` → `NET_511B95BF7404.230.122` ×4, … (+6) |
| dirb | 2022-01-24 03:57 | 2022-01-24 03:57 | 4,459 | `HOST_A565476ACC6B` ×4459 | — | `NET_780C076D470B.131.174` → — ×4459 |
| wpscan | 2022-01-24 03:57 | 2022-01-24 03:58 | 3,168 | `HOST_A565476ACC6B` ×3168 | — | `NET_780C076D470B.131.174` → — ×3168 |
| attacker_change_user | 2022-01-24 04:37 | 2022-01-24 04:37 | 2 | `HOST_A565476ACC6B` ×2 | — | — |
| escalated_sudo_command | 2022-01-24 04:37 | 2022-01-24 04:38 | 4 | `HOST_A565476ACC6B` ×4 | — | — |

## shaw

**IP kẻ tấn công:** `NET_1BE97790B966.249.224` ×5188, `NET_8507101A3D9D.33.202` ×1

- ⚠️ `NET_1BE97790B966.249.224` còn 2,627 alert **ngoài** các bước tấn công đã gán nhãn (ngày 25/01, 26/01, 27/01, 28/01, 29/01, 30/01). IP này không tự quyết định nhãn: nhiều ngày khác nhau thường là lưu lượng thường của máy đó; cùng ngày tấn công thì xem nội dung alert có khớp hành vi tấn công không.

| Bước | Từ | Đến | Alert | Máy bị tấn công (host) | Cảm biến Suricata | Cặp IP nguồn → đích |
| --- | --- | --- | --- | --- | --- | --- |
| service_scan | 2022-01-29 14:38 | 2022-01-29 14:38 | 1 | `HOST_FC9BE0D32F87` ×1 | — | `NET_8507101A3D9D.33.202` → — ×1 |
| wpscan | 2022-01-29 14:38 | 2022-01-29 14:39 | 729 | `HOST_A565476ACC6B` ×729 | — | `NET_1BE97790B966.249.224` → — ×729 |
| dirb | 2022-01-29 14:39 | 2022-01-29 14:39 | 4,459 | `HOST_A565476ACC6B` ×4459 | — | `NET_1BE97790B966.249.224` → — ×4459 |
| attacker_change_user | 2022-01-29 15:20 | 2022-01-29 15:20 | 3 | `HOST_A565476ACC6B` ×3 | — | — |
| escalated_sudo_command | 2022-01-29 15:21 | 2022-01-29 15:21 | 7 | `HOST_A565476ACC6B` ×7 | — | — |
