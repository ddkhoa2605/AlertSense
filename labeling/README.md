# Công cụ gán nhãn (C1.3)

Thẻ cụm HTML để đọc, phiếu CSV để điền, lệnh kiểm phiếu và tính kappa. Quy tắc nhãn: [docs/label_definitions.md](../docs/label_definitions.md).

Mọi lệnh chạy từ thư mục gốc repo, sau khi `pip install -r requirements.txt`.

## Quy tắc gán mù (đọc trước khi bắt đầu)

- Thẻ và phiếu **không có nhãn L1** hay nhãn của người khác. Không mở `labels/*/l1.csv`, không mở phiếu của người kia, không bàn đáp án với nhau cho đến khi cả hai nộp phiếu.
- **Không push phiếu test lên GitHub trước 21/11** (hạn gán mù). Repo dùng chung, push sớm là người kia thấy được nhãn của bạn. `.gitignore` đã chặn `labeling/test_ids.txt` và `labels/test/sheet_*.csv`; sau hạn, nộp cùng lúc bằng `git add -f labels/test/sheet_B.csv labels/test/sheet_C.csv`.
- File ID do `sample` ghi ra đã được xáo thứ tự, không lộ cụm nào là tấn công. Không tự sắp lại file theo L1 hay theo cluster_id trước khi gửi cho người gán.
- `sample` ghi thêm file `<tên>.strata.csv` (cluster_id, stratum, weight) cho D1.7 tính tỉ lệ sai L1. **Không gửi file này cho người gán**: cột stratum suy ra được L1. `.gitignore` đã chặn `labeling/*.strata.csv`.
- Thẻ cụm (`labeling/cards/`) không được commit: thẻ của tập test chứa dữ liệu test mà Khoa (A, viết policy) không được xem. Mỗi người tự sinh thẻ trên máy mình.

## Chuẩn bị dữ liệu

Cần file `data/normalized/<scenario>.jsonl.gz` (B1.3). Có dữ liệu AIT-ADS gốc trong `data/ait_ads/` thì chạy:

```bash
python -m src.ingest.load_ait --split dev --no-opensearch    # không cần Docker
```

Cần file cụm. Dùng file của B1.4 (`clusters/<split>.jsonl`) khi đã có. Trong lúc chờ B1.4, vòng hiệu chuẩn dùng cụm tạm:

```bash
python -m src.labeling cluster --split dev --out data/clusters/dev.interim.jsonl
```

Cụm tạm có ID `cl-<scenario>-tmp<n>` và thẻ hiện cảnh báo "Cụm TẠM". **Nhãn gán trên cụm tạm không ghép được với cụm thật**, nên chỉ dùng cụm tạm cho hiệu chuẩn. Gán mù test và validation phải dùng file cụm của B1.4.

## Các vòng gán nhãn

Đặt `CL=clusters/dev.jsonl` (hoặc file cụm tạm) cho gọn.

### 1. Hiệu chuẩn: Hạnh (B) và Quân (C), 30 cụm dev, 16–17/11

```bash
# Chọn 30 cụm. Có L1 (B1.6) thì chia tầng tấn công / benign; không có thì chọn phủ nhiều rule nhất.
# labeling/edge_cases.txt: cluster_id của các ca biên trong label_definitions mục 5, mỗi dòng một ID.
python -m src.labeling sample --clusters $CL --l1 labels/dev/l1.csv --n-attack 10 --n-benign 20 \
    --include labeling/edge_cases.txt --out labeling/calibration_ids.txt
#   (chưa có L1:  ... sample --clusters $CL --n 30 --out labeling/calibration_ids.txt)

python -m src.labeling cards --clusters $CL --ids labeling/calibration_ids.txt
python -m src.labeling sheet --clusters $CL --ids labeling/calibration_ids.txt --norm-dir data/normalized \
    --labeler B --out labels/dev/calib_B.csv          # Hạnh
python -m src.labeling sheet ... --labeler C --out labels/dev/calib_C.csv   # Quân, cùng tham số
```

**Đọc bảng bối cảnh kịch bản trước khi gán (KHDL 5.1):** IP / host kẻ tấn công, máy bị tấn công, cảm biến Suricata
và khung giờ từng bước, dạng token giống thẻ và phiếu. Bản dev chỉ có token đã sinh sẵn ở
[context_dev.md](context_dev.md) (cùng khoá với phiếu dev trong repo; đổi khoá thì sinh lại). Bản `--reveal` và bản
val / test nằm ở `out/`, không commit, gửi trực tiếp cho người gán:

```bash
python -m src.labeling context --split dev --out labeling/context_dev.md   # dev: chỉ token, bản trong repo
python -m src.labeling context --split dev --reveal            # dev: kèm giá trị thật (Tier-2) -> out/context_dev.md
python -m src.labeling context --split test --arbiter          # test: chỉ người phân xử (D) chạy, chỉ có token
```

Bảng không thay cho nội dung alert: trùng giờ hay trùng IP chưa đủ để chọn MALICIOUS (`docs/label_definitions.md`).

**Điền phiếu bằng trang HTML (khuyên dùng, nhất là khi chưa quen bảo mật):**

```bash
python -m src.labeling form --sheet labels/dev/calib_C.csv     # ghi labeling/form_calib_C.html
open labeling/form_calib_C.html                                 # Windows: start labeling\form_calib_C.html
```

Trang chạy offline trên máy, không gửi dữ liệu đi đâu:

- thẻ cụm hiện ngay bên cạnh, kèm câu hỏi dẫn từng bước (có tấn công không → bước nào → priority → tactic → mixed);
- priority và tactic tự gợi ý theo bước đã chọn, sửa được; có giải thích thuật ngữ trên thẻ (nút Hướng dẫn);
- tự bấm giờ cho `seconds_spent`, kiểm lỗi theo cùng quy tắc với `check`, tự lưu trong trình duyệt (đóng mở lại vẫn còn);
- gán xong bấm **Xuất phiếu CSV**, chép file từ thư mục Tải về đè lên `labels/dev/calib_C.csv`, rồi chạy `check`.
  Nút **Nhập phiếu CSV** đọc lại một phiếu đã xuất (ví dụ khi đổi máy).

Gán xong thì so sánh, xem các cụm lệch rồi sửa hướng dẫn trong `label_definitions.md`:

```bash
python -m src.labeling compare labels/dev/calib_B.csv labels/dev/calib_C.csv --name-a B --name-b C \
    --report labels/dev/calibration_report.md
```

Tầng ưu tiên của KHDL 6.2 (cụm `-` trong giờ tấn công, time_label ≠ event_label, dnsteal…): B1.6 xuất thêm một cột tầng trong file L1, rồi dùng `--strata-column <cột> --allocate tầng=số,...` thay cho `--n-attack` / `--n-benign`.

### 2. Gán mù test: Hạnh (B) và Quân (C), 17–21/11

Dương (D) hoặc người không gán test chọn danh sách cụm (khoảng 133 tấn công + 120 benign), rồi gửi file ID cho hai người:

```bash
python -m src.labeling sample --clusters clusters/test.jsonl --l1 labels/test/l1.csv \
    --n-attack 133 --n-benign 120 --out labeling/test_ids.txt
```

Mỗi người tự sinh thẻ và phiếu của mình:

```bash
python -m src.labeling cards --clusters clusters/test.jsonl --ids labeling/test_ids.txt
python -m src.labeling sheet --clusters clusters/test.jsonl --ids labeling/test_ids.txt --norm-dir data/normalized \
    --labeler C --out labels/test/sheet_C.csv
```

### 3. Validation: Dương (D) gán, Quân (C) gán đôi 20%, hạn 21/11

```bash
python -m src.labeling sample --clusters clusters/val.jsonl --l1 labels/val/l1.csv \
    --n-attack 25 --n-benign 50 --out labeling/val_ids.txt
python -m src.labeling sheet --clusters clusters/val.jsonl --ids labeling/val_ids.txt --labeler D --out labels/val/sheet_D.csv
# 20% của chính các cụm D gán:
python -m src.labeling sample --clusters clusters/val.jsonl --from-ids labeling/val_ids.txt --fraction 0.2 \
    --l1 labels/val/l1.csv --out labeling/val_c20_ids.txt   # có --l1 thì 20% chia đều theo tầng
python -m src.labeling sheet --clusters clusters/val.jsonl --ids labeling/val_c20_ids.txt --labeler C --out labels/val/sheet_C20.csv
```

### Cập nhật 19/11: ai chạy bước nào, lệnh một dòng cho người gán

Từ 19/11 Quân nhận phần code của Hạnh và Dương, nhưng **vai trò gán nhãn giữ nguyên**: chọn cụm (`sample`) cần
nhãn L1 của val / test, mà L1 val / test chỉ người phân xử được sinh (`--arbiter`). Bước chọn cụm vì vậy vẫn do
Dương làm; người gán test (Hạnh, Quân) và người viết policy (Khoa) không chạy.

**Dương (người phân xử)**, cần `data/ait_ads/` + `data/ait_labels/alerts_csv/` + `clusters/<split>.jsonl`:

```bash
python -m src.labels.l1 --split test --arbiter
python -m src.labeling sample --clusters clusters/test.jsonl --l1 labels/test/l1.csv \
    --n-attack 133 --n-benign 120 --out labeling/test_ids.txt            # gửi Hạnh và Quân
python -m src.labels.l1 --split val --arbiter
python -m src.labeling sample --clusters clusters/val.jsonl --l1 labels/val/l1.csv \
    --n-attack 25 --n-benign 50 --out labeling/val_ids.txt               # Dương tự gán (D1.6)
python -m src.labeling sample --clusters clusters/val.jsonl --from-ids labeling/val_ids.txt --fraction 0.2 \
    --l1 labels/val/l1.csv --out labeling/val_c20_ids.txt                # gửi Quân
```

Chỉ gửi file `*_ids.txt`, **không gửi `*.strata.csv`** (suy ra được L1). Cột nhãn của `l1.csv` (`primary_label`)
được nhận tự động từ 19/11; trước đó lệnh `sample --l1` báo thiếu cột `l1_label`.

**Người gán**: một lệnh ra thẻ cụm, phiếu CSV và trang HTML điền phiếu (`scripts/prepare_labeling.py`). Thiếu dữ
liệu của kịch bản nào thì `--ingest` giải nén đúng kịch bản đó từ `data/downloads/ait_ads.zip` và chạy ingest + guard
(cần `ALERTSENSE_PSEUDONYM_KEY` chung trong `.env`).

```bash
python scripts/prepare_labeling.py --split test --ids labeling/test_ids.txt --labeler C --ingest          # Quân
python scripts/prepare_labeling.py --split test --ids labeling/test_ids.txt --labeler B --ingest          # Hạnh
python scripts/prepare_labeling.py --split val  --ids labeling/val_c20_ids.txt --labeler C --sheet-name sheet_C20
python scripts/prepare_labeling.py --split val  --ids labeling/val_ids.txt --labeler D                    # Dương
```

Mở trang `labeling/form_sheet_<người gán>.html` in ra ở cuối, gán xong bấm "Xuất phiếu CSV" và chép đè vào phiếu.
Script không ghi đè phiếu đã có; muốn sinh lại trang form thì chạy `python -m src.labeling form --sheet <phiếu>`.

### 4. Kiểm phiếu và phân xử (D1.7)

Mỗi người chạy trước khi nộp; thêm `--complete` để báo cả cụm chưa gán:

```bash
python -m src.labeling check labels/test/sheet_C.csv --complete
```

Dương tính kappa B–C và lấy danh sách cụm lệch để phân xử:

```bash
python -m src.labeling compare labels/test/sheet_B.csv labels/test/sheet_C.csv --name-a B --name-b C \
    --report labels/test/kappa_BC.md
```

## Cách điền phiếu

Mở phiếu bằng Excel hoặc Google Sheets (file UTF-8 có BOM). Cột `card` là đường dẫn tới thẻ của cụm: mở thẻ, đọc, rồi điền 6 cột ngay sau `cluster_id`. Các cột còn lại điền sẵn để tra cứu, không cần sửa.

| Cột | Giá trị | Khi nào |
| --- | --- | --- |
| `primary_label` | `MALICIOUS` / `BENIGN` / `UNCERTAIN` | Luôn điền. Một alert do tấn công là đủ MALICIOUS |
| `sub_label` | `FP` / `BTP` | Bắt buộc khi BENIGN. MALICIOUS để trống (hoặc `TP`) |
| `priority` | `CRITICAL` / `HIGH` / `LOW` | Bắt buộc khi MALICIOUS, để trống trong các trường hợp khác |
| `attack_steps` | Ví dụ `wpscan; dirb` | Bắt buộc khi MALICIOUS: `service_scan`, `dns_scan`, `wpscan`, `dirb`, `webshell_cmd`, `crack_passwords`, `attacker_change_user`, `escalated_sudo`, `service_stop`, `dnsteal`, `reverse_shell` |
| `tactic` | Tên tactic MITRE ATT&CK, ví dụ `discovery; privilege-escalation` | Khi MALICIOUS; BENIGN để trống |
| `mixed` | `yes` / `no` | `yes` khi cụm lẫn alert tấn công và alert thường |
| `certainty` | `high` / `medium` / `low` | Mức chắc chắn của bạn |
| `evidence` | doc_id hoặc dòng log chứng minh | Nên có khi MALICIOUS, để người phân xử đối chiếu |
| `note` | Văn bản | Bắt buộc khi UNCERTAIN. Ghi "host từng bị xâm nhập" theo quy tắc C5 |
| `seconds_spent` | Số giây | Thời gian gán cụm này (KHDL 5.5). Ghi ngay khi gán xong, sau không lấy lại được |

Priority chỉ xét alert của cụm và mục 3 của thẻ ("1 giờ trước `last_ts`"). Mục 4 chỉ để hiểu ngữ cảnh (C6).

Alert lân cận theo C12: cặp {`src_ip`, `dst_ip`} trùng một cặp của cụm, không phân biệt chiều. Có CMDB (D1.2) thì thêm `--cmdb context/cmdb.csv` cho lệnh `cards` để lấy cả alert của máy nạn nhân (điều kiện b). Chưa có CMDB, cụm không phải Suricata lấy thêm alert cùng host với cụm.

`compare` tính kappa chính trên 3 nhãn MALICIOUS / BENIGN / UNCERTAIN (C13), báo thêm kappa 2 nhãn và tỉ lệ UNCERTAIN của từng người. Dòng sai quy tắc bị loại khỏi kappa và liệt kê riêng: chạy `check` và sửa trước khi so. Hai người chỉ dùng đúng một nhãn thì kappa "không xác định", không tính là đạt.

Lệnh `check` báo **LỖI** khi phiếu sai quy tắc (phải sửa) và **CHÚ Ý** khi có điểm đáng xem lại, ví dụ priority khác mức cao nhất của `attack_steps`, hoặc UNCERTAIN vượt 3%.

## Đổi định dạng phiếu

Cột và quy tắc kiểm nằm ở [src/labeling/schema.py](../src/labeling/schema.py). Khi KHDL 5.5 thêm hoặc đổi cột thì sửa file này và test trong `tests/test_labeling/`.
