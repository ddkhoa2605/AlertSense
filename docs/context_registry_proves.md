# Ngữ nghĩa `proves[]` của bằng chứng quan sát

Trạng thái: **bản nháp M1, chờ Hạnh và Dương chốt trước M5.** Giá trị enum nằm ở `contracts/observation_evidence.json`.
Nguyên tắc: một bằng chứng chỉ được khai `proves` mà phép đo của nó thật sự chứng minh; không khai theo mong muốn.
MVP chỉ có nguồn Suricata.

| Giá trị | Chứng minh được | Phép đo tối thiểu | Không chứng minh |
|---|---|---|---|
| `SENSOR_PROCESS_ALIVE` | tiến trình cảm biến chạy trong cửa sổ | nhịp `stats.log` liên tục, khoảng trống tối đa trong ngưỡng | cảm biến thấy lưu lượng của đích cần xét |
| `SENSOR_CAPTURING` | cảm biến đang bắt gói | bộ đếm gói tăng trong cửa sổ | bắt đúng giao diện và phạm vi |
| `SENSOR_VIEW` | cảm biến nhìn thấy đoạn mạng của đích | đo trực tiếp hoặc khai báo được duyệt kèm đối chiếu | dữ liệu đã tới kho |
| `COLLECTOR_DELIVERY` | bản ghi của cảm biến đã tới kho dữ liệu | đối chiếu số lượng hoặc id giữa nguồn và kho | không mất ở giữa nếu không có `COLLECTOR_ORDER` |
| `COLLECTOR_ORDER` | thứ tự và mốc thời gian được giữ | kiểm đơn điệu thời gian | đủ bản ghi |
| `REPLICA_AGREEMENT` | hai bản sao độc lập khớp nhau | so khớp ví dụ `eve.json` với kho ADS | cả hai cùng thiếu |
| `E2E_CANARY` | một mẫu thử đi hết đường ống | canary chủ động | độ đầy đủ toàn cục |

Quy tắc đánh giá (mục 9.4 của `context_registry.md`): lớp `operational` và lớp `data` đều phải có bằng chứng `OK` thuộc `proves_any_of` của yêu cầu; chỉ khai báo (declared) thì không đủ; `GAP` hoặc `INCONCLUSIVE` không bao giờ thành VERIFIED; coverage không chặn TP có bằng chứng dương đầy đủ.
Cần Hạnh xác nhận phép đo khả thi trên Suricata, Dương xác nhận phần ngữ nghĩa bảo mật.
