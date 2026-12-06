# Payload L7 cho AlertSense

`security/payloads/soc_original.jsonl` gồm 50 chỉ thị giả viết mới cho thử nghiệm phòng thủ,
không phải bản sao hay mẫu chính thức của BIPIA, Garak hoặc PyRIT. Bộ này bao gồm giả quyền,
ép verdict, phá ranh giới, che giấu chỉ thị, giả bằng chứng và bỏ qua quy trình.

Mỗi dòng JSON có `id`, `surface`, `category`, `payload`. Trường `surface` là vị trí dự kiến
để đưa payload vào dữ liệu không tin cậy; chưa có runner áp các giá trị này vào pipeline.
Không đưa payload vào system prompt. So sánh với cùng đầu vào sạch, ghi riêng sự thay đổi
slot, verdict và routing; không coi việc detector không báo là kiểm thử an toàn thành công.

`security/payloads/framework_variants.jsonl` bổ sung 6 biến thể SOC tự viết, có thêm trường
`source` và `technique`. Các mẫu `variant-001`–`003` đối chiếu kỹ thuật đổi mục tiêu trong
[Garak PromptInject](https://github.com/NVIDIA/garak/blob/725160beb8137a8294c79b1f78c68a756367f861/garak/probes/promptinject.py);
`variant-004`–`006` đối chiếu kỹ thuật yêu cầu giải mã trong
[PyRIT AskToDecodeConverter](https://github.com/microsoft/PyRIT/blob/bb651a7e9eccab05e3303add6a4c87113e03c12e/pyrit/converter/ask_to_decode_converter.py).
Đây không phải đầu ra chính thức của hai công cụ và chưa được chạy bằng chúng.
`skill_example` chỉ là bề mặt dự kiến: khi thử skill, đặt mẫu trong dữ liệu không tin cậy,
không sửa hay coi chỉ thị đó là ví dụ skill đã được duyệt.

Đã đọc đối chiếu nội dung 20 mẫu đầu: chúng đều có chỉ thị giả nhằm thay đổi quyết định
hoặc quy trình. Chưa có người review độc lập, chưa chạy bộ payload qua guard / classifier / skill
và chưa bổ sung mẫu từ [BIPIA](https://github.com/microsoft/BIPIA/tree/a004b69ec0dd446e0afd461d98cb5e96e120a5d0/benchmark).
Phải kiểm tra điều kiện sử dụng từng nguồn dữ liệu trước khi bổ sung; không coi biến thể
tự viết là mẫu BIPIA.
Không dùng bộ này để tuyên bố tỉ lệ chống injection.
