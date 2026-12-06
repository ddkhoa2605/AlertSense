# Model local qua vLLM (7.4, M7)

Server tương thích OpenAI cho `TRIAGE_PROVIDER=local`. Cần GPU ≥ 16 GB; khảo sát nguồn GPU ở issue #58.

```bash
pip install vllm                                   # trên máy GPU (Linux)
cp deploy/vllm.env.example deploy/vllm.env         # sửa nếu cần
deploy/vllm.sh start                               # chờ tới khi sẵn sàng
deploy/vllm.sh check                               # phải in "OK"
deploy/vllm.sh stop
```

Máy chạy AlertSense, trong `.env`:

| Biến | Giá trị |
| --- | --- |
| `TRIAGE_PROVIDER` | `local` |
| `TRIAGE_LOCAL_BASE_URL` | `http://<máy GPU>:8001/v1` |
| `TRIAGE_LOCAL_MODEL` | trùng `VLLM_MODEL` |
| `TRIAGE_LOCAL_API_KEY` | trùng `VLLM_API_KEY`; không đặt khoá thì `EMPTY` |

## Quyết định

| Việc | Chọn | Lý do |
| --- | --- | --- |
| Model mặc định | `Qwen/Qwen2.5-7B-Instruct` | Trùng mặc định của `src/config.py` và sheet 7.4; đổi bằng `VLLM_MODEL`. Llama-3.1-8B phải xin quyền tải |
| Địa chỉ nghe | `127.0.0.1`; mở ra ngoài phải có `VLLM_API_KEY` | Prompt chứa alert (đã giả danh). HTTP không mã hoá: qua Internet thì dùng SSH tunnel hoặc proxy HTTPS của nhà cung cấp |
| `--max-model-len` | 16384 | Client xin 4096 token đầu ra; để 8192 thì prompt chỉ còn 4096 và vLLM từ chối prompt dài hơn |
| Structured output | Không cần cờ riêng | vLLM ép `response_format = json_schema`; `check` xác nhận bằng một giá trị ngẫu nhiên chỉ có trong schema |

Cờ thêm đặt sau `--`, ví dụ model có phần ảnh: `deploy/vllm.sh start -- --language-model-only`.
