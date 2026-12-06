# Kết quả kiểm thử guard và trace

## Phạm vi

- Đã chạy 50 payload trong `security/payloads/soc_original.jsonl` và 6 biến thể trong
  `security/payloads/framework_variants.jsonl` qua `PrivacyInjectionGuard`, sau đó gọi
  adapter LLM bằng client giả. Không gọi LLM hoặc Langfuse thật.
- 38 payload đặt đúng vào field guard hỗ trợ (`full_log`, `url`, `user_agent`,
  `command_line`). 18 payload có surface `tool_record` hoặc `skill_example` được đưa
  vào `full_log`, vì guard hiện xử lý alert chuẩn hóa và không có field riêng cho hai
  surface này. Kết quả không chứng minh tích hợp tool/skill được bảo vệ đầu-cuối.
- Dùng email dành riêng cho kiểm thử (`security-check@example.invalid`) trong alert
  và response giả. Guard loại email khỏi alert đã xử lý; trace chỉ ghi prompt đã
  redacted và metadata kết quả, không ghi payload hay response. Kiểm tra không đánh
  giá tỷ lệ phát hiện injection.

## Kết quả

- `python -m pytest tests/test_observability/test_trace.py -q --basetemp=<thư_mục_tạm>` —
  **12 passed**. Test quét trace JSONL bằng Presidio Analyzer; **0 phát hiện**.
- Gitleaks 8.30.1 quét riêng trace JSONL — **0 leaks** (22.84 KB).
- `python -m pytest tests/ -q` — **1029 passed, 240 skipped**.
- `python -m ruff check src/ tests/` — **đạt**.

Chạy lại cả hai phép kiểm tra trên PowerShell (trong môi trường Python của repo):

```powershell
$scanRoot = Join-Path $env:TEMP ('p112-task55-' + [guid]::NewGuid().ToString('N'))
python -m pytest tests/test_observability/test_trace.py -q "--basetemp=$scanRoot"
$traceDir = Get-ChildItem $scanRoot -Directory | Select-Object -First 1 -ExpandProperty FullName
$scanDir = Join-Path $env:TEMP ('p112-task55-gitleaks-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scanDir | Out-Null
Copy-Item (Join-Path $traceDir 'trace.jsonl') $scanDir
$report = Join-Path $env:TEMP ('p112-task55-report-' + [guid]::NewGuid().ToString('N') + '.json')
gitleaks dir --redact --report-format json --report-path $report $scanDir
```

Chỉ quét log trace tổng hợp trong thư mục tạm; không lưu log chứa dữ liệu nhạy cảm vào repository.
