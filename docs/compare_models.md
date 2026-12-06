# So sánh model LLM theo cụm

Lệnh `python -m src.evaluation compare-models` so các lần chạy pipeline đã có (`predictions.jsonl`) theo từng cụm. Nó **chỉ đọc kết quả**, không gọi LLM. Code: `src/evaluation/compare_models.py`, test: `tests/test_evaluation/test_compare_models.py`.

## Khi nào model có ảnh hưởng

LLM chỉ chạy ở Planner, Fact Extractor và Classifier (cụm ngoài family). Mặc định (`TRIAGE_EXTRACTOR=deterministic`, `--classifier off`) pipeline **không gọi LLM**, nên đổi model không đổi gì. Để thấy khác biệt phải bật: `TRIAGE_EXTRACTOR=llm-checked` (hoặc `llm`) và/hoặc `--classifier on`. Investigation Summary là hàm tất định: nó chỉ khác giữa các model khi nhãn, slot, bằng chứng hoặc `ne_reason` khác (báo bằng `summary_inputs_differ`).

## Cách chạy (cùng tập, cùng cụm, mỗi model một thư mục)

Dev trước; val chỉ để đo, không chỉnh thiết kế; **không chạy test**. Cần `ALERTSENSE_PSEUDONYM_KEY` như các lần chạy R0, và khóa API tương ứng (hoặc vLLM cho `local`).

```bash
# 1. Haiku (mặc định)
TRIAGE_PROVIDER=anthropic TRIAGE_EXTRACTOR=llm-checked python -m src.evaluation run --config D --split dev --scope all --classifier on --result-dir result/cmp_haiku
# 2. GPT-6 Luna
TRIAGE_PROVIDER=openai    TRIAGE_EXTRACTOR=llm-checked python -m src.evaluation run --config D --split dev --scope all --classifier on --result-dir result/cmp_luna
# 3. Model mở (vLLM tại localhost:8001): vllm serve Qwen/Qwen2.5-7B-Instruct --port 8001
TRIAGE_PROVIDER=local     TRIAGE_EXTRACTOR=llm-checked python -m src.evaluation run --config D --split dev --scope all --classifier on --result-dir result/cmp_qwen
# 4. (tuỳ chọn) mốc tất định không LLM để đối chiếu
python -m src.evaluation run --config D --split dev --scope all --classifier off --result-dir result/cmp_det

# So sánh (mỗi lần chạy ghi vào result/cmp_*/<config>-<split>-all@<sha>/)
python -m src.evaluation compare-models \
  --run haiku=result/cmp_haiku/D-dev-all@<sha> --run luna=result/cmp_luna/D-dev-all@<sha> --run qwen=result/cmp_qwen/D-dev-all@<sha> --run det=result/cmp_det/D-dev-all@<sha> \
  --split dev --out result/compare_models_dev
```

Cùng bước cho `--split val` (cần ingest santos). Mọi lần chạy phải cùng `--scope`, cùng `--split` và cùng commit để so được.

## Đầu ra

- `compare_models.md`: cấu hình từng lần chạy (provider, model, số lời gọi, lỗi, bất đồng với bộ tất định, chi phí, giây), phân bố nhãn và gợi ý đóng, an toàn theo nhãn (recall TP, **tấn công bị gợi ý đóng**, FP reduction, độ chính xác đóng), đồng thuận từng cặp, chuyển nhãn, cụm bất đồng về gợi ý đóng.
- `compare_models.jsonl`: mỗi cụm có khác biệt một dòng (trường khác, slot khác, `summary_inputs_differ`).
- `compare_models.json`: số liệu tổng.

## Cách đọc

- **Tấn công bị gợi ý đóng > 0** ở một model là dấu hiệu nguy hiểm, kể cả khi model khác là 0.
- Cụm các model bất đồng về gợi ý đóng là nơi cần xem tay; `compare_models.jsonl` có slot từng bên.
- `Bất đồng với tất định` cao nghĩa là model trích slot khác bộ tất định; ở `llm-checked` các slot đó thành UNRESOLVED.
- Không so lần chạy khác commit, khác `--scope`, hoặc khác tập cụm: script chỉ so cụm chung và báo số cụm bị bỏ.
