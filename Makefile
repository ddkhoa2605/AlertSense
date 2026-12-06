.PHONY: run test lint format typecheck eval check clean up up-all down reset ps logs infra-check context migrate migrate-status replay

# ---- Hạ tầng local (B1.1) — xem docker-compose.yml ----
up:
	docker compose up -d

up-all:
	docker compose --profile app up -d --build

down:
	docker compose --profile app down

reset:
	docker compose --profile app down -v

ps:
	docker compose ps

logs:
	docker compose logs -f --tail=100

infra-check:
	@curl -fsS http://localhost:9200 > /dev/null && echo "OpenSearch  OK" || echo "OpenSearch  CHUA CHAY"
	@curl -fsS http://localhost:6333/readyz > /dev/null && echo "Qdrant      OK" || echo "Qdrant      CHUA CHAY"
	@curl -fsS http://localhost:3100/api/public/health > /dev/null && echo "Langfuse    OK" || echo "Langfuse    CHUA CHAY (lan dau mat 1-2 phut)"
	@docker compose exec -T postgres pg_isready -q && echo "Postgres    OK" || echo "Postgres    CHUA CHAY"
	@docker compose exec -T redis redis-cli -a "$${REDIS_PASSWORD:-alertsense}" ping 2>/dev/null | grep -q PONG && echo "Redis       OK" || echo "Redis       CHUA CHAY"

context:
	docker compose up -d qdrant
	python3 -m src.context.qdrant

# ---- Schema Postgres (C1.1) — db/migrations/, đọc DATABASE_URL ----
migrate:
	python3 scripts/migrate.py

migrate-status:
	python3 scripts/migrate.py --status

# ---- Phát lại AIT-ADS qua AlertSource (B1.7) — cần data/normalized/ từ B1.3 ----
# Ví dụ: make replay SCENARIO=shaw SPEED=100 LIMIT=20
SCENARIO ?= shaw
LIMIT ?= 5
SPEED ?=
replay:
	python3 -m src.sources.replay --scenario $(SCENARIO) --limit $(LIMIT) $(if $(SPEED),--speed $(SPEED) --max-gap 60,)

run:
	uvicorn src.main:app --reload --host 0.0.0.0 --port 8000

test:
	pytest tests/ -v

# Eval regression — chạy agent qua golden dataset, judge tách generator,
# xuất eval/results/report.md (good practice #8/#9: team 002 + 008).
# Không cần API key (offline stub mode); có key là chạy LLM thật.
eval:
	python3 eval/run_eval.py

eval-strict:
	python3 eval/run_eval.py --strict

lint:
	ruff check src/ tests/ scripts/migrate.py

format:
	ruff format src/ tests/

typecheck:
	mypy src/

check: lint format test

clean:
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type d -name .pytest_cache -exec rm -rf {} +
	find . -type d -name .ruff_cache -exec rm -rf {} +
