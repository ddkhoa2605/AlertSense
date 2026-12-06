#!/usr/bin/env bash
# Chạy AlertSense từ máy này ra Internet: API (uvicorn) + Cloudflare named tunnel `alertsense-api`
# (https://api.alertsense.id.vn). Web chạy trên Vercel (https://alertsense.id.vn), gọi thẳng API này.
#
#   deploy/serve-local.sh start      # bật Postgres (Docker) nếu tắt, API, tunnel; giữ Mac không ngủ
#   deploy/serve-local.sh status     # PID, health tại máy và qua Internet
#   deploy/serve-local.sh logs       # xem log API + tunnel (Ctrl-C để thoát)
#   deploy/serve-local.sh stop       # tắt API, tunnel, caffeinate (Postgres giữ nguyên)
#
# Tuỳ chọn khi start (biến môi trường):
#   TRIAGE_EXTRACTOR=deterministic deploy/serve-local.sh start   # không gọi LLM (mặc định llm-checked)
#   API_PORT=8000  PG_CONTAINER=alertsense-demo-pg  PG_PORT=5433  TUNNEL=alertsense-api
#
# Log và PID ở deploy/run/ (gitignore). JWT secret lưu ở deploy/run/jwt_secret (quyền 600) để đăng nhập không mất
# khi khởi động lại. Khoá OpenAI, khoá giả danh đọc từ .env ở gốc repo như mọi lệnh khác.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUN="$ROOT/deploy/run"
API_PORT="${API_PORT:-8000}"
PG_CONTAINER="${PG_CONTAINER:-alertsense-demo-pg}"
PG_PORT="${PG_PORT:-5433}"
TUNNEL="${TUNNEL:-alertsense-api}"
PUBLIC_API="${PUBLIC_API:-https://api.alertsense.id.vn}"
CORS="${CORS_ORIGINS:-https://alertsense.id.vn,https://alertsense-five.vercel.app,http://localhost:3000}"
mkdir -p "$RUN"

say() { printf '%s\n' "$*"; }
pid_of() { [ -f "$RUN/$1.pid" ] && cat "$RUN/$1.pid" || true; }
alive() { local p; p="$(pid_of "$1")"; [ -n "$p" ] && kill -0 "$p" 2>/dev/null; }

start_postgres() {
  docker info >/dev/null 2>&1 || { say "Docker chưa chạy: mở Docker Desktop rồi chạy lại."; exit 1; }
  if [ "$(docker inspect -f '{{.State.Running}}' "$PG_CONTAINER" 2>/dev/null)" != "true" ]; then
    say "Bật Postgres ($PG_CONTAINER)…"
    docker start "$PG_CONTAINER" >/dev/null
    for _ in $(seq 1 30); do docker exec "$PG_CONTAINER" pg_isready -q && break; sleep 1; done
  fi
}

database_url() {
  # Mật khẩu lấy từ chính container, không ghi ra file
  local pw db
  pw="$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$PG_CONTAINER" | sed -n 's/^POSTGRES_PASSWORD=//p')"
  db="$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$PG_CONTAINER" | sed -n 's/^POSTGRES_DB=//p')"
  printf 'postgresql://postgres:%s@127.0.0.1:%s/%s' "$pw" "$PG_PORT" "${db:-postgres}"
}

jwt_secret() {
  if [ ! -s "$RUN/jwt_secret" ]; then
    (umask 077; python3 -c 'import secrets; print(secrets.token_urlsafe(48))' > "$RUN/jwt_secret")
  fi
  cat "$RUN/jwt_secret"
}

start() {
  start_postgres
  if alive api; then
    say "API đã chạy (PID $(pid_of api))."
  elif lsof -tiTCP:"$API_PORT" -sTCP:LISTEN >/dev/null 2>&1; then
    say "Cổng $API_PORT đang bị tiến trình khác dùng (PID $(lsof -tiTCP:"$API_PORT" -sTCP:LISTEN | head -1)). Tắt nó rồi chạy lại."
    exit 1
  else
    say "Bật API ở cổng $API_PORT (điền slot: ${TRIAGE_EXTRACTOR:-llm-checked})…"
    (
      cd "$ROOT"
      DATABASE_URL="$(database_url)" JWT_SECRET="$(jwt_secret)" CORS_ORIGINS="$CORS" \
      TRIAGE_EXTRACTOR="${TRIAGE_EXTRACTOR:-llm-checked}" TRIAGE_PROVIDER="${TRIAGE_PROVIDER:-openai}" PYTHONUTF8=1 \
        nohup .venv/bin/uvicorn src.main:app --port "$API_PORT" --proxy-headers >> "$RUN/api.log" 2>&1 &
      echo $! > "$RUN/api.pid"
    )
    for _ in $(seq 1 60); do curl -fs "http://127.0.0.1:$API_PORT/health" >/dev/null && break; sleep 1; done
  fi

  if alive tunnel; then
    say "Tunnel đã chạy (PID $(pid_of tunnel))."
  else
    say "Bật Cloudflare tunnel ${TUNNEL}…"
    nohup cloudflared tunnel --no-autoupdate run "$TUNNEL" >> "$RUN/tunnel.log" 2>&1 &
    echo $! > "$RUN/tunnel.pid"
  fi

  # Giữ Mac không ngủ khi API còn chạy (màn hình vẫn được tắt)
  if ! alive caffeinate; then
    nohup caffeinate -i -s -w "$(pid_of api)" >/dev/null 2>&1 &
    echo $! > "$RUN/caffeinate.pid"
  fi
  sleep 3
  status
}

stop() {
  for name in tunnel api caffeinate; do
    if alive "$name"; then
      local p; p="$(pid_of "$name")"
      kill "$p"
      for _ in $(seq 1 20); do kill -0 "$p" 2>/dev/null || break; sleep 0.5; done  # chờ thoát hẳn
      kill -0 "$p" 2>/dev/null && kill -9 "$p"
      say "Đã tắt $name (PID $p)."
    fi
    rm -f "$RUN/$name.pid"
  done
}

status() {
  for name in api tunnel caffeinate; do
    if alive "$name"; then say "$(printf '%-11s' "$name") đang chạy (PID $(pid_of "$name"))"; else say "$(printf '%-11s' "$name") TẮT"; fi
  done
  say "Postgres    $(docker inspect -f '{{.State.Status}}' "$PG_CONTAINER" 2>/dev/null || echo 'không thấy container')"
  say "API máy     $(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://127.0.0.1:$API_PORT/health" || true)  http://127.0.0.1:$API_PORT/health"
  say "API public  $(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$PUBLIC_API/health" || true)  $PUBLIC_API/health"
  say "Web         https://alertsense.id.vn   (log: $RUN/api.log, $RUN/tunnel.log)"
}

logs() { touch "$RUN/api.log" "$RUN/tunnel.log"; tail -n 30 -f "$RUN/api.log" "$RUN/tunnel.log"; }

case "${1:-}" in
  start) start ;;
  stop) stop ;;
  restart) stop; start ;;
  status) status ;;
  logs) logs ;;
  *) sed -n '2,15p' "$0"; exit 1 ;;
esac
