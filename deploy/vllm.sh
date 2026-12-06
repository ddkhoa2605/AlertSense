#!/usr/bin/env bash
# Server vLLM tương thích OpenAI cho provider `local` (M7, task 7.4). Chạy trên máy có GPU >= 16 GB.
#
#   deploy/vllm.sh start     # chạy nền, chờ server sẵn sàng (lần đầu tải model vài phút)
#   deploy/vllm.sh check     # kiểm endpoint: tên model và JSON Schema có thật sự bị ép không
#   deploy/vllm.sh status | logs | stop
#
# Cấu hình: biến môi trường, hoặc file deploy/vllm.env (mẫu: deploy/vllm.env.example; không commit). Biến môi trường thắng file.
# `check` chạy được từ máy khác: VLLM_BASE_URL=http://<máy GPU>:8001/v1 deploy/vllm.sh check
# Tham số thêm cho `vllm serve` đặt sau `--`, ví dụ: deploy/vllm.sh start -- --language-model-only
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUN="${VLLM_RUN_DIR:-$ROOT/deploy/run}"
ENV_FILE="${VLLM_ENV_FILE:-$ROOT/deploy/vllm.env}"
PID_FILE="$RUN/vllm.pid"
LOG_FILE="$RUN/vllm.log"
KEYS="VLLM_MODEL VLLM_HOST VLLM_PORT VLLM_API_KEY VLLM_MAX_MODEL_LEN VLLM_GPU_MEMORY VLLM_MAX_NUM_SEQS VLLM_START_TIMEOUT VLLM_BASE_URL VLLM_REVISION"

die() { printf 'Lỗi: %s\n' "$*" >&2; exit 1; }
say() { printf '%s\n' "$*"; }

# Đọc KEY=VALUE (không `source`: file cấu hình không được chạy lệnh). Chỉ nhận khoá trong danh sách, không đè biến đã có.
load_env() {
  [ -f "$ENV_FILE" ] || return 0
  local line key value
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    case "$line" in ''|'#'*) continue ;; *=*) ;; *) die "$ENV_FILE: dòng không có dấu '='" ;; esac
    key="${line%%=*}"; value="${line#*=}"
    case " $KEYS " in *" $key "*) ;; *) die "$ENV_FILE: không biết khoá $key" ;; esac
    [ -n "${!key+x}" ] || export "$key=$value"
  done < "$ENV_FILE"
}

load_env
MODEL="${VLLM_MODEL:-Qwen/Qwen2.5-7B-Instruct}"
HOST="${VLLM_HOST:-127.0.0.1}"
PORT="${VLLM_PORT:-8001}"
# Client xin tối đa 4096 token đầu ra (llm_clients.MAX_TOKENS) và vLLM từ chối khi prompt + đầu ra vượt độ dài này.
MAX_LEN="${VLLM_MAX_MODEL_LEN:-16384}"
BASE_URL="${VLLM_BASE_URL:-http://127.0.0.1:$PORT/v1}"
[ -n "${VLLM_API_KEY:-}" ] || unset VLLM_API_KEY  # rỗng = không khoá

# PID còn sống VÀ đúng là vLLM (PID cũ có thể đã thuộc tiến trình khác sau khi máy khởi động lại).
running_pid() {
  local pid
  [ -s "$PID_FILE" ] || return 1
  pid="$(cat "$PID_FILE")"
  case "$pid" in ''|*[!0-9]*) return 1 ;; esac
  ps -p "$pid" -o command= 2>/dev/null | grep -q 'vllm.*serve' || return 1
  printf '%s' "$pid"
}

ready() {
  VLLM_BASE_URL="$BASE_URL" python3 - <<'PY' >/dev/null 2>&1
import os, urllib.request
req = urllib.request.Request(os.environ["VLLM_BASE_URL"].rstrip("/") + "/models")
if os.environ.get("VLLM_API_KEY"):
    req.add_header("Authorization", "Bearer " + os.environ["VLLM_API_KEY"])
urllib.request.urlopen(req, timeout=5).read()
PY
}

start() {
  local pid i timeout
  command -v vllm >/dev/null 2>&1 || die "chưa có lệnh vllm (pip install vllm trên máy GPU)"
  command -v python3 >/dev/null 2>&1 || die "cần python3"
  if pid="$(running_pid)"; then say "vLLM đã chạy (PID $pid)."; return 0; fi
  case "$HOST" in
    127.0.0.1|localhost|::1) ;;
    *) [ -n "${VLLM_API_KEY:-}" ] || die "VLLM_HOST=$HOST mở ra ngoài máy: bắt buộc đặt VLLM_API_KEY (openssl rand -hex 32)" ;;
  esac
  if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then die "cổng $PORT đang có tiến trình khác dùng"; fi
  mkdir -p "$RUN"
  # Khoá đi qua biến môi trường VLLM_API_KEY (vLLM tự đọc), không nằm trên dòng lệnh để không lộ qua `ps`.
  ( umask 077
    nohup vllm serve "$MODEL" --host "$HOST" --port "$PORT" --max-model-len "$MAX_LEN" \
      --gpu-memory-utilization "${VLLM_GPU_MEMORY:-0.92}" --max-num-seqs "${VLLM_MAX_NUM_SEQS:-4}" \
      ${VLLM_REVISION:+--revision "$VLLM_REVISION"} "$@" > "$LOG_FILE" 2>&1 < /dev/null &
    printf '%s' "$!" > "$PID_FILE" )
  pid="$(cat "$PID_FILE")"
  timeout="${VLLM_START_TIMEOUT:-1200}"
  say "Đang nạp $MODEL (PID $pid, tối đa ${timeout}s; log: $LOG_FILE)…"
  i=0
  while [ "$i" -lt "$timeout" ]; do
    kill -0 "$pid" 2>/dev/null || { tail -n 20 "$LOG_FILE" >&2; rm -f "$PID_FILE"; die "vLLM đã dừng khi khởi động"; }
    if ready; then say "Sẵn sàng: $BASE_URL"; return 0; fi
    sleep 1; i=$((i + 1))
  done
  die "quá ${timeout}s chưa sẵn sàng; xem $LOG_FILE (tiến trình vẫn chạy, dừng bằng: deploy/vllm.sh stop)"
}

check() {
  VLLM_BASE_URL="$BASE_URL" VLLM_MODEL="$MODEL" python3 "$ROOT/deploy/vllm_check.py"
}

stop() {
  local pid i=0
  if ! pid="$(running_pid)"; then rm -f "$PID_FILE"; say "vLLM không chạy."; return 0; fi
  kill "$pid"
  while kill -0 "$pid" 2>/dev/null && [ "$i" -lt 30 ]; do sleep 1; i=$((i + 1)); done
  if kill -0 "$pid" 2>/dev/null; then die "PID $pid chưa dừng sau 30s; kiểm tra rồi tự dừng bằng kill -9"; fi
  rm -f "$PID_FILE"
  say "Đã dừng vLLM."
}

status() {
  local pid
  if ! pid="$(running_pid)"; then say "vLLM: không chạy"; return 1; fi
  if ready; then say "vLLM: PID $pid, sẵn sàng ở $BASE_URL"; else say "vLLM: PID $pid, chưa sẵn sàng"; return 1; fi
}

cmd="${1:-}"; [ $# -gt 0 ] && shift
[ "${1:-}" = "--" ] && shift
case "$cmd" in
  start) start "$@" ;;
  check) check ;;
  stop) stop ;;
  status) status ;;
  logs) tail -n 100 -f "$LOG_FILE" ;;
  *) say "Dùng: deploy/vllm.sh start [-- tham số vllm] | check | status | logs | stop"; exit 2 ;;
esac
