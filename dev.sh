#!/usr/bin/env bash
# 本地预览脚本：启动内存态 trojan-go gRPC mock + 管理后台，无需真实 trojan-go。
# 用法：./dev.sh start | stop | restart | status | seed | logs [mock|admin]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
DEV="$ROOT/.dev"
BIN="$DEV/trojan-admin"
TOKEN_FILE="$DEV/token"
DB="$DEV/trojan-admin.db"
# 预览端口与生产默认值（10001）刻意错开，避免与本机 Docker/OrbStack 端口转发冲突。
# 需要改端口时：TROJAN_ADMIN_DEV_LISTEN=127.0.0.1:10021 ./dev.sh start
MOCK_ADDR="${TROJAN_ADMIN_DEV_MOCK:-127.0.0.1:10000}"
ADMIN_ADDR="${TROJAN_ADMIN_DEV_LISTEN:-127.0.0.1:10011}"
PID_MOCK="$DEV/mock.pid"
PID_ADMIN="$DEV/admin.pid"

mkdir -p "$DEV"

info() { printf '[dev] %s\n' "$*"; }
die() { printf '[dev] ERROR: %s\n' "$*" >&2; exit 1; }

running() {
  local pidfile="$1" pid
  [[ -f "$pidfile" ]] || return 1
  pid="$(cat "$pidfile")"
  [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null
}

port_ready() {
  local host="${1%:*}" port="${1##*:}"
  if [[ "$(uname)" == "Darwin" ]]; then
    nc -z -G 1 "$host" "$port" 2>/dev/null
  else
    nc -z -w 1 "$host" "$port" 2>/dev/null
  fi
}

wait_port() {
  local target="$1" i
  for i in $(seq 1 50); do
    port_ready "$target" && return 0
    sleep 0.2
  done
  die "端口 $target 在 10s 内未就绪，请查看日志: $DEV/*.log"
}

build() {
  info "编译 trojan-admin ..."
  (cd "$ROOT" && go build -o "$BIN" ./cmd/trojan-admin)
}

start() {
  if running "$PID_ADMIN"; then
    info "已在运行: http://$ADMIN_ADDR/ui/"
    return 0
  fi
  rm -f "$PID_MOCK" "$PID_ADMIN"

  build

  if [[ ! -s "$TOKEN_FILE" ]]; then
    openssl rand -hex 32 > "$TOKEN_FILE"
    chmod 600 "$TOKEN_FILE"
    info "已生成 Token: $TOKEN_FILE"
  fi

  info "启动 mock gRPC ($MOCK_ADDR) ..."
  "$BIN" mock -addr "$MOCK_ADDR" >"$DEV/mock.log" 2>&1 &
  echo $! > "$PID_MOCK"
  wait_port "$MOCK_ADDR"

  info "启动管理后台 preview ($ADMIN_ADDR) ..."
  TROJAN_ADMIN_TOKEN_FILE="$TOKEN_FILE" \
  TROJAN_ADMIN_DB="$DB" \
  TROJAN_ADMIN_LISTEN="$ADMIN_ADDR" \
  TROJAN_GO_API_ADDR="$MOCK_ADDR" \
  TROJAN_ADMIN_POLL_INTERVAL=5s \
    "$BIN" preview >"$DEV/admin.log" 2>&1 &
  echo $! > "$PID_ADMIN"
  wait_port "$ADMIN_ADDR"

  info "管理页: http://$ADMIN_ADDR/ui/"
  info "Token:   $(cat "$TOKEN_FILE")"
  info "日志:    $DEV/mock.log , $DEV/admin.log"
  info "示例数据: $0 seed"
}

stop() {
  local stopped=0 pidfile pid i
  for pidfile in "$PID_ADMIN" "$PID_MOCK"; do
    if running "$pidfile"; then
      pid="$(cat "$pidfile")"
      kill "$pid" 2>/dev/null || true
      for i in $(seq 1 25); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.2
      done
      if kill -0 "$pid" 2>/dev/null; then
        kill -9 "$pid" 2>/dev/null || true
      fi
      stopped=1
    fi
    rm -f "$pidfile"
  done
  if [[ $stopped -eq 1 ]]; then
    info "已停止 mock 与管理后台"
  else
    info "未发现运行中的进程"
  fi
}

status() {
  local name pidfile
  for name in mock admin; do
    if [[ "$name" == "mock" ]]; then pidfile="$PID_MOCK"; else pidfile="$PID_ADMIN"; fi
    if running "$pidfile"; then
      info "$name: running (pid $(cat "$pidfile"))"
    else
      info "$name: stopped"
    fi
  done
  port_ready "$ADMIN_ADDR" && info "管理页可达: http://$ADMIN_ADDR/ui/" || info "管理页不可达"
}

seed() {
  running "$PID_ADMIN" || die "请先执行 $0 start"
  local token name
  token="$(cat "$TOKEN_FILE")"
  for name in preview-alice preview-bob; do
    curl -fsS \
      -H "Authorization: Bearer $token" \
      -H 'Content-Type: application/json' \
      -H "Idempotency-Key: seed-$name" \
      -d "{\"userName\":\"$name\",\"enable\":true,\"ipLimit\":2,\"uploadSpeedLimit\":\"5mb\",\"downloadSpeedLimit\":\"10mb\"}" \
      "http://$ADMIN_ADDR/api/v1/users" >/dev/null
    info "已创建示例用户: $name"
  done
}

logs() {
  local f="$DEV/${1:-admin}.log"
  [[ -f "$f" ]] || die "日志不存在: $f"
  tail -n 100 -f "$f"
}

usage() {
  cat <<EOF
用法: $0 <command>

  start            启动 mock gRPC + 管理后台（自动编译、生成 Token）
  stop             停止所有后台进程
  restart          先 stop 再 start
  status           查看进程与端口状态
  seed             创建两个示例用户（幂等，可重复执行）
  logs [mock|admin] 跟踪日志（默认 admin）

管理页: http://$ADMIN_ADDR/ui/
Token:   $TOKEN_FILE
EOF
}

case "${1:-}" in
  start) start ;;
  stop) stop ;;
  restart) stop; start ;;
  status) status ;;
  seed) seed ;;
  logs) logs "${2:-admin}" ;;
  *) usage ;;
esac
