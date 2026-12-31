#!/usr/bin/env bash
# mac-egress-proxy 启停脚本
# 用法: ./mepctl.sh [server|client] {start|stop|restart|status|run} [SERVER] [TOKEN]
# 可选配置: 同目录 mepctl.env（KEY=VALUE），外部环境变量优先级高于 mepctl.env
set -u

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 受支持的配置变量（外部环境变量优先于 mepctl.env）
_ENV_KEYS=(
  BIN TOKEN_FILE LOG_FILE PID_FILE SERVER_FILE AUTOSTART_LOG LOG_MAX_BYTES
  TOKEN MEP_TOKEN SERVER PROXY_LISTEN TUNNEL_LISTEN PROXY_AUTH MEP_PROXY_AUTH
  DIAL_TIMEOUT MAX_STREAMS ALLOW_LOOPBACK SESSION_POLICY
  UPSTREAM UPSTREAM_INSECURE
  PROXY_TLS PROXY_TLS_CERT PROXY_TLS_KEY
  TLS TLS_CERT TLS_KEY TLS_SELF_SIGNED TLS_CA TLS_SERVER_NAME TLS_PIN TLS_INSECURE
)

# 记录外部传入的环境变量（兼容 macOS bash 3.2）
_EXT_RUNTIME_OVERRIDES=""
for _k in "${_ENV_KEYS[@]}"; do
  if eval "[ -n \"\${${_k}+x}\" ]"; then
    eval "_SAVED_SET_${_k}=1"
    eval "_SAVED_VAL_${_k}=\"\${${_k}}\""
    case "$_k" in
      UPSTREAM|UPSTREAM_INSECURE|PROXY_TLS|PROXY_TLS_CERT|PROXY_TLS_KEY|PROXY_LISTEN|TUNNEL_LISTEN|PROXY_AUTH|MEP_PROXY_AUTH|DIAL_TIMEOUT|MAX_STREAMS|ALLOW_LOOPBACK|SESSION_POLICY|TLS*)
        _EXT_RUNTIME_OVERRIDES="${_EXT_RUNTIME_OVERRIDES} ${_k}"
        ;;
    esac
  fi
done

# 加载本地配置（不入库）
if [ -f "$DIR/mepctl.env" ]; then
  # shellcheck disable=SC1091
  . "$DIR/mepctl.env"
fi

# 恢复外部环境变量，确保其优先于 mepctl.env
for _k in "${_ENV_KEYS[@]}"; do
  if eval "[ \"\${_SAVED_SET_${_k}:-0}\" = \"1\" ]"; then
    eval "${_k}=\"\${_SAVED_VAL_${_k}}\""
  fi
done
unset _k

BIN="${BIN:-$DIR/mac-egress-proxy}"
AUTOSTART_LOG="${AUTOSTART_LOG:-$DIR/mep-autostart.log}"
LOG_MAX_BYTES="${LOG_MAX_BYTES:-10485760}" # 默认 10MB 触发日志轮转（设为 0 禁用）

# 若配置使用了相对路径（如 ./mac-egress-proxy），切到脚本所在目录以保证任意路径调用均可用
case "$BIN" in
  /*) ;;
  *) cd "$DIR" || exit 1 ;;
esac

usage() {
  cat <<EOF
用法: $(basename "$0") [server|client] {start|stop|restart|status|run} [SERVER] [TOKEN]

  server  服务端（默认 -proxy-listen 127.0.0.1:8890 -tunnel-listen :8892）:
            $(basename "$0") server start [TOKEN]
  client  客户端；start/restart 需传服务器地址（IPv4/IPv6/host，可带端口，默认 8892）:
            $(basename "$0") client start 10.0.0.1 [TOKEN]
            $(basename "$0") client start 10.0.0.1:8892 [TOKEN]
  run     前台运行（解析配置后 exec 二进制，供 launchd 自启动调用）:
            $(basename "$0") client run [SERVER] [TOKEN]
  省略角色时按系统判断：Linux→server，macOS→client

  优先级：命令行参数 > 外部环境变量 > mepctl.env > 本地保存文件/默认值
  token：启动二进制时通过 -token-file 或 MEP_TOKEN 传递，不在命令行暴露明文

  autostart 开机自启动（macOS LaunchAgent，登录后自动拉起）:
            $(basename "$0") autostart install [SERVER] [TOKEN]   # 安装并立即生效
            $(basename "$0") autostart uninstall                  # 卸载（托管的进程一并停止）
            $(basename "$0") autostart status                     # 查看自启状态
  安装时参数同 start：省略则复用已保存的 server（SERVER_FILE）与 token 文件

环境变量 / 同目录 mepctl.env:
  BIN TOKEN_FILE LOG_FILE PID_FILE SERVER_FILE AUTOSTART_LOG LOG_MAX_BYTES
  TOKEN MEP_TOKEN PROXY_LISTEN TUNNEL_LISTEN PROXY_AUTH DIAL_TIMEOUT
  MAX_STREAMS ALLOW_LOOPBACK(1/true) SESSION_POLICY(replace|reject)
  UPSTREAM UPSTREAM_INSECURE(1/true)
  PROXY_TLS(1/true) PROXY_TLS_CERT PROXY_TLS_KEY   # 代理端口同时支持 HTTPS 代理；不配 cert/key 则复用隧道证书
  TLS(1/true) TLS_CERT TLS_KEY TLS_SELF_SIGNED(1/true) TLS_CA TLS_SERVER_NAME TLS_PIN TLS_INSECURE(1/true)
EOF
}

case "$(uname -s)" in
  Linux) DEFAULT_ROLE=server ;;
  Darwin) DEFAULT_ROLE=client ;;
  *) DEFAULT_ROLE="" ;;
esac

ROLE=""
case "${1:-}" in
  server|client) ROLE="$1"; shift ;;
  -h|--help|help) usage; exit 0 ;;
esac

CMD="${1:-}"
AUTOSTART_ACTION=""
case "$CMD" in
  start|stop|restart|status|run) shift ;;
  autostart)
    shift
    AUTOSTART_ACTION="${1:-}"
    case "$AUTOSTART_ACTION" in
      install|uninstall|status) shift ;;
      *) usage >&2; exit 2 ;;
    esac
    ;;
  -h|--help|help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac

if [ -z "$ROLE" ]; then
  if [ -z "$DEFAULT_ROLE" ]; then
    echo "无法根据系统判断角色，请显式指定 server 或 client" >&2
    exit 2
  fi
  ROLE="$DEFAULT_ROLE"
fi

if [ "$ROLE" = "server" ]; then
  TOKEN_ARG="${1:-}"
  SERVER_ARG=""
else
  SERVER_ARG="${1:-}"
  TOKEN_ARG="${2:-}"
fi
TOKEN="${TOKEN:-${MEP_TOKEN:-}}"
PROXY_AUTH="${PROXY_AUTH:-${MEP_PROXY_AUTH:-}}"
TOKEN_SOURCE=""

if [ "$ROLE" = "server" ]; then
  PROXY_LISTEN="${PROXY_LISTEN:-127.0.0.1:8890}"
  TUNNEL_LISTEN="${TUNNEL_LISTEN:-:8892}"
  TOKEN_FILE="${TOKEN_FILE:-$HOME/mac-egress-proxy.token}"
  LOG_FILE="${LOG_FILE:-$HOME/mep-server.log}"
  PID_FILE="${PID_FILE:-$HOME/.mep-server.pid}"
else
  TOKEN_FILE="${TOKEN_FILE:-$DIR/.token}"
  LOG_FILE="${LOG_FILE:-$DIR/mep-client.log}"
  PID_FILE="${PID_FILE:-$HOME/.mep-client.pid}"
  SERVER_FILE="${SERVER_FILE:-$HOME/.mep-client.server}"
  SERVER="${SERVER:-}"
fi

# 转义 BIN 路径里的正则元字符，避免 pgrep -f 误匹配
regex_escape() {
  printf '%s' "$1" | sed 's/[][\.^$*+?(){}|/]/\\&/g'
}
PATTERN="^$(regex_escape "$BIN") ${ROLE}( |$)"

# 校验 PID 确实存活且是对应的 mac-egress-proxy 进程，防止 PID 复用误判/误杀
is_mep_pid() {
  local pid="$1" cmd
  [ -n "$pid" ] || return 1
  case "$pid" in
    *[!0-9]*) return 1 ;;
  esac
  kill -0 "$pid" 2>/dev/null || return 1
  cmd="$(ps -p "$pid" -o args= 2>/dev/null || true)"
  case "$cmd" in
    *"$BIN"*" $ROLE"*|*"mac-egress-proxy"*" $ROLE"*) return 0 ;;
    *) return 1 ;;
  esac
}

# 查找正在运行的进程：先看 pid 文件并验进程名，再用 pgrep 兜底
get_pid() {
  local pid=""
  if [ -f "$PID_FILE" ]; then
    pid="$(tr -d '[:space:]' < "$PID_FILE" 2>/dev/null || true)"
    if is_mep_pid "$pid"; then
      echo "$pid"
      return 0
    fi
  fi
  pid="$(pgrep -f "$PATTERN" 2>/dev/null | head -1 || true)"
  if is_mep_pid "$pid"; then
    echo "$pid"
    return 0
  fi
  return 1
}

is_true() {
  case "${1:-}" in
    1|true|TRUE|yes|YES) return 0 ;;
    *) return 1 ;;
  esac
}

# 规范化服务器地址：正确支持 IPv4、域名与 IPv6（如 ::1、[::1]、[::1]:8892）
normalize_server() {
  local s="$1"
  case "$s" in
    \[*\]:*)
      echo "$s"
      ;;
    \[*\])
      echo "${s}:8892"
      ;;
    *:*:*)
      # 含 2 个及以上冒号 -> 纯 IPv6 地址，加方括号并补默认端口
      echo "[${s}]:8892"
      ;;
    *:*)
      echo "$s"
      ;;
    *)
      echo "${s}:8892"
      ;;
  esac
}

# 轻量日志轮转：超过 LOG_MAX_BYTES 自动归档为 .1（保留 1 份历史）
rotate_log() {
  local f="$1" size
  [ -n "$f" ] && [ -f "$f" ] || return 0
  [ "${LOG_MAX_BYTES:-0}" -gt 0 ] 2>/dev/null || return 0
  size="$(wc -c < "$f" 2>/dev/null | tr -d '[:space:]')"
  if [ -n "$size" ] && [ "$size" -ge "$LOG_MAX_BYTES" ]; then
    mv -f "$f" "${f}.1" 2>/dev/null || true
  fi
}

# 安全写入 token 文件（umask 077 消除 644->600 竞态窗口）
write_token_file() {
  local tok="$1"
  mkdir -p "$(dirname "$TOKEN_FILE")" 2>/dev/null || true
  (umask 077; printf '%s' "$tok" > "$TOKEN_FILE")
  chmod 600 "$TOKEN_FILE" 2>/dev/null || true
}

# client start/restart 解析服务器地址：命令行 > 环境变量/mepctl.env > 上次保存地址（$SERVER_FILE）
resolve_client_server() {
  if [ -n "${SERVER_ARG:-}" ]; then
    SERVER="$(normalize_server "$SERVER_ARG")"
  elif [ -n "${SERVER:-}" ]; then
    SERVER="$(normalize_server "$SERVER")"
  elif [ -f "$SERVER_FILE" ]; then
    SERVER="$(tr -d '\r\n' < "$SERVER_FILE" 2>/dev/null || true)"
    [ -n "$SERVER" ] && SERVER="$(normalize_server "$SERVER")"
  fi
  if [ -z "${SERVER:-}" ]; then
    echo "client 启动需要传服务器地址（IP 或 host，可选端口，默认 8892），例如:" >&2
    echo "  $(basename "$0") client start 10.0.0.1" >&2
    echo "  $(basename "$0") client start 10.0.0.1:8892" >&2
    return 1
  fi
  return 0
}

# 解析 token：命令行参数 > 环境变量/mepctl.env > token 文件
resolve_token() {
  if [ -n "${TOKEN_ARG:-}" ]; then
    TOKEN="$TOKEN_ARG"
    TOKEN_SOURCE="arg"
  elif [ -n "${TOKEN:-}" ]; then
    TOKEN_SOURCE="env"
  elif [ -s "$TOKEN_FILE" ]; then
    TOKEN="$(tr -d '\r\n' < "$TOKEN_FILE" 2>/dev/null || true)"
    TOKEN_SOURCE="file"
  fi
  if [ -z "${TOKEN:-}" ]; then
    echo "缺少 token：请命令行传入 TOKEN、设置环境变量 TOKEN/MEP_TOKEN，或写入 token 文件: $TOKEN_FILE" >&2
    return 1
  fi
  return 0
}

# 组装二进制启动参数（start/run 共用），结果存入全局 START_ARGS。
# token 绝不拼接到命令行参数中：优先传 -token-file，否则通过 MEP_TOKEN 环境变量传递。
build_args() {
  START_ARGS=("$ROLE")
  PASS_MEP_SERVER=""
  if [ "$TOKEN_SOURCE" = "file" ] && [ -r "$TOKEN_FILE" ]; then
    START_ARGS+=(-token-file "$TOKEN_FILE")
    PASS_MEP_TOKEN=""
  else
    PASS_MEP_TOKEN="$TOKEN"
  fi

  if [ "$ROLE" = "server" ]; then
    START_ARGS+=(-proxy-listen "$PROXY_LISTEN" -tunnel-listen "$TUNNEL_LISTEN")
    [ -n "${DIAL_TIMEOUT:-}" ] && START_ARGS+=(-dial-timeout "$DIAL_TIMEOUT")
    [ -n "${SESSION_POLICY:-}" ] && START_ARGS+=(-session-policy "$SESSION_POLICY")
    [ -n "${TLS_CERT:-}" ] && START_ARGS+=(-tls-cert "$TLS_CERT")
    [ -n "${TLS_KEY:-}" ] && START_ARGS+=(-tls-key "$TLS_KEY")
    is_true "${TLS_SELF_SIGNED:-}" && START_ARGS+=(-tls-self-signed)
    is_true "${PROXY_TLS:-}" && START_ARGS+=(-proxy-tls)
    [ -n "${PROXY_TLS_CERT:-}" ] && START_ARGS+=(-proxy-tls-cert "$PROXY_TLS_CERT")
    [ -n "${PROXY_TLS_KEY:-}" ] && START_ARGS+=(-proxy-tls-key "$PROXY_TLS_KEY")
  else
    PASS_MEP_SERVER="$SERVER"
    [ -n "${DIAL_TIMEOUT:-}" ] && START_ARGS+=(-dial-timeout "$DIAL_TIMEOUT")
    [ -n "${MAX_STREAMS:-}" ] && START_ARGS+=(-max-streams "$MAX_STREAMS")
    is_true "${ALLOW_LOOPBACK:-}" && START_ARGS+=(-allow-loopback)
    [ -n "${UPSTREAM:-}" ] && START_ARGS+=(-upstream "$UPSTREAM")
    is_true "${UPSTREAM_INSECURE:-}" && START_ARGS+=(-upstream-insecure)
    is_true "${TLS:-}" && START_ARGS+=(-tls)
    [ -n "${TLS_CA:-}" ] && START_ARGS+=(-tls-ca "$TLS_CA")
    [ -n "${TLS_SERVER_NAME:-}" ] && START_ARGS+=(-tls-server-name "$TLS_SERVER_NAME")
    [ -n "${TLS_PIN:-}" ] && START_ARGS+=(-tls-pin "$TLS_PIN")
    is_true "${TLS_INSECURE:-}" && START_ARGS+=(-tls-insecure)
  fi
}

# 生成 LaunchAgent plist（不硬编码 SERVER 与 TOKEN，运行期由 run 动态读取）
write_launchd_plist() {
  local label plist a
  label="$(launchd_label)"
  plist="$(launchd_plist)"
  local prog_args=("/bin/bash" "$DIR/mepctl.sh" "$ROLE" "run")

  mkdir -p "$(dirname "$plist")" 2>/dev/null || true
  {
    printf '<?xml version="1.0" encoding="UTF-8"?>\n'
    printf '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
    printf '<plist version="1.0">\n<dict>\n'
    printf '  <key>Label</key>\n  <string>%s</string>\n' "$(xml_escape "$label")"
    printf '  <key>ProgramArguments</key>\n  <array>\n'
    for a in "${prog_args[@]}"; do
      printf '    <string>%s</string>\n' "$(xml_escape "$a")"
    done
    printf '  </array>\n'
    printf '  <key>RunAtLoad</key>\n  <true/>\n'
    printf '  <key>KeepAlive</key>\n  <dict>\n    <key>SuccessfulExit</key>\n    <false/>\n  </dict>\n'
    printf '  <key>ThrottleInterval</key>\n  <integer>10</integer>\n'
    printf '  <key>StandardOutPath</key>\n  <string>%s</string>\n' "$(xml_escape "$AUTOSTART_LOG")"
    printf '  <key>StandardErrorPath</key>\n  <string>%s</string>\n' "$(xml_escape "$AUTOSTART_LOG")"
    printf '</dict>\n</plist>\n'
  } > "$plist"
}

do_start() {
  local pid
  if pid="$(get_pid)"; then
    echo "$ROLE already running (pid $pid)"
    return 0
  fi
  if [ ! -x "$BIN" ]; then
    echo "未找到可执行文件: $BIN" >&2
    return 1
  fi
  resolve_token || return 1

  # 已安装自启动时由 launchd 统一管理：前台 run 模式监督，避免双进程打架
  if [ "$(uname -s)" = "Darwin" ] && [ -f "$(launchd_plist)" ]; then
    local label plist uid old_tok
    label="$(launchd_label)"
    plist="$(launchd_plist)"
    uid="$(id -u)"

    # 若命令行/环境变量给出了新 token，同步落盘到 TOKEN_FILE，确保 launchd 托管拉起时生效
    old_tok=""
    [ -r "$TOKEN_FILE" ] && old_tok="$(tr -d '\r\n' < "$TOKEN_FILE" 2>/dev/null || true)"
    if [ "$TOKEN_SOURCE" != "file" ] && [ "$TOKEN" != "$old_tok" ]; then
      write_token_file "$TOKEN"
      echo "已同步更新 token 文件: $TOKEN_FILE"
    fi

    # 若外部 shell 传了临时运行时环境变量，提示 launchd 不会继承
    if [ -n "${_EXT_RUNTIME_OVERRIDES:-}" ]; then
      echo "提示: 当前由 launchd 托管，临时环境变量 (${_EXT_RUNTIME_OVERRIDES# }) 不会被 launchd 继承；如需持久化请写入 $DIR/mepctl.env" >&2
    fi

    # 自动升级旧版把 SERVER 硬编码在 plist 里的配置，使新 SERVER_FILE 生效
    if [ "$ROLE" = "client" ] && grep -q "<string>run</string>" "$plist" 2>/dev/null; then
      local arg_count
      arg_count="$(awk '/<key>ProgramArguments<\/key>/,/<\/array>/' "$plist" | grep -c '<string>' || true)"
      if [ "${arg_count:-0}" -gt 4 ]; then
        write_launchd_plist
        launchctl bootout "gui/$uid/$label" 2>/dev/null || true
        wait_launchd_unloaded "$uid" "$label"
      fi
    fi

    if launchctl print "gui/$uid/$label" >/dev/null 2>&1; then
      launchctl kickstart "gui/$uid/$label" || return 1
    else
      launchctl bootstrap "gui/$uid" "$plist" || return 1
    fi
    echo "$ROLE 由 launchd 托管启动 (label: $label)"
    return 0
  fi

  build_args

  mkdir -p "$(dirname "$LOG_FILE")" 2>/dev/null || true
  rotate_log "$LOG_FILE"
  if [ -n "${PASS_MEP_TOKEN:-}" ] || [ -n "${PROXY_AUTH:-}" ] || [ -n "${PASS_MEP_SERVER:-}" ]; then
    MEP_TOKEN="${PASS_MEP_TOKEN:-}" MEP_PROXY_AUTH="${PROXY_AUTH:-}" MEP_SERVER="${PASS_MEP_SERVER:-}" \
      nohup "$BIN" "${START_ARGS[@]}" >> "$LOG_FILE" 2>&1 < /dev/null &
  else
    nohup "$BIN" "${START_ARGS[@]}" >> "$LOG_FILE" 2>&1 < /dev/null &
  fi
  local newpid=$!
  echo "$newpid" > "$PID_FILE"
  sleep 1
  if is_mep_pid "$newpid"; then
    echo "$ROLE started (pid $newpid), log: $LOG_FILE"
  else
    rm -f "$PID_FILE"
    echo "$ROLE 启动失败，请查看日志: $LOG_FILE" >&2
    tail -n 5 "$LOG_FILE" 2>/dev/null >&2 || true
    return 1
  fi
}

# 前台运行：解析 server/token 后 exec 二进制（一般由 launchd 自启动调用）
do_run() {
  local pid
  if pid="$(get_pid)"; then
    echo "$ROLE already running (pid $pid), run 模式退出"
    return 0
  fi
  if [ ! -x "$BIN" ]; then
    echo "未找到可执行文件: $BIN" >&2
    return 1
  fi
  resolve_token || return 1
  build_args
  mkdir -p "$(dirname "$LOG_FILE")" 2>/dev/null || true
  rotate_log "$LOG_FILE"
  rotate_log "$AUTOSTART_LOG"
  # exec 后 pid 不变，先记录供 get_pid 精确跟踪
  echo "$$" > "$PID_FILE"
  exec >> "$LOG_FILE" 2>&1
  if [ -n "${PASS_MEP_TOKEN:-}" ]; then
    export MEP_TOKEN="$PASS_MEP_TOKEN"
  fi
  if [ -n "${PASS_MEP_SERVER:-}" ]; then
    export MEP_SERVER="$PASS_MEP_SERVER"
  fi
  if [ -n "${PROXY_AUTH:-}" ]; then
    export MEP_PROXY_AUTH="$PROXY_AUTH"
  fi
  exec "$BIN" "${START_ARGS[@]}"
}

wait_launchd_unloaded() {
  local uid="$1" label="$2" i=0
  while [ $i -lt 15 ] && launchctl print "gui/$uid/$label" >/dev/null 2>&1; do
    sleep 0.2
    i=$((i + 1))
  done
}

do_stop() {
  local pid
  # 已安装自启动时先 bootout（停止 launchd 托管的进程），避免 KeepAlive 自动拉起
  if [ "$(uname -s)" = "Darwin" ] && [ -f "$(launchd_plist)" ]; then
    local label uid
    label="$(launchd_label)"
    uid="$(id -u)"
    if launchctl print "gui/$uid/$label" >/dev/null 2>&1; then
      launchctl bootout "gui/$uid/$label" 2>/dev/null || true
      wait_launchd_unloaded "$uid" "$label"
      echo "（自启动已临时停用，下次登录自动恢复；立即恢复: $(basename "$0") $ROLE start）"
    fi
  fi
  if ! pid="$(get_pid)"; then
    rm -f "$PID_FILE"
    echo "$ROLE not running"
    return 0
  fi
  kill "$pid" 2>/dev/null || true
  local i=0
  while [ $i -lt 10 ] && is_mep_pid "$pid"; do
    sleep 0.5
    i=$((i + 1))
  done
  if is_mep_pid "$pid"; then
    echo "$ROLE (pid $pid) 未退出，执行 kill -9" >&2
    kill -9 "$pid" 2>/dev/null || true
    sleep 0.2
  fi
  rm -f "$PID_FILE"
  echo "$ROLE stopped (pid $pid)"
}

do_status() {
  local pid
  if pid="$(get_pid)"; then
    echo "$ROLE: running (pid $pid)"
    if [ "$ROLE" = "server" ]; then
      echo "  listen: proxy $PROXY_LISTEN, tunnel $TUNNEL_LISTEN"
      [ -n "${PROXY_AUTH:-}" ] && echo "  proxy auth: enabled"
    else
      local srv="${SERVER:-}"
      if [ -z "$srv" ] && [ -f "$SERVER_FILE" ]; then
        srv="$(tr -d '\r\n' < "$SERVER_FILE" 2>/dev/null || true)"
      fi
      echo "  server: ${srv:-<未记录>}"
      [ -n "${UPSTREAM:-}" ] && echo "  upstream: $UPSTREAM"
    fi
    echo "  token: $TOKEN_FILE"
    echo "  log: $LOG_FILE"
    if [ -r "$LOG_FILE" ]; then
      echo "  last log:"
      tail -n 5 "$LOG_FILE" 2>/dev/null | sed 's/^/    /'
    fi
    return 0
  fi
  echo "$ROLE: stopped"
  return 1
}

# ===== 开机自启动（macOS LaunchAgent，登录后自动拉起）=====
# 思路：plist 以 run 模式前台 exec 二进制，由 launchd 直接监督生命周期；
# SERVER 从 SERVER_FILE 动态读取，TOKEN 从 TOKEN_FILE（0600）读取，均不写死在 plist 中；
# KeepAlive{SuccessfulExit:false} 在进程异常退出时按 ThrottleInterval 自动拉起。
launchd_label() {
  [ "$ROLE" = "server" ] && echo "com.mep.server" || echo "com.mep.client"
}

launchd_plist() {
  echo "$HOME/Library/LaunchAgents/$(launchd_label).plist"
}

xml_escape() {
  printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'
}

autostart_supported() {
  if [ "$(uname -s)" != "Darwin" ]; then
    echo "autostart $1 暂仅支持 macOS（launchd LaunchAgent），Linux 可用 systemd 用户单元自行配置" >&2
    return 1
  fi
}

do_autostart_install() {
  autostart_supported install || return 2
  local label plist uid old_tok
  label="$(launchd_label)"
  plist="$(launchd_plist)"
  uid="$(id -u)"

  # 解析 server/token：先 resolve 再按需持久化，确保命令行传入的 TOKEN_ARG 被正确写入
  if [ "$ROLE" = "client" ]; then
    resolve_client_server || return 1
    echo "$SERVER" > "$SERVER_FILE"
  fi
  resolve_token || return 1

  old_tok=""
  [ -r "$TOKEN_FILE" ] && old_tok="$(tr -d '\r\n' < "$TOKEN_FILE" 2>/dev/null || true)"
  if [ ! -s "$TOKEN_FILE" ] || [ "$old_tok" != "$TOKEN" ]; then
    write_token_file "$TOKEN"
    echo "token 已写入: $TOKEN_FILE (权限 600)"
  fi

  write_launchd_plist

  # 若已加载，先卸载并等待完全退出后再加载，避免 macOS 异步卸载竞态
  if launchctl print "gui/$uid/$label" >/dev/null 2>&1; then
    launchctl bootout "gui/$uid/$label" 2>/dev/null || true
    wait_launchd_unloaded "$uid" "$label"
  fi
  if ! launchctl bootstrap "gui/$uid" "$plist" 2>/dev/null; then
    launchctl unload "$plist" 2>/dev/null || true
    if ! launchctl load -w "$plist"; then
      echo "launchctl 加载失败: $plist" >&2
      return 1
    fi
  fi

  echo "$ROLE 自启动已安装并生效: $plist (label: $label)"
  if [ "$ROLE" = "client" ]; then
    echo "  server: $SERVER"
  fi
  echo "  自启日志: $AUTOSTART_LOG"
  echo "  卸载: $(basename "$0") $ROLE autostart uninstall"
}

do_autostart_uninstall() {
  autostart_supported uninstall || return 2
  local label plist uid
  label="$(launchd_label)"
  plist="$(launchd_plist)"
  uid="$(id -u)"
  if [ ! -f "$plist" ]; then
    echo "$ROLE 自启动未安装: $plist"
    return 0
  fi
  launchctl bootout "gui/$uid/$label" 2>/dev/null || launchctl unload -w "$plist" 2>/dev/null || true
  wait_launchd_unloaded "$uid" "$label"
  rm -f "$plist"
  echo "$ROLE 自启动已卸载: $plist"
  echo "若进程由 launchd 托管已一并停止；如需继续使用: $(basename "$0") $ROLE start [SERVER]"
}

do_autostart_status() {
  autostart_supported status || return 2
  local label plist uid
  label="$(launchd_label)"
  plist="$(launchd_plist)"
  uid="$(id -u)"
  if [ -f "$plist" ]; then
    echo "$ROLE 自启动: 已安装 ($plist)"
    if launchctl print "gui/$uid/$label" >/dev/null 2>&1; then
      # run 模式由 launchd 直接托管前台进程，顶层 state/pid 即代理进程状态
      launchctl print "gui/$uid/$label" 2>/dev/null | sed -n \
        -e 's/^[[:space:]]*state = */  state: /p' \
        -e 's/^[[:space:]]*pid = */  pid: /p' \
        -e 's/^[[:space:]]*runs = */  runs: /p' \
        -e 's/^[[:space:]]*last exit code = */  last exit code: /p'
    else
      echo "  launchd: 未加载"
    fi
  else
    echo "$ROLE 自启动: 未安装"
  fi
  do_status || true
  [ -f "$plist" ]
}

case "$CMD" in
  start|run)
    if [ "$ROLE" = "client" ]; then
      resolve_client_server || exit 2
      echo "$SERVER" > "$SERVER_FILE"
    fi
    if [ "$CMD" = "start" ]; then do_start; else do_run; fi
    ;;
  stop) do_stop ;;
  restart)
    if [ "$ROLE" = "client" ]; then
      resolve_client_server || exit 2
      echo "$SERVER" > "$SERVER_FILE"
    fi
    do_stop
    do_start
    ;;
  status) do_status ;;
  autostart)
    case "$AUTOSTART_ACTION" in
      install) do_autostart_install ;;
      uninstall) do_autostart_uninstall ;;
      status) do_autostart_status ;;
    esac
    ;;
esac
