# mac-egress-proxy

Mac（或任意客户端机器）作为客户端主动连到服务器，在服务器上开一个 `http_proxy` 端口；所有出站
连接由客户端侧拨号——出口就是客户端所在网络（可访问外网，也可访问客户端侧内网）。

```
                        服务器 SERVER_HOST                   客户端（出口）
  curl -x http://127.0.0.1:8890 ──►  :8890 HTTP proxy ──yamux stream──►  client ──► target host:port
                                     :8892 tunnel  ◄── 主动拨号(可选TLS) ─┘
```

基于 TCP 反向隧道（可选 TLS）+ [yamux](https://github.com/hashicorp/yamux) 多路复用：客户端拨号到服务器的
tunnel 端口建立一条长连接，服务器每个 HTTP 代理请求在该连接上开一条 stream，由客户端拨号目标主机。

## 构建

```bash
go build -o mac-egress-proxy .                                        # 本机
GOOS=linux GOARCH=amd64 go build -o mac-egress-proxy-linux-amd64 .    # 服务器
```

## 运行

### 服务器（先起）

```bash
# 生成随机 token 写入 600 权限文件（推荐用 -token-file 或 MEP_TOKEN，避免在 ps 命令行暴露）
openssl rand -hex 16 > ~/mac-egress-proxy.token && chmod 600 ~/mac-egress-proxy.token

# 默认仅监听本机 127.0.0.1:8890
nohup ./mac-egress-proxy server -token-file ~/mac-egress-proxy.token \
  > mep-server.log 2>&1 &

# 若需开放给同网段机器使用，建议显式开启代理鉴权 (-proxy-auth 或 MEP_PROXY_AUTH)
nohup ./mac-egress-proxy server -proxy-listen :8890 -tunnel-listen :8892 \
  -token-file ~/mac-egress-proxy.token -proxy-auth user:pass \
  > mep-server.log 2>&1 &
```

#### 可选：代理端口同时支持 HTTPS 代理（`-proxy-tls`）

开启后代理端口按连接首字节自动识别明文 HTTP 与 TLS（HTTPS 代理），同一端口同时兼容新旧客户端：

```bash
# 复用隧道 TLS 证书
./mac-egress-proxy server -proxy-listen :8890 -tunnel-listen :8892 \
  -token-file ~/mac-egress-proxy.token -proxy-auth user:pass \
  -tls-cert server.crt -tls-key server.key -proxy-tls

# 或使用独立证书（如公开 CA / Let's Encrypt 签发的 IP 证书），不影响隧道证书与 -tls-pin
./mac-egress-proxy server -proxy-listen :8890 -tunnel-listen :8892 \
  -token-file ~/mac-egress-proxy.token -proxy-auth user:pass \
  -tls-cert tunnel.crt -tls-key tunnel.key \
  -proxy-tls -proxy-tls-cert proxy.crt -proxy-tls-key proxy.key

# 客户端（curl >= 7.52 支持 HTTPS-proxy）
curl --proxy https://user:pass@SERVER_HOST:8890 https://example.com/
```

- `/status` 的 `server` 字段会返回 `"proxy_tls": true`

### 客户端（主动连服务器）

```bash
./mac-egress-proxy client -server SERVER_HOST:8892 -token-file .token \
  > mep-client.log 2>&1 &
```

客户端也支持从配置文件读取连接参数，启动命令行无需出现服务器地址与 token（`KEY=VALUE`，支持 `SERVER`、`TOKEN`、`TOKEN_FILE`、`UPSTREAM`、`UPSTREAM_INSECURE`；相对路径的 `TOKEN_FILE` 相对配置文件所在目录解析）：

```bash
# client.env 内容示例:
# SERVER=SERVER_HOST:8892
# TOKEN=<token>
# UPSTREAM=http://user:pass@proxy.example.com:8080   # 可选，上游 HTTP(S) 代理
# UPSTREAM_DOMAINS=google.com,github.com              # 可选，域名后缀列表：仅命中域名走 UPSTREAM，其余直连
# UPSTREAM_INSECURE=true                              # 可选，上游为 https 时跳过证书校验
./mac-egress-proxy client -config client.env
# 省略 -config 时依次尝试 MEP_CONFIG 环境变量、当前目录 client.env、可执行文件同目录 client.env
```

优先级：命令行参数 > 配置文件 > 环境变量（`MEP_SERVER` / `MEP_TOKEN`）。原有 `-server` + `-token-file`（或 `-token` / `MEP_TOKEN`）方式继续可用。

客户端断线后自动退避重连（`1s → 5s`，稳定建连后自动重置回 `1s`），支持 `SIGINT`/`SIGTERM` 优雅退出。

#### 可选：隧道 TLS 加密

不加 TLS 参数时保持裸 TCP，向后兼容旧版本。跨不可信网段强烈建议开启 TLS：

```bash
# 服务端：自动生成内存自签证书（启动日志会打印 cert sha256 pin）
./mac-egress-proxy server -token-file ~/mac-egress-proxy.token -tls-self-signed

# 客户端：用服务端日志打印的指纹固定校验，防中间人攻击
./mac-egress-proxy client -server SERVER_HOST:8892 -token-file .token -tls -tls-pin <SHA256_PIN>
```

也支持服务端 `-tls-cert / -tls-key` 配合客户端 `-tls -tls-ca <CA_PEM>`。

#### 可选：`-upstream` 指定上游 HTTP(S) 代理（按出口选路）

不配 `-upstream` 时直接用**本机网络**拨号（默认）。

```bash
# HTTP 上游（支持省略默认端口 80/443，也支持 user:pass Basic 鉴权）
./mac-egress-proxy client -server SERVER_HOST:8892 -token-file .token \
  -upstream http://user:pass@proxy.example.com:8080

# HTTPS 上游（TLS 连到代理后再发 CONNECT）；自签/域名不匹配时加 -upstream-insecure
./mac-egress-proxy client -server SERVER_HOST:8892 -token-file .token \
  -upstream https://proxy.example.com:8443 -upstream-insecure
```

- 支持 `http://`、`https://`（不带 `://` 默认 `http://`），支持 `user:pass@` 上游 Basic 鉴权
- `-upstream-insecure`：上游为 https 时跳过代理证书校验
- 注意：所有目标（含 `:80`）均通过上游 `CONNECT <host:port>` 建立隧道；若上游代理禁止 `CONNECT *:80` 可能返回 `403`
- 可选域名分流：配置 `-upstream-domains` 或 `client.env` 中的 `UPSTREAM_DOMAINS`（逗号/空白分隔，支持 `*.example.com` / `.example.com`）后，只有命中域名后缀的目标走 `UPSTREAM`，其余目标直接本机网络拨号；未配置该列表时维持原有行为（全部走上游）

### 使用 mepctl.sh 一键启停（推荐）

仓库自带 `mepctl.sh`，封装启动/停止/状态查看与 macOS 开机自启动，token 不经命令行暴露：

```bash
./mepctl.sh server start [TOKEN]              # 起服务端；省略角色时 Linux→server，macOS→client
./mepctl.sh client start SERVER_HOST[:8892]   # 起客户端；server 地址会记住，下次 start 可省略
./mepctl.sh status                            # 运行状态、配置摘要与最近日志
./mepctl.sh stop                              # 停止
./mepctl.sh restart                           # 重启

# macOS 登录自启动（LaunchAgent 托管，进程异常退出自动拉起；Linux 可用 systemd 用户单元自行配置）
./mepctl.sh autostart install [SERVER] [TOKEN]
./mepctl.sh autostart status                  # 查看自启状态
./mepctl.sh autostart uninstall               # 卸载（托管进程一并停止）
```

- token 解析优先级：命令行参数 > 环境变量 `TOKEN`/`MEP_TOKEN` > token 文件；首次传入后自动写入 `0600` 权限的 token 文件，此后启动均走 `-token-file`
- 其余配置优先级：命令行参数 > 外部环境变量 > 同目录 `mepctl.env`（`KEY=VALUE`，已 gitignore 不入库）> 本地保存文件/默认值
- 常用配置项：`PROXY_LISTEN`、`TUNNEL_LISTEN`、`PROXY_AUTH`、`PROXY_TLS`/`PROXY_TLS_CERT`/`PROXY_TLS_KEY`、`UPSTREAM`、`UPSTREAM_DOMAINS`、`TLS`/`TLS_SELF_SIGNED`/`TLS_PIN`、`MAX_STREAMS`、`ALLOW_LOOPBACK`、`SESSION_POLICY`、`LOG_MAX_BYTES`（日志超过默认 10MB 自动轮转为 `.1`）
- 已装 autostart 时进程由 launchd 托管：`stop` 会临时停用自启（下次登录自动恢复）；临时环境变量不会被 launchd 拉起的进程继承，需持久化请写入 `mepctl.env`

## 使用

```bash
curl -x http://127.0.0.1:8890 https://ipinfo.io/json
curl -x http://127.0.0.1:8890 http://example.com/
# 若开启了 -proxy-auth:
curl -x http://user:pass@SERVER_HOST:8890 https://ipinfo.io/json
```

### 状态页 `/status`

服务端在现有代理端口上直接响应 `GET /status`（**不要用 `curl -x`**，那是代理请求；带绝对 URI 被代理转发到上游的 `/status` 不受影响）：

```bash
curl http://127.0.0.1:8890/status              # 自包含 HTML 状态页，5 秒自动刷新
curl 'http://127.0.0.1:8890/status?format=json' # JSON（也支持 Accept: application/json）
# 若服务端开启了 -proxy-auth，状态页复用该凭据（Proxy-Authorization 或 Authorization 均可）:
curl -u user:pass http://127.0.0.1:8890/status
```

展示内容：服务端监听与配置摘要、客户端隧道连接状态（会话号、地址、连接时长）、流量统计与运行时信息。
统计为进程内累计、重启清零：`bytes_up_*` 为客户端经代理发往目标的正文/隧道载荷字节，`bytes_down_*` 为目标返回给客户端的字节（不含 HTTP 头部）；`status` 在客户端隧道已连接时为 `ok`，未连接时为 `degraded`。

## 协议

| 层 | 内容 |
|---|---|
| 隧道连接 | TCP 或 TLS（默认 8892）。客户端发 `MEP1 <token>\n`，服务端常量时间校验后回 `OK\n`，随后建立 yamux 会话 |
| 每个代理连接 | 一条 yamux stream。服务端发 `T <host:port>\n`；客户端校验目标并拨号后回 `OK\n` 或 `E <err>\n`；成功则支持半关闭的双向透传 |
| HTTP 代理 | 支持普通 HTTP 请求（绝对 URI，支持 SSE/chunked 流式刷写）与 `CONNECT`（HTTPS/IPv6/TCP 隧道） |

## 排障

| 现象 | 排查 |
|---|---|
| curl 返回 502 "no client connected" | 客户端没启动 / 隧道断开（看 `mep-client.log`） |
| curl 返回 502 带 `blocked: loopback/link-local` | 默认禁止代理访问客户端本机回环/链路本地地址防 SSRF；确有需要请客户端加 `-allow-loopback` |
| curl 返回 407 Proxy Authentication Required | 服务端开启了 `-proxy-auth`，请求需携带代理账密 |
| curl 返回 502 带 `tls to upstream ...: certificate` | https 上游证书校验失败 → 加 `-upstream-insecure` |
| 502 带 `upstream CONNECT ...: 407/403` | 上游代理拒绝（需配 `user:pass@` 或上游不允许对目标端口 `CONNECT`） |
| 日志提示 `replacing active client session rapidly` | 存在多个客户端同时连同一服务端互相踢下线；排查重复实例或启用 `-session-policy reject` |

## 安全说明

- 代理默认监听 `127.0.0.1:8890`；对外网段暴露建议配合 `-proxy-auth` / `MEP_PROXY_AUTH`。
- 优先使用 `-token-file`（`0600` 权限）或 `MEP_TOKEN` 传递密钥，避免 `-token` 在多用户机器的进程列表中暴露。
- 客户端默认拦截对本机回环（`127.0.0.0/8`、`::1`、`localhost`）及链路本地/元数据地址（`169.254.0.0/16`、`fe80::/10`、`0.0.0.0/8`）的拨号并防止 DNS Rebinding，同时保留访问客户端内网网段的能力。
- 跨不可信网段请开启隧道 TLS（`-tls-self-signed` + `-tls-pin` 或 CA 证书）。
