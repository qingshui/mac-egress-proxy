# mac-egress-proxy

Mac（或任意客户端机器）作为客户端主动连到服务器，在服务器上开一个 `http_proxy` 端口；所有出站
连接由客户端侧拨号——出口就是客户端所在网络（可访问外网，也可访问客户端侧内网）。

```
                        服务器 SERVER_HOST               客户端（出口）
  curl -x http://SERVER_HOST:8890 ──►  :8890 HTTP proxy ──yamux stream──►  client ──► target host:port
                                       :8892 tunnel  ◄── 主动拨号 ─────────┘
```

基于 TCP 反向隧道 + [yamux](https://github.com/hashicorp/yamux) 多路复用：客户端拨号到服务器的
tunnel 端口建立一条长连接，服务器每个 HTTP 代理请求在该连接上开一条 stream，由客户端拨号目标主机。

## 构建

```bash
go build -o mac-egress-proxy .          # 本机
GOOS=linux GOARCH=amd64 go build -o mac-egress-proxy-linux-amd64 .   # 服务器
```

## 运行

### 服务器（先起）

```bash
# token 两个端要一致，可用 openssl rand -hex 16 生成
nohup ./mac-egress-proxy server -proxy-listen :8890 -tunnel-listen :8892 -token TOKEN \
  > mep-server.log 2>&1 &
```

### 客户端（主动连服务器）

```bash
./mac-egress-proxy client -server SERVER_HOST:8892 -token TOKEN \
  > mep-client.log 2>&1 &
```

客户端断线后自动退避重连（1s→5s），无需手工干预。

#### 可选：`-upstream` 指定上游 HTTP 代理（按出口选路）

不配 `-upstream` 时直接用**本机网络**拨号（默认）。

```bash
# HTTP 上游
./mac-egress-proxy client -server SERVER_HOST:8892 -token TOKEN \
  -upstream http://proxy.example.com:8080

# HTTPS 上游（TLS 连到代理后再发 CONNECT）；自签/域名不匹配时加 -upstream-insecure
./mac-egress-proxy client -server SERVER_HOST:8892 -token TOKEN \
  -upstream https://proxy.example.com:8443 -upstream-insecure
```

- 支持的 scheme：`http://`、`https://`（https 为 TLS 连到代理后再发 CONNECT）
- 不带 `://` 时默认 `http://`
- `-upstream-insecure`：上游为 https 时跳过代理证书校验
- 目标（80 或 443）统一通过上游 `CONNECT <host:port>` 建立隧道

## 使用（同网段机器/服务器本机）

```bash
curl -x http://SERVER_HOST:8890 https://ipinfo.io/json
curl -x http://SERVER_HOST:8890 http://example.com/
export http_proxy=http://SERVER_HOST:8890 https_proxy=http://SERVER_HOST:8890
```

## 协议

| 层 | 内容 |
|---|---|
| 隧道连接 | 裸 TCP（默认 8892）。客户端发 `MEP1 <token>\n`，服务端回 `OK\n`，之后是 yamux 多路复用会话 |
| 每个代理连接 | 一条 yamux stream。服务端发 `T <host:port>\n`；客户端拨号后回 `OK\n` 或 `E <err>\n`；成功则双向透传 |
| HTTP 代理 | 普通 HTTP 请求（绝对 URI）与 `CONNECT`（HTTPS）都支持 |

## 排障

| 现象 | 排查 |
|---|---|
| curl 返回 502 "no client connected" | 客户端没启动 / 隧道断开（看 `mep-client.log`） |
| curl 返回 502 带 dial 错误 | 客户端侧拨号目标失败（DNS/网络） |
| 502 带 `tls to upstream ...: certificate` | https 上游证书校验失败 → 加 `-upstream-insecure` |
| 502 带 `upstream CONNECT ...: 407/403` | 上游代理拒绝（鉴权或目标不允许） |
| 服务器端口起不来 | `ss -ltn \| grep -E ':8890\|:8892'` 看是否被占，改 `-proxy-listen/-tunnel-listen` |
| token 不对 | 两个端 `-token` 必须一致（服务端日志有 `bad token`） |

日志第一行会打印当前出口模式：`tunnel established to ... (egress: direct (local network))` 或
`(egress: http://proxy.example.com:8080)`，可直接确认走的是哪个上游。

## 安全说明

- 隧道握手 token 明文（适用于可信内网场景）。
- 代理端口不鉴权；如需要可自行加 `Proxy-Authorization`。
- 仅支持单客户端在线（新连接替换旧 session）。
