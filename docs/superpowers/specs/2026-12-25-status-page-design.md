# 状态页 /status 设计

日期：2026-12-25

## 目标

在服务端现有 HTTP 代理端口上增加只读状态页 `GET /status`，用于查看隧道连接状态、流量统计和运行时信息，便于排障与观察。

## 范围

- 仅服务端（`server` 子命令）提供，客户端不变。
- 仅读取内存中的运行状态，不持久化、不写日志、不修改代理转发行为。

## 方案

在现有代理端口（默认 `127.0.0.1:8890`）的 handler 中拦截**非代理请求**（`r.URL.Host == ""`）的 `GET/HEAD /status`，直接返回状态页/JSON；带绝对 URI 的代理请求和 `CONNECT` 完全不受影响。

曾考虑的替代方案：
- 新增独立 `-status-listen` 端口：隔离更好但需要多开端口、改 `mepctl.sh`/配置，收益不大，未采用。
- 仅提供 JSON API：不满足“状态页”可读性需求，未采用。

## 行为约定

- 内容协商：默认返回自包含 HTML 状态页（无外部资源，每 5 秒自动刷新）；`?format=json` 或 `Accept: application/json` 返回 JSON。
- 鉴权：启用 `-proxy-auth` 时，状态页接受 `Proxy-Authorization` 或 `Authorization: Basic`（方便浏览器访问），失败返回 `401` + `WWW-Authenticate: Basic`；未启用时与现有代理端口访问模型一致（默认仅监听回环地址）。
- 方法：仅允许 `GET`/`HEAD`，其他返回 `405`。
- 展示内容：
  - 服务端：启动时长、版本、监听地址、TLS/代理鉴权/会话策略配置摘要
  - 客户端隧道：是否已连接、会话号、客户端地址、连接时间、已连接时长
  - 统计（进程启动以来，重启清零）：活跃连接数、HTTP 请求数、CONNECT 请求数、失败数、上行字节（客户端→目标）、下行字节（目标→客户端；仅计正文/隧道载荷，不含头部）
  - 运行时：goroutine 数、GOMAXPROCS、堆内存
- 不暴露 token、代理账号密码等敏感信息。

## 实现要点

- `server.go`：新增原子计数统计结构；handler 拦截 `/status`；`serveHTTP`/`serveConnect` 记录请求数、活跃连接与上下行字节；`sessionHolder` 提供会话快照。
- `tunnel.go`：`pipeBoth` 增加可选字节统计回调（不改变半关闭语义）。
- 新文件 `status.go`：状态数据结构、JSON/HTML 输出。
- `proxy_test.go` 或新测试文件：覆盖 HTML/JSON、鉴权、方法限制、代理请求不受影响、统计计数。
- README 增加 `/status` 使用说明。
