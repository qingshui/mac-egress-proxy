# 状态页 /status 实现计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在服务端现有 HTTP 代理端口提供只读状态页 `GET /status`（HTML + JSON），展示隧道连接、配置摘要、流量统计与运行时信息。

**Architecture:** 在 `runServerWithListeners` 的 handler 最先拦截 `r.URL.Host == ""` 且路径为 `/status` 的直接请求，交给新文件 `status.go` 的 `serveStatus`；其余请求仍走原代理链路。计数用 `atomic` 结构 `serverStats` 在 handler / `serveHTTP` / `serveConnect` / `pipeBothWith` 中累加；连接信息由 `sessionHolder.snapshot()` 读取。

**Tech Stack:** Go 1.20+（现有 go.mod），标准库 `net/http`、`html/template`、`encoding/json`、`sync/atomic`、`runtime`、`runtime/debug`。

**Spec:** `docs/superpowers/specs/2026-12-25-status-page-design.md`

## Global Constraints

- 仅服务端生效，不修改客户端行为与现有代理转发语义（含半关闭、SSE 流式刷写、SSRF 校验）。
- 不暴露 token、`-proxy-auth` 凭据；状态输出只读、内存态，重启清零。
- 仅允许 `GET`/`HEAD` 访问 `/status`，其他方法返回 `405` + `Allow: GET, HEAD`。
- 启用 `-proxy-auth` 时，`/status` 接受 `Proxy-Authorization` 或 `Authorization: Basic`，失败返回 `401` + `WWW-Authenticate: Basic`。
- 不执行 `git commit`（用户未要求）。
- 所有测试通过 `go test ./...`，涉及并发路径需跑 `go test -race ./...`。

## Review Focus

1. 带绝对 URI 的代理请求目标是上游 `/status` 时绝不能被本地状态页拦截。
2. 开启 `-proxy-auth` 后无凭据访问 `/status` 必须 401 且不泄露状态；浏览器式 `Authorization` 与代理式 `Proxy-Authorization` 都要能用；`HEAD` 不写 body。
3. 慢速/长连接 CONNECT 在半关闭或客户端断开后 `active_connections` 必须回落；请求/字节计数不能重复或漏计。
4. 请求体为空（`http.NoBody`）、chunked、SSE 流式响应下字节统计不 panic、不破坏流式刷写。
5. `/status` 与转发并发时无数据竞争（`-race` 通过）。

---

### Task 1: `/status` 只读端点（连接/配置/运行时 + HTML/JSON/鉴权/方法）

**Files:**
- Create: `status.go`
- Modify: `server.go`（新增 `(*sessionHolder).snapshot()`；`runServerWithListeners` 构造 `statusSource` 并在 handler 首部拦截 `/status`）
- Test: `status_test.go`

**Interfaces:**
- Consumes: 现有 `sessionHolder` 字段 `sess/id/remoteAddr/connectedAt`、`runServerWithListeners`、`startTestProxyPair`（`proxy_test.go`）。
- Produces:
  - `type serverStats struct { startTime time.Time; activeConns atomic.Int64; httpRequests, connectRequests, requestsFailed, bytesUp, bytesDown atomic.Uint64 }`，`func newServerStats() *serverStats`
  - `type serverMeta struct { ProxyListen, TunnelListen string; TLSEnabled, ProxyAuthEnabled bool; SessionPolicy string; DialTimeout time.Duration }`
  - `type sessionSnapshot struct { Connected bool; ID uint64; RemoteAddr string; ConnectedAt time.Time }`
  - `type statusSource struct { meta serverMeta; stats *serverStats; holder *sessionHolder }`，`func (s *statusSource) snapshot() statusResponse`
  - `func serveStatus(w http.ResponseWriter, r *http.Request, expectedAuth string, src *statusSource)`
  - `type countingReader struct { r io.Reader; cb func(int64) }`、`type countingReadCloser struct { io.ReadCloser; cb func(int64) }`（Task 2 使用）
  - `statusResponse` JSON 字段：`status`（`ok` / 未连接时 `degraded`）、`time`（RFC3339）、`uptime_seconds`、`version`、`server{proxy_listen,tunnel_listen,tls,proxy_auth_enabled,session_policy,dial_timeout_seconds}`、`client{connected,session_id,remote_addr,connected_at,connected_seconds}`、`stats{active_connections,http_requests_total,connect_requests_total,requests_failed_total,bytes_up_total,bytes_down_total}`、`runtime{goroutines,num_cpu,heap_alloc_bytes}`

- [ ] **Step 1: Write failing tests in `status_test.go`**

```go
package main

// helpers: directHTTPClient() = &http.Client{Transport: &http.Transport{}} (不走环境代理)
// rawStatus(t, client, url) (statusCode int, contentType string, body []byte)

func TestStatusEndpointWithClient(t *testing.T) {
    dial, _ := parseUpstream("", false, 5*time.Second, true)
    proxyAddr, stop := startTestProxyPair(t,
        ServerConfig{Token: "tok-status", DialTimeout: 5 * time.Second},
        ClientConfig{Token: "tok-status", Dial: dial})
    defer stop()
    // GET http://<proxyAddr>/status?format=json -> 200, Content-Type 以 application/json 开头
    // 解析为 statusResponse：Status=="ok"，Client.Connected==true，
    // Client.SessionID>0，Client.RemoteAddr!=""，Client.ConnectedAt!=""，
    // Server.ProxyListen==proxyAddr，Server.TunnelListen!=""，Server.SessionPolicy=="replace"，
    // Runtime.Goroutines>0，Runtime.NumCPU>0，UptimeSeconds>=0
    // GET http://<proxyAddr>/status with Accept: text/html -> 200, Content-Type 含 text/html
    // body 含 "mac-egress-proxy" 且含 "客户端已连接" 且含 `http-equiv="refresh"`
}

func TestStatusWithoutClientDegraded(t *testing.T) {
    // 仅起服务端（不经 startTestProxyPair）：两个 net.Listen("tcp","127.0.0.1:0") +
    // runServerWithListeners，等 50ms 后请求 /status?format=json
    // Status=="degraded"，Client.Connected==false，Client.SessionID==0，Stats 全 0
}

func TestStatusAuthAndMethods(t *testing.T) {
    // ServerConfig{Token:"tok-auth", ProxyAuth:"user:pass", DialTimeout: time.Second}
    // 1) 无凭据 GET /status -> 401，WWW-Authenticate 含 "Basic"
    // 2) Authorization: Basic <base64(user:pass)> -> 200
    // 3) Proxy-Authorization: Basic <base64(user:pass)> -> 200
    // 4) 带凭据 POST /status -> 405，Allow=="GET, HEAD"
    // 5) 带凭据 HEAD /status -> 200 且 body 为空
}

func TestStatusDoesNotInterceptProxiedStatus(t *testing.T) {
    // target := httptest.NewServer(... 写 "upstream-status:"+r.URL.Path)
    // startTestProxyPair（AllowLoopback 的 dial）
    // 用 http.Client{Transport: &http.Transport{Proxy: http.ProxyURL("http://"+proxyAddr)}}
    // GET target.URL+"/status" -> body == "upstream-status:/status"
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd /root/work/mac-egress-proxy && go test ./... -run TestStatus`
Expected: 编译失败（`statusResponse`、`serveStatus`、`statusSource` 未定义）。

- [ ] **Step 3: Implement `status.go` and wire in `server.go`**

- `status.go`：
  - 上述类型与 `newServerStats`、`countingReader.Read`、`countingReadCloser.Read`（`n>0` 时 `cb(int64(n))`）。
  - `(*statusSource).snapshot()`：`now := time.Now()`；`sess := s.holder.snapshot()`；`Status` 为 `"ok"`/`"degraded"`；`Client.ConnectedSeconds = int64(now.Sub(sess.ConnectedAt).Seconds())`（仅连接时填）；`Version = buildVersion()`（`debug.ReadBuildInfo()` 的 `Main.Version` 非空且不为 `"(devel)"` 时用它，否则 `"dev"`）；Runtime 用 `runtime.NumGoroutine()`、`runtime.GOMAXPROCS(0)`、`runtime.ReadMemStats(&ms)` 的 `ms.HeapAlloc`；Stats 读取各原子字段。
  - `serveStatus`：方法非 GET/HEAD → `Allow: GET, HEAD` + 405；`expectedAuth != ""` 时校验两个头（`subtle.ConstantTimeCompare`），失败设 `WWW-Authenticate: Basic realm="mac-egress-proxy status"` + 401；否则 `Cache-Control: no-store`。`wantJSON := r.URL.Query().Get("format") == "json" || strings.Contains(r.Header.Get("Accept"), "application/json")`。JSON 用 `json.MarshalIndent`；HTML 用 `html/template` 渲染内嵌模板（自包含 CSS、`<meta http-equiv="refresh" content="5">`、状态徽标文案 `客户端已连接`/`客户端未连接`、服务端/客户端/统计/运行时四块、`?format=json` 链接、无外链资源）。先写入 `bytes.Buffer`，设置 `Content-Type` 后 `w.Write`；`r.Method == http.MethodHead` 时不写 body。
- `server.go`：
  - 新增 `func (h *sessionHolder) snapshot() sessionSnapshot`：加锁；`h.sess == nil || h.sess.IsClosed()` 返回零值；否则填 `Connected:true, ID:h.id, RemoteAddr:h.remoteAddr, ConnectedAt:h.connectedAt`。
  - `runServerWithListeners` 在 `holder` 之后创建 `stats := newServerStats()` 与 `src := &statusSource{meta: serverMeta{ProxyListen: proxyLn.Addr().String(), TunnelListen: tln.Addr().String(), TLSEnabled: cfg.TLSConfig != nil, ProxyAuthEnabled: expectedProxyAuth != "", SessionPolicy: cfg.SessionPolicy, DialTimeout: cfg.DialTimeout}, stats: stats, holder: holder}`。
  - handler 第一行：`if r.URL.Host == "" && r.URL.Path == "/status" { serveStatus(w, r, expectedProxyAuth, src); return }`（必须在代理鉴权检查之前）。

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd /root/work/mac-egress-proxy && go test ./... -run TestStatus -v`
Expected: 4 个测试 PASS。

- [ ] **Step 5: Run full existing suite**

Run: `cd /root/work/mac-egress-proxy && go test ./...`
Expected: 全部 PASS（尤其 `TestEndToEndHTTPProxyAndAuthAndHeaders`、`TestAuthRateLimiterAndSessionPolicyReject`）。

---

### Task 2: 请求计数与上下行字节统计接入代理转发

**Files:**
- Modify: `server.go`（handler 计数、`serveConnect`/`serveHTTP` 签名加 `stats *serverStats`、字节统计）
- Modify: `tunnel.go`（`pipeHooks` + `pipeBothWith`，`pipeBoth` 委托）
- Test: `status_test.go`（新增 `TestStatusStatsCounting`）

**Interfaces:**
- Consumes: Task 1 的 `serverStats`、`countingReader`、`countingReadCloser`、`serveStatus`；现有 `pipeBoth`（`tunnel.go`）、`serveConnect`/`serveHTTP`（`server.go`）。
- Produces:
  - `type pipeHooks struct { aToB func(int64); bToA func(int64) }`
  - `func pipeBothWith(a, b io.ReadWriteCloser, hooks pipeHooks)`；原 `func pipeBoth(a, b io.ReadWriteCloser)` 保持签名并调用 `pipeBothWith(a, b, pipeHooks{})`
  - `func serveConnect(w http.ResponseWriter, r *http.Request, holder *sessionHolder, dialTimeout time.Duration, stats *serverStats)`
  - `func serveHTTP(w http.ResponseWriter, r *http.Request, transport *http.Transport, stats *serverStats)`

- [ ] **Step 1: Write failing test `TestStatusStatsCounting`**

```go
func TestStatusStatsCounting(t *testing.T) {
    // HTTP target: io.ReadAll(r.Body) 后写 "hello-down" (10 字节)
    // echo TCP target: Accept 后 io.Copy(c, c)
    // startTestProxyPair + allowLoopback dial；record base := getStatus()
    // (A) 经代理 POST target.URL+"/upload"，body "hello-up" (8 字节)，读完响应断言 "hello-down"
    //     -> HTTPRequestsTotal-base == 1；BytesUpTotal-base == 8；BytesDownTotal-base == 10
    //     -> 轮询 <=1s 直到 ActiveConnections == 0
    // (B) raw TCP 连 proxyAddr，发 CONNECT <echoAddr>，读到 200 后：
    //     getStatus(): ActiveConnections >= 1，ConnectRequestsTotal-base == 1
    //     写 "ping-up" (7 字节)，io.ReadFull(br, 7) 断言回显 "ping-up"
    //     conn.Close() 后轮询 <=1s 直到 ActiveConnections == 0
    //     getStatus(): ConnectRequestsTotal-base == 1，BytesUpTotal-base == 8+7，BytesDownTotal-base == 10+7
    // (C) CONNECT 到已关闭的 127.0.0.1 端口（先 Listen 拿地址再 Close），断言 502
    //     -> RequestsFailedTotal-base == 1，ConnectRequestsTotal-base == 2
    // 说明：/status 查询用不走代理的 http.Client；CONNECT 后数据从 http.ReadResponse 的 bufio.Reader 读
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /root/work/mac-egress-proxy && go test ./... -run TestStatusStatsCounting -v`
Expected: FAIL（统计恒为 0）。

- [ ] **Step 3: Instrument stats**

- `tunnel.go`：`cp := func(dst, src io.ReadWriteCloser, onBytes func(int64))`，`onBytes != nil` 时用 `&countingReader{r: src, cb: onBytes}` 传给 `io.CopyBuffer`；`go cp(a, b, hooks.bToA)`、`go cp(b, a, hooks.aToB)`；半关闭/abort 逻辑不变。
- `server.go` handler：状态页拦截与鉴权之后，`stats.activeConns.Add(1); defer stats.activeConns.Add(-1)`；CONNECT 分支 `stats.connectRequests.Add(1)` 并传 `stats` 给 `serveConnect`；否则 `stats.httpRequests.Add(1)` 并传 `stats` 给 `serveHTTP`。
- `serveConnect`：返回 400（normalize 失败）、500（hijack unsupported）、502（dialViaTunnel 失败）及 `Hijack()` 出错时 `stats.requestsFailed.Add(1)`（`stats != nil` 判断）；隧道建立后 `pipeBothWith(clientConn, stream, pipeHooks{aToB: bytesUp, bToA: bytesDown})`，即 a=client 端、b=stream 端。
- `serveHTTP`：400（`r.URL.Host == ""` 或 scheme 不支持）、502（`transport.RoundTrip` 失败）时 `requestsFailed.Add(1)`；`out.Body` 非 nil 且非 `http.NoBody` 时包 `&countingReadCloser{ReadCloser: out.Body, cb: bytesUp}`；`resp.Body` 用 `&countingReader{r: resp.Body, cb: bytesDown}` 作为 `io.Reader` 同时供 `copyWithFlush` / `io.Copy`，保持流式分支不变。所有 `stats` 访问用 `stats != nil` 防护。

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd /root/work/mac-egress-proxy && go test ./... -run 'TestStatus|TestEndToEnd' -v`
Expected: 全部 PASS（含流式 SSE 与半关闭测试）。

- [ ] **Step 5: Race check**

Run: `cd /root/work/mac-egress-proxy && go test -race ./...`
Expected: 全部 PASS，无 DATA RACE。

---

### Task 3: 文档、构建、重启并线上验证

**Files:**
- Modify: `README.md`（在「使用」小节后增加「状态页 `/status`」）
- Build: `mac-egress-proxy-linux-amd64`、`mac-egress-proxy`

**Interfaces:**
- Consumes: Task 1/2 的 `/status` 端点；现有 `mepctl.sh server restart`。

- [ ] **Step 1: Document `/status` in README.md**

说明：直接访问 `http://127.0.0.1:8890/status`（不要用 `curl -x`，那是代理请求）；`?format=json` 或 `Accept: application/json` 返回 JSON；启用 `-proxy-auth` 时需 `Authorization: Basic`（如 `curl -u user:pass http://127.0.0.1:8890/status`）；字段含义与统计口径（`bytes_up_*` 客户端→目标、`bytes_down_*` 目标→客户端，仅正文/隧道载荷；重启清零）。

- [ ] **Step 2: Full test + build**

Run: `cd /root/work/mac-egress-proxy && go test ./... && GOOS=linux GOARCH=amd64 go build -o mac-egress-proxy-linux-amd64 . && cp mac-egress-proxy-linux-amd64 mac-egress-proxy`
Expected: 测试全 PASS，二进制更新。

- [ ] **Step 3: Restart service and verify live**

Run: `cd /root/work/mac-egress-proxy && ./mepctl.sh server restart && ./mepctl.sh status`
Run: `curl -s -o /dev/null -w '%{http_code} %{content_type}\n' http://127.0.0.1:8890/status` → `200 text/html; charset=utf-8`
Run: `curl -s http://127.0.0.1:8890/status?format=json` → JSON 含预期字段、`client.connected` 当前应为 `false`、`status` 为 `degraded`（若无客户端连入）
Run: `curl -s http://127.0.0.1:8890/status | head -5` → HTML 含 `mac-egress-proxy`
Run: `curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:8890/status` → `405`
Expected: 以上全部符合；服务端日志无报错。
