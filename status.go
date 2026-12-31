package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"runtime"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"
)

// serverStats 服务端进程内累计统计，重启清零。
type serverStats struct {
	startTime       time.Time
	activeConns     atomic.Int64
	httpRequests    atomic.Uint64
	connectRequests atomic.Uint64
	requestsFailed  atomic.Uint64
	bytesUp         atomic.Uint64 // 客户端 → 目标
	bytesDown       atomic.Uint64 // 目标 → 客户端
}

func newServerStats() *serverStats {
	return &serverStats{startTime: time.Now()}
}

// serverMeta 状态页展示的静态配置摘要（不含凭据）。
type serverMeta struct {
	ProxyListen      string
	TunnelListen     string
	TLSEnabled       bool
	ProxyTLS         bool
	ProxyAuthEnabled bool
	SessionPolicy    string
	DialTimeout      time.Duration
}

// sessionSnapshot 当前客户端隧道会话的快照。
type sessionSnapshot struct {
	Connected   bool
	ID          uint64
	RemoteAddr  string
	ConnectedAt time.Time
}

type statusServerInfo struct {
	ProxyListen        string `json:"proxy_listen"`
	TunnelListen       string `json:"tunnel_listen"`
	TLS                bool   `json:"tls"`
	ProxyTLS           bool   `json:"proxy_tls"`
	ProxyAuthEnabled   bool   `json:"proxy_auth_enabled"`
	SessionPolicy      string `json:"session_policy"`
	DialTimeoutSeconds int    `json:"dial_timeout_seconds"`
}

type statusClientInfo struct {
	Connected        bool   `json:"connected"`
	SessionID        uint64 `json:"session_id,omitempty"`
	RemoteAddr       string `json:"remote_addr,omitempty"`
	ConnectedAt      string `json:"connected_at,omitempty"`
	ConnectedSeconds int64  `json:"connected_seconds"`
}

type statusStatsInfo struct {
	ActiveConnections    int64  `json:"active_connections"`
	HTTPRequestsTotal    uint64 `json:"http_requests_total"`
	ConnectRequestsTotal uint64 `json:"connect_requests_total"`
	RequestsFailedTotal  uint64 `json:"requests_failed_total"`
	BytesUpTotal         uint64 `json:"bytes_up_total"`
	BytesDownTotal       uint64 `json:"bytes_down_total"`
}

type statusRuntimeInfo struct {
	Goroutines     int    `json:"goroutines"`
	NumCPU         int    `json:"num_cpu"`
	HeapAllocBytes uint64 `json:"heap_alloc_bytes"`
}

type statusResponse struct {
	Status        string            `json:"status"`
	Time          string            `json:"time"`
	UptimeSeconds int64             `json:"uptime_seconds"`
	Version       string            `json:"version"`
	Server        statusServerInfo  `json:"server"`
	Client        statusClientInfo  `json:"client"`
	Stats         statusStatsInfo   `json:"stats"`
	Runtime       statusRuntimeInfo `json:"runtime"`
}

// statusSource 汇总生成状态页所需的数据来源。
type statusSource struct {
	meta   serverMeta
	stats  *serverStats
	holder *sessionHolder
}

func buildVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}

func (s *statusSource) snapshot() statusResponse {
	now := time.Now()
	sess := s.holder.snapshot()

	status := "degraded"
	if sess.Connected {
		status = "ok"
	}

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	resp := statusResponse{
		Status:        status,
		Time:          now.Format(time.RFC3339),
		UptimeSeconds: int64(now.Sub(s.stats.startTime).Seconds()),
		Version:       buildVersion(),
		Server: statusServerInfo{
			ProxyListen:        s.meta.ProxyListen,
			TunnelListen:       s.meta.TunnelListen,
			TLS:                s.meta.TLSEnabled,
			ProxyTLS:           s.meta.ProxyTLS,
			ProxyAuthEnabled:   s.meta.ProxyAuthEnabled,
			SessionPolicy:      s.meta.SessionPolicy,
			DialTimeoutSeconds: int(s.meta.DialTimeout.Seconds()),
		},
		Stats: statusStatsInfo{
			ActiveConnections:    s.stats.activeConns.Load(),
			HTTPRequestsTotal:    s.stats.httpRequests.Load(),
			ConnectRequestsTotal: s.stats.connectRequests.Load(),
			RequestsFailedTotal:  s.stats.requestsFailed.Load(),
			BytesUpTotal:         s.stats.bytesUp.Load(),
			BytesDownTotal:       s.stats.bytesDown.Load(),
		},
		Runtime: statusRuntimeInfo{
			Goroutines:     runtime.NumGoroutine(),
			NumCPU:         runtime.GOMAXPROCS(0),
			HeapAllocBytes: ms.HeapAlloc,
		},
	}
	if sess.Connected {
		resp.Client = statusClientInfo{
			Connected:        true,
			SessionID:        sess.ID,
			RemoteAddr:       sess.RemoteAddr,
			ConnectedAt:      sess.ConnectedAt.Format(time.RFC3339),
			ConnectedSeconds: int64(now.Sub(sess.ConnectedAt).Seconds()),
		}
	}
	return resp
}

// countingReader 统计从底层读取的字节数。
type countingReader struct {
	r  io.Reader
	cb func(int64)
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.cb(int64(n))
	}
	return n, err
}

// countingReadCloser 统计读取字节数并透传 Close。
type countingReadCloser struct {
	io.ReadCloser
	cb func(int64)
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if n > 0 {
		c.cb(int64(n))
	}
	return n, err
}

func checkStatusAuth(r *http.Request, expected string) bool {
	for _, header := range []string{"Proxy-Authorization", "Authorization"} {
		got := r.Header.Get(header)
		if got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1 {
			return true
		}
	}
	return false
}

func serveStatus(w http.ResponseWriter, r *http.Request, expectedAuth string, src *statusSource) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "405 Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if expectedAuth != "" && !checkStatusAuth(r, expectedAuth) {
		w.Header().Set("WWW-Authenticate", `Basic realm="mac-egress-proxy status"`)
		http.Error(w, "401 Unauthorized", http.StatusUnauthorized)
		return
	}

	resp := src.snapshot()
	wantJSON := r.URL.Query().Get("format") == "json" || strings.Contains(r.Header.Get("Accept"), "application/json")

	var contentType string
	var buf bytes.Buffer
	if wantJSON {
		b, err := json.MarshalIndent(resp, "", "  ")
		if err != nil {
			http.Error(w, "500 Internal Server Error", http.StatusInternalServerError)
			return
		}
		buf.Write(b)
		buf.WriteByte('\n')
		contentType = "application/json; charset=utf-8"
	} else {
		if err := statusHTML.Execute(&buf, resp); err != nil {
			http.Error(w, "500 Internal Server Error", http.StatusInternalServerError)
			return
		}
		contentType = "text/html; charset=utf-8"
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(buf.Bytes())
}

var statusHTML = template.Must(template.New("status").Parse(`<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta http-equiv="refresh" content="5">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>mac-egress-proxy 状态</title>
<style>
:root{color-scheme:light dark}
*{box-sizing:border-box}
body{margin:0;font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;background:#f5f6f8;color:#1f2328}
main{max-width:860px;margin:0 auto;padding:24px 16px 40px}
h1{font-size:20px;margin:0 0 12px}
.badge{display:inline-block;padding:4px 12px;border-radius:999px;font-weight:600;font-size:13px;margin:0 0 18px}
.badge.ok{background:#dafbe1;color:#116329}
.badge.bad{background:#ffebe9;color:#a40e26}
.grid{display:grid;gap:14px;grid-template-columns:repeat(auto-fit,minmax(260px,1fr))}
section{background:#fff;border:1px solid #d0d7de;border-radius:10px;padding:14px 16px}
h2{font-size:13px;letter-spacing:.04em;color:#656d76;margin:0 0 10px}
dl{margin:0;display:grid;grid-template-columns:auto 1fr;gap:6px 12px}
dt{color:#656d76}
dd{margin:0;text-align:right;font-variant-numeric:tabular-nums;word-break:break-all}
.meta{color:#656d76;font-size:12px;margin-top:18px}
.meta a{color:inherit}
@media (prefers-color-scheme:dark){
body{background:#0d1117;color:#e6edf3}
section{background:#161b22;border-color:#30363d}
h2,dt,.meta{color:#8b949e}
.badge.ok{background:#12261e;color:#3fb950}
.badge.bad{background:#3d1418;color:#ff7b72}
}
</style>
</head>
<body>
<main>
<h1>mac-egress-proxy 状态</h1>
<p class="badge {{if .Client.Connected}}ok{{else}}bad{{end}}">{{if .Client.Connected}}客户端已连接{{else}}客户端未连接{{end}}</p>
<div class="grid">
<section>
<h2>服务端</h2>
<dl>
<dt>HTTP 代理监听</dt><dd>{{.Server.ProxyListen}}</dd>
<dt>隧道监听</dt><dd>{{.Server.TunnelListen}}</dd>
<dt>隧道 TLS</dt><dd>{{if .Server.TLS}}已启用{{else}}未启用{{end}}</dd>
<dt>代理鉴权</dt><dd>{{if .Server.ProxyAuthEnabled}}已启用{{else}}未启用{{end}}</dd>
<dt>会话策略</dt><dd>{{.Server.SessionPolicy}}</dd>
<dt>拨号超时</dt><dd>{{.Server.DialTimeoutSeconds}} 秒</dd>
<dt>启动时长</dt><dd>{{.UptimeSeconds}} 秒</dd>
<dt>版本</dt><dd>{{.Version}}</dd>
</dl>
</section>
<section>
<h2>客户端隧道</h2>
<dl>
<dt>连接状态</dt><dd>{{if .Client.Connected}}已连接{{else}}未连接{{end}}</dd>
<dt>会话号</dt><dd>{{.Client.SessionID}}</dd>
<dt>客户端地址</dt><dd>{{if .Client.RemoteAddr}}{{.Client.RemoteAddr}}{{else}}—{{end}}</dd>
<dt>连接时间</dt><dd>{{if .Client.ConnectedAt}}{{.Client.ConnectedAt}}{{else}}—{{end}}</dd>
<dt>已连接时长</dt><dd>{{if .Client.Connected}}{{.Client.ConnectedSeconds}} 秒{{else}}—{{end}}</dd>
</dl>
</section>
<section>
<h2>流量统计</h2>
<dl>
<dt>活跃连接</dt><dd>{{.Stats.ActiveConnections}}</dd>
<dt>HTTP 请求</dt><dd>{{.Stats.HTTPRequestsTotal}}</dd>
<dt>CONNECT 请求</dt><dd>{{.Stats.ConnectRequestsTotal}}</dd>
<dt>失败请求</dt><dd>{{.Stats.RequestsFailedTotal}}</dd>
<dt>上行字节（客户端 → 目标）</dt><dd>{{.Stats.BytesUpTotal}}</dd>
<dt>下行字节（目标 → 客户端）</dt><dd>{{.Stats.BytesDownTotal}}</dd>
</dl>
</section>
<section>
<h2>运行时</h2>
<dl>
<dt>Goroutine</dt><dd>{{.Runtime.Goroutines}}</dd>
<dt>GOMAXPROCS</dt><dd>{{.Runtime.NumCPU}}</dd>
<dt>堆内存</dt><dd>{{.Runtime.HeapAllocBytes}} 字节</dd>
<dt>更新时间</dt><dd>{{.Time}}</dd>
</dl>
</section>
</div>
<p class="meta">每 5 秒自动刷新 · <a href="?format=json">JSON</a></p>
</main>
</body>
</html>
`))
