package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
)

// ServerConfig 服务端运行参数。
type ServerConfig struct {
	ProxyListen    string
	TunnelListen   string
	Token          string
	ProxyAuth      string // 可选 "user:pass"，非空时强制 Proxy-Authorization Basic 鉴权
	DialTimeout    time.Duration
	SessionPolicy  string      // "replace"（默认）或 "reject"
	TLSConfig      *tls.Config // 可选，非 nil 时在隧道端口启用 TLS
	ProxyTLSConfig *tls.Config // 可选，非 nil 时在代理端口同时支持 HTTPS 代理（TLS）与明文 HTTP 代理
}

// sessionHolder 保存当前客户端 tunnel session，并提供生命周期与替换追踪。
type sessionHolder struct {
	mu            sync.Mutex
	sess          *yamux.Session
	id            uint64
	remoteAddr    string
	connectedAt   time.Time
	lastReplaceAt time.Time
	rapidReplaces int
}

func (h *sessionHolder) set(s *yamux.Session, remoteAddr, policy string) (id uint64, accepted bool) {
	now := time.Now()
	h.mu.Lock()
	old := h.sess
	oldID := h.id
	oldAddr := h.remoteAddr
	oldActive := old != nil && !old.IsClosed()

	if policy == "reject" && oldActive {
		h.mu.Unlock()
		return 0, false
	}

	h.id++
	id = h.id
	h.sess = s
	h.remoteAddr = remoteAddr
	h.connectedAt = now

	var warnRapid bool
	if oldActive {
		if !h.lastReplaceAt.IsZero() && now.Sub(h.lastReplaceAt) < 15*time.Second {
			h.rapidReplaces++
		} else {
			h.rapidReplaces = 1
		}
		h.lastReplaceAt = now
		warnRapid = h.rapidReplaces >= 3
	}
	h.mu.Unlock()

	if old != nil && old != s {
		if oldActive {
			log.Printf("replacing active client session #%d (%s) with #%d (%s)", oldID, oldAddr, id, remoteAddr)
			if warnRapid {
				log.Printf("WARNING: client sessions are replacing each other rapidly (%d times in <15s); check for duplicate client instances or use -session-policy reject", h.rapidReplaces)
			}
		}
		_ = old.GoAway()
		_ = old.Close()
	}
	return id, true
}

func (h *sessionHolder) clearIfMatch(s *yamux.Session) {
	h.mu.Lock()
	if h.sess == s {
		h.sess = nil
	}
	h.mu.Unlock()
}

func (h *sessionHolder) snapshot() sessionSnapshot {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sess == nil || h.sess.IsClosed() {
		return sessionSnapshot{}
	}
	return sessionSnapshot{
		Connected:   true,
		ID:          h.id,
		RemoteAddr:  h.remoteAddr,
		ConnectedAt: h.connectedAt,
	}
}

func (h *sessionHolder) get() *yamux.Session {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sess == nil || h.sess.IsClosed() {
		return nil
	}
	return h.sess
}

func (h *sessionHolder) closeAll() {
	h.mu.Lock()
	s := h.sess
	h.sess = nil
	h.mu.Unlock()
	if s != nil {
		_ = s.GoAway()
		_ = s.Close()
	}
}

// authRateLimiter 按源 IP 限制隧道握手爆破。
type authRateLimiter struct {
	mu      sync.Mutex
	entries map[string]*authFailEntry
}

type authFailEntry struct {
	fails      int
	blockedTil time.Time
	lastSeen   time.Time
}

func newAuthRateLimiter() *authRateLimiter {
	return &authRateLimiter{entries: make(map[string]*authFailEntry)}
}

func (l *authRateLimiter) allow(ip string) (bool, time.Duration) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[ip]
	if !ok {
		return true, 0
	}
	if now.Before(e.blockedTil) {
		return false, time.Until(e.blockedTil)
	}
	return true, 0
}

func (l *authRateLimiter) recordFailure(ip string) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) > 1024 {
		for k, v := range l.entries {
			if now.Sub(v.lastSeen) > 10*time.Minute {
				delete(l.entries, k)
			}
		}
	}
	e, ok := l.entries[ip]
	if !ok {
		e = &authFailEntry{}
		l.entries[ip] = e
	}
	if now.Sub(e.lastSeen) > 5*time.Minute {
		e.fails = 0
	}
	e.fails++
	e.lastSeen = now
	if e.fails >= 5 {
		shift := e.fails - 5
		if shift > 4 {
			shift = 4
		}
		ban := (5 * time.Second) << shift // 5s, 10s, 20s, 40s, 80s(上限60s)
		if ban > 60*time.Second {
			ban = 60 * time.Second
		}
		e.blockedTil = now.Add(ban)
	}
}

func (l *authRateLimiter) recordSuccess(ip string) {
	l.mu.Lock()
	delete(l.entries, ip)
	l.mu.Unlock()
}

// dialViaTunnel 通过当前 client 隧道拨号到 target（host:port），支持 ctx 取消。
func dialViaTunnel(ctx context.Context, h *sessionHolder, target string, timeout time.Duration) (*yamux.Stream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sess := h.get()
	if sess == nil {
		return nil, errors.New("no client connected")
	}
	st, err := sess.OpenStream()
	if err != nil {
		return nil, fmt.Errorf("open stream: %w", err)
	}
	if err := streamDial(ctx, st, target, timeout); err != nil {
		_ = st.Close()
		return nil, err
	}
	return st, nil
}

func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// autoTLSListener 在同一端口同时接受明文 HTTP 代理和 TLS（HTTPS 代理）连接：
// 通过读取首字节区分（0x16 为 TLS ClientHello，其余按明文 HTTP 处理）。
type autoTLSListener struct {
	net.Listener
	cfg *tls.Config
}

type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *peekedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (l *autoTLSListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		br := bufio.NewReader(c)
		first, err := br.Peek(1)
		_ = c.SetReadDeadline(time.Time{})
		if err != nil {
			_ = c.Close()
			continue
		}
		pc := &peekedConn{Conn: c, r: br}
		if first[0] == 0x16 {
			return tls.Server(pc, l.cfg), nil
		}
		return pc, nil
	}
}

// listenTCP 监听 TCP 地址；显式指定 0.0.0.0 时强制 IPv4 wildcard（否则 Go 会绑成双栈 [::]）。
func listenTCP(addr string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(addr)
	if err == nil && host == "0.0.0.0" {
		return net.Listen("tcp4", addr)
	}
	return net.Listen("tcp", addr)
}

func runServer(ctx context.Context, cfg ServerConfig) error {
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 20 * time.Second
	}
	if cfg.SessionPolicy == "" {
		cfg.SessionPolicy = "replace"
	}
	if cfg.SessionPolicy != "replace" && cfg.SessionPolicy != "reject" {
		return fmt.Errorf("invalid -session-policy %q (want replace or reject)", cfg.SessionPolicy)
	}

	rawTunnelLn, err := listenTCP(cfg.TunnelListen)
	if err != nil {
		return fmt.Errorf("listen tunnel %s: %w", cfg.TunnelListen, err)
	}
	proxyLn, err := listenTCP(cfg.ProxyListen)
	if err != nil {
		_ = rawTunnelLn.Close()
		return fmt.Errorf("listen proxy %s: %w", cfg.ProxyListen, err)
	}
	return runServerWithListeners(ctx, cfg, proxyLn, rawTunnelLn)
}

func runServerWithListeners(ctx context.Context, cfg ServerConfig, proxyLn, rawTunnelLn net.Listener) error {
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 20 * time.Second
	}
	if cfg.SessionPolicy == "" {
		cfg.SessionPolicy = "replace"
	}

	var expectedProxyAuth string
	if cfg.ProxyAuth != "" {
		expectedProxyAuth = "Basic " + base64.StdEncoding.EncodeToString([]byte(cfg.ProxyAuth))
	} else if !isLoopbackListenAddr(proxyLn.Addr().String()) {
		log.Printf("WARNING: http proxy listening on non-loopback address %s WITHOUT -proxy-auth; any reachable host can use this proxy", proxyLn.Addr())
	}

	tln := rawTunnelLn
	if cfg.TLSConfig != nil {
		tln = tls.NewListener(rawTunnelLn, cfg.TLSConfig)
	}
	defer tln.Close()

	holder := &sessionHolder{}
	defer holder.closeAll()

	stats := newServerStats()
	statusSrc := &statusSource{
		meta: serverMeta{
			ProxyListen:      proxyLn.Addr().String(),
			TunnelListen:     tln.Addr().String(),
			TLSEnabled:       cfg.TLSConfig != nil,
			ProxyTLS:         cfg.ProxyTLSConfig != nil,
			ProxyAuthEnabled: expectedProxyAuth != "",
			SessionPolicy:    cfg.SessionPolicy,
			DialTimeout:      cfg.DialTimeout,
		},
		stats:  stats,
		holder: holder,
	}

	limiter := newAuthRateLimiter()
	handshakeSem := make(chan struct{}, 64)

	tlsLabel := "plain TCP"
	if cfg.TLSConfig != nil {
		tlsLabel = "TLS"
	}
	log.Printf("tunnel listening on %s (%s, session-policy: %s)", tln.Addr(), tlsLabel, cfg.SessionPolicy)

	// ---- 隧道 Accept 循环（临时错误退避重试，绝不静默死亡）----
	go func() {
		retryDelay := 50 * time.Millisecond
		for {
			c, err := tln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
					return
				}
				log.Printf("tunnel accept error: %v (retrying in %s)", err, retryDelay)
				timer := time.NewTimer(retryDelay)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
				retryDelay *= 2
				if retryDelay > time.Second {
					retryDelay = time.Second
				}
				continue
			}
			retryDelay = 50 * time.Millisecond

			select {
			case handshakeSem <- struct{}{}:
			default:
				log.Printf("tunnel handshake rejected from %s: too many concurrent handshakes", c.RemoteAddr())
				_ = c.Close()
				continue
			}

			go func(c net.Conn) {
				defer func() { <-handshakeSem }()
				remote := c.RemoteAddr().String()
				ip, _, _ := net.SplitHostPort(remote)
				if ip == "" {
					ip = remote
				}
				if ok, wait := limiter.allow(ip); !ok {
					log.Printf("tunnel handshake rate-limited from %s (retry after %s)", remote, wait.Round(time.Second))
					_ = c.Close()
					return
				}
				if err := tunnelHandshakeServer(c, cfg.Token); err != nil {
					limiter.recordFailure(ip)
					log.Printf("tunnel handshake from %s: %v", remote, err)
					_ = c.Close()
					return
				}
				limiter.recordSuccess(ip)

				sess, err := yamux.Server(c, newYamuxConfig())
				if err != nil {
					log.Printf("yamux server (%s): %v", remote, err)
					_ = c.Close()
					return
				}
				id, accepted := holder.set(sess, remote, cfg.SessionPolicy)
				if !accepted {
					log.Printf("client from %s rejected: an active session already exists (-session-policy reject)", remote)
					_ = sess.Close()
					return
				}
				log.Printf("client session #%d connected from %s (yamux session ready)", id, remote)
				go func(id uint64, s *yamux.Session, addr string) {
					<-s.CloseChan()
					holder.clearIfMatch(s)
					log.Printf("client session #%d disconnected (%s)", id, addr)
				}(id, sess, remote)
			}(c)
		}
	}()

	// ---- HTTP 代理 ----
	transport := &http.Transport{
		DisableKeepAlives:     true,
		DisableCompression:    true, // 透明代理，避免自动 gzip 解压篡改 Content-Length/Content-Encoding
		ResponseHeaderTimeout: 60 * time.Second,
		DialContext: func(reqCtx context.Context, network, addr string) (net.Conn, error) {
			return dialViaTunnel(reqCtx, holder, addr, cfg.DialTimeout)
		},
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 直接请求（非代理绝对 URI）的 /status 由状态页处理，不影响经代理转发到上游的 /status。
		if r.URL.Host == "" && r.URL.Path == "/status" {
			serveStatus(w, r, expectedProxyAuth, statusSrc)
			return
		}
		if expectedProxyAuth != "" && !checkProxyAuth(r, expectedProxyAuth) {
			w.Header().Set("Proxy-Authenticate", `Basic realm="mac-egress-proxy"`)
			http.Error(w, "407 Proxy Authentication Required", http.StatusProxyAuthRequired)
			return
		}
		stats.activeConns.Add(1)
		defer stats.activeConns.Add(-1)
		if r.Method == http.MethodConnect {
			stats.connectRequests.Add(1)
			serveConnect(w, r, holder, cfg.DialTimeout, stats)
			return
		}
		stats.httpRequests.Add(1)
		serveHTTP(w, r, transport, stats)
	})

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	// 监听优雅关闭信号
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		log.Printf("shutting down server...")
		_ = tln.Close()
		holder.closeAll()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	pln := proxyLn
	proxyLabel := ""
	if cfg.ProxyTLSConfig != nil {
		pln = &autoTLSListener{Listener: proxyLn, cfg: cfg.ProxyTLSConfig}
		proxyLabel = " (HTTP + HTTPS)"
	}
	log.Printf("http proxy listening on %s%s", proxyLn.Addr(), proxyLabel)
	err := srv.Serve(pln)
	if errors.Is(err, http.ErrServerClosed) {
		<-shutdownDone
		return nil
	}
	return err
}

func checkProxyAuth(r *http.Request, expected string) bool {
	got := r.Header.Get("Proxy-Authorization")
	if got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}

// normalizeConnectTarget 解析 CONNECT 目标，正确处理 IPv4、域名与带/不带端口的 IPv6（如 [::1]）。
func normalizeConnectTarget(host string) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", errors.New("empty CONNECT host")
	}
	if h, p, err := net.SplitHostPort(host); err == nil {
		if h == "" || p == "" {
			return "", fmt.Errorf("invalid CONNECT host %q", host)
		}
		target := net.JoinHostPort(h, p)
		return target, validateTarget(target)
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	target := net.JoinHostPort(host, "443")
	return target, validateTarget(target)
}

// serveConnect 处理 CONNECT（HTTPS 或其他 TCP 隧道）。
func serveConnect(w http.ResponseWriter, r *http.Request, holder *sessionHolder, dialTimeout time.Duration, stats *serverStats) {
	fail := func() {
		if stats != nil {
			stats.requestsFailed.Add(1)
		}
	}
	target, err := normalizeConnectTarget(r.Host)
	if err != nil {
		fail()
		http.Error(w, "400 Bad Request: "+err.Error(), http.StatusBadRequest)
		return
	}
	stream, err := dialViaTunnel(r.Context(), holder, target, dialTimeout)
	if err != nil {
		fail()
		log.Printf("CONNECT %s: %v", target, err)
		http.Error(w, "502 Bad Gateway: "+err.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		fail()
		_ = stream.Close()
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		fail()
		_ = stream.Close()
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		fail()
		_ = conn.Close()
		_ = stream.Close()
		return
	}
	_ = conn.SetWriteDeadline(time.Time{})

	// 仅在 bufio.Reader 确实预读了数据时才包装，避免无谓拷贝并保留底层 TCPConn 能力
	var clientConn io.ReadWriteCloser = conn
	if rw.Reader.Buffered() > 0 {
		clientConn = &connWithReader{Conn: conn, r: rw.Reader}
	}
	var hooks pipeHooks
	if stats != nil {
		hooks.aToB = func(n int64) { stats.bytesUp.Add(uint64(n)) }
		hooks.bToA = func(n int64) { stats.bytesDown.Add(uint64(n)) }
	}
	pipeBothWith(clientConn, stream, hooks)
}

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

// removeHopByHopHeaders 按 RFC 9110 删除逐跳头及 Connection 头里列出的自定义头。
func removeHopByHopHeaders(h http.Header) {
	for _, v := range h.Values("Connection") {
		for _, f := range strings.Split(v, ",") {
			if name := strings.TrimSpace(f); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
}

// serveHTTP 处理普通 HTTP 代理请求（要求绝对 URI）。
func serveHTTP(w http.ResponseWriter, r *http.Request, transport *http.Transport, stats *serverStats) {
	fail := func() {
		if stats != nil {
			stats.requestsFailed.Add(1)
		}
	}
	if r.URL.Host == "" {
		fail()
		http.Error(w, "400 Bad Request: this is an HTTP proxy; use absolute URI or CONNECT", http.StatusBadRequest)
		return
	}
	if r.URL.Scheme != "" && r.URL.Scheme != "http" && r.URL.Scheme != "https" {
		fail()
		http.Error(w, "400 Bad Request: unsupported URL scheme "+r.URL.Scheme, http.StatusBadRequest)
		return
	}

	out := r.Clone(r.Context())
	out.RequestURI = ""
	removeHopByHopHeaders(out.Header)
	out.Header.Set("Connection", "close")
	if out.URL.Scheme == "" {
		out.URL.Scheme = "http"
	}
	if stats != nil && out.Body != nil && out.Body != http.NoBody {
		out.Body = &countingReadCloser{
			ReadCloser: out.Body,
			cb:         func(n int64) { stats.bytesUp.Add(uint64(n)) },
		}
	}

	resp, err := transport.RoundTrip(out)
	if err != nil {
		fail()
		log.Printf("HTTP %s %s: %v", r.Method, r.URL, err)
		http.Error(w, "502 Bad Gateway: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	respHeaders := resp.Header.Clone()
	removeHopByHopHeaders(respHeaders)
	for k, vs := range respHeaders {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	// 若上游响应声明了 Trailer，提前注册到响应头
	for k := range resp.Trailer {
		w.Header().Add("Trailer", k)
	}
	var bodyReader io.Reader = resp.Body
	if stats != nil {
		bodyReader = &countingReader{r: resp.Body, cb: func(n int64) { stats.bytesDown.Add(uint64(n)) }}
	}
	w.WriteHeader(resp.StatusCode)

	if shouldStreamFlush(resp) {
		copyWithFlush(w, bodyReader)
	} else {
		_, _ = io.Copy(w, bodyReader)
	}

	for k, vs := range resp.Trailer {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
}

func shouldStreamFlush(resp *http.Response) bool {
	if resp.ContentLength < 0 {
		return true
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return strings.Contains(ct, "text/event-stream")
}

func copyWithFlush(w http.ResponseWriter, src io.Reader) {
	flusher, canFlush := w.(http.Flusher)
	if !canFlush {
		_, _ = io.Copy(w, src)
		return
	}
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			flusher.Flush()
		}
		if err != nil {
			return
		}
	}
}
