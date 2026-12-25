package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestValidateTargetAndSanitize(t *testing.T) {
	valid := []string{
		"example.com:80",
		"example.com:443",
		"10.0.0.1:8080",
		"[::1]:443",
		"[2001:db8::1]:8443",
	}
	for _, v := range valid {
		if err := validateTarget(v); err != nil {
			t.Errorf("validateTarget(%q) unexpected error: %v", v, err)
		}
	}

	invalid := []string{
		"",
		"example.com",
		":443",
		"example.com:0",
		"example.com:70000",
		"example.com:abc",
		"example.com:80\r\nX-Injected: 1",
		"example.com:80\nfoo",
		"example.com :80",
		"[[::1]]:443",
	}
	for _, v := range invalid {
		if err := validateTarget(v); err == nil {
			t.Errorf("validateTarget(%q) expected error, got nil", v)
		}
	}

	sanitized := sanitizeErrLine("line1\r\nline2\tline3", 100)
	if strings.ContainsAny(sanitized, "\r\n\t") {
		t.Fatalf("sanitizeErrLine left control chars: %q", sanitized)
	}
	long := strings.Repeat("a", 600)
	if got := sanitizeErrLine(long, 100); len(got) != 100 {
		t.Fatalf("sanitizeErrLine length = %d, want 100", len(got))
	}
}

func TestNormalizeConnectTarget(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"example.com:443", "example.com:443", false},
		{"example.com", "example.com:443", false},
		{"[::1]:8443", "[::1]:8443", false},
		{"[::1]", "[::1]:443", false},
		{"::1", "[::1]:443", false},
		{"", "", true},
		{"bad host\r\n:443", "", true},
	}
	for _, tc := range cases {
		got, err := normalizeConnectTarget(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("normalizeConnectTarget(%q) expected error, got %q", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("normalizeConnectTarget(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("normalizeConnectTarget(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestResolveTokenFlag(t *testing.T) {
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "tok")
	if err := os.WriteFile(tokFile, []byte("from-file\n"), 0600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("MEP_TOKEN", "from-env")

	if got, err := resolveTokenFlag("from-flag", tokFile); err != nil || got != "from-flag" {
		t.Fatalf("flag priority failed: got %q, err %v", got, err)
	}
	if got, err := resolveTokenFlag("", tokFile); err != nil || got != "from-file" {
		t.Fatalf("file priority failed: got %q, err %v", got, err)
	}
	if got, err := resolveTokenFlag("", ""); err != nil || got != "from-env" {
		t.Fatalf("env fallback failed: got %q, err %v", got, err)
	}
	if _, err := resolveTokenFlag("bad token", ""); err == nil {
		t.Fatalf("expected error for whitespace token")
	}
	t.Setenv("MEP_TOKEN", "")
	if _, err := resolveTokenFlag("", ""); err == nil {
		t.Fatalf("expected error for empty token")
	}
}

func TestResolveServerFlag(t *testing.T) {
	t.Setenv("MEP_SERVER", "env.example:8892")
	if got := resolveServerFlag("flag.example:8880"); got != "flag.example:8880" {
		t.Fatalf("flag priority failed: got %q", got)
	}
	if got := resolveServerFlag(""); got != "env.example:8892" {
		t.Fatalf("env fallback failed: got %q", got)
	}
	t.Setenv("MEP_SERVER", "  trimmed.example:8880  ")
	if got := resolveServerFlag(""); got != "trimmed.example:8880" {
		t.Fatalf("env trim failed: got %q", got)
	}
	t.Setenv("MEP_SERVER", "")
	if got := resolveServerFlag(""); got != "" {
		t.Fatalf("expected empty, got %q", got)
	}
}

func TestParseUpstream(t *testing.T) {
	d, err := parseUpstream("", false, 5*time.Second, false)
	if err != nil || d.proxyURL != nil {
		t.Fatalf("direct parse failed: %v, %+v", err, d)
	}

	d, err = parseUpstream("http://alice:s3cr3t@proxy.example.com", false, 5*time.Second, false)
	if err != nil {
		t.Fatalf("parseUpstream default port failed: %v", err)
	}
	if d.proxyAddr != "proxy.example.com:80" {
		t.Fatalf("proxyAddr = %q, want proxy.example.com:80", d.proxyAddr)
	}
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:s3cr3t"))
	if d.proxyAuthHdr != wantAuth {
		t.Fatalf("proxyAuthHdr = %q, want %q", d.proxyAuthHdr, wantAuth)
	}
	if strings.Contains(d.String(), "s3cr3t") || strings.Contains(d.String(), "alice") {
		t.Fatalf("String() leaked credentials: %q", d.String())
	}

	d, err = parseUpstream("https://proxy.example.com", true, 5*time.Second, false)
	if err != nil || d.proxyAddr != "proxy.example.com:443" {
		t.Fatalf("https default port failed: %v, %+v", err, d)
	}

	if _, err := parseUpstream("http://proxy.example.com:8080", false, 0, false); err == nil {
		t.Fatalf("expected error for zero timeout")
	}
	if _, err := parseUpstream("socks5://127.0.0.1:1080", false, 5*time.Second, false); err == nil {
		t.Fatalf("expected error for unsupported scheme")
	}
}

func TestSSRFBlocking(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	dBlocked, err := parseUpstream("", false, 3*time.Second, false)
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	for _, target := range []string{
		ln.Addr().String(),
		"localhost:" + port,
		"[::1]:" + port,
		"169.254.169.254:80",
		"0.0.0.0:80",
	} {
		if c, err := dBlocked.Dial(context.Background(), target); err == nil {
			_ = c.Close()
			t.Errorf("expected SSRF dial to %q to be blocked", target)
		}
	}

	dAllowed, err := parseUpstream("", false, 3*time.Second, true)
	if err != nil {
		t.Fatal(err)
	}
	c, err := dAllowed.Dial(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatalf("allowLoopback=true should allow dialing %s, got: %v", ln.Addr(), err)
	}
	_ = c.Close()
}

// startTestProxyPair 启动一对 server + client，等待隧道就绪后返回代理地址与清理函数。
func startTestProxyPair(t *testing.T, srvCfg ServerConfig, cliCfg ClientConfig) (proxyAddr string, cancel func()) {
	t.Helper()

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tunnelLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = proxyLn.Close()
		t.Fatal(err)
	}

	ctx, ctxCancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = runServerWithListeners(ctx, srvCfg, proxyLn, tunnelLn)
	}()

	cliCfg.Server = tunnelLn.Addr().String()
	go func() {
		defer wg.Done()
		_ = runClient(ctx, cliCfg)
	}()

	// 等待隧道就绪：用代理探活（非代理请求返 400 或代理请求不返 "no client connected"）
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", proxyLn.Addr().String(), 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			// 再等 client 建连成功一小会儿
			time.Sleep(80 * time.Millisecond)
			break
		}
		time.Sleep(30 * time.Millisecond)
	}

	// 进一步探测直至不是 "no client connected"
	probeTarget, _ := net.Listen("tcp", "127.0.0.1:0")
	defer probeTarget.Close()
	go func() {
		for {
			c, err := probeTarget.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	if cliCfg.Dial != nil && cliCfg.Dial.allowLoopback {
		for time.Now().Before(deadline) {
			req, _ := http.NewRequest(http.MethodConnect, "http://"+probeTarget.Addr().String(), nil)
			req.Host = probeTarget.Addr().String()
			if srvCfg.ProxyAuth != "" {
				req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(srvCfg.ProxyAuth)))
			}
			c, err := net.DialTimeout("tcp", proxyLn.Addr().String(), 200*time.Millisecond)
			if err == nil {
				_ = req.Write(c)
				br := bufio.NewReader(c)
				resp, rerr := http.ReadResponse(br, req)
				_ = c.Close()
				if rerr == nil && resp.StatusCode == http.StatusOK {
					break
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
	} else {
		time.Sleep(200 * time.Millisecond)
	}

	return proxyLn.Addr().String(), func() {
		ctxCancel()
		wg.Wait()
	}
}

func TestEndToEndHTTPProxyAndAuthAndHeaders(t *testing.T) {
	var gotProxyAuth, gotCustomHop, gotAcceptEnc string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotProxyAuth = r.Header.Get("Proxy-Authorization")
		gotCustomHop = r.Header.Get("X-Custom-Hop")
		gotAcceptEnc = r.Header.Get("Accept-Encoding")
		w.Header().Set("X-Origin", "ok")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello-proxy"))
	}))
	defer target.Close()

	dial, err := parseUpstream("", false, 5*time.Second, true)
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr, stop := startTestProxyPair(t,
		ServerConfig{Token: "tok123", ProxyAuth: "bob:pass123", DialTimeout: 5 * time.Second},
		ClientConfig{Token: "tok123", Dial: dial, MaxStreams: 32},
	)
	defer stop()

	// 1. 无代理鉴权 -> 407
	noAuthProxy, _ := url.Parse("http://" + proxyAddr)
	noAuthClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(noAuthProxy)}}
	resp, err := noAuthClient.Get(target.URL)
	if err != nil {
		t.Fatalf("noAuth request error: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("noAuth status = %d, want 407", resp.StatusCode)
	}

	// 2. 正确鉴权 + 验证 hop-by-hop 头剥离 + 不自动注入 Accept-Encoding: gzip
	authProxy, _ := url.Parse("http://bob:pass123@" + proxyAddr)
	authClient := &http.Client{Transport: &http.Transport{
		Proxy:              http.ProxyURL(authProxy),
		DisableCompression: true,
	}}
	req, _ := http.NewRequest(http.MethodGet, target.URL, nil)
	req.Header.Set("Connection", "X-Custom-Hop")
	req.Header.Set("X-Custom-Hop", "secret-hop")
	resp, err = authClient.Do(req)
	if err != nil {
		t.Fatalf("auth request error: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK || string(body) != "hello-proxy" {
		t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, string(body))
	}
	if gotProxyAuth != "" {
		t.Fatalf("Proxy-Authorization leaked to origin: %q", gotProxyAuth)
	}
	if gotCustomHop != "" {
		t.Fatalf("Connection-listed hop header leaked to origin: %q", gotCustomHop)
	}
	if gotAcceptEnc != "" {
		t.Fatalf("proxy injected Accept-Encoding=%q (DisableCompression broken)", gotAcceptEnc)
	}

	// 2b. 用原始 TCP 目标发真实带 Connection: X-Resp-Hop 的响应，验证代理剥离响应逐跳头
	rawTargetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawTargetLn.Close()
	go func() {
		c, err := rawTargetLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = http.ReadRequest(bufio.NewReader(c))
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nConnection: X-Resp-Hop, Keep-Alive\r\nX-Resp-Hop: should-strip\r\nKeep-Alive: timeout=5\r\nX-Keep: yes\r\nContent-Length: 2\r\n\r\nok"))
	}()
	resp2, err := authClient.Get("http://" + rawTargetLn.Addr().String() + "/raw")
	if err != nil {
		t.Fatalf("raw hop target request failed: %v", err)
	}
	_, _ = io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.Header.Get("X-Resp-Hop") != "" || resp2.Header.Get("Keep-Alive") != "" {
		t.Fatalf("response hop headers leaked: X-Resp-Hop=%q Keep-Alive=%q",
			resp2.Header.Get("X-Resp-Hop"), resp2.Header.Get("Keep-Alive"))
	}
	if resp2.Header.Get("X-Keep") != "yes" {
		t.Fatalf("end-to-end header X-Keep lost: %q", resp2.Header.Get("X-Keep"))
	}

	// 3. 直接发相对路径请求给代理端口 -> 400
	directReq, _ := http.NewRequest(http.MethodGet, "http://"+proxyAddr+"/relative", nil)
	directReq.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("bob:pass123")))
	resp, err = (&http.Client{}).Do(directReq)
	if err != nil {
		t.Fatalf("direct relative request error: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("relative request status = %d, want 400", resp.StatusCode)
	}
}

func TestEndToEndStreamingFlush(t *testing.T) {
	firstChunkSeen := make(chan struct{})
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl := w.(http.Flusher)
		_, _ = w.Write([]byte("data: part1\n\n"))
		fl.Flush()
		// 等待客户端确认已实时收到 part1 后再发 part2，验证代理未缓冲卡住
		select {
		case <-firstChunkSeen:
			_, _ = w.Write([]byte("data: part2\n\n"))
			fl.Flush()
		case <-time.After(3 * time.Second):
		}
	}))
	defer target.Close()

	dial, _ := parseUpstream("", false, 5*time.Second, true)
	proxyAddr, stop := startTestProxyPair(t,
		ServerConfig{Token: "tok-stream", DialTimeout: 5 * time.Second},
		ClientConfig{Token: "tok-stream", Dial: dial, MaxStreams: 32},
	)
	defer stop()

	proxyURL, _ := url.Parse("http://" + proxyAddr)
	cli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := cli.Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	br := bufio.NewReader(resp.Body)
	line1, err := br.ReadString('\n')
	if err != nil || strings.TrimSpace(line1) != "data: part1" {
		t.Fatalf("failed to receive first SSE chunk immediately: line=%q err=%v", line1, err)
	}
	close(firstChunkSeen)

	rest, err := io.ReadAll(br)
	if err != nil || !strings.Contains(string(rest), "data: part2") {
		t.Fatalf("failed to receive second SSE chunk: rest=%q err=%v", string(rest), err)
	}
}

// TestEndToEndCONNECTHalfClose 验证 TCP 半关闭（客户端先 CloseWrite 发 FIN，目标收到 EOF 后再回数据）不被截断。
func TestEndToEndCONNECTHalfClose(t *testing.T) {
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()

	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				// 一直读到客户端半关闭 EOF，然后才把响应发回去
				reqData, err := io.ReadAll(c)
				if err != nil {
					return
				}
				_, _ = c.Write([]byte("ECHO:" + string(reqData)))
			}(c)
		}
	}()

	dial, _ := parseUpstream("", false, 5*time.Second, true)
	proxyAddr, stop := startTestProxyPair(t,
		ServerConfig{Token: "tok-hc", DialTimeout: 5 * time.Second},
		ClientConfig{Token: "tok-hc", Dial: dial, MaxStreams: 32},
	)
	defer stop()

	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	targetAddr := targetLn.Addr().String()
	_, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT failed: resp=%v err=%v", resp, err)
	}

	// 写入数据并立即半关闭写端（发 FIN）
	if _, err := conn.Write([]byte("half-close-payload")); err != nil {
		t.Fatal(err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}

	got, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("read after half-close failed: %v", err)
	}
	if string(got) != "ECHO:half-close-payload" {
		t.Fatalf("half-close response truncated/corrupted: got %q", string(got))
	}
}

func TestEndToEndTunnelTLSWithPin(t *testing.T) {
	srvTLS, fp, err := buildServerTLSConfig(serverTLSOptions{SelfSigned: true})
	if err != nil || srvTLS == nil || fp == "" {
		t.Fatalf("buildServerTLSConfig failed: err=%v fp=%q", err, fp)
	}

	// 错误指纹应拒绝连接
	badPinCfg, err := buildClientTLSConfig("127.0.0.1:8892", clientTLSOptions{
		Enabled:   true,
		PinSHA256: strings.Repeat("0", 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	badLn, _ := net.Listen("tcp", "127.0.0.1:0")
	tlsLn := tls.NewListener(badLn, srvTLS)
	go func() {
		c, err := tlsLn.Accept()
		if err == nil {
			_ = c.(*tls.Conn).Handshake()
			_ = c.Close()
		}
	}()
	c, err := tls.Dial("tcp", badLn.Addr().String(), badPinCfg)
	if err == nil {
		_ = c.Close()
		t.Fatalf("expected bad TLS pin to fail handshake")
	}
	_ = tlsLn.Close()

	// 正确指纹端到端通信成功
	goodPinCfg, err := buildClientTLSConfig("127.0.0.1:8892", clientTLSOptions{
		Enabled:   true,
		PinSHA256: fp,
	})
	if err != nil {
		t.Fatal(err)
	}

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("via-tls-tunnel"))
	}))
	defer target.Close()

	dial, _ := parseUpstream("", false, 5*time.Second, true)
	proxyAddr, stop := startTestProxyPair(t,
		ServerConfig{Token: "tok-tls", DialTimeout: 5 * time.Second, TLSConfig: srvTLS},
		ClientConfig{Token: "tok-tls", Dial: dial, MaxStreams: 16, TLSConfig: goodPinCfg},
	)
	defer stop()

	proxyURL, _ := url.Parse("http://" + proxyAddr)
	cli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := cli.Get(target.URL)
	if err != nil {
		t.Fatalf("request over TLS tunnel failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "via-tls-tunnel" {
		t.Fatalf("got %q, want via-tls-tunnel", string(body))
	}
}

func TestEndToEndUpstreamBasicAuth(t *testing.T) {
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("u1:p1"))

	// 模拟需要 Basic 鉴权的上游 CONNECT 代理
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.Method != http.MethodConnect || req.Header.Get("Proxy-Authorization") != wantAuth {
					_, _ = c.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"))
					return
				}
				dst, err := net.DialTimeout("tcp", req.Host, 3*time.Second)
				if err != nil {
					_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
					return
				}
				_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				var cc io.ReadWriteCloser = c
				if br.Buffered() > 0 {
					cc = &connWithReader{Conn: c, r: br}
				}
				pipeBoth(cc, dst)
			}(c)
		}
	}()

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("via-auth-upstream"))
	}))
	defer target.Close()

	dial, err := parseUpstream("http://u1:p1@"+upLn.Addr().String(), false, 5*time.Second, true)
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr, stop := startTestProxyPair(t,
		ServerConfig{Token: "tok-up", DialTimeout: 5 * time.Second},
		ClientConfig{Token: "tok-up", Dial: dial, MaxStreams: 16},
	)
	defer stop()

	proxyURL, _ := url.Parse("http://" + proxyAddr)
	cli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := cli.Get(target.URL)
	if err != nil {
		t.Fatalf("request via auth upstream failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "via-auth-upstream" {
		t.Fatalf("got %q, want via-auth-upstream", string(body))
	}
}

func TestAuthRateLimiterAndSessionPolicyReject(t *testing.T) {
	rl := newAuthRateLimiter()
	for i := 0; i < 4; i++ {
		rl.recordFailure("1.2.3.4")
		if ok, _ := rl.allow("1.2.3.4"); !ok {
			t.Fatalf("unexpected block at failure #%d", i+1)
		}
	}
	rl.recordFailure("1.2.3.4") // 第 5 次触发限流
	if ok, _ := rl.allow("1.2.3.4"); ok {
		t.Fatalf("expected IP to be rate-limited after 5 failures")
	}
	rl.recordSuccess("1.2.3.4")
	if ok, _ := rl.allow("1.2.3.4"); !ok {
		t.Fatalf("expected IP to be unblocked after recordSuccess")
	}

	// 验证 session-policy=reject 拒绝第二个活跃连接
	dial, _ := parseUpstream("", false, 5*time.Second, true)
	proxyLn, _ := net.Listen("tcp", "127.0.0.1:0")
	tunnelLn, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = runServerWithListeners(ctx, ServerConfig{
			Token:         "tok-rej",
			DialTimeout:   5 * time.Second,
			SessionPolicy: "reject",
		}, proxyLn, tunnelLn)
	}()

	c1Ctx, c1Cancel := context.WithCancel(ctx)
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = runClient(c1Ctx, ClientConfig{Server: tunnelLn.Addr().String(), Token: "tok-rej", Dial: dial})
	}()
	time.Sleep(150 * time.Millisecond)

	// 第二个客户端直连 clientOnce，应被服务端立即关闭返回错误
	_, err := clientOnce(ctx, ClientConfig{Server: tunnelLn.Addr().String(), Token: "tok-rej", Dial: dial})
	if err == nil {
		t.Fatalf("expected second client to be rejected when session-policy=reject")
	}

	c1Cancel()
	cancel()
	wg.Wait()
}

func TestClientMaxStreamsLimit(t *testing.T) {
	// 目标服务保持连接直到 gate 关闭，从而稳态占满 MaxStreams=1
	gate := make(chan struct{})
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				<-gate
			}(c)
		}
	}()

	dial, _ := parseUpstream("", false, 5*time.Second, true)
	proxyAddr, stop := startTestProxyPair(t,
		ServerConfig{Token: "tok-ms", DialTimeout: 5 * time.Second},
		ClientConfig{Token: "tok-ms", Dial: dial, MaxStreams: 1},
	)
	defer func() {
		close(gate)
		stop()
	}()

	// 建立第 1 条 CONNECT 占住唯一额度
	c1, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	tAddr := targetLn.Addr().String()
	_, _ = fmt.Fprintf(c1, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", tAddr, tAddr)
	resp1, err := http.ReadResponse(bufio.NewReader(c1), &http.Request{Method: http.MethodConnect})
	if err != nil || resp1.StatusCode != http.StatusOK {
		t.Fatalf("first CONNECT failed: resp=%v err=%v", resp1, err)
	}

	// 第 2 条并发 CONNECT 应被客户端拒绝（502 + too many concurrent streams）
	c2, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_, _ = fmt.Fprintf(c2, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", tAddr, tAddr)
	resp2, err := http.ReadResponse(bufio.NewReader(c2), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("second CONNECT read failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadGateway || !strings.Contains(string(body2), "too many concurrent streams") {
		t.Fatalf("expected 502 with max streams error, got status=%d body=%q", resp2.StatusCode, string(body2))
	}
}

