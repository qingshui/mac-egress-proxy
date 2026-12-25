package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func directHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{Proxy: nil},
		Timeout:   5 * time.Second,
	}
}

func doDirectRequest(t *testing.T, client *http.Client, req *http.Request) (*http.Response, []byte) {
	t.Helper()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL.String(), err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read %s %s: %v", req.Method, req.URL.String(), err)
	}
	return resp, body
}

func doDirectGet(t *testing.T, client *http.Client, rawURL string, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return doDirectRequest(t, client, req)
}

func startServerOnly(t *testing.T, cfg ServerConfig) (proxyAddr string, stop func()) {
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
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = runServerWithListeners(ctx, cfg, proxyLn, tunnelLn)
	}()
	return proxyLn.Addr().String(), func() {
		cancel()
		<-done
	}
}

func TestStatusEndpointWithClient(t *testing.T) {
	dial, _ := parseUpstream("", false, 5*time.Second, true)
	proxyAddr, stop := startTestProxyPair(t,
		ServerConfig{Token: "tok-status", DialTimeout: 5 * time.Second},
		ClientConfig{Token: "tok-status", Dial: dial},
	)
	defer stop()

	client := directHTTPClient()
	resp, body := doDirectGet(t, client, "http://"+proxyAddr+"/status?format=json", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status code = %d, want 200; body=%s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content-type = %q, want application/json", ct)
	}
	var st statusResponse
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatalf("unmarshal status json: %v; body=%s", err, body)
	}
	if st.Status != "ok" {
		t.Fatalf("status = %q, want ok", st.Status)
	}
	if !st.Client.Connected || st.Client.SessionID == 0 || st.Client.RemoteAddr == "" || st.Client.ConnectedAt == "" {
		t.Fatalf("client info not filled: %+v", st.Client)
	}
	if st.Client.ConnectedSeconds < 0 {
		t.Fatalf("connected_seconds = %d, want >= 0", st.Client.ConnectedSeconds)
	}
	if st.Server.ProxyListen != proxyAddr {
		t.Fatalf("proxy_listen = %q, want %q", st.Server.ProxyListen, proxyAddr)
	}
	if st.Server.TunnelListen == "" || st.Server.SessionPolicy != "replace" {
		t.Fatalf("server info unexpected: %+v", st.Server)
	}
	if st.Runtime.Goroutines <= 0 || st.Runtime.NumCPU <= 0 {
		t.Fatalf("runtime info unexpected: %+v", st.Runtime)
	}
	if st.UptimeSeconds < 0 || st.Time == "" || st.Version == "" {
		t.Fatalf("top-level fields unexpected: status=%q time=%q version=%q uptime=%d", st.Status, st.Time, st.Version, st.UptimeSeconds)
	}

	resp, body = doDirectGet(t, client, "http://"+proxyAddr+"/status", map[string]string{"Accept": "text/html"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("html status code = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("html content-type = %q, want text/html", ct)
	}
	html := string(body)
	for _, want := range []string{"mac-egress-proxy", "客户端已连接", `http-equiv="refresh"`} {
		if !strings.Contains(html, want) {
			t.Fatalf("html missing %q", want)
		}
	}
}

func TestStatusWithoutClientDegraded(t *testing.T) {
	proxyAddr, stop := startServerOnly(t, ServerConfig{Token: "tok-nc", DialTimeout: time.Second})
	defer stop()

	client := directHTTPClient()
	var st statusResponse
	deadline := time.Now().Add(2 * time.Second)
	for {
		resp, body := doDirectGet(t, client, "http://"+proxyAddr+"/status?format=json", nil)
		if resp.StatusCode == http.StatusOK {
			if err := json.Unmarshal(body, &st); err != nil {
				t.Fatalf("unmarshal status json: %v; body=%s", err, body)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("status endpoint not ready: code=%d body=%s", resp.StatusCode, body)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st.Status != "degraded" {
		t.Fatalf("status = %q, want degraded", st.Status)
	}
	if st.Client.Connected || st.Client.SessionID != 0 {
		t.Fatalf("client should be disconnected: %+v", st.Client)
	}
	if st.Stats.HTTPRequestsTotal != 0 || st.Stats.ConnectRequestsTotal != 0 || st.Stats.ActiveConnections != 0 || st.Stats.RequestsFailedTotal != 0 {
		t.Fatalf("stats should be zero without proxy traffic: %+v", st.Stats)
	}
}

func TestStatusAuthAndMethods(t *testing.T) {
	proxyAddr, stop := startServerOnly(t, ServerConfig{Token: "tok-auth", ProxyAuth: "user:pass", DialTimeout: time.Second})
	defer stop()

	base := "http://" + proxyAddr + "/status"
	client := directHTTPClient()
	authVal := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:pass"))

	// 无凭据 -> 401 + WWW-Authenticate
	resp, _ := doDirectGet(t, client, base, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status code = %d, want 401", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("missing Basic WWW-Authenticate: %q", resp.Header.Get("WWW-Authenticate"))
	}

	// Authorization 头（浏览器风格） -> 200
	resp, _ = doDirectGet(t, client, base, map[string]string{"Authorization": authVal})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Authorization auth status code = %d, want 200", resp.StatusCode)
	}

	// Proxy-Authorization 头（代理风格） -> 200
	resp, _ = doDirectGet(t, client, base, map[string]string{"Proxy-Authorization": authVal})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Proxy-Authorization auth status code = %d, want 200", resp.StatusCode)
	}

	// POST -> 405 + Allow
	req, err := http.NewRequest(http.MethodPost, base, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", authVal)
	resp, _ = doDirectRequest(t, client, req)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST status code = %d, want 405", resp.StatusCode)
	}
	if allow := resp.Header.Get("Allow"); allow != "GET, HEAD" {
		t.Fatalf("Allow = %q, want \"GET, HEAD\"", allow)
	}

	// HEAD -> 200 且无 body
	req, err = http.NewRequest(http.MethodHead, base, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", authVal)
	resp, body := doDirectRequest(t, client, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HEAD status code = %d, want 200", resp.StatusCode)
	}
	if len(body) != 0 {
		t.Fatalf("HEAD body should be empty, got %d bytes", len(body))
	}
}

func TestStatusDoesNotInterceptProxiedStatus(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("upstream-status:" + r.URL.Path))
	}))
	defer target.Close()

	dial, _ := parseUpstream("", false, 5*time.Second, true)
	proxyAddr, stop := startTestProxyPair(t,
		ServerConfig{Token: "tok-px", DialTimeout: 5 * time.Second},
		ClientConfig{Token: "tok-px", Dial: dial},
	)
	defer stop()

	proxyURL, err := url.Parse("http://" + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}
	resp, err := client.Get(target.URL + "/status")
	if err != nil {
		t.Fatalf("proxied GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "upstream-status:/status" {
		t.Fatalf("proxied /status was intercepted: code=%d body=%q", resp.StatusCode, string(body))
	}
}

func TestStatusStatsCounting(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte("hello-down"))
	}))
	defer target.Close()

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	dial, _ := parseUpstream("", false, 5*time.Second, true)
	proxyAddr, stop := startTestProxyPair(t,
		ServerConfig{Token: "tok-stats", DialTimeout: 5 * time.Second},
		ClientConfig{Token: "tok-stats", Dial: dial},
	)
	defer stop()

	statusClient := directHTTPClient()
	getStatus := func() statusResponse {
		t.Helper()
		resp, body := doDirectGet(t, statusClient, "http://"+proxyAddr+"/status?format=json", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status code = %d, want 200; body=%s", resp.StatusCode, body)
		}
		var st statusResponse
		if err := json.Unmarshal(body, &st); err != nil {
			t.Fatalf("unmarshal status json: %v; body=%s", err, body)
		}
		return st
	}
	waitActive := func(want int64) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for {
			got := getStatus().Stats.ActiveConnections
			if got == want {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("active_connections = %d, want %d", got, want)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	base := getStatus()

	// (A) HTTP proxy request through tunnel.
	proxyURL, err := url.Parse("http://" + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	pclient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}
	resp, err := pclient.Post(target.URL+"/upload", "text/plain", strings.NewReader("hello-up"))
	if err != nil {
		t.Fatalf("proxied POST: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "hello-down" {
		t.Fatalf("proxied POST body = %q, want hello-down", string(body))
	}
	stA := getStatus()
	if got := stA.Stats.HTTPRequestsTotal - base.Stats.HTTPRequestsTotal; got != 1 {
		t.Fatalf("http_requests_total delta = %d, want 1", got)
	}
	if got := stA.Stats.ConnectRequestsTotal - base.Stats.ConnectRequestsTotal; got != 0 {
		t.Fatalf("connect_requests_total delta = %d, want 0", got)
	}
	if got := stA.Stats.BytesUpTotal - base.Stats.BytesUpTotal; got != uint64(len("hello-up")) {
		t.Fatalf("bytes_up_total delta after HTTP = %d, want %d", got, len("hello-up"))
	}
	if got := stA.Stats.BytesDownTotal - base.Stats.BytesDownTotal; got != uint64(len("hello-down")) {
		t.Fatalf("bytes_down_total delta after HTTP = %d, want %d", got, len("hello-down"))
	}
	waitActive(0)

	// (B) CONNECT + echo payload, stats while open and after close.
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	echoAddr := echoLn.Addr().String()
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoAddr, echoAddr); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	connectResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || connectResp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT failed: resp=%v err=%v", connectResp, err)
	}
	stOpen := getStatus()
	if stOpen.Stats.ActiveConnections < 1 {
		t.Fatalf("active_connections while CONNECT open = %d, want >= 1", stOpen.Stats.ActiveConnections)
	}
	if got := stOpen.Stats.ConnectRequestsTotal - base.Stats.ConnectRequestsTotal; got != 1 {
		t.Fatalf("connect_requests_total delta while open = %d, want 1", got)
	}
	if _, err := conn.Write([]byte("ping-up")); err != nil {
		t.Fatal(err)
	}
	echoed := make([]byte, len("ping-up"))
	if _, err := io.ReadFull(br, echoed); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(echoed) != "ping-up" {
		t.Fatalf("echoed = %q, want ping-up", string(echoed))
	}
	_ = conn.Close()
	waitActive(0)

	stB := getStatus()
	if got := stB.Stats.ConnectRequestsTotal - base.Stats.ConnectRequestsTotal; got != 1 {
		t.Fatalf("connect_requests_total delta after close = %d, want 1", got)
	}
	if got := stB.Stats.BytesUpTotal - base.Stats.BytesUpTotal; got != uint64(len("hello-up")+len("ping-up")) {
		t.Fatalf("bytes_up_total delta after CONNECT = %d, want %d", got, len("hello-up")+len("ping-up"))
	}
	if got := stB.Stats.BytesDownTotal - base.Stats.BytesDownTotal; got != uint64(len("hello-down")+len("ping-up")) {
		t.Fatalf("bytes_down_total delta after CONNECT = %d, want %d", got, len("hello-down")+len("ping-up"))
	}

	// (C) CONNECT to a closed port -> 502 + failed counter.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	conn2, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn2.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(conn2, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", deadAddr, deadAddr); err != nil {
		t.Fatal(err)
	}
	resp2, err := http.ReadResponse(bufio.NewReader(conn2), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read bad CONNECT response: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp2.Body)
	_ = resp2.Body.Close()
	_ = conn2.Close()
	if resp2.StatusCode != http.StatusBadGateway {
		t.Fatalf("bad CONNECT status = %d, want 502", resp2.StatusCode)
	}

	stC := getStatus()
	if got := stC.Stats.RequestsFailedTotal - base.Stats.RequestsFailedTotal; got != 1 {
		t.Fatalf("requests_failed_total delta = %d, want 1", got)
	}
	if got := stC.Stats.ConnectRequestsTotal - base.Stats.ConnectRequestsTotal; got != 2 {
		t.Fatalf("connect_requests_total delta after bad CONNECT = %d, want 2", got)
	}
}
