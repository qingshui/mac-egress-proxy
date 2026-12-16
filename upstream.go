package main

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// upstreamDialer 客户端拨号器：proxyURL 为 nil 时直接走本机网络；
// 否则先连上游 HTTP(S) 代理，再 CONNECT 到目标。
type upstreamDialer struct {
	proxyURL *url.URL // nil = 直连
	insecure bool     // 上游为 https 时跳过证书校验
	timeout  time.Duration
}

// parseUpstream 解析 -upstream 参数。空串返回 nil（直连）。
func parseUpstream(raw string, insecure bool, timeout time.Duration) (*upstreamDialer, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return &upstreamDialer{timeout: timeout}, nil
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid -upstream %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("invalid -upstream scheme %q (want http or https)", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("invalid -upstream %q: missing host", raw)
	}
	if u.Port() == "" {
		return nil, fmt.Errorf("invalid -upstream %q: missing port", raw)
	}
	return &upstreamDialer{proxyURL: u, insecure: insecure, timeout: timeout}, nil
}

func (d *upstreamDialer) String() string {
	if d.proxyURL == nil {
		return "direct (local network)"
	}
	return d.proxyURL.Scheme + "://" + d.proxyURL.Host
}

// Dial 拨号到 target（host:port）。有 upstream 时经上游代理 CONNECT。
func (d *upstreamDialer) Dial(target string) (net.Conn, error) {
	if d.proxyURL == nil {
		return net.DialTimeout("tcp", target, d.timeout)
	}
	proxyAddr := d.proxyURL.Host
	if d.proxyURL.Port() == "" {
		if d.proxyURL.Scheme == "https" {
			proxyAddr = net.JoinHostPort(d.proxyURL.Hostname(), "443")
		} else {
			proxyAddr = net.JoinHostPort(d.proxyURL.Hostname(), "80")
		}
	}
	conn, err := net.DialTimeout("tcp", proxyAddr, d.timeout)
	if err != nil {
		return nil, fmt.Errorf("dial upstream %s: %w", proxyAddr, err)
	}
	deadline := time.Now().Add(d.timeout)
	_ = conn.SetDeadline(deadline)

	if d.proxyURL.Scheme == "https" {
		host := d.proxyURL.Hostname()
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName:         host, // IP 字面量时 Go 不发 SNI
			InsecureSkipVerify: d.insecure,
			MinVersion:         tls.VersionTLS12,
		})
		if err := tlsConn.Handshake(); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("tls to upstream %s: %w", proxyAddr, err)
		}
		conn = tlsConn
	}

	// CONNECT target
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write CONNECT: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read CONNECT response: %w", err)
	}
	if resp.StatusCode != 200 {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream CONNECT %s: %s", target, resp.Status)
	}
	_ = conn.SetDeadline(time.Time{})
	// 把 bufio.Reader 里可能已缓冲的字节接在前面
	var out net.Conn = conn
	if br.Buffered() > 0 {
		out = &connWithReader{Conn: conn, r: br}
	}
	return out, nil
}
