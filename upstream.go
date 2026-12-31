package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// upstreamDialer 客户端拨号器：proxyURL 为 nil 时直接走本机网络；
// 否则先连上游 HTTP(S) 代理，再 CONNECT 到目标。
type upstreamDialer struct {
	proxyURL      *url.URL // nil = 直连
	proxyAddr     string   // 规范化后的上游 host:port
	proxyAuthHdr  string   // 可选 Basic 认证头值（"Basic ..."）
	insecure      bool     // 上游为 https 时跳过证书校验
	allowLoopback bool     // 是否允许代理访问本机回环/链路本地地址（默认 false 防 SSRF）
	timeout       time.Duration
	domains       []string // 非空时：仅命中这些域名后缀的目标走上游，其余直连
}

// parseUpstream 解析 -upstream 参数。空串表示直连。
func parseUpstream(raw string, insecure bool, timeout time.Duration, allowLoopback bool) (*upstreamDialer, error) {
	if timeout <= 0 {
		return nil, fmt.Errorf("invalid dial-timeout: must be > 0 (got %s)", timeout)
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return &upstreamDialer{
			timeout:       timeout,
			allowLoopback: allowLoopback,
		}, nil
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
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("invalid -upstream %q: missing host", raw)
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	} else {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid -upstream %q: bad port %q", raw, port)
		}
	}
	var authHdr string
	if u.User != nil {
		user := u.User.Username()
		pass, _ := u.User.Password()
		token := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		authHdr = "Basic " + token
	}
	return &upstreamDialer{
		proxyURL:      u,
		proxyAddr:     net.JoinHostPort(host, port),
		proxyAuthHdr:  authHdr,
		insecure:      insecure,
		allowLoopback: allowLoopback,
		timeout:       timeout,
	}, nil
}

func (d *upstreamDialer) String() string {
	if d.proxyURL == nil {
		return "direct (local network)"
	}
	// 不输出 User 凭据，防止日志泄露上游代理密码
	base := d.proxyURL.Scheme + "://" + d.proxyAddr
	if len(d.domains) == 0 {
		return base
	}
	return "direct by default, upstream " + base + " for " + strconv.Itoa(len(d.domains)) + " domain(s)"
}

// parseDomainRules 解析逗号/空白分隔的域名后缀列表，统一为小写并去掉前导 "*." 或 "."。
func parseDomainRules(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\r' || r == '\n'
	})
	seen := make(map[string]bool)
	out := make([]string, 0, len(fields))
	for _, field := range fields {
		rule := strings.ToLower(strings.TrimSpace(field))
		rule = strings.TrimPrefix(rule, "*.")
		rule = strings.TrimPrefix(rule, ".")
		rule = strings.TrimSuffix(rule, ".")
		if rule == "" || seen[rule] {
			continue
		}
		seen[rule] = true
		out = append(out, rule)
	}
	return out
}

// setRouteDomains 设置按目标域名分流的上游规则；空串表示不启用域名规则（有上游则全部走上游）。
func (d *upstreamDialer) setRouteDomains(raw string) {
	d.domains = parseDomainRules(raw)
}

func hostMatchesDomains(host string, domains []string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" || net.ParseIP(host) != nil {
		return false
	}
	for _, domain := range domains {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	return false
}

// routesViaUpstream 判断目标是否应走上游代理：无上游恒为 false；
// 未配置域名规则时有上游全部走上游；配置了规则时仅命中域名后缀的目标走上游。
func (d *upstreamDialer) routesViaUpstream(target string) bool {
	if d.proxyURL == nil {
		return false
	}
	if len(d.domains) == 0 {
		return true
	}
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	return hostMatchesDomains(host, d.domains)
}

func isBlockedIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		// 0.0.0.0/8（本机/未指定）
		if ip4[0] == 0 {
			return true
		}
		ip = ip4
	}
	return ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified()
}

func isBlockedHostName(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}

// Dial 拨号到 target（host:port）。支持 ctx 取消、总超时控制与 SSRF 防护。
func (d *upstreamDialer) Dial(ctx context.Context, target string) (net.Conn, error) {
	if err := validateTarget(target); err != nil {
		return nil, err
	}
	dialCtx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()

	if !d.routesViaUpstream(target) {
		return d.dialDirect(dialCtx, target)
	}
	return d.dialViaUpstream(dialCtx, target)
}

func (d *upstreamDialer) dialDirect(ctx context.Context, target string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   d.timeout,
		KeepAlive: 30 * time.Second,
	}
	if d.allowLoopback {
		return dialer.DialContext(ctx, "tcp", target)
	}

	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	if isBlockedHostName(host) {
		return nil, fmt.Errorf("target %s blocked: loopback/local address disallowed (use -allow-loopback to permit)", target)
	}
	if ip := net.ParseIP(host); ip != nil {
		if isBlockedIP(ip) {
			return nil, fmt.Errorf("target %s blocked: loopback/link-local address disallowed (use -allow-loopback to permit)", target)
		}
		return dialer.DialContext(ctx, "tcp", target)
	}

	// 先解析 DNS 并校验所有返回 IP，再用校验后的 IP 拨号，防止 DNS Rebinding
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("lookup %s: no addresses", host)
	}
	for _, a := range addrs {
		if isBlockedIP(a.IP) {
			return nil, fmt.Errorf("target %s resolved to blocked address %s (use -allow-loopback to permit)", target, a.IP)
		}
	}

	var lastErr error
	for _, a := range addrs {
		addrStr := net.JoinHostPort(a.String(), port)
		conn, err := dialer.DialContext(ctx, "tcp", addrStr)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		lastErr = errors.New("dial failed")
	}
	return nil, lastErr
}

func (d *upstreamDialer) dialViaUpstream(ctx context.Context, target string) (net.Conn, error) {
	if !d.allowLoopback {
		host, _, err := net.SplitHostPort(target)
		if err != nil {
			return nil, err
		}
		if isBlockedHostName(host) {
			return nil, fmt.Errorf("target %s blocked: loopback/local address disallowed (use -allow-loopback to permit)", target)
		}
		if ip := net.ParseIP(host); ip != nil && isBlockedIP(ip) {
			return nil, fmt.Errorf("target %s blocked: loopback/link-local address disallowed (use -allow-loopback to permit)", target)
		}
	}

	dialer := &net.Dialer{
		Timeout:   d.timeout,
		KeepAlive: 30 * time.Second,
	}
	conn, err := dialer.DialContext(ctx, "tcp", d.proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("dial upstream %s: %w", d.proxyAddr, err)
	}

	// TCP 拨号、TLS 握手与 CONNECT 共享同一个总 deadline
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(d.timeout)
	}
	_ = conn.SetDeadline(deadline)

	if d.proxyURL.Scheme == "https" {
		host := d.proxyURL.Hostname()
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName:         host, // IP 字面量时 Go 不发 SNI
			InsecureSkipVerify: d.insecure,
			MinVersion:         tls.VersionTLS12,
			NextProtos:         []string{"http/1.1"},
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("tls to upstream %s: %w", d.proxyAddr, err)
		}
		conn = tlsConn
	}

	// 发送 CONNECT 请求（含可选上游代理 Basic 认证）
	var reqBuf strings.Builder
	fmt.Fprintf(&reqBuf, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if d.proxyAuthHdr != "" {
		fmt.Fprintf(&reqBuf, "Proxy-Authorization: %s\r\n", d.proxyAuthHdr)
	}
	reqBuf.WriteString("\r\n")

	if _, err := conn.Write([]byte(reqBuf.String())); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write CONNECT: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read CONNECT response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream CONNECT %s: %s", target, resp.Status)
	}
	_ = conn.SetDeadline(time.Time{})

	// 仅在 bufio.Reader 确有残余数据时才包装，避免无谓拷贝并保留底层 Conn 能力
	if br.Buffered() > 0 {
		return &connWithReader{Conn: conn, r: br}, nil
	}
	return conn, nil
}
