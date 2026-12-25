package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/yamux"
)

const (
	handshakeTimeout = 10 * time.Second
	streamReplyMax   = 512
	maxErrLineBytes  = 480
)

// validateTarget 校验目标地址必须是合法的 host:port，且不含空白或控制字符（防行协议与 HTTP 头部注入）。
func validateTarget(target string) error {
	if target == "" {
		return errors.New("empty target")
	}
	if len(target) > 300 {
		return errors.New("target too long")
	}
	for i := 0; i < len(target); i++ {
		c := target[i]
		if c <= 0x20 || c == 0x7f {
			return fmt.Errorf("invalid character in target %q", target)
		}
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return fmt.Errorf("invalid target %q: %w", target, err)
	}
	if host == "" {
		return fmt.Errorf("invalid target %q: empty host", target)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid target %q: bad port %q", target, portStr)
	}
	return nil
}

// sanitizeErrLine 清洗错误文本中的换行/控制字符并限制长度，避免破坏行协议或触发对端 line too long。
func sanitizeErrLine(s string, maxLen int) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s) && b.Len() < maxLen; i++ {
		c := s[i]
		if c == '\r' || c == '\n' || c == '\t' {
			b.WriteByte(' ')
		} else if c >= 0x20 && c != 0x7f {
			b.WriteByte(c)
		}
	}
	res := strings.TrimSpace(b.String())
	if res == "" {
		return "unknown error"
	}
	return res
}

// readLineRawDeadline 从 conn 逐字节读取到 '\n'（正文最多 max 字节），不额外缓冲，
// 避免缓冲读吃掉后续 yamux 帧的数据。调用方负责管理整体 deadline。
func readLineRawDeadline(conn net.Conn, max int, deadline time.Time) (string, error) {
	if !deadline.IsZero() {
		_ = conn.SetReadDeadline(deadline)
	}
	var b []byte
	one := make([]byte, 1)
	for {
		n, err := conn.Read(one)
		if n > 0 {
			if one[0] == '\n' {
				return strings.TrimRight(string(b), "\r"), nil
			}
			if len(b) >= max {
				return "", fmt.Errorf("line too long (>%d)", max)
			}
			b = append(b, one[0])
		}
		if err != nil {
			return "", err
		}
	}
}

// tunnelHandshakeServer 服务端：读 "MEP1 <token>\n"，常量时间校验后回 "OK\n"。
// 整个握手（读+写）共享 10s 超时，防止恶意对端零窗口阻塞。
func tunnelHandshakeServer(conn net.Conn, token string) error {
	deadline := time.Now().Add(handshakeTimeout)
	_ = conn.SetDeadline(deadline)
	defer conn.SetDeadline(time.Time{})

	line, err := readLineRawDeadline(conn, 256, deadline)
	if err != nil {
		return err
	}
	fields := strings.Fields(line)
	if len(fields) != 2 || fields[0] != "MEP1" ||
		subtle.ConstantTimeCompare([]byte(fields[1]), []byte(token)) != 1 {
		_, _ = conn.Write([]byte("ERR bad token\n"))
		return errors.New("handshake: bad token")
	}
	_, err = conn.Write([]byte("OK\n"))
	return err
}

// tunnelHandshakeClient 客户端：发 "MEP1 <token>\n"，等 "OK\n"。
// 整个握手（写+读）共享 10s 超时。
func tunnelHandshakeClient(conn net.Conn, token string) error {
	deadline := time.Now().Add(handshakeTimeout)
	_ = conn.SetDeadline(deadline)
	defer conn.SetDeadline(time.Time{})

	if _, err := conn.Write([]byte("MEP1 " + token + "\n")); err != nil {
		return err
	}
	line, err := readLineRawDeadline(conn, 256, deadline)
	if err != nil {
		return err
	}
	if line != "OK" {
		return fmt.Errorf("handshake rejected: %q", line)
	}
	return nil
}

func newYamuxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = 20 * time.Second
	// 放宽单次写/心跳超时，降低大流量拥塞或网络短暂抖动误杀隧道的概率
	cfg.ConnectionWriteTimeout = 30 * time.Second
	// 增大单流接收窗口（默认 256KB -> 4MB），提升高延迟链路下的单连接吞吐
	cfg.MaxStreamWindowSize = 4 * 1024 * 1024
	// 缩短半关闭流兜底超时（默认 5m -> 30s），减少异常对端导致的流残留
	cfg.StreamCloseTimeout = 30 * time.Second
	return cfg
}

// streamDial 在 yamux stream 上发起一次到 target 的 dial：
// 写 "T <target>\n"，对端回 "OK\n" 或 "E <msg>\n"。
// 支持 ctx 取消，且读写共享同一截止时间。
func streamDial(ctx context.Context, st *yamux.Stream, target string, timeout time.Duration) error {
	if err := validateTarget(target); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = st.SetDeadline(deadline)

	// 监听 ctx 取消，立即触发 deadline 唤醒阻塞中的读写
	done := make(chan struct{})
	defer close(done)
	if ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				_ = st.SetDeadline(time.Now())
			case <-done:
			}
		}()
	}

	if _, err := st.Write([]byte("T " + target + "\n")); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	line, err := readLineRawDeadline(st, streamReplyMax, deadline)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if line == "OK" {
		_ = st.SetDeadline(time.Time{})
		return nil
	}
	if strings.HasPrefix(line, "E ") {
		return errors.New(strings.TrimPrefix(line, "E "))
	}
	return fmt.Errorf("unexpected reply: %q", line)
}

// readStreamTarget 客户端：读 stream 上的 "T <target>\n" 并校验目标地址格式。
func readStreamTarget(st *yamux.Stream, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	defer st.SetReadDeadline(time.Time{})

	line, err := readLineRawDeadline(st, streamReplyMax, deadline)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(line, "T ") {
		return "", fmt.Errorf("unexpected target line: %q", line)
	}
	target := strings.TrimPrefix(line, "T ")
	if err := validateTarget(target); err != nil {
		return "", err
	}
	return target, nil
}

type closeWriter interface {
	CloseWrite() error
}

type deadliner interface {
	SetDeadline(time.Time) error
}

// connWithReader 把 bufio.Reader 里可能残余的数据接在连接前面，并透传 CloseWrite 能力。
type connWithReader struct {
	net.Conn
	r io.Reader
}

func (c *connWithReader) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *connWithReader) canCloseWrite() bool {
	_, ok := c.Conn.(closeWriter)
	return ok
}

func (c *connWithReader) CloseWrite() error {
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return errors.New("underlying conn does not support CloseWrite")
}

// halfCloseWrite 尝试只关闭写端以保留 TCP/yamux 半关闭语义。
// 返回 true 表示成功发起了半关闭；false 表示连接不支持半关闭。
func halfCloseWrite(w io.ReadWriteCloser) bool {
	// yamux.Stream.Close() 本身就是本地半关闭（发送 FIN、禁止后续写，但允许继续读）
	if st, ok := w.(*yamux.Stream); ok {
		_ = st.Close()
		return true
	}
	if cr, ok := w.(*connWithReader); ok {
		if !cr.canCloseWrite() {
			return false
		}
		_ = cr.CloseWrite()
		return true
	}
	if cw, ok := w.(closeWriter); ok {
		_ = cw.CloseWrite()
		return true
	}
	return false
}

func abortConn(c io.ReadWriteCloser) {
	if d, ok := c.(deadliner); ok {
		_ = d.SetDeadline(time.Now())
	}
	_ = c.Close()
}

type pipeHooks struct {
	aToB func(int64)
	bToA func(int64)
}

// pipeBoth 双向转发：
// - 正常 EOF 时传播半关闭（CloseWrite / yamux FIN），不截断另一方向尚未传完的数据；
// - 出错或不支持半关闭时立即触发 SetDeadline(now) + Close 唤醒阻塞读，防止 yamux.Stream 残留 goroutine；
// - 返回前始终等待两个转发 goroutine 全部退出，消除 goroutine 泄漏。
func pipeBoth(a, b io.ReadWriteCloser) {
	pipeBothWith(a, b, pipeHooks{})
}

// pipeBothWith 与 pipeBoth 相同，额外通过 hooks 上报 a→b / b→a 方向的字节数。
func pipeBothWith(a, b io.ReadWriteCloser, hooks pipeHooks) {
	type copyRes struct {
		err        error
		halfClosed bool
	}
	done := make(chan copyRes, 2)
	cp := func(dst, src io.ReadWriteCloser, onBytes func(int64)) {
		buf := make([]byte, 32*1024)
		var r io.Reader = src
		if onBytes != nil {
			r = &countingReader{r: src, cb: onBytes}
		}
		_, err := io.CopyBuffer(dst, r, buf)
		hc := false
		if err == nil {
			hc = halfCloseWrite(dst)
		}
		done <- copyRes{err: err, halfClosed: hc}
	}
	go cp(a, b, hooks.bToA)
	go cp(b, a, hooks.aToB)

	first := <-done
	if first.err != nil || !first.halfClosed {
		abortConn(a)
		abortConn(b)
	}
	<-done
	_ = a.Close()
	_ = b.Close()
}
