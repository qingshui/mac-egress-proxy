package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/hashicorp/yamux"
)

// readLineRaw 从 conn 逐字节读取到 '\n'（最多 max 字节），不额外缓冲，
// 避免缓冲读吃掉后续 yamux 帧的数据。
func readLineRaw(conn net.Conn, max int, timeout time.Duration) (string, error) {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer conn.SetReadDeadline(time.Time{})
	var b []byte
	one := make([]byte, 1)
	for len(b) < max {
		n, err := conn.Read(one)
		if n > 0 {
			if one[0] == '\n' {
				return strings.TrimRight(string(b), "\r"), nil
			}
			b = append(b, one[0])
		}
		if err != nil {
			return "", err
		}
	}
	return "", fmt.Errorf("line too long (>%d)", max)
}

// tunnelHandshakeServer 服务端：读 "MEP1 <token>\n"，校验后回 "OK\n"。
func tunnelHandshakeServer(conn net.Conn, token string) error {
	line, err := readLineRaw(conn, 256, 10*time.Second)
	if err != nil {
		return err
	}
	fields := strings.Fields(line)
	if len(fields) != 2 || fields[0] != "MEP1" || fields[1] != token {
		_, _ = conn.Write([]byte("ERR bad token\n"))
		return errors.New("handshake: bad token")
	}
	_, err = conn.Write([]byte("OK\n"))
	return err
}

// tunnelHandshakeClient 客户端：发 "MEP1 <token>\n"，等 "OK\n"。
func tunnelHandshakeClient(conn net.Conn, token string) error {
	if _, err := conn.Write([]byte("MEP1 " + token + "\n")); err != nil {
		return err
	}
	line, err := readLineRaw(conn, 256, 10*time.Second)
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
	return cfg
}

// streamDial 在 yamux stream 上发起一次到 target 的 dial：
// 写 "T <target>\n"，对端回 "OK\n" 或 "E <msg>\n"。
func streamDial(st *yamux.Stream, target string, timeout time.Duration) error {
	_ = st.SetDeadline(time.Now().Add(timeout))
	if _, err := st.Write([]byte("T " + target + "\n")); err != nil {
		return err
	}
	line, err := readLineRaw(st, 512, timeout)
	if err != nil {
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

// readStreamTarget 客户端：读 stream 上的 "T <target>\n"。
func readStreamTarget(st *yamux.Stream, timeout time.Duration) (string, error) {
	line, err := readLineRaw(st, 512, timeout)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(line, "T ") {
		return "", fmt.Errorf("unexpected target line: %q", line)
	}
	return strings.TrimPrefix(line, "T "), nil
}

// pipeBoth 双向转发，任一方向结束即关掉两侧。
func pipeBoth(a, b io.ReadWriteCloser) {
	done := make(chan struct{}, 2)
	cp := func(dst io.Writer, src io.Reader) {
		buf := make([]byte, 32*1024)
		_, _ = io.CopyBuffer(dst, src, buf)
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	_ = a.Close()
	_ = b.Close()
}
