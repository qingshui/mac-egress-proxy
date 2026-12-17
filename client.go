package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"time"

	"github.com/hashicorp/yamux"
)

const (
	defaultMaxStreams  = 512
	streamWriteTimeout = 10 * time.Second
)

var backoffResetThreshold = 5 * time.Second

// ClientConfig 客户端运行参数。
type ClientConfig struct {
	Server     string
	Token      string
	Dial       *upstreamDialer
	MaxStreams int         // 最大并发代理流数量（<=0 表示不限制）
	TLSConfig  *tls.Config // 可选，非 nil 时对隧道连接启用 TLS
}

// runClient 主动拨号服务器隧道，循环 accept stream 并替服务端拨号目标主机。
// 响应 ctx 取消以优雅退出；稳定运行后自动重置重连退避时间。
func runClient(ctx context.Context, cfg ClientConfig) error {
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return nil
		}
		establishedAt, err := clientOnce(ctx, cfg)
		if ctx.Err() != nil {
			log.Printf("client shutting down")
			return nil
		}
		// 隧道曾成功建立且稳定存活超过阈值时，重置退避时间为 1s
		if !establishedAt.IsZero() && time.Since(establishedAt) >= backoffResetThreshold {
			backoff = time.Second
		}
		log.Printf("tunnel closed: %v (reconnect in %s)", err, backoff)

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			log.Printf("client shutting down")
			return nil
		case <-timer.C:
		}

		backoff *= 2
		if backoff > 5*time.Second {
			backoff = 5 * time.Second
		}
	}
}

func clientOnce(ctx context.Context, cfg ClientConfig) (time.Time, error) {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	conn, err := dialer.DialContext(ctx, "tcp", cfg.Server)
	if err != nil {
		return time.Time{}, fmt.Errorf("dial %s: %w", cfg.Server, err)
	}

	if cfg.TLSConfig != nil {
		tlsCtx, cancel := context.WithTimeout(ctx, handshakeTimeout)
		tlsConn := tls.Client(conn, cfg.TLSConfig.Clone())
		err = tlsConn.HandshakeContext(tlsCtx)
		cancel()
		if err != nil {
			_ = conn.Close()
			return time.Time{}, fmt.Errorf("tls handshake %s: %w", cfg.Server, err)
		}
		conn = tlsConn
	}

	if err := tunnelHandshakeClient(conn, cfg.Token); err != nil {
		_ = conn.Close()
		return time.Time{}, fmt.Errorf("handshake: %w", err)
	}
	sess, err := yamux.Client(conn, newYamuxConfig())
	if err != nil {
		_ = conn.Close()
		return time.Time{}, fmt.Errorf("yamux client: %w", err)
	}
	defer sess.Close()

	establishedAt := time.Now()
	tlsLabel := "plain TCP"
	if cfg.TLSConfig != nil {
		tlsLabel = "TLS"
	}
	log.Printf("tunnel established to %s (%s, egress: %s)", cfg.Server, tlsLabel, cfg.Dial)

	sessCtx, cancelSess := context.WithCancel(ctx)
	defer cancelSess()

	// 监听外部取消信号，主动 GoAway + Close 以立刻唤醒 AcceptStream
	doneWatch := make(chan struct{})
	defer close(doneWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = sess.GoAway()
			_ = sess.Close()
		case <-doneWatch:
		}
	}()

	var sem chan struct{}
	if cfg.MaxStreams > 0 {
		sem = make(chan struct{}, cfg.MaxStreams)
	}

	for {
		st, err := sess.AcceptStream()
		if err != nil {
			return establishedAt, err
		}
		if sem != nil {
			select {
			case sem <- struct{}{}:
			default:
				log.Printf("stream rejected: reached max concurrent streams (%d)", cfg.MaxStreams)
				go rejectStream(st, "too many concurrent streams")
				continue
			}
		}
		go func(st *yamux.Stream) {
			if sem != nil {
				defer func() { <-sem }()
			}
			handleStream(sessCtx, st, cfg.Dial)
		}(st)
	}
}

func rejectStream(st *yamux.Stream, msg string) {
	defer st.Close()
	_ = st.SetWriteDeadline(time.Now().Add(streamWriteTimeout))
	_, _ = st.Write([]byte("E " + sanitizeErrLine(msg, maxErrLineBytes) + "\n"))
}

// handleStream 读目标地址 → 拨号 → 回 OK/E → 双向转发。
func handleStream(ctx context.Context, st *yamux.Stream, dial *upstreamDialer) {
	defer st.Close()
	target, err := readStreamTarget(st, 20*time.Second)
	if err != nil {
		log.Printf("stream target read: %v", err)
		return
	}
	tc, err := dial.Dial(ctx, target)
	if err != nil {
		_ = st.SetWriteDeadline(time.Now().Add(streamWriteTimeout))
		_, _ = st.Write([]byte("E " + sanitizeErrLine(err.Error(), maxErrLineBytes) + "\n"))
		return
	}
	_ = st.SetWriteDeadline(time.Now().Add(streamWriteTimeout))
	if _, err := st.Write([]byte("OK\n")); err != nil {
		_ = tc.Close()
		return
	}
	_ = st.SetWriteDeadline(time.Time{})
	pipeBoth(st, tc)
}
