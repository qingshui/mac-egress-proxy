package main

import (
	"fmt"
	"log"
	"net"
	"time"

	"github.com/hashicorp/yamux"
)

// runClient 主动拨号服务器隧道，然后循环 accept stream 并替服务端拨号目标主机。
func runClient(server, token string, dial *upstreamDialer) error {
	backoff := time.Second
	for {
		err := clientOnce(server, token, dial)
		log.Printf("tunnel closed: %v (reconnect in %s)", err, backoff)
		time.Sleep(backoff)
		backoff *= 2
		if backoff > 5*time.Second {
			backoff = 5 * time.Second
		}
	}
}

func clientOnce(server, token string, dial *upstreamDialer) error {
	conn, err := net.DialTimeout("tcp", server, 10*time.Second)
	if err != nil {
		return fmt.Errorf("dial %s: %w", server, err)
	}
	if err := tunnelHandshakeClient(conn, token); err != nil {
		_ = conn.Close()
		return fmt.Errorf("handshake: %w", err)
	}
	sess, err := yamux.Client(conn, newYamuxConfig())
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("yamux client: %w", err)
	}
	log.Printf("tunnel established to %s (egress: %s)", server, dial)
	defer sess.Close()

	for {
		st, err := sess.AcceptStream()
		if err != nil {
			return err
		}
		go handleStream(st, dial)
	}
}

// handleStream 读目标地址 → 拨号 → 回 OK/E → 双向转发。
func handleStream(st *yamux.Stream, dial *upstreamDialer) {
	defer st.Close()
	target, err := readStreamTarget(st, 20*time.Second)
	if err != nil {
		log.Printf("stream target read: %v", err)
		return
	}
	tc, err := dial.Dial(target)
	if err != nil {
		_, _ = st.Write([]byte("E " + err.Error() + "\n"))
		return
	}
	if _, err := st.Write([]byte("OK\n")); err != nil {
		_ = tc.Close()
		return
	}
	pipeBoth(st, tc)
}
