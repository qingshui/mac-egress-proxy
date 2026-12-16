package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
)

// sessionHolder 保存当前客户端 tunnel session（新连接替换旧连接）。
type sessionHolder struct {
	mu   sync.Mutex
	sess *yamux.Session
}

func (h *sessionHolder) set(s *yamux.Session) {
	h.mu.Lock()
	old := h.sess
	h.sess = s
	h.mu.Unlock()
	if old != nil && old != s {
		_ = old.Close()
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

// dialViaTunnel 通过当前 client 隧道拨号到 target（host:port）。
func dialViaTunnel(h *sessionHolder, target string) (*yamux.Stream, error) {
	sess := h.get()
	if sess == nil {
		return nil, errors.New("no client connected")
	}
	st, err := sess.OpenStream()
	if err != nil {
		return nil, fmt.Errorf("open stream: %w", err)
	}
	if err := streamDial(st, target, 20*time.Second); err != nil {
		_ = st.Close()
		return nil, err
	}
	return st, nil
}

// connWithReader 把 bufio.Reader 里可能残余的数据接在连接前面（CONNECT hijack 后）。
type connWithReader struct {
	net.Conn
	r io.Reader
}

func (c *connWithReader) Read(p []byte) (int, error) { return c.r.Read(p) }

func runServer(proxyListen, tunnelListen, token string) error {
	holder := &sessionHolder{}

	// ---- 隧道监听 ----
	tln, err := net.Listen("tcp", tunnelListen)
	if err != nil {
		return fmt.Errorf("listen tunnel %s: %w", tunnelListen, err)
	}
	log.Printf("tunnel listening on %s", tunnelListen)
	go func() {
		for {
			c, err := tln.Accept()
			if err != nil {
				log.Printf("tunnel accept: %v", err)
				return
			}
			go func(c net.Conn) {
				if err := tunnelHandshakeServer(c, token); err != nil {
					log.Printf("tunnel handshake from %s: %v", c.RemoteAddr(), err)
					_ = c.Close()
					return
				}
				sess, err := yamux.Server(c, newYamuxConfig())
				if err != nil {
					log.Printf("yamux server: %v", err)
					_ = c.Close()
					return
				}
				log.Printf("client connected from %s (yamux session ready)", c.RemoteAddr())
				holder.set(sess)
			}(c)
		}
	}()

	// ---- HTTP 代理 ----
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialViaTunnel(holder, addr)
		},
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			serveConnect(w, r, holder)
			return
		}
		serveHTTP(w, r, transport)
	})

	srv := &http.Server{
		Addr:    proxyListen,
		Handler: handler,
	}
	log.Printf("http proxy listening on %s", proxyListen)
	return srv.ListenAndServe()
}

// serveConnect 处理 CONNECT（HTTPS 或其他 TCP 隧道）。
func serveConnect(w http.ResponseWriter, r *http.Request, holder *sessionHolder) {
	target := r.Host
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, "443")
	}
	stream, err := dialViaTunnel(holder, target)
	if err != nil {
		log.Printf("CONNECT %s: %v", target, err)
		http.Error(w, "502 Bad Gateway: "+err.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = stream.Close()
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		_ = stream.Close()
		return
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = conn.Close()
		_ = stream.Close()
		return
	}
	// rw.Reader 可能已缓冲了客户端在 CONNECT 之后立刻发出的字节
	clientConn := &connWithReader{Conn: conn, r: rw.Reader}
	pipeBoth(clientConn, stream)
}

// serveHTTP 处理普通 HTTP 代理请求（绝对 URI）。
func serveHTTP(w http.ResponseWriter, r *http.Request, transport *http.Transport) {
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Header.Del("Proxy-Connection")
	out.Header.Del("Proxy-Authenticate")
	out.Header.Set("Connection", "close")
	if out.URL.Scheme == "" {
		out.URL.Scheme = "http"
	}
	resp, err := transport.RoundTrip(out)
	if err != nil {
		log.Printf("HTTP %s %s: %v", r.Method, r.URL, err)
		http.Error(w, "502 Bad Gateway: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vs := range resp.Header {
		if k == "Connection" || k == "Keep-Alive" || k == "Transfer-Encoding" {
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}
