package main

import (
	"net"
	"strings"
	"testing"
)

func TestListenTCPIPv4Wildcard(t *testing.T) {
	ln, err := listenTCP("0.0.0.0:0")
	if err != nil {
		t.Fatalf("listenTCP(0.0.0.0:0): %v", err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	if !strings.HasPrefix(addr, "0.0.0.0:") {
		t.Fatalf("addr = %q, want 0.0.0.0:<port>", addr)
	}
	if ta, ok := ln.Addr().(*net.TCPAddr); !ok || ta.IP.To4() == nil {
		t.Fatalf("listener is not IPv4 wildcard: %v", ln.Addr())
	}

	ln2, err := listenTCP("127.0.0.1:0")
	if err != nil {
		t.Fatalf("listenTCP(127.0.0.1:0): %v", err)
	}
	defer ln2.Close()
	if !strings.HasPrefix(ln2.Addr().String(), "127.0.0.1:") {
		t.Fatalf("loopback addr = %q, want 127.0.0.1:<port>", ln2.Addr().String())
	}
}
