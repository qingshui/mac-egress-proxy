package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUpstreamDomainRoutingConfig(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "client.env")
	content := "SERVER=s:1\nTOKEN=t\nUPSTREAM=http://u:p@gap.example:8892\nUPSTREAM_DOMAINS=Google.com, *.github.com .openai.com,, google.com\n"
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadClientConfig(p)
	if err != nil {
		t.Fatalf("loadClientConfig: %v", err)
	}
	if cfg.UpstreamDomains != "Google.com, *.github.com .openai.com,, google.com" {
		t.Fatalf("UpstreamDomains = %q", cfg.UpstreamDomains)
	}
	if got := resolveClientUpstreamDomains("", false, cfg); got != cfg.UpstreamDomains {
		t.Fatalf("file domains fallback failed: %q", got)
	}
	if got := resolveClientUpstreamDomains("a.com", true, cfg); got != "a.com" {
		t.Fatalf("flag domains priority failed: %q", got)
	}
	if got := resolveClientUpstreamDomains("", false, nil); got != "" {
		t.Fatalf("no config should be empty: %q", got)
	}
}

func TestDomainRuleMatching(t *testing.T) {
	d, err := parseUpstream("http://alice:s3cr3t@gap.example:8892", false, 5*time.Second, false)
	if err != nil {
		t.Fatal(err)
	}
	d.setRouteDomains("Google.com, *.github.com, .openai.com, google.com")
	if got, want := strings.Join(d.domains, ","), "google.com,github.com,openai.com"; got != want {
		t.Fatalf("domains = %q, want %q", got, want)
	}
	cases := []struct {
		target string
		want   bool
	}{
		{"google.com:443", true},
		{"www.google.com:443", true},
		{"notgoogle.com:443", false},
		{"github.com:443", true},
		{"api.github.com:443", true},
		{"api.openai.com:443", true},
		{"1.2.3.4:443", false},
	}
	for _, tc := range cases {
		if got := d.routesViaUpstream(tc.target); got != tc.want {
			t.Fatalf("routesViaUpstream(%q) = %v, want %v", tc.target, got, tc.want)
		}
	}
	if !strings.Contains(d.String(), "direct by default") || strings.Contains(d.String(), "s3cr3t") {
		t.Fatalf("unexpected String(): %q", d.String())
	}

	direct, err := parseUpstream("", false, 5*time.Second, false)
	if err != nil {
		t.Fatal(err)
	}
	if direct.routesViaUpstream("google.com:443") {
		t.Fatalf("direct dialer must not route via upstream")
	}

	all, err := parseUpstream("http://gap.example:8892", false, 5*time.Second, false)
	if err != nil {
		t.Fatal(err)
	}
	if !all.routesViaUpstream("anything.example:443") {
		t.Fatalf("dialer without domain rules should route all targets via upstream")
	}
}
