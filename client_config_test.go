package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadClientConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "client.env")
	content := "# 客户端连接配置\n\nSERVER = server.example:8880\nTOKEN=\"abc123\"\n"
	if err := os.WriteFile(cfgPath, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadClientConfig(cfgPath)
	if err != nil {
		t.Fatalf("loadClientConfig: %v", err)
	}
	if cfg.Server != "server.example:8880" || cfg.Token != "abc123" {
		t.Fatalf("unexpected config: %+v", cfg)
	}

	tokPath := filepath.Join(dir, "tok")
	if err := os.WriteFile(tokPath, []byte("from-token-file\n"), 0600); err != nil {
		t.Fatal(err)
	}
	relPath := filepath.Join(dir, "rel.env")
	if err := os.WriteFile(relPath, []byte("SERVER=s:1\nTOKEN_FILE=tok\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = loadClientConfig(relPath)
	if err != nil {
		t.Fatalf("loadClientConfig relative TOKEN_FILE: %v", err)
	}
	if cfg.TokenFile != tokPath {
		t.Fatalf("TokenFile = %q, want %q", cfg.TokenFile, tokPath)
	}

	badLine := filepath.Join(dir, "bad-line.env")
	if err := os.WriteFile(badLine, []byte("not a kv line\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadClientConfig(badLine); err == nil {
		t.Fatalf("expected error for line without '='")
	}

	badKey := filepath.Join(dir, "bad-key.env")
	if err := os.WriteFile(badKey, []byte("FOO=bar\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadClientConfig(badKey); err == nil {
		t.Fatalf("expected error for unknown key")
	}
}

func TestResolveClientConnection(t *testing.T) {
	dir := t.TempDir()
	tokPath := filepath.Join(dir, "tok")
	if err := os.WriteFile(tokPath, []byte("file-token-2\n"), 0600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("MEP_SERVER", "env.example:8892")
	t.Setenv("MEP_TOKEN", "env-token")

	fileCfg := &clientFileConfig{Server: "file.example:8880", Token: "file-token"}
	if got := resolveClientServer("flag.example:8880", fileCfg); got != "flag.example:8880" {
		t.Fatalf("flag server priority failed: got %q", got)
	}
	if got := resolveClientServer("", fileCfg); got != "file.example:8880" {
		t.Fatalf("file server priority failed: got %q", got)
	}
	if got := resolveClientServer("", nil); got != "env.example:8892" {
		t.Fatalf("env server fallback failed: got %q", got)
	}

	if got, err := resolveClientToken("", "", fileCfg); err != nil || got != "file-token" {
		t.Fatalf("file token failed: got %q err %v", got, err)
	}
	if got, err := resolveClientToken("flag-token", "", fileCfg); err != nil || got != "flag-token" {
		t.Fatalf("flag token priority failed: got %q err %v", got, err)
	}
	if got, err := resolveClientToken("", "", nil); err != nil || got != "env-token" {
		t.Fatalf("env token fallback failed: got %q err %v", got, err)
	}
	fileCfg2 := &clientFileConfig{TokenFile: tokPath}
	if got, err := resolveClientToken("", "", fileCfg2); err != nil || got != "file-token-2" {
		t.Fatalf("config TOKEN_FILE failed: got %q err %v", got, err)
	}
}

func TestLoadClientConfigUpstream(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "client.env")
	content := "SERVER=s:1\nTOKEN=t\nUPSTREAM=http://user:pass@proxy.example:8080\nUPSTREAM_INSECURE=true\n"
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadClientConfig(p)
	if err != nil {
		t.Fatalf("loadClientConfig: %v", err)
	}
	if cfg.Upstream != "http://user:pass@proxy.example:8080" || !cfg.UpstreamInsecure {
		t.Fatalf("unexpected upstream config: %+v", cfg)
	}

	bad := filepath.Join(dir, "bad-bool.env")
	if err := os.WriteFile(bad, []byte("UPSTREAM_INSECURE=maybe\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadClientConfig(bad); err == nil {
		t.Fatalf("expected error for invalid UPSTREAM_INSECURE bool")
	}
}

func TestResolveClientUpstream(t *testing.T) {
	fileCfg := &clientFileConfig{Upstream: "http://file-proxy:8080", UpstreamInsecure: true}
	if got := resolveClientUpstream("", false, fileCfg); got != "http://file-proxy:8080" {
		t.Fatalf("file upstream fallback failed: got %q", got)
	}
	if got := resolveClientUpstream("http://flag-proxy:3128", true, fileCfg); got != "http://flag-proxy:3128" {
		t.Fatalf("flag upstream priority failed: got %q", got)
	}
	if got := resolveClientUpstream("", true, fileCfg); got != "" {
		t.Fatalf("explicit empty -upstream should override config: got %q", got)
	}
	if got := resolveClientUpstream("", false, nil); got != "" {
		t.Fatalf("no config should be empty: got %q", got)
	}

	if !resolveClientBool(false, false, true) {
		t.Fatalf("file bool should apply when flag not set")
	}
	if resolveClientBool(false, true, true) {
		t.Fatalf("explicit false flag should win over config")
	}
	if !resolveClientBool(true, true, false) {
		t.Fatalf("explicit true flag should win over config")
	}
	if resolveClientBool(false, false, false) {
		t.Fatalf("default should stay false")
	}
}

func TestDefaultClientConfigPath(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MEP_CONFIG", filepath.Join(dir, "custom.env"))
	if got := defaultClientConfigPath(); got != filepath.Join(dir, "custom.env") {
		t.Fatalf("MEP_CONFIG path = %q", got)
	}

	t.Setenv("MEP_CONFIG", "")
	oldwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(oldwd) }()

	if got := defaultClientConfigPath(); got != "" {
		t.Fatalf("expected empty path in fresh dir, got %q", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "client.env"), []byte("SERVER=s:1\nTOKEN=t\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := defaultClientConfigPath(); got != "client.env" {
		t.Fatalf("default client.env path = %q, want client.env", got)
	}
}
