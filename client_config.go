package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// clientFileConfig 客户端配置文件（KEY=VALUE）中的连接配置。
type clientFileConfig struct {
	Server           string
	Token            string
	TokenFile        string
	Upstream         string
	UpstreamDomains  string
	UpstreamInsecure bool
}

// loadClientConfig 解析客户端配置文件：
// 支持 SERVER / TOKEN / TOKEN_FILE / UPSTREAM / UPSTREAM_DOMAINS / UPSTREAM_INSECURE；
// 忽略空行与 # 开头注释；未知键报错。
// TOKEN_FILE 为相对路径时相对配置文件所在目录解析。
func loadClientConfig(path string) (*clientFileConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &clientFileConfig{}
	for i, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("%s:%d: invalid line, want KEY=VALUE", path, i+1)
		}
		key = strings.ToUpper(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		if len(val) >= 2 && (val[0] == '"' || val[0] == '\'') && val[len(val)-1] == val[0] {
			val = val[1 : len(val)-1]
		}
		switch key {
		case "SERVER":
			cfg.Server = val
		case "TOKEN":
			cfg.Token = val
		case "TOKEN_FILE":
			cfg.TokenFile = val
		case "UPSTREAM":
			cfg.Upstream = val
		case "UPSTREAM_DOMAINS":
			cfg.UpstreamDomains = val
		case "UPSTREAM_INSECURE":
			b, err := strconv.ParseBool(val)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: invalid UPSTREAM_INSECURE bool %q (want true/false/1/0)", path, i+1, val)
			}
			cfg.UpstreamInsecure = b
		default:
			return nil, fmt.Errorf("%s:%d: unknown key %q", path, i+1, key)
		}
	}
	if cfg.TokenFile != "" && !filepath.IsAbs(cfg.TokenFile) {
		cfg.TokenFile = filepath.Join(filepath.Dir(path), cfg.TokenFile)
	}
	return cfg, nil
}

// defaultClientConfigPath 查找默认客户端配置文件：
// MEP_CONFIG 环境变量 > 当前目录 client.env > 可执行文件同目录 client.env。
func defaultClientConfigPath() string {
	if p := strings.TrimSpace(os.Getenv("MEP_CONFIG")); p != "" {
		return p
	}
	if fi, err := os.Stat("client.env"); err == nil && !fi.IsDir() {
		return "client.env"
	}
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), "client.env")
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	return ""
}

func resolveClientServer(serverFlag string, fileCfg *clientFileConfig) string {
	if serverFlag != "" {
		return serverFlag
	}
	if fileCfg != nil && fileCfg.Server != "" {
		return fileCfg.Server
	}
	return resolveServerFlag("")
}

func resolveClientToken(tokenFlag, tokenFileFlag string, fileCfg *clientFileConfig) (string, error) {
	if tokenFlag == "" && tokenFileFlag == "" && fileCfg != nil {
		if fileCfg.Token != "" {
			tokenFlag = fileCfg.Token
		} else if fileCfg.TokenFile != "" {
			tokenFileFlag = fileCfg.TokenFile
		}
	}
	return resolveTokenFlag(tokenFlag, tokenFileFlag)
}

func resolveClientUpstream(upstreamFlag string, flagSet bool, fileCfg *clientFileConfig) string {
	if flagSet {
		return upstreamFlag
	}
	if fileCfg != nil {
		return fileCfg.Upstream
	}
	return ""
}

func resolveClientUpstreamDomains(domainsFlag string, flagSet bool, fileCfg *clientFileConfig) string {
	if flagSet {
		return domainsFlag
	}
	if fileCfg != nil {
		return fileCfg.UpstreamDomains
	}
	return ""
}

func resolveClientBool(flagVal, flagSet, fileVal bool) bool {
	if flagSet {
		return flagVal
	}
	return fileVal
}
