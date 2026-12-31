// mac-egress-proxy: Mac 作为客户端主动连服务器，在服务器上提供 http_proxy 端口，
// 所有出站连接由 Mac 侧拨号（出口 = Mac 所在网络）。
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func resolveServerFlag(serverFlag string) string {
	if serverFlag != "" {
		return serverFlag
	}
	return strings.TrimSpace(os.Getenv("MEP_SERVER"))
}

func resolveTokenFlag(tokenFlag, tokenFileFlag string) (string, error) {
	tok := tokenFlag
	if tok == "" && tokenFileFlag != "" {
		b, err := os.ReadFile(tokenFileFlag)
		if err != nil {
			return "", fmt.Errorf("read -token-file %q: %w", tokenFileFlag, err)
		}
		tok = strings.TrimSpace(string(b))
	}
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("MEP_TOKEN"))
	}
	if tok == "" {
		return "", errors.New("缺少 token：请通过 -token-file、MEP_TOKEN 环境变量或 -token 指定")
	}
	if strings.ContainsAny(tok, " \t\r\n") {
		return "", errors.New("token 不能包含空白或换行符")
	}
	return tok, nil
}

func resolveProxyAuth(authFlag string) (string, error) {
	auth := authFlag
	if auth == "" {
		auth = os.Getenv("MEP_PROXY_AUTH")
	}
	if auth == "" {
		return "", nil
	}
	if !strings.Contains(auth, ":") {
		return "", errors.New("-proxy-auth 格式错误，应为 user:pass")
	}
	return auth, nil
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	sub := os.Args[1]
	args := os.Args[2:]

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	switch sub {
	case "server":
		fs := flag.NewFlagSet("server", flag.ExitOnError)
		proxyListen := fs.String("proxy-listen", "127.0.0.1:8890", "HTTP 代理监听地址（默认仅监听本机；跨机访问请指定 :8890 并建议配 -proxy-auth）")
		tunnelListen := fs.String("tunnel-listen", ":8892", "隧道监听地址（客户端拨号进来）")
		token := fs.String("token", "", "隧道握手 token（不推荐命令行直接传，优先用 -token-file 或 MEP_TOKEN）")
		tokenFile := fs.String("token-file", "", "从文件读取隧道握手 token（避免在 ps 命令行暴露）")
		proxyAuth := fs.String("proxy-auth", "", "可选 HTTP 代理 Basic 鉴权 user:pass（也支持 MEP_PROXY_AUTH 环境变量）")
		dialTimeout := fs.Int("dial-timeout", 20, "等待客户端拨号目标的超时（秒）")
		sessionPolicy := fs.String("session-policy", "replace", "已有客户端在线时新连接策略：replace（替换旧会话）或 reject（拒绝新连接）")
		tlsCert := fs.String("tls-cert", "", "可选隧道 TLS 证书路径（与 -tls-key 配合启用 TLS）")
		tlsKey := fs.String("tls-key", "", "可选隧道 TLS 私钥路径")
		tlsSelfSigned := fs.Bool("tls-self-signed", false, "可选：内存中自动生成自签 TLS 证书（启动日志打印 SHA-256 指纹供客户端 -tls-pin）")
		proxyTLS := fs.Bool("proxy-tls", false, "在代理端口同时支持 HTTPS 代理（TLS 与明文 HTTP 自动识别；需配合 -tls-cert/-tls-key、-tls-self-signed 或 -proxy-tls-cert/-proxy-tls-key）")
		proxyTLSCert := fs.String("proxy-tls-cert", "", "可选：HTTPS 代理端口证书路径（与 -proxy-tls-key 配合；不配则复用隧道证书）")
		proxyTLSKey := fs.String("proxy-tls-key", "", "可选：HTTPS 代理端口私钥路径")
		_ = fs.Parse(args)

		tok, err := resolveTokenFlag(*token, *tokenFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "server:", err)
			os.Exit(2)
		}
		if *dialTimeout <= 0 {
			fmt.Fprintln(os.Stderr, "server: -dial-timeout 必须大于 0")
			os.Exit(2)
		}
		auth, err := resolveProxyAuth(*proxyAuth)
		if err != nil {
			fmt.Fprintln(os.Stderr, "server:", err)
			os.Exit(2)
		}
		tlsCfg, fp, err := buildServerTLSConfig(serverTLSOptions{
			CertFile:   *tlsCert,
			KeyFile:    *tlsKey,
			SelfSigned: *tlsSelfSigned,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "server:", err)
			os.Exit(2)
		}
		if tlsCfg != nil && fp != "" {
			log.Printf("tunnel TLS enabled (cert sha256 pin: %s)", fp)
		}
		var proxyTLSConfig *tls.Config
		if *proxyTLSCert != "" || *proxyTLSKey != "" {
			if *proxyTLSCert == "" || *proxyTLSKey == "" {
				fmt.Fprintln(os.Stderr, "server: -proxy-tls-cert 与 -proxy-tls-key 必须成对配置")
				os.Exit(2)
			}
			pc, _, err := buildServerTLSConfig(serverTLSOptions{
				CertFile: *proxyTLSCert,
				KeyFile:  *proxyTLSKey,
			})
			if err != nil {
				fmt.Fprintln(os.Stderr, "server: proxy TLS:", err)
				os.Exit(2)
			}
			proxyTLSConfig = pc
		}
		if *proxyTLS {
			if proxyTLSConfig == nil {
				proxyTLSConfig = tlsCfg
			}
			if proxyTLSConfig == nil {
				fmt.Fprintln(os.Stderr, "server: -proxy-tls 需要同时配置 -tls-cert/-tls-key、-tls-self-signed 或 -proxy-tls-cert/-proxy-tls-key")
				os.Exit(2)
			}
		}

		cfg := ServerConfig{
			ProxyListen:    *proxyListen,
			TunnelListen:   *tunnelListen,
			Token:          tok,
			ProxyAuth:      auth,
			DialTimeout:    time.Duration(*dialTimeout) * time.Second,
			SessionPolicy:  *sessionPolicy,
			TLSConfig:      tlsCfg,
			ProxyTLSConfig: proxyTLSConfig,
		}
		if err := runServer(ctx, cfg); err != nil {
			fmt.Fprintln(os.Stderr, "server error:", err)
			os.Exit(1)
		}

	case "client":
		fs := flag.NewFlagSet("client", flag.ExitOnError)
		server := fs.String("server", "", "服务器隧道地址 host:port（也可用 MEP_SERVER 环境变量）")
		token := fs.String("token", "", "隧道握手 token（不推荐命令行直接传，优先用 -token-file 或 MEP_TOKEN）")
		tokenFile := fs.String("token-file", "", "从文件读取隧道握手 token（避免在 ps 命令行暴露）")
		config := fs.String("config", "", "客户端配置文件路径（KEY=VALUE：SERVER/TOKEN/TOKEN_FILE/UPSTREAM/UPSTREAM_DOMAINS/UPSTREAM_INSECURE；省略时依次尝试 MEP_CONFIG、./client.env、可执行文件同目录 client.env）")
		dialTimeout := fs.Int("dial-timeout", 10, "拨号目标主机超时（秒）")
		maxStreams := fs.Int("max-streams", defaultMaxStreams, "最大并发代理流数量（<=0 不限制）")
		allowLoopback := fs.Bool("allow-loopback", false, "允许代理访问客户端本机回环/链路本地地址（默认禁止防 SSRF）")
		upstream := fs.String("upstream", "", "可选上游代理 URL（http:// 或 https://，支持 user:pass@host[:port]）；不配=用本机网络")
		upstreamDomains := fs.String("upstream-domains", "", "可选：逗号/空白分隔的域名后缀列表；配置后仅命中域名的目标走 -upstream，其余直连本机网络")
		upstreamInsecure := fs.Bool("upstream-insecure", false, "上游为 https 时跳过代理证书校验（IP 访问自签/域名证书时用）")
		tlsEnabled := fs.Bool("tls", false, "启用隧道 TLS 加密（需服务端也启用 TLS）")
		tlsCA := fs.String("tls-ca", "", "可选隧道 TLS 自定义 CA 证书路径")
		tlsServerName := fs.String("tls-server-name", "", "可选隧道 TLS 校验的 SNI/域名")
		tlsPin := fs.String("tls-pin", "", "可选隧道 TLS 服务端证书 SHA-256 指纹（配对服务端 -tls-self-signed）")
		tlsInsecure := fs.Bool("tls-insecure", false, "隧道 TLS 跳过证书校验（仅测试用，生产请用 -tls-ca 或 -tls-pin）")
		_ = fs.Parse(args)
		setFlags := make(map[string]bool)
		fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

		configPath := *config
		if configPath == "" {
			configPath = defaultClientConfigPath()
		}
		var fileCfg *clientFileConfig
		if configPath != "" {
			fc, err := loadClientConfig(configPath)
			if err != nil {
				fmt.Fprintln(os.Stderr, "client:", err)
				os.Exit(2)
			}
			fileCfg = fc
		}

		srv := resolveClientServer(*server, fileCfg)
		if srv == "" {
			fmt.Fprintln(os.Stderr, "client: 缺少服务器地址：请用 -config 配置文件（SERVER=...）、-server 或 MEP_SERVER 指定")
			os.Exit(2)
		}
		tok, err := resolveClientToken(*token, *tokenFile, fileCfg)
		if err != nil {
			fmt.Fprintln(os.Stderr, "client:", err)
			os.Exit(2)
		}
		if *dialTimeout <= 0 {
			fmt.Fprintln(os.Stderr, "client: -dial-timeout 必须大于 0")
			os.Exit(2)
		}
		upstreamRaw := resolveClientUpstream(*upstream, setFlags["upstream"], fileCfg)
		upstreamInsecureVal := resolveClientBool(*upstreamInsecure, setFlags["upstream-insecure"], fileCfg != nil && fileCfg.UpstreamInsecure)
		dial, err := parseUpstream(upstreamRaw, upstreamInsecureVal, time.Duration(*dialTimeout)*time.Second, *allowLoopback)
		if err != nil {
			fmt.Fprintln(os.Stderr, "client:", err)
			os.Exit(2)
		}
		domainsRaw := resolveClientUpstreamDomains(*upstreamDomains, setFlags["upstream-domains"], fileCfg)
		if strings.TrimSpace(domainsRaw) != "" && strings.TrimSpace(upstreamRaw) == "" {
			fmt.Fprintln(os.Stderr, "client: 配置 UPSTREAM_DOMAINS 时必须同时配置 UPSTREAM")
			os.Exit(2)
		}
		dial.setRouteDomains(domainsRaw)
		tlsCfg, err := buildClientTLSConfig(srv, clientTLSOptions{
			Enabled:    *tlsEnabled,
			CAFile:     *tlsCA,
			ServerName: *tlsServerName,
			PinSHA256:  *tlsPin,
			Insecure:   *tlsInsecure,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "client:", err)
			os.Exit(2)
		}

		cfg := ClientConfig{
			Server:     srv,
			Token:      tok,
			Dial:       dial,
			MaxStreams: *maxStreams,
			TLSConfig:  tlsCfg,
		}
		if err := runClient(ctx, cfg); err != nil {
			fmt.Fprintln(os.Stderr, "client error:", err)
			os.Exit(1)
		}

	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `用法:
  mac-egress-proxy server [-proxy-listen 127.0.0.1:8890] [-tunnel-listen :8892] (-token-file FILE | -token TOKEN | MEP_TOKEN=...)
    可选: [-proxy-auth user:pass] [-dial-timeout 20] [-session-policy replace|reject]
          [-tls-cert FILE -tls-key FILE | -tls-self-signed]

  mac-egress-proxy client (-config FILE | -server HOST:8892 | MEP_SERVER=HOST:8892) (-token-file FILE | -token TOKEN | MEP_TOKEN=...)
    可选: [-config FILE] [-dial-timeout 10] [-max-streams 512] [-allow-loopback]
          [-upstream http(s)://[user:pass@]host[:port]] [-upstream-domains d1,d2,...] [-upstream-insecure]
          [-tls] [-tls-ca FILE] [-tls-server-name NAME] [-tls-pin SHA256] [-tls-insecure]`)
}
