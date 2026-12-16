// mac-egress-proxy: Mac 作为客户端主动连服务器，在服务器上提供 http_proxy 端口，
// 所有出站连接由 Mac 侧拨号（出口 = Mac 所在网络）。
package main

import (
	"flag"
	"fmt"
	"os"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	sub := os.Args[1]
	args := os.Args[2:]
	switch sub {
	case "server":
		fs := flag.NewFlagSet("server", flag.ExitOnError)
		proxyListen := fs.String("proxy-listen", ":8890", "HTTP 代理监听地址（给内部访问）")
		tunnelListen := fs.String("tunnel-listen", ":8892", "隧道监听地址（Mac 客户端拨号进来）")
		token := fs.String("token", "", "隧道握手 token（与客户端一致）")
		_ = fs.Parse(args)
		if *token == "" {
			fmt.Fprintln(os.Stderr, "server: -token 必填")
			os.Exit(2)
		}
		if err := runServer(*proxyListen, *tunnelListen, *token); err != nil {
			fmt.Fprintln(os.Stderr, "server error:", err)
			os.Exit(1)
		}
	case "client":
		fs := flag.NewFlagSet("client", flag.ExitOnError)
		server := fs.String("server", "", "服务器隧道地址 host:port")
		token := fs.String("token", "", "隧道握手 token（与服务端一致）")
		dialTimeout := fs.Int("dial-timeout", 10, "拨号目标主机超时（秒）")
		upstream := fs.String("upstream", "", "可选上游代理 URL（http:// 或 https://，如 http://proxy.example.com:8080）；不配=用本机网络")
		upstreamInsecure := fs.Bool("upstream-insecure", false, "上游为 https 时跳过代理证书校验（IP 访问自签/域名证书时用）")
		_ = fs.Parse(args)
		if *server == "" || *token == "" {
			fmt.Fprintln(os.Stderr, "client: -server 和 -token 必填")
			os.Exit(2)
		}
		dial, err := parseUpstream(*upstream, *upstreamInsecure, time.Duration(*dialTimeout)*time.Second)
		if err != nil {
			fmt.Fprintln(os.Stderr, "client:", err)
			os.Exit(2)
		}
		if err := runClient(*server, *token, dial); err != nil {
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
  mac-egress-proxy server -proxy-listen :8890 -tunnel-listen :8892 -token TOKEN
  mac-egress-proxy client -server HOST:8892 -token TOKEN [-upstream URL] [-upstream-insecure]
    -upstream 例: http://proxy.example.com:8080  或  https://proxy.example.com:8443
    （不配 -upstream = 直接用本机网络拨号）`)
}
