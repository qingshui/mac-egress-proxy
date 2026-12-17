package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"time"
)

// serverTLSOptions 服务端隧道 TLS 配置选项。
type serverTLSOptions struct {
	CertFile   string
	KeyFile    string
	SelfSigned bool
}

// clientTLSOptions 客户端隧道 TLS 配置选项。
type clientTLSOptions struct {
	Enabled    bool
	CAFile     string
	ServerName string
	PinSHA256  string // 证书 SHA-256 指纹（十六进制，可带冒号），配对服务端 -tls-self-signed
	Insecure   bool
}

// buildServerTLSConfig 构建服务端 TLS 配置；未启用时返回 (nil, "", nil)。
// 当启用自签模式时，第二个返回值返回证书 SHA-256 指纹（hex），供客户端 -tls-pin 固定校验。
func buildServerTLSConfig(opts serverTLSOptions) (*tls.Config, string, error) {
	if opts.CertFile == "" && opts.KeyFile == "" && !opts.SelfSigned {
		return nil, "", nil
	}
	var cert tls.Certificate
	var err error
	if opts.CertFile != "" || opts.KeyFile != "" {
		if opts.CertFile == "" || opts.KeyFile == "" {
			return nil, "", errors.New("server: -tls-cert 和 -tls-key 必须同时指定")
		}
		cert, err = tls.LoadX509KeyPair(opts.CertFile, opts.KeyFile)
		if err != nil {
			return nil, "", fmt.Errorf("load tls cert/key: %w", err)
		}
	} else {
		cert, err = generateSelfSignedCert()
		if err != nil {
			return nil, "", fmt.Errorf("generate self-signed cert: %w", err)
		}
	}
	var fp string
	if len(cert.Certificate) > 0 {
		sum := sha256.Sum256(cert.Certificate[0])
		fp = hex.EncodeToString(sum[:])
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}, fp, nil
}

// buildClientTLSConfig 构建客户端 TLS 配置；未启用时返回 (nil, nil)。
func buildClientTLSConfig(serverAddr string, opts clientTLSOptions) (*tls.Config, error) {
	if !opts.Enabled && opts.CAFile == "" && opts.PinSHA256 == "" && !opts.Insecure && opts.ServerName == "" {
		return nil, nil
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if opts.ServerName != "" {
		cfg.ServerName = opts.ServerName
	} else if host, _, err := net.SplitHostPort(serverAddr); err == nil {
		cfg.ServerName = host
	}
	if opts.CAFile != "" {
		pemData, err := os.ReadFile(opts.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read -tls-ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("parse -tls-ca %q: no valid PEM certificates", opts.CAFile)
		}
		cfg.RootCAs = pool
	}
	pin := normalizeFingerprint(opts.PinSHA256)
	if pin != "" {
		if len(pin) != sha256.Size*2 {
			return nil, fmt.Errorf("invalid -tls-pin: want 64 hex chars (SHA-256), got %d", len(pin))
		}
		if _, err := hex.DecodeString(pin); err != nil {
			return nil, fmt.Errorf("invalid -tls-pin hex: %w", err)
		}
		// 启用指纹固定时，用自定义 VerifyPeerCertificate 做精确证书指纹校验，
		// 即使对端使用自签证书也能防止中间人攻击。
		cfg.InsecureSkipVerify = true
		cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("tls: peer provided no certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			got := hex.EncodeToString(sum[:])
			if got != pin {
				return fmt.Errorf("tls: certificate sha256 pin mismatch (got %s)", got)
			}
			return nil
		}
	} else if opts.Insecure {
		cfg.InsecureSkipVerify = true
	}
	return cfg, nil
}

func normalizeFingerprint(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ReplaceAll(s, " ", "")
	return strings.ToLower(s)
}

func generateSelfSignedCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: "mac-egress-proxy-tunnel",
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}
