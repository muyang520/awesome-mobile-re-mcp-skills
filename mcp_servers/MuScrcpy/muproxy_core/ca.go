package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// CAManager manages the persistent MuProxy Root CA and thread-safe on-the-fly leaf cert signing.
type CAManager struct {
	CADir        string
	CertPath     string
	KeyPath      string
	RootCert     *x509.Certificate
	RootKey      *ecdsa.PrivateKey
	RootDER      []byte
	RootPEM      []byte
	Fingerprint  string
	MobileConfig []byte

	mu        sync.RWMutex
	leafCache map[string]*tls.Certificate
}

func NewCAManager(caDir string) (*CAManager, error) {
	if caDir == "" {
		home, _ := os.UserHomeDir()
		caDir = filepath.Join(home, ".muscrcpy_ca")
	}
	if err := os.MkdirAll(caDir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir ca dir: %w", err)
	}
	m := &CAManager{
		CADir:     caDir,
		CertPath:  filepath.Join(caDir, "muproxy-ca.crt"),
		KeyPath:   filepath.Join(caDir, "muproxy-ca.key"),
		leafCache: make(map[string]*tls.Certificate),
	}
	if err := m.loadOrCreate(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *CAManager) loadOrCreate() error {
	if certPEM, err := os.ReadFile(m.CertPath); err == nil {
		if keyPEM, kerr := os.ReadFile(m.KeyPath); kerr == nil {
			if err := m.parseRoot(certPEM, keyPEM); err == nil {
				// Re-generate if expired or expiring within 30 days
				if time.Now().Add(30 * 24 * time.Hour).Before(m.RootCert.NotAfter) {
					return nil
				}
			}
		}
	}
	return m.generateRoot()
}

func (m *CAManager) parseRoot(certPEM, keyPEM []byte) error {
	cb, _ := pem.Decode(certPEM)
	if cb == nil {
		return fmt.Errorf("invalid root cert pem")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return err
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return fmt.Errorf("invalid root key pem")
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		anyKey, err2 := x509.ParsePKCS8PrivateKey(kb.Bytes)
		if err2 != nil {
			return err
		}
		ecKey, ok := anyKey.(*ecdsa.PrivateKey)
		if !ok {
			return fmt.Errorf("root key is not ECDSA")
		}
		key = ecKey
	}
	m.RootCert = cert
	m.RootKey = key
	m.RootDER = cb.Bytes
	m.RootPEM = certPEM
	sum := sha256.Sum256(cb.Bytes)
	m.Fingerprint = strings.ToUpper(hex.EncodeToString(sum[:]))
	m.MobileConfig = buildIOSMobileConfig(cb.Bytes)
	return nil
}

func (m *CAManager) generateRoot() error {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate root key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return err
	}
	ski := sha1.Sum(pubDER)
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "MuProxy Root CA",
			Organization: []string{"MuScrcpy"},
			Country:      []string{"CN"},
		},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
		SubjectKeyId:          ski[:],
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return fmt.Errorf("create root cert: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return fmt.Errorf("marshal root key: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(m.CertPath, certPEM, 0o644); err != nil {
		return fmt.Errorf("write root cert: %w", err)
	}
	if err := os.WriteFile(m.KeyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("write root key: %w", err)
	}
	return m.parseRoot(certPEM, keyPEM)
}

func (m *CAManager) GetCertificateForHost(host string) (*tls.Certificate, error) {
	clean := normalizeHost(host)
	if clean == "" {
		clean = "localhost"
	}
	m.mu.RLock()
	if c, ok := m.leafCache[clean]; ok {
		m.mu.RUnlock()
		return c, nil
	}
	m.mu.RUnlock()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	ski := sha1.Sum(pubDER)
	now := time.Now()
	// Strictly <= 397 days to satisfy Apple iOS 13+ / macOS TLS lifetime requirement (HT210176)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   clean,
			Organization: []string{"MuProxy Generated"},
		},
		NotBefore:      now.Add(-24 * time.Hour),
		NotAfter:       now.AddDate(0, 0, 365),
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SubjectKeyId:   ski[:],
		AuthorityKeyId: m.RootCert.SubjectKeyId,
	}
	if ip := net.ParseIP(clean); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{clean}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, m.RootCert, &priv.PublicKey, m.RootKey)
	if err != nil {
		return nil, err
	}
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, m.RootDER},
		PrivateKey:  priv,
	}

	m.mu.Lock()
	if len(m.leafCache) > 512 {
		m.leafCache = make(map[string]*tls.Certificate)
	}
	m.leafCache[clean] = tlsCert
	m.mu.Unlock()
	return tlsCert, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if n.Sign() <= 0 {
		n = big.NewInt(1)
	}
	return n, nil
}

func normalizeHost(raw string) string {
	h := strings.TrimSpace(raw)
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

func buildIOSMobileConfig(rootDER []byte) []byte {
	b64 := base64.StdEncoding.EncodeToString(rootDER)
	// Wrap base64 at 76 chars for clean XML plist readability
	var wrapped strings.Builder
	for i := 0; i < len(b64); i += 76 {
		end := i + 76
		if end > len(b64) {
			end = len(b64)
		}
		wrapped.WriteString("                ")
		wrapped.WriteString(b64[i:end])
		wrapped.WriteString("\n")
	}
	xml := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadContent</key>
    <array>
        <dict>
            <key>PayloadCertificateFileName</key>
            <string>muproxy-ca.cer</string>
            <key>PayloadContent</key>
            <data>
%s            </data>
            <key>PayloadDescription</key>
            <string>MuScrcpy 自研抓包内核 MuProxy Root CA 证书，用于调试本机开发与逆向 HTTPS 流量。</string>
            <key>PayloadDisplayName</key>
            <string>MuProxy Root CA</string>
            <key>PayloadIdentifier</key>
            <string>com.muyang.muproxy.ca.root</string>
            <key>PayloadType</key>
            <string>com.apple.security.root</string>
            <key>PayloadUUID</key>
            <string>A1B2C3D4-5E6F-47A8-9B0C-1234567890AB</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
        </dict>
    </array>
    <key>PayloadDescription</key>
    <string>安装 MuProxy Root CA 描述文件后，请到「设置 → 通用 → 关于本机 → 证书信任设置」开启完全信任。</string>
    <key>PayloadDisplayName</key>
    <string>MuProxy 抓包证书 (MuScrcpy)</string>
    <key>PayloadIdentifier</key>
    <string>com.muyang.muproxy.profile</string>
    <key>PayloadOrganization</key>
    <string>MuScrcpy</string>
    <key>PayloadRemovalDisallowed</key>
    <false/>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadUUID</key>
    <string>F1E2D3C4-B5A6-4987-8123-ABCDEF012345</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
</dict>
</plist>
`, wrapped.String())
	return []byte(xml)
}

func renderCertPortalHTML(proxyAddr, fingerprint string) string {
	shortFP := fingerprint
	if len(shortFP) > 24 {
		shortFP = shortFP[:24] + "..."
	}
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>MuProxy 证书安装 · MuScrcpy</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", sans-serif; background: #F5F5F7; color: #1D1D1F; margin: 0; padding: 24px 16px; }
  .wrap { max-width: 460px; margin: 0 auto; }
  .card { background: #FFF; border-radius: 16px; padding: 20px; box-shadow: 0 2px 12px rgba(0,0,0,0.06); margin-bottom: 14px; }
  h1 { font-size: 22px; margin: 0 0 6px; }
  .sub { font-size: 13px; color: #6E6E73; margin: 0 0 16px; line-height: 1.5; }
  .btn { display: block; text-align: center; text-decoration: none; background: #007AFF; color: #FFF; font-weight: 600; font-size: 15px; padding: 13px 16px; border-radius: 12px; margin-bottom: 10px; }
  .btn.sec { background: #E5E5EA; color: #1D1D1F; }
  .step { font-size: 13.5px; line-height: 1.7; color: #3A3A3C; margin: 0; padding-left: 18px; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; background: #F2F2F7; padding: 2px 6px; border-radius: 6px; }
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>MuProxy Root CA</h1>
    <p class="sub">MuScrcpy 自研零依赖 HTTPS 抓包内核 · 代理地址 <span class="mono">%s</span><br>SHA-256：<span class="mono">%s</span></p>
    <a class="btn" href="/muproxy.mobileconfig">🍎 iPhone / iPad 一键安装描述文件</a>
    <a class="btn sec" href="/muproxy-ca.crt">🤖 Android / 电脑下载 CA 证书 (.crt)</a>
  </div>
  <div class="card">
    <strong style="display:block;margin-bottom:8px;">iPhone 信任证书 2 步完成</strong>
    <ol class="step">
      <li>点击上方蓝色按钮下载描述文件，到 <b>设置 → 已下载描述文件</b> 点击「安装」。</li>
      <li>打开 <b>设置 → 通用 → 关于本机 → 证书信任设置</b>，开启 <b>MuProxy Root CA</b> 的完全信任开关。</li>
    </ol>
  </div>
  <div class="card">
    <strong style="display:block;margin-bottom:8px;">Android 安装步骤</strong>
    <ol class="step">
      <li>点击上方按钮下载 <span class="mono">muproxy-ca.crt</span>。</li>
      <li>在 <b>设置 → 安全 → 加密与凭据 → 安装证书 → CA 证书</b> 中选择刚下载的文件即可。</li>
    </ol>
  </div>
</div>
</body>
</html>`, proxyAddr, shortFP)
}
