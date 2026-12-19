package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func runSelfTest() int {
	tmpDir, err := os.MkdirTemp("", "muproxy_selftest_*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "mkdirtemp failed: %v\n", err)
		return 1
	}
	defer os.RemoveAll(tmpDir)

	ca, err := NewCAManager(filepath.Join(tmpDir, "ca"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "CA init failed: %v\n", err)
		return 2
	}
	leaf, err := ca.GetCertificateForHost("api.example.com")
	if err != nil || len(leaf.Certificate) < 1 {
		fmt.Fprintf(os.Stderr, "Leaf cert sign failed: %v\n", err)
		return 3
	}

	// Spin up local HTTPS + WebSocket + H3 Alt-Svc origin
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ws" && strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			hj, ok := w.(http.Hijacker)
			if !ok {
				return
			}
			conn, rw, herr := hj.Hijack()
			if herr != nil {
				return
			}
			defer conn.Close()
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			_ = rw.Flush()
			// Read 1 masked client text frame and reply 1 unmasked server text frame
			hdr := make([]byte, 2)
			if _, err := io.ReadFull(rw, hdr); err != nil {
				return
			}
			plen := int(hdr[1] & 0x7F)
			mkey := make([]byte, 4)
			_, _ = io.ReadFull(rw, mkey)
			pbuf := make([]byte, plen)
			_, _ = io.ReadFull(rw, pbuf)
			for i := range pbuf {
				pbuf[i] ^= mkey[i&3]
			}
			reply := []byte("echo:" + string(pbuf))
			_, _ = conn.Write([]byte{0x81, byte(len(reply))})
			_, _ = conn.Write(reply)
			return
		}
		w.Header().Set("Alt-Svc", `h3=":443"; ma=86400`)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"ok":true,"path":"%s","injected":"%s"}`, r.URL.RequestURI(), r.Header.Get("X-MuProxy-Test"))
	}))
	defer origin.Close()

	capDir := filepath.Join(tmpDir, "cap")
	rules := NewRuleEngine(capDir)
	rules.SetFilter(CaptureFilter{ExcludeHosts: []string{}})
	rules.SetRewrites([]RewriteRule{{
		Name:        "inject-header",
		Enabled:     true,
		HostPattern: "127.0.0.1",
		PathPattern: "/hello",
		Phase:       "request",
		SetHeaders:  map[string]string{"X-MuProxy-Test": "rewritten_ok"},
	}})
	proxy := NewProxyEngine(ca, rules, capDir)
	pPort, err := proxy.Start("127.0.0.1:0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Proxy start failed: %v\n", err)
		return 4
	}
	defer proxy.Close()

	pool := x509.NewCertPool()
	pool.AddCert(ca.RootCert)
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", pPort))
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}

	// 1. HTTPS MITM + Rewrite + H3 Alt-Svc Downgrade
	resp, err := client.Get(origin.URL + "/hello?sign=123")
	if err != nil {
		fmt.Fprintf(os.Stderr, "HTTPS MITM request failed: %v\n", err)
		return 5
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(bodyBytes), "rewritten_ok") {
		fmt.Fprintf(os.Stderr, "Unexpected MITM response (%d): %s\n", resp.StatusCode, string(bodyBytes))
		return 6
	}
	if resp.Header.Get("Alt-Svc") != "" {
		fmt.Fprintf(os.Stderr, "Alt-Svc was not stripped for H3 downgrade\n")
		return 61
	}

	// 2. Same-Port SOCKS5 + TLS MITM Decryption!
	origURL, _ := url.Parse(origin.URL)
	origHost, origPortStr, _ := net.SplitHostPort(origURL.Host)
	origPort, _ := strconv.Atoi(origPortStr)
	sConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", pPort), 5*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "SOCKS5 dial failed: %v\n", err)
		return 8
	}
	_, _ = sConn.Write([]byte{0x05, 0x01, 0x00})
	sReply := make([]byte, 2)
	_, _ = io.ReadFull(sConn, sReply)
	sReq := []byte{0x05, 0x01, 0x00, 0x03, byte(len(origHost))}
	sReq = append(sReq, []byte(origHost)...)
	pBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(pBytes, uint16(origPort))
	sReq = append(sReq, pBytes...)
	_, _ = sConn.Write(sReq)
	cReply := make([]byte, 10)
	if _, err := io.ReadFull(sConn, cReply); err != nil || cReply[1] != 0x00 {
		fmt.Fprintf(os.Stderr, "SOCKS5 connect failed: %v %v\n", err, cReply)
		_ = sConn.Close()
		return 9
	}
	tlsSocks := tls.Client(sConn, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"})
	if err := tlsSocks.Handshake(); err != nil {
		fmt.Fprintf(os.Stderr, "SOCKS5 TLS MITM handshake failed: %v\n", err)
		_ = sConn.Close()
		return 10
	}
	// Send WebSocket upgrade + 1 masked frame over SOCKS5+TLS!
	_, _ = fmt.Fprintf(tlsSocks, "GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", origURL.Host)
	wsBR := bufio.NewReader(tlsSocks)
	wsResp, err := http.ReadResponse(wsBR, nil)
	if err != nil || wsResp.StatusCode != 101 {
		fmt.Fprintf(os.Stderr, "SOCKS5 WSS upgrade failed: %v\n", err)
		_ = tlsSocks.Close()
		return 11
	}
	msg := []byte("hello_ws")
	mask := []byte{1, 2, 3, 4}
	frame := []byte{0x81, byte(0x80 | len(msg)), mask[0], mask[1], mask[2], mask[3]}
	for i, b := range msg {
		frame = append(frame, b^mask[i&3])
	}
	_, _ = tlsSocks.Write(frame)
	rHdr := make([]byte, 2)
	_, _ = io.ReadFull(wsBR, rHdr)
	rPayload := make([]byte, int(rHdr[1]&0x7F))
	_, _ = io.ReadFull(wsBR, rPayload)
	_ = tlsSocks.Close()
	if string(rPayload) != "echo:hello_ws" {
		fmt.Fprintf(os.Stderr, "Unexpected WS echo: %s\n", string(rPayload))
		return 12
	}
	time.Sleep(60 * time.Millisecond)

	rawIdx, err := os.ReadFile(filepath.Join(capDir, "flows.jsonl"))
	if err != nil || !strings.Contains(string(rawIdx), "/hello?sign=123") || !strings.Contains(string(rawIdx), `"via_socks5":true`) {
		fmt.Fprintf(os.Stderr, "Flows missing SOCKS5/MITM entries: %s\n", string(rawIdx))
		return 7
	}
	wsFiles, _ := filepath.Glob(filepath.Join(capDir, "flows", "*.ws.jsonl"))
	if len(wsFiles) == 0 {
		fmt.Fprintf(os.Stderr, "No .ws.jsonl WebSocket frame log created\n")
		return 13
	}
	wsRaw, _ := os.ReadFile(wsFiles[0])
	if !strings.Contains(string(wsRaw), "hello_ws") || !strings.Contains(string(wsRaw), "echo:hello_ws") {
		fmt.Fprintf(os.Stderr, "WS frames missing payload: %s\n", string(wsRaw))
		return 14
	}

	out, _ := json.Marshal(map[string]any{
		"ok":           true,
		"engine":       "muproxy_go",
		"https_mitm":   "pass",
		"socks5_mitm":  "pass",
		"ws_frames":    "pass",
		"h3_downgrade": "pass",
		"rewrite":      "pass",
		"ios_profile":  len(ca.MobileConfig) > 500,
		"fingerprint":  ca.Fingerprint[:16],
	})
	fmt.Println(string(out))
	return 0
}

func main() {
	port := flag.Int("port", 8080, "HTTP/HTTPS proxy listen port")
	host := flag.String("host", "0.0.0.0", "HTTP/HTTPS proxy listen address")
	publicAddr := flag.String("public-addr", "", "External LAN host:port displayed on cert install page")
	ctrlPort := flag.Int("control-port", 0, "Localhost control API port (0 = auto)")
	captureDir := flag.String("capture-dir", "", "Directory to write flows.jsonl and raw HTTP files")
	caDir := flag.String("ca-dir", "", "Directory to persist MuProxy Root CA")
	selfTest := flag.Bool("self-test", false, "Run built-in HTTPS MITM & Rewrite self-test and exit")
	flag.Parse()

	if *selfTest {
		os.Exit(runSelfTest())
	}

	ca, err := NewCAManager(*caDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "CA initialization failed: %v\n", err)
		os.Exit(1)
	}
	rules := NewRuleEngine(*captureDir)
	proxy := NewProxyEngine(ca, rules, *captureDir)
	if strings.TrimSpace(*publicAddr) != "" {
		proxy.ProxyAddr = strings.TrimSpace(*publicAddr)
	}
	boundProxyPort, err := proxy.Start(fmt.Sprintf("%s:%d", *host, *port))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Proxy listen failed on %s:%d: %v\n", *host, *port, err)
		os.Exit(2)
	}
	defer proxy.Close()

	ctrl := NewControlServer(proxy)
	boundCtrlPort, err := ctrl.Start(fmt.Sprintf("127.0.0.1:%d", *ctrlPort))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Control API listen failed: %v\n", err)
		os.Exit(3)
	}
	defer ctrl.Close()

	ready := map[string]any{
		"ok":               true,
		"engine":           "muproxy_go",
		"proxy_port":       boundProxyPort,
		"control_port":     boundCtrlPort,
		"lan_ip":           detectLANIP(),
		"proxy_addr":       proxy.ProxyAddr,
		"ca_cert":          ca.CertPath,
		"fingerprint":      ca.Fingerprint,
		"portal_url":       "http://" + proxy.ProxyAddr + "/cert",
		"ios_profile_url":  "http://" + proxy.ProxyAddr + "/muproxy.mobileconfig",
		"android_cert_url": "http://" + proxy.ProxyAddr + "/muproxy-ca.crt",
	}
	b, _ := json.Marshal(ready)
	fmt.Println(string(b))

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
}
