package main

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const maxSavedBodyBytes = 512 * 1024

// FlowRecord mirrors the exact JSONL contract shared with MuScrcpy Traffic UI & AI Workbench.
type FlowRecord struct {
	FlowID          string            `json:"flow_id"`
	CapturedAt      string            `json:"captured_at"`
	Epoch           float64           `json:"epoch"`
	CorrelationID   string            `json:"correlation_id"`
	Scheme          string            `json:"scheme"`
	URL             string            `json:"url"`
	Method          string            `json:"method"`
	Host            string            `json:"host"`
	Path            string            `json:"path"`
	FullPath        string            `json:"full_path"`
	StatusCode      *int              `json:"status_code"`
	StatusReason    string            `json:"status_reason"`
	ContentType     string            `json:"content_type"`
	DurationMs      *int64            `json:"duration_ms"`
	RequestHeaders  map[string]string `json:"request_headers"`
	ResponseHeaders map[string]string `json:"response_headers"`
	RequestSize     int               `json:"request_size"`
	RequestSHA256   string            `json:"request_sha256"`
	ResponseSize    int               `json:"response_size"`
	ResponseSHA256  string            `json:"response_sha256"`
	RawHTTPPath     string            `json:"raw_http_path"`
	RawRespPath     string            `json:"raw_resp_path"`
	Replayed        bool              `json:"replayed,omitempty"`
	Rewritten       bool              `json:"rewritten,omitempty"`
	Blocked         bool              `json:"blocked,omitempty"`
	BreakpointHit   bool              `json:"breakpoint_hit,omitempty"`
	Proto           string            `json:"proto,omitempty"`
	ViaSOCKS5       bool              `json:"via_socks5,omitempty"`
	H3Downgraded    bool              `json:"h3_downgraded,omitempty"`
	WeakNetDelayMs  int64             `json:"weak_net_ms,omitempty"`
	MappedRemote    string            `json:"mapped_remote,omitempty"`
	HostMapped      string            `json:"host_mapped,omitempty"`
	WSFramesPath    string            `json:"ws_frames_path,omitempty"`
	Note            string            `json:"note,omitempty"`
}

type ProxyEngine struct {
	CA         *CAManager
	Rules      *RuleEngine
	CaptureDir string
	ProxyAddr  string
	Transport  *http.Transport

	counter   atomic.Uint64
	writeMu   sync.Mutex
	listener  net.Listener
	closeOnce sync.Once
}

func NewProxyEngine(ca *CAManager, rules *RuleEngine, captureDir string) *ProxyEngine {
	pe := &ProxyEngine{
		CA:         ca,
		Rules:      rules,
		CaptureDir: captureDir,
	}
	pe.Transport = pe.buildTransport()
	return pe
}

func (p *ProxyEngine) buildTransport() *http.Transport {
	s := p.Rules.GetSettings()
	nextProtos := []string{"http/1.1"}
	if s.EnableHTTP2 {
		nextProtos = []string{"h2", "http/1.1"}
	}
	return &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, _, err := p.dialUpstream(network, addr, normalizeHost(addr))
			return conn, err
		},
		ForceAttemptHTTP2:     s.EnableHTTP2,
		MaxIdleConns:          128,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		DisableCompression:    true,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         nextProtos,
		},
	}
}

func (p *ProxyEngine) ApplyTransportSettings() {
	old := p.Transport
	p.Transport = p.buildTransport()
	if old != nil {
		old.CloseIdleConnections()
	}
}

// dialUpstream applies ProxyPin-style Hosts mapping AND optional external Upstream Proxy (HTTP CONNECT or SOCKS5).
func (p *ProxyEngine) dialUpstream(network, targetAddr, hostOnly string) (net.Conn, string, error) {
	mappedAddr, hostNote := p.Rules.ResolveHostTarget(targetAddr)
	upstreamRAW := p.Rules.MatchUpstreamForHost(hostOnly)
	if upstreamRAW == "" {
		conn, err := net.DialTimeout(network, mappedAddr, 12*time.Second)
		return conn, hostNote, err
	}

	u, err := url.Parse(upstreamRAW)
	if err != nil || u.Host == "" {
		conn, err2 := net.DialTimeout(network, mappedAddr, 12*time.Second)
		return conn, hostNote, err2
	}

	scheme := strings.ToLower(u.Scheme)
	proxyAddr := u.Host
	if !strings.Contains(proxyAddr, ":") {
		if scheme == "socks5" || scheme == "socks5h" {
			proxyAddr += ":1080"
		} else {
			proxyAddr += ":8080"
		}
	}

	if scheme == "socks5" || scheme == "socks5h" {
		conn, err := dialViaSOCKS5Proxy(proxyAddr, mappedAddr, u.User)
		return conn, hostNote, err
	}
	conn, err := dialViaHTTPConnectProxy(proxyAddr, mappedAddr, u.User, scheme == "https")
	return conn, hostNote, err
}

func dialViaHTTPConnectProxy(proxyAddr, targetAddr string, auth *url.Userinfo, proxyTLS bool) (net.Conn, error) {
	var conn net.Conn
	var err error
	if proxyTLS {
		conn, err = tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", proxyAddr, &tls.Config{InsecureSkipVerify: true})
	} else {
		conn, err = net.DialTimeout("tcp", proxyAddr, 10*time.Second)
	}
	if err != nil {
		return nil, err
	}
	var reqBuf bytes.Buffer
	reqBuf.WriteString("CONNECT " + targetAddr + " HTTP/1.1\r\n")
	reqBuf.WriteString("Host: " + targetAddr + "\r\n")
	if auth != nil {
		pw, _ := auth.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(auth.Username() + ":" + pw))
		reqBuf.WriteString("Proxy-Authorization: Basic " + cred + "\r\n")
	}
	reqBuf.WriteString("\r\n")
	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp.StatusCode != 200 {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream HTTP proxy %s returned %s", proxyAddr, resp.Status)
	}
	return &bufferedConn{Conn: conn, r: br}, nil
}

func dialViaSOCKS5Proxy(proxyAddr, targetAddr string, auth *url.Userinfo) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, 10*time.Second)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
	defer conn.SetDeadline(time.Time{})

	if auth != nil && auth.Username() != "" {
		_, err = conn.Write([]byte{0x05, 0x02, 0x00, 0x02})
	} else {
		_, err = conn.Write([]byte{0x05, 0x01, 0x00})
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	rep := make([]byte, 2)
	if _, err := io.ReadFull(conn, rep); err != nil || rep[0] != 0x05 {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream SOCKS5 handshake failed")
	}
	if rep[1] == 0x02 && auth != nil {
		u := []byte(auth.Username())
		pwStr, _ := auth.Password()
		pw := []byte(pwStr)
		authPkt := make([]byte, 0, 3+len(u)+len(pw))
		authPkt = append(authPkt, 0x01, byte(len(u)))
		authPkt = append(authPkt, u...)
		authPkt = append(authPkt, byte(len(pw)))
		authPkt = append(authPkt, pw...)
		if _, err := conn.Write(authPkt); err != nil {
			_ = conn.Close()
			return nil, err
		}
		ar := make([]byte, 2)
		if _, err := io.ReadFull(conn, ar); err != nil || ar[1] != 0x00 {
			_ = conn.Close()
			return nil, fmt.Errorf("upstream SOCKS5 auth rejected")
		}
	} else if rep[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream SOCKS5 unsupported auth method: %d", rep[1])
	}

	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	portNum, _ := strconv.Atoi(portStr)
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(portNum))
	req = append(req, portBytes[:]...)
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}

	rh := make([]byte, 4)
	if _, err := io.ReadFull(conn, rh); err != nil || rh[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream SOCKS5 connect failed (code=%d)", rh[1])
	}
	var skip int
	switch rh[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			_ = conn.Close()
			return nil, err
		}
		skip = int(lb[0]) + 2
	}
	if skip > 0 {
		_, _ = io.ReadFull(conn, make([]byte, skip))
	}
	return conn, nil
}

func (p *ProxyEngine) Start(listenAddr string) (int, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return 0, err
	}
	p.listener = ln
	if p.listener != nil {
		// keep listener open
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if p.ProxyAddr == "" {
		p.ProxyAddr = fmt.Sprintf("%s:%d", detectLANIP(), port)
	}
	go p.acceptLoop()
	return port, nil
}

func (p *ProxyEngine) Close() {
	p.closeOnce.Do(func() {
		p.Rules.ReleaseAllBreakpoints()
		if p.listener != nil {
			_ = p.listener.Close()
		}
		p.Transport.CloseIdleConnections()
	})
}

func (p *ProxyEngine) acceptLoop() {
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			return
		}
		go p.handleConn(conn)
	}
}

func (p *ProxyEngine) handleConn(clientConn net.Conn) {
	defer clientConn.Close()
	br := bufio.NewReaderSize(clientConn, 16*1024)
	_ = clientConn.SetReadDeadline(time.Now().Add(45 * time.Second))
	first, err := br.Peek(1)
	if err != nil || len(first) == 0 {
		return
	}
	_ = clientConn.SetReadDeadline(time.Time{})

	// Same-port protocol multiplexing (ProxyPin style): 0x05 = SOCKS5, otherwise HTTP/HTTPS
	if first[0] == 0x05 {
		p.handleSOCKS5(clientConn, br)
		return
	}
	p.serveHTTPStream(clientConn, br, "http", "", false)
}

func (p *ProxyEngine) serveHTTPStream(conn net.Conn, br *bufio.Reader, scheme, fallbackHost string, viaSOCKS5 bool) {
	for {
		_ = conn.SetReadDeadline(time.Now().Add(45 * time.Second))
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Time{})

		if req.Host == "" && fallbackHost != "" {
			req.Host = fallbackHost
		}
		if scheme == "http" && strings.EqualFold(req.Method, http.MethodConnect) {
			p.handleConnect(conn, req)
			return
		}
		if scheme == "http" && !viaSOCKS5 && p.isCertPortalRequest(req) {
			p.serveCertPortal(conn, req)
			return
		}
		if isWebSocketUpgrade(req) {
			p.handleWebSocket(&bufferedConn{Conn: conn, r: br}, req, scheme == "https", fallbackHost, viaSOCKS5)
			return
		}
		keepAlive := p.handleHTTPRequest(conn, req, scheme, fallbackHost, viaSOCKS5)
		if !keepAlive {
			return
		}
	}
}

func (p *ProxyEngine) isCertPortalRequest(req *http.Request) bool {
	h := normalizeHost(req.Host)
	if h == "muproxy.ca" || h == "muproxy.local" || h == "mitm.it" {
		return true
	}
	// Direct phone browser access to http://<LAN_IP>:<PORT>/cert or /muproxy.mobileconfig
	if !req.URL.IsAbs() {
		switch req.URL.Path {
		case "/", "/cert", "/ca", "/muproxy.mobileconfig", "/muproxy-ca.crt", "/muproxy-ca.pem":
			return true
		}
	}
	return false
}

func (p *ProxyEngine) serveCertPortal(w io.Writer, req *http.Request) {
	var body []byte
	var ct string
	var disp string
	switch req.URL.Path {
	case "/muproxy.mobileconfig":
		body = p.CA.MobileConfig
		ct = "application/x-apple-aspen-config"
		disp = `attachment; filename="MuProxy-CA.mobileconfig"`
	case "/muproxy-ca.crt", "/muproxy-ca.pem":
		body = p.CA.RootPEM
		ct = "application/x-x509-ca-cert"
		disp = `attachment; filename="muproxy-ca.crt"`
	default:
		body = []byte(renderCertPortalHTML(p.ProxyAddr, p.CA.Fingerprint))
		ct = "text/html; charset=utf-8"
	}
	var buf bytes.Buffer
	buf.WriteString("HTTP/1.1 200 OK\r\n")
	buf.WriteString("Content-Type: " + ct + "\r\n")
	if disp != "" {
		buf.WriteString("Content-Disposition: " + disp + "\r\n")
	}
	buf.WriteString(fmt.Sprintf("Content-Length: %d\r\n", len(body)))
	buf.WriteString("Cache-Control: no-store\r\n")
	buf.WriteString("Connection: close\r\n\r\n")
	buf.Write(body)
	_, _ = w.Write(buf.Bytes())
}

func (p *ProxyEngine) handleConnect(clientConn net.Conn, req *http.Request) {
	targetAddr := req.Host
	if !strings.Contains(targetAddr, ":") {
		targetAddr += ":443"
	}
	hostOnly := normalizeHost(targetAddr)

	// SSL Passthrough mode (e.g. iCloud / APNs / user-excluded pinned system hosts)
	if p.Rules.IsPassthrough(hostOnly) {
		p.tunnelRaw(clientConn, targetAddr, hostOnly, "SSL Passthrough")
		return
	}

	// Acknowledge CONNECT tunnel and start dynamic MITM TLS handshake
	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	p.mitmTLSStream(clientConn, targetAddr, hostOnly, false)
}

func (p *ProxyEngine) mitmTLSStream(clientConn net.Conn, targetAddr, hostOnly string, viaSOCKS5 bool) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			sni := hostOnly
			if hello != nil && strings.TrimSpace(hello.ServerName) != "" {
				sni = hello.ServerName
			}
			return p.CA.GetCertificateForHost(sni)
		},
	}
	tlsConn := tls.Server(clientConn, tlsCfg)
	t0 := time.Now()
	if err := tlsConn.Handshake(); err != nil {
		// Surface SSL Pinning / untrusted CA errors visibly in the traffic log!
		code := 495
		dur := time.Since(t0).Milliseconds()
		errStr := err.Error()
		reason := "TLS 握手失败（可能未信任证书或存在 SSL Pinning）"
		if strings.Contains(strings.ToLower(errStr), "unknown ca") || strings.Contains(strings.ToLower(errStr), "bad certificate") {
			reason = "SSL Pinning / 证书被 App 拒绝"
		}
		p.recordFlow(&FlowRecord{
			Scheme:         "https",
			URL:            "https://" + hostOnly,
			Method:         "TLS_PIN",
			Host:           hostOnly,
			Path:           "/",
			FullPath:       "/",
			StatusCode:     &code,
			StatusReason:   reason,
			DurationMs:     &dur,
			RequestHeaders: map[string]string{"TLS-Error": errStr},
			ViaSOCKS5:      viaSOCKS5,
			Note:           reason,
		}, nil, nil)
		return
	}
	defer tlsConn.Close()

	sniHost := tlsConn.ConnectionState().ServerName
	effectiveTarget := targetAddr
	if sniHost != "" {
		_, portPart, err := net.SplitHostPort(targetAddr)
		if err == nil && portPart != "" && portPart != "443" {
			effectiveTarget = net.JoinHostPort(sniHost, portPart)
		} else if sniHost != hostOnly {
			effectiveTarget = sniHost
		}
	}

	br := bufio.NewReaderSize(tlsConn, 16*1024)
	p.serveHTTPStream(tlsConn, br, "https", effectiveTarget, viaSOCKS5)
}

func (p *ProxyEngine) tunnelRaw(clientConn net.Conn, targetAddr, hostOnly, note string) {
	t0 := time.Now()
	remote, _, err := p.dialUpstream("tcp", targetAddr, hostOnly)
	if err != nil {
		_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
		return
	}
	defer remote.Close()
	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	code := 200
	dur := time.Since(t0).Milliseconds()
	p.recordFlow(&FlowRecord{
		Scheme:       "https",
		URL:          "https://" + targetAddr,
		Method:       "CONNECT",
		Host:         hostOnly,
		Path:         "/",
		FullPath:     "/",
		StatusCode:   &code,
		StatusReason: note,
		DurationMs:   &dur,
		Note:         note,
	}, nil, nil)
	spliceConns(clientConn, remote)
}

func (p *ProxyEngine) handleWebSocket(clientConn net.Conn, req *http.Request, useTLS bool, targetHost string, viaSOCKS5 bool) {
	t0 := time.Now()
	host := req.Host
	if host == "" {
		host = targetHost
	}
	dialAddr := targetHost
	if dialAddr == "" || !strings.Contains(dialAddr, ":") {
		dialAddr = host
	}
	if !strings.Contains(dialAddr, ":") {
		if useTLS {
			dialAddr += ":443"
		} else {
			dialAddr += ":80"
		}
	}
	rawConn, _, err := p.dialUpstream("tcp", dialAddr, normalizeHost(host))
	if err != nil {
		_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
		return
	}
	var remote net.Conn = rawConn
	if useTLS {
		tConn := tls.Client(rawConn, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         normalizeHost(host),
		})
		if err := tConn.Handshake(); err != nil {
			_ = rawConn.Close()
			_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
			return
		}
		remote = tConn
	}
	defer remote.Close()

	req.RequestURI = ""
	if req.URL.Scheme != "" {
		req.URL.Scheme = ""
		req.URL.Host = ""
	}
	if err := req.Write(remote); err != nil {
		return
	}

	remoteBR := bufio.NewReaderSize(remote, 32*1024)
	resp, err := http.ReadResponse(remoteBR, req)
	if err != nil {
		return
	}
	_ = resp.Write(clientConn)

	scheme := "ws"
	if useTLS {
		scheme = "wss"
	}
	fullPath := req.URL.RequestURI()
	code := resp.StatusCode
	dur := time.Since(t0).Milliseconds()

	var wsFramesPath string
	flowID := p.nextFlowID()
	if p.CaptureDir != "" {
		flowsDir := filepath.Join(p.CaptureDir, "flows")
		_ = os.MkdirAll(flowsDir, 0o755)
		wsFramesPath = filepath.Join(flowsDir, flowID+".ws.jsonl")
	}

	p.recordFlow(&FlowRecord{
		FlowID:          flowID,
		Scheme:          scheme,
		URL:             fmt.Sprintf("%s://%s%s", scheme, host, fullPath),
		Method:          "WS",
		Host:            host,
		Path:            req.URL.Path,
		FullPath:        fullPath,
		StatusCode:      &code,
		StatusReason:    resp.Status,
		DurationMs:      &dur,
		RequestHeaders:  flattenHeaders(req.Header),
		ResponseHeaders: flattenHeaders(resp.Header),
		Proto:           "WebSocket (RFC6455)",
		ViaSOCKS5:       viaSOCKS5,
		WSFramesPath:    wsFramesPath,
		Note:            "WebSocket Frame Stream",
	}, nil, nil)

	remoteWrapped := &bufferedConn{Conn: remote, r: remoteBR}
	relayWebSocketWithFrames(clientConn, remoteWrapped, wsFramesPath)
}

func (p *ProxyEngine) handleHTTPRequest(clientConn net.Conn, req *http.Request, scheme, fallbackHost string, viaSOCKS5 bool) bool {
	t0 := time.Now()
	reqBodyRaw, _ := io.ReadAll(io.LimitReader(req.Body, 8*1024*1024))
	_ = req.Body.Close()

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	if host == "" {
		host = fallbackHost
	}
	fullPath := req.URL.RequestURI()
	if strings.HasPrefix(fullPath, "http://") || strings.HasPrefix(fullPath, "https://") {
		if u, err := url.Parse(fullPath); err == nil {
			fullPath = u.RequestURI()
			if host == "" {
				host = u.Host
			}
		}
	}
	if fullPath == "" {
		fullPath = "/"
	}
	fullURL := fmt.Sprintf("%s://%s%s", scheme, host, fullPath)
	reqHeaders := flattenHeaders(req.Header)
	deleteProxyHeaders(reqHeaders)

	reqBodyDecoded := decodeBody(reqBodyRaw, headerGetCI(reqHeaders, "Content-Encoding"))
	rewritten := false
	bpHit := false
	var totalWeakDelayMs int64
	_, hostMapNote := p.Rules.ResolveHostTarget(host)

	// 0A. ProxyPin Request Block Interceptor (block_request / drop_conn)
	if blk := p.Rules.MatchBlock("request", host, fullPath, req.Method); blk != nil {
		if strings.EqualFold(blk.BlockType, "drop_conn") {
			code := 499
			dur := time.Since(t0).Milliseconds()
			p.recordFlow(&FlowRecord{
				Scheme:         scheme,
				URL:            fullURL,
				Method:         req.Method,
				Host:           host,
				Path:           splitPathOnly(fullPath),
				FullPath:       fullPath,
				StatusCode:     &code,
				StatusReason:   "Blocked (TCP Dropped)",
				DurationMs:     &dur,
				RequestHeaders: reqHeaders,
				Blocked:        true,
				Note:           "Request Blocked: " + blk.Name,
			}, reqBodyDecoded, nil)
			return false
		}
		code := 403
		msg := []byte(`{"code":403,"error":"Blocked by MuProxy Request Block Rule","rule":"` + blk.Name + `"}`)
		dur := time.Since(t0).Milliseconds()
		p.recordFlow(&FlowRecord{
			Scheme:          scheme,
			URL:             fullURL,
			Method:          req.Method,
			Host:            host,
			Path:            splitPathOnly(fullPath),
			FullPath:        fullPath,
			StatusCode:      &code,
			StatusReason:    "Blocked by Rule",
			ContentType:     "application/json",
			DurationMs:      &dur,
			RequestHeaders:  reqHeaders,
			ResponseHeaders: map[string]string{"Content-Type": "application/json; charset=utf-8", "X-MuProxy-Blocked": blk.Name},
			Blocked:         true,
			Note:            "Request Blocked: " + blk.Name,
		}, reqBodyDecoded, msg)
		writeHeaderResponse(clientConn, 403, "Forbidden (Blocked by MuProxy)", map[string]string{
			"Content-Type":      "application/json; charset=utf-8",
			"X-MuProxy-Blocked": blk.Name,
		}, msg, true)
		return false
	}

	// 0B. ProxyPin Weak Network Simulation (Offline / Packet Loss / Request Latency + Upload Throttling)
	weakCfg := p.Rules.MatchWeakNetwork(fullURL)
	if weakCfg != nil {
		if weakCfg.Offline {
			code := 502
			dur := time.Since(t0).Milliseconds()
			body := []byte("MuProxy Weak Network: Simulated Offline")
			p.recordFlow(&FlowRecord{
				Scheme:         scheme,
				URL:            fullURL,
				Method:         req.Method,
				Host:           host,
				Path:           splitPathOnly(fullPath),
				FullPath:       fullPath,
				StatusCode:     &code,
				StatusReason:   "Weak Network: Offline",
				DurationMs:     &dur,
				RequestHeaders: reqHeaders,
				Note:           "Weak Network Offline",
			}, reqBodyDecoded, body)
			writeSimpleResponse(clientConn, 502, "Weak Network Offline", "text/plain; charset=utf-8", body, true)
			return false
		}
		if ShouldSimulateLoss(weakCfg.LossRatePct) {
			code := 502
			dur := time.Since(t0).Milliseconds()
			body := []byte("MuProxy Weak Network: Simulated Packet Loss")
			p.recordFlow(&FlowRecord{
				Scheme:         scheme,
				URL:            fullURL,
				Method:         req.Method,
				Host:           host,
				Path:           splitPathOnly(fullPath),
				FullPath:       fullPath,
				StatusCode:     &code,
				StatusReason:   "Weak Network: Packet Loss",
				DurationMs:     &dur,
				RequestHeaders: reqHeaders,
				Note:           "Weak Network Packet Loss",
			}, reqBodyDecoded, body)
			writeHeaderResponse(clientConn, 502, "Weak Network Packet Loss", map[string]string{
				"Content-Type":           "text/plain; charset=utf-8",
				"X-MuProxy-Weak-Network": "loss",
			}, body, true)
			return false
		}
		if d := CalcWeakDelay(weakCfg.RequestLatencyMs, weakCfg.JitterMs, len(reqBodyRaw), weakCfg.UploadKbps); d > 0 {
			time.Sleep(d)
			totalWeakDelayMs += d.Milliseconds()
		}
	}

	// 1. Request Rewrite Rules (Headers + Body + URL Path Replace)
	if nextPath, nextHdrs, nextBody, mod := p.Rules.ApplyRewrites("request", host, fullPath, req.Method, reqHeaders, reqBodyDecoded); mod {
		if nextPath != fullPath {
			fullPath = nextPath
			fullURL = fmt.Sprintf("%s://%s%s", scheme, host, fullPath)
		}
		reqHeaders = nextHdrs
		reqBodyDecoded = nextBody
		reqBodyRaw = nextBody
		deleteHeaderCI(reqHeaders, "Content-Encoding")
		rewritten = true
	}

	// 2. Interactive Request Breakpoint
	reqMethod := req.Method
	if bpRule := p.Rules.MatchBreakpoint("request", host, fullPath, reqMethod); bpRule != nil {
		bpHit = true
		dec, _ := p.Rules.WaitBreakpoint(&PendingBreakpoint{
			RuleName: bpRule.Name,
			Phase:    "request",
			Method:   reqMethod,
			URL:      fullURL,
			Host:     host,
			FullPath: fullPath,
			Headers:  cloneMap(reqHeaders),
			Body:     string(reqBodyDecoded),
		}, 180*time.Second)
		if strings.EqualFold(dec.Action, "drop") {
			writeSimpleResponse(clientConn, 502, "Dropped by MuProxy Breakpoint", "text/plain; charset=utf-8", []byte("Dropped by MuProxy Breakpoint"), true)
			code := 502
			dur := time.Since(t0).Milliseconds()
			p.recordFlow(&FlowRecord{
				Scheme:         scheme,
				URL:            fullURL,
				Method:         reqMethod,
				Host:           host,
				Path:           splitPathOnly(fullPath),
				FullPath:       fullPath,
				StatusCode:     &code,
				StatusReason:   "Dropped by Breakpoint",
				DurationMs:     &dur,
				RequestHeaders: reqHeaders,
				BreakpointHit:  true,
			}, reqBodyDecoded, nil)
			return false
		}
		if strings.TrimSpace(dec.Method) != "" {
			reqMethod = strings.ToUpper(strings.TrimSpace(dec.Method))
			rewritten = true
		}
		if len(dec.Headers) > 0 {
			reqHeaders = dec.Headers
			rewritten = true
		}
		if dec.Body != nil {
			reqBodyDecoded = []byte(*dec.Body)
			reqBodyRaw = reqBodyDecoded
			deleteHeaderCI(reqHeaders, "Content-Encoding")
			rewritten = true
		}
	}

	// 3A. Map Local Mock Rule (inline body OR local_file_path on disk!)
	if mockRule := p.Rules.MatchMapLocal(host, fullPath, reqMethod); mockRule != nil {
		status := mockRule.MockStatus
		if status <= 0 {
			status = 200
		}
		ct := mockRule.MockContentType
		if ct == "" {
			ct = "application/json; charset=utf-8"
		}
		respBody := []byte(mockRule.MockBody)
		if strings.TrimSpace(mockRule.LocalFilePath) != "" {
			if diskBytes, err := os.ReadFile(strings.TrimSpace(mockRule.LocalFilePath)); err == nil {
				respBody = diskBytes
			}
		}
		respHeaders := map[string]string{
			"Content-Type":     ct,
			"X-MuProxy-Mocked": mockRule.Name,
		}
		for k, v := range mockRule.SetHeaders {
			respHeaders[k] = v
		}
		dur := time.Since(t0).Milliseconds()
		p.recordFlow(&FlowRecord{
			Scheme:          scheme,
			URL:             fullURL,
			Method:          reqMethod,
			Host:            host,
			Path:            splitPathOnly(fullPath),
			FullPath:        fullPath,
			StatusCode:      &status,
			StatusReason:    http.StatusText(status) + " (Map Local)",
			ContentType:     shortContentType(ct),
			DurationMs:      &dur,
			RequestHeaders:  reqHeaders,
			ResponseHeaders: respHeaders,
			Rewritten:       true,
			BreakpointHit:   bpHit,
			WeakNetDelayMs:  totalWeakDelayMs,
			Note:            "Map Local: " + mockRule.Name,
		}, reqBodyDecoded, respBody)
		writeHeaderResponse(clientConn, status, http.StatusText(status), respHeaders, respBody, req.Close)
		return !req.Close
	}

	// 3B. Map Remote Rule (forward matching request to another target URL/environment)
	dialURL := fullURL
	dialHost := host
	mappedRemoteNote := ""
	if viaSOCKS5 && fallbackHost != "" && fallbackHost != host {
		dialURL = fmt.Sprintf("%s://%s%s", scheme, fallbackHost, fullPath)
	}
	if remoteRule := p.Rules.MatchMapRemote(host, fullPath, reqMethod); remoteRule != nil {
		targetBase := strings.TrimSpace(remoteRule.MapRemoteURL)
		if u, err := url.Parse(targetBase); err == nil && u.Host != "" {
			newPath := u.RequestURI()
			if (u.Path == "" || u.Path == "/") && u.RawQuery == "" {
				newPath = fullPath
			} else if strings.HasSuffix(u.Path, "/") && remoteRule.PathPattern != "" {
				idx := strings.Index(strings.ToLower(fullPath), strings.ToLower(remoteRule.PathPattern))
				if idx >= 0 {
					suffix := strings.TrimPrefix(fullPath[idx+len(remoteRule.PathPattern):], "/")
					newPath = u.Path + suffix
				}
			}
			dialURL = fmt.Sprintf("%s://%s%s", u.Scheme, u.Host, newPath)
			dialHost = u.Host
			mappedRemoteNote = dialURL
			rewritten = true
		}
	}

	// 4. Execute Upstream HTTP/HTTPS Request
	outReq, err := http.NewRequest(reqMethod, dialURL, bytes.NewReader(reqBodyRaw))
	if err != nil {
		writeSimpleResponse(clientConn, 400, "Bad Request", "text/plain", []byte(err.Error()), true)
		return false
	}
	outReq.Host = dialHost
	for k, v := range reqHeaders {
		if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") {
			continue
		}
		outReq.Header.Set(k, v)
	}
	if len(reqBodyRaw) > 0 {
		outReq.ContentLength = int64(len(reqBodyRaw))
	}

	resp, err := p.Transport.RoundTrip(outReq)
	if err != nil {
		code := 502
		dur := time.Since(t0).Milliseconds()
		p.recordFlow(&FlowRecord{
			Scheme:         scheme,
			URL:            fullURL,
			Method:         req.Method,
			Host:           host,
			Path:           splitPathOnly(fullPath),
			FullPath:       fullPath,
			StatusCode:     &code,
			StatusReason:   err.Error(),
			DurationMs:     &dur,
			RequestHeaders: reqHeaders,
			Rewritten:      rewritten,
			BreakpointHit:  bpHit,
		}, reqBodyDecoded, nil)
		writeSimpleResponse(clientConn, 502, "Bad Gateway", "text/plain; charset=utf-8", []byte("MuProxy upstream error: "+err.Error()), true)
		return false
	}
	respRaw, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	_ = resp.Body.Close()

	respStatus := resp.StatusCode
	respReason := strings.TrimSpace(strings.TrimPrefix(resp.Status, strconv.Itoa(respStatus)))
	if respReason == "" {
		respReason = http.StatusText(respStatus)
	}
	respHeaders := flattenHeaders(resp.Header)
	h3Downgraded := false
	if p.Rules.GetSettings().EnableH3Downgrade {
		h3Downgraded = stripAltSvcForH3Downgrade(respHeaders)
	}
	respDecoded := decodeBody(respRaw, headerGetCI(respHeaders, "Content-Encoding"))
	respOutBody := respRaw

	// 4B. Response Block Rule
	if blk := p.Rules.MatchBlock("response", host, fullPath, reqMethod); blk != nil {
		code := 502
		msg := []byte("Response Blocked by MuProxy Rule: " + blk.Name)
		dur := time.Since(t0).Milliseconds()
		p.recordFlow(&FlowRecord{
			Scheme:         scheme,
			URL:            fullURL,
			Method:         reqMethod,
			Host:           host,
			Path:           splitPathOnly(fullPath),
			FullPath:       fullPath,
			StatusCode:     &code,
			StatusReason:   "Response Blocked",
			DurationMs:     &dur,
			RequestHeaders: reqHeaders,
			Blocked:        true,
			Note:           "Response Blocked: " + blk.Name,
		}, reqBodyDecoded, msg)
		writeSimpleResponse(clientConn, 502, "Response Blocked", "text/plain; charset=utf-8", msg, true)
		return false
	}

	// 4C. Weak Network Response Latency & Download Throttling
	if weakCfg != nil {
		if d := CalcWeakDelay(weakCfg.ResponseLatencyMs, weakCfg.JitterMs, len(respRaw), weakCfg.DownloadKbps); d > 0 {
			time.Sleep(d)
			totalWeakDelayMs += d.Milliseconds()
		}
	}

	// 5. Response Rewrite Rules
	if _, nextHdrs, nextBody, mod := p.Rules.ApplyRewrites("response", host, fullPath, reqMethod, respHeaders, respDecoded); mod {
		respHeaders = nextHdrs
		respDecoded = nextBody
		respOutBody = nextBody
		deleteHeaderCI(respHeaders, "Content-Encoding")
		rewritten = true
	}

	// 6. Interactive Response Breakpoint
	if bpRule := p.Rules.MatchBreakpoint("response", host, fullPath, reqMethod); bpRule != nil {
		bpHit = true
		dec, _ := p.Rules.WaitBreakpoint(&PendingBreakpoint{
			RuleName:   bpRule.Name,
			Phase:      "response",
			Method:     reqMethod,
			URL:        fullURL,
			Host:       host,
			FullPath:   fullPath,
			StatusCode: respStatus,
			Headers:    cloneMap(respHeaders),
			Body:       string(respDecoded),
		}, 180*time.Second)
		if strings.EqualFold(dec.Action, "drop") {
			writeSimpleResponse(clientConn, 502, "Dropped by Breakpoint", "text/plain", []byte("Dropped by MuProxy Breakpoint"), true)
			return false
		}
		if dec.StatusCode > 0 {
			respStatus = dec.StatusCode
			respReason = http.StatusText(respStatus)
			rewritten = true
		}
		if len(dec.Headers) > 0 {
			respHeaders = dec.Headers
			rewritten = true
		}
		if dec.Body != nil {
			respDecoded = []byte(*dec.Body)
			respOutBody = respDecoded
			deleteHeaderCI(respHeaders, "Content-Encoding")
			rewritten = true
		}
	}

	dur := time.Since(t0).Milliseconds()
	p.recordFlow(&FlowRecord{
		Scheme:          scheme,
		URL:             fullURL,
		Method:          reqMethod,
		Host:            host,
		Path:            splitPathOnly(fullPath),
		FullPath:        fullPath,
		StatusCode:      &respStatus,
		StatusReason:    respReason,
		ContentType:     shortContentType(headerGetCI(respHeaders, "Content-Type")),
		DurationMs:      &dur,
		RequestHeaders:  reqHeaders,
		ResponseHeaders: respHeaders,
		Rewritten:       rewritten,
		BreakpointHit:   bpHit,
		Proto:           resp.Proto,
		ViaSOCKS5:       viaSOCKS5,
		H3Downgraded:    h3Downgraded,
		WeakNetDelayMs:  totalWeakDelayMs,
		MappedRemote:    mappedRemoteNote,
		HostMapped:      hostMapNote,
	}, reqBodyDecoded, respDecoded)

	closeConn := req.Close || strings.EqualFold(headerGetCI(respHeaders, "Connection"), "close")
	writeHeaderResponse(clientConn, respStatus, respReason, respHeaders, respOutBody, closeConn)
	return !closeConn
}

// ExecuteReplay sends a user-edited request directly and records the result into the live flow log.
func (p *ProxyEngine) ExecuteReplay(method, rawURL string, headers map[string]string, body string) (*FlowRecord, string, error) {
	t0 := time.Now()
	if method == "" {
		method = "GET"
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return nil, "", fmt.Errorf("invalid replay URL: %s", rawURL)
	}
	bodyBytes := []byte(body)
	req, err := http.NewRequest(strings.ToUpper(method), rawURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, "", err
	}
	cleanHdrs := make(map[string]string)
	for k, v := range headers {
		k = strings.TrimSpace(k)
		if k == "" || strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") {
			continue
		}
		req.Header.Set(k, v)
		cleanHdrs[k] = v
	}
	if len(bodyBytes) > 0 {
		req.ContentLength = int64(len(bodyBytes))
	}

	resp, err := p.Transport.RoundTrip(req)
	if err != nil {
		return nil, "", err
	}
	respRaw, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	_ = resp.Body.Close()

	respHdrs := flattenHeaders(resp.Header)
	respDec := decodeBody(respRaw, headerGetCI(respHdrs, "Content-Encoding"))
	status := resp.StatusCode
	reason := strings.TrimSpace(strings.TrimPrefix(resp.Status, strconv.Itoa(status)))
	if reason == "" {
		reason = http.StatusText(status)
	}
	dur := time.Since(t0).Milliseconds()
	rec := &FlowRecord{
		Scheme:          u.Scheme,
		URL:             rawURL,
		Method:          strings.ToUpper(method),
		Host:            u.Host,
		Path:            u.Path,
		FullPath:        u.RequestURI(),
		StatusCode:      &status,
		StatusReason:    reason,
		ContentType:     shortContentType(headerGetCI(respHdrs, "Content-Type")),
		DurationMs:      &dur,
		RequestHeaders:  cleanHdrs,
		ResponseHeaders: respHdrs,
		Replayed:        true,
		Note:            "Replayed via MuProxy Composer",
	}
	p.recordFlowForce(rec, bodyBytes, respDec, "")
	return rec, string(respDec), nil
}

func (p *ProxyEngine) recordFlow(rec *FlowRecord, reqBody, respBody []byte) {
	ok, corrID := p.Rules.ShouldRecord(rec.Host, rec.FullPath, rec.Method)
	if !ok {
		return
	}
	p.recordFlowForce(rec, reqBody, respBody, corrID)
}

func (p *ProxyEngine) nextFlowID() string {
	seq := p.counter.Add(1)
	return fmt.Sprintf("flow-%06d", seq)
}

func (p *ProxyEngine) recordFlowForce(rec *FlowRecord, reqBody, respBody []byte, corrID string) {
	if p.CaptureDir == "" {
		return
	}
	if rec.FlowID == "" {
		rec.FlowID = p.nextFlowID()
	}
	now := time.Now().UTC()
	rec.CapturedAt = now.Format("2006-01-02T15:04:05.000Z")
	rec.Epoch = float64(now.UnixNano()) / 1e9
	rec.CorrelationID = corrID
	if rec.RequestHeaders == nil {
		rec.RequestHeaders = map[string]string{}
	}
	if rec.ResponseHeaders == nil {
		rec.ResponseHeaders = map[string]string{}
	}

	flowsDir := filepath.Join(p.CaptureDir, "flows")
	_ = os.MkdirAll(flowsDir, 0o755)
	reqPath := filepath.Join(flowsDir, rec.FlowID+".http")
	respPath := filepath.Join(flowsDir, rec.FlowID+".resp.http")

	var reqBuf bytes.Buffer
	reqBuf.WriteString(fmt.Sprintf("%s %s HTTP/1.1\r\n", rec.Method, rec.FullPath))
	reqBuf.WriteString(fmt.Sprintf("Host: %s\r\n", rec.Host))
	for k, v := range rec.RequestHeaders {
		if !strings.EqualFold(k, "Host") {
			reqBuf.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
		}
	}
	reqBuf.WriteString("\r\n")
	if len(reqBody) > maxSavedBodyBytes {
		reqBuf.Write(reqBody[:maxSavedBodyBytes])
	} else {
		reqBuf.Write(reqBody)
	}
	_ = os.WriteFile(reqPath, reqBuf.Bytes(), 0o644)
	rec.RawHTTPPath = reqPath
	rec.RequestSize = len(reqBody)
	reqSum := sha256.Sum256(reqBuf.Bytes())
	rec.RequestSHA256 = hex.EncodeToString(reqSum[:])

	if rec.StatusCode != nil {
		var respBuf bytes.Buffer
		respBuf.WriteString(fmt.Sprintf("HTTP/1.1 %d %s\r\n", *rec.StatusCode, rec.StatusReason))
		for k, v := range rec.ResponseHeaders {
			respBuf.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
		}
		respBuf.WriteString("\r\n")
		if len(respBody) > maxSavedBodyBytes {
			respBuf.Write(respBody[:maxSavedBodyBytes])
		} else {
			respBuf.Write(respBody)
		}
		_ = os.WriteFile(respPath, respBuf.Bytes(), 0o644)
		rec.RawRespPath = respPath
	}
	rec.ResponseSize = len(respBody)
	respSum := sha256.Sum256(respBody)
	rec.ResponseSHA256 = hex.EncodeToString(respSum[:])

	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	indexPath := filepath.Join(p.CaptureDir, "flows.jsonl")
	if f, err := os.OpenFile(indexPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		_, _ = f.Write(append(line, '\n'))
		_ = f.Close()
	}
}

// ClearCaptures physically deletes all saved raw request/response/WebSocket files and resets flows.jsonl.
func (p *ProxyEngine) ClearCaptures() int {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if p.CaptureDir == "" {
		return 0
	}
	removed := 0
	flowsDir := filepath.Join(p.CaptureDir, "flows")
	if entries, err := os.ReadDir(flowsDir); err == nil {
		removed += len(entries)
	}
	_ = os.RemoveAll(flowsDir)
	_ = os.MkdirAll(flowsDir, 0o755)
	indexPath := filepath.Join(p.CaptureDir, "flows.jsonl")
	_ = os.Remove(indexPath)
	p.counter.Store(0)
	return removed
}

func isWebSocketUpgrade(req *http.Request) bool {
	return strings.EqualFold(req.Header.Get("Upgrade"), "websocket") &&
		strings.Contains(strings.ToLower(req.Header.Get("Connection")), "upgrade")
}

func flattenHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vals := range h {
		if len(vals) > 0 {
			out[k] = strings.Join(vals, "; ")
		}
	}
	return out
}

func deleteProxyHeaders(h map[string]string) {
	for k := range h {
		kl := strings.ToLower(k)
		if kl == "proxy-connection" || kl == "proxy-authenticate" || kl == "proxy-authorization" {
			delete(h, k)
		}
	}
}

func headerGetCI(h map[string]string, key string) string {
	for k, v := range h {
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return ""
}

func deleteHeaderCI(h map[string]string, key string) {
	for k := range h {
		if strings.EqualFold(k, key) {
			delete(h, k)
		}
	}
}

func cloneMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func shortContentType(ct string) string {
	if idx := strings.Index(ct, ";"); idx >= 0 {
		return strings.TrimSpace(ct[:idx])
	}
	return strings.TrimSpace(ct)
}

func splitPathOnly(fullPath string) string {
	if idx := strings.Index(fullPath, "?"); idx >= 0 {
		return fullPath[:idx]
	}
	return fullPath
}

func decodeBody(raw []byte, contentEncoding string) []byte {
	if len(raw) == 0 {
		return raw
	}
	enc := strings.ToLower(contentEncoding)
	if strings.Contains(enc, "gzip") {
		if gr, err := gzip.NewReader(bytes.NewReader(raw)); err == nil {
			defer gr.Close()
			if dec, err2 := io.ReadAll(io.LimitReader(gr, 8*1024*1024)); err2 == nil {
				return dec
			}
		}
	} else if strings.Contains(enc, "deflate") {
		fr := flate.NewReader(bytes.NewReader(raw))
		defer fr.Close()
		if dec, err2 := io.ReadAll(io.LimitReader(fr, 8*1024*1024)); err2 == nil {
			return dec
		}
	}
	return raw
}

func writeSimpleResponse(w io.Writer, status int, reason, ct string, body []byte, closeConn bool) {
	writeHeaderResponse(w, status, reason, map[string]string{"Content-Type": ct}, body, closeConn)
}

func writeHeaderResponse(w io.Writer, status int, reason string, headers map[string]string, body []byte, closeConn bool) {
	if reason == "" {
		reason = http.StatusText(status)
	}
	var buf bytes.Buffer
	buf.WriteString(fmt.Sprintf("HTTP/1.1 %d %s\r\n", status, reason))
	for k, v := range headers {
		kl := strings.ToLower(k)
		if kl == "transfer-encoding" || kl == "content-length" || kl == "connection" || kl == "keep-alive" {
			continue
		}
		buf.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
	}
	buf.WriteString(fmt.Sprintf("Content-Length: %d\r\n", len(body)))
	if closeConn {
		buf.WriteString("Connection: close\r\n")
	} else {
		buf.WriteString("Connection: keep-alive\r\n")
	}
	buf.WriteString("\r\n")
	buf.Write(body)
	_, _ = w.Write(buf.Bytes())
}

func spliceConns(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(b, a)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(a, b)
		done <- struct{}{}
	}()
	<-done
}

func detectLANIP() string {
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			nl := strings.ToLower(iface.Name)
			if strings.HasPrefix(nl, "utun") || strings.HasPrefix(nl, "awdl") || strings.HasPrefix(nl, "llw") {
				continue
			}
			addrs, _ := iface.Addrs()
			for _, addr := range addrs {
				ipNet, ok := addr.(*net.IPNet)
				if !ok || ipNet.IP == nil {
					continue
				}
				ip4 := ipNet.IP.To4()
				if ip4 == nil {
					continue
				}
				if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
					continue
				}
				if ip4[0] == 192 && ip4[1] == 168 || ip4[0] == 10 || (ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31) {
					return ip4.String()
				}
			}
		}
	}
	return "127.0.0.1"
}
