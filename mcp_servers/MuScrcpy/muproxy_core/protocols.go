package main

import (
	"bufio"
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// WSFrameRecord represents a single dissected RFC 6455 WebSocket message/frame.
type WSFrameRecord struct {
	Seq        uint64  `json:"seq"`
	Timestamp  string  `json:"ts"`
	Epoch      float64 `json:"epoch"`
	Direction  string  `json:"dir"`    // "send" (Client -> Server) or "recv" (Server -> Client)
	Opcode     int     `json:"opcode"` // 1=text, 2=binary, 8=close, 9=ping, 10=pong
	Type       string  `json:"type"`
	Compressed bool    `json:"compressed,omitempty"`
	Size       int     `json:"size"`
	Preview    string  `json:"preview"`
	PayloadB64 string  `json:"payload_b64,omitempty"`
}

// bufferedConn wraps a net.Conn whose initial bytes were peeked via bufio.Reader.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (bc *bufferedConn) Read(b []byte) (int, error) {
	return bc.r.Read(b)
}

// handleSOCKS5 implements RFC 1928 SOCKS5 on the same port as HTTP/HTTPS proxy.
// Supports IPv4, Domain Name (remote DNS), IPv6, optional USER/PASS auth,
// QUIC UDP:443 downgrade rejection (forces HTTP/3 clients onto TCP TLS),
// and automatic inner TLS / HTTP / WebSocket MITM sniffing!
func (p *ProxyEngine) handleSOCKS5(clientConn net.Conn, br *bufio.Reader) {
	if !p.Rules.GetSettings().EnableSOCKS5 {
		return
	}
	_ = clientConn.SetReadDeadline(time.Now().Add(15 * time.Second))
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	nMethods := int(hdr[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}

	chosen := byte(0xFF)
	for _, m := range methods {
		if m == 0x00 {
			chosen = 0x00
			break
		}
	}
	if chosen == 0xFF {
		for _, m := range methods {
			if m == 0x02 { // RFC 1929 Username/Password
				chosen = 0x02
				break
			}
		}
	}
	if _, err := clientConn.Write([]byte{0x05, chosen}); err != nil || chosen == 0xFF {
		return
	}

	// Optional RFC 1929 Username/Password sub-negotiation (accept any credentials in local debug proxy)
	if chosen == 0x02 {
		subHdr := make([]byte, 2)
		if _, err := io.ReadFull(br, subHdr); err != nil {
			return
		}
		uLen := int(subHdr[1])
		uBuf := make([]byte, uLen+1)
		if _, err := io.ReadFull(br, uBuf); err != nil {
			return
		}
		pLen := int(uBuf[uLen])
		pBuf := make([]byte, pLen)
		if _, err := io.ReadFull(br, pBuf); err != nil {
			return
		}
		if _, err := clientConn.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	}

	// SOCKS5 Request: VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT
	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(br, reqHdr); err != nil || reqHdr[0] != 0x05 {
		return
	}
	cmd := reqHdr[1]
	atyp := reqHdr[3]

	var host string
	switch atyp {
	case 0x01: // IPv4
		ip := make([]byte, 4)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x03: // Domain
		dlenBuf := make([]byte, 1)
		if _, err := io.ReadFull(br, dlenBuf); err != nil {
			return
		}
		dBuf := make([]byte, int(dlenBuf[0]))
		if _, err := io.ReadFull(br, dBuf); err != nil {
			return
		}
		host = string(dBuf)
	case 0x04: // IPv6
		ip := make([]byte, 16)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		_, _ = clientConn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(br, portBuf); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf))
	targetAddr := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	// Reject UDP ASSOCIATE (0x03) when H3 Downgrade is active so HTTP/3 QUIC clients fall back to TCP TLS!
	if cmd == 0x03 {
		_, _ = clientConn.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	if cmd != 0x01 {
		_, _ = clientConn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	// Reply SOCKS5 success immediately so client sends its first application packet for sniffing
	if _, err := clientConn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = clientConn.SetReadDeadline(time.Now().Add(20 * time.Second))

	wrapped := &bufferedConn{Conn: clientConn, r: br}
	firstBytes, err := br.Peek(1)
	_ = clientConn.SetReadDeadline(time.Time{})
	if err != nil || len(firstBytes) == 0 {
		return
	}

	hostOnly := normalizeHost(host)
	// Case 1: TLS ClientHello (0x16) -> Full HTTPS / WSS MITM over SOCKS5!
	if firstBytes[0] == 0x16 && !p.Rules.IsPassthrough(hostOnly) {
		p.mitmTLSStream(wrapped, targetAddr, hostOnly, true)
		return
	}

	// Case 2: Plaintext HTTP / WS over SOCKS5
	if peek4, err2 := br.Peek(4); err2 == nil && looksLikeHTTPMethod(peek4) {
		p.serveHTTPStream(wrapped, br, "http", targetAddr, true)
		return
	}

	// Case 3: Raw TCP binary stream over SOCKS5 (or SSL Passthrough host)
	p.tunnelSOCKS5Raw(wrapped, targetAddr, hostOnly)
}

func looksLikeHTTPMethod(b []byte) bool {
	s := strings.ToUpper(string(b))
	switch s {
	case "GET ", "POST", "PUT ", "DELE", "HEAD", "OPTI", "PATC":
		return true
	}
	return false
}

func (p *ProxyEngine) tunnelSOCKS5Raw(clientConn net.Conn, targetAddr, hostOnly string) {
	t0 := time.Now()
	remote, _, err := p.dialUpstream("tcp", targetAddr, hostOnly)
	if err != nil {
		code := 502
		dur := time.Since(t0).Milliseconds()
		p.recordFlow(&FlowRecord{
			Scheme:       "socks5",
			URL:          "socks5://" + targetAddr,
			Method:       "SOCKS5",
			Host:         hostOnly,
			Path:         "/",
			FullPath:     "/" + targetAddr,
			StatusCode:   &code,
			StatusReason: err.Error(),
			DurationMs:   &dur,
			Proto:        "SOCKS5/TCP",
			ViaSOCKS5:    true,
			Note:         "SOCKS5 Raw TCP Connect Failed",
		}, nil, nil)
		return
	}
	defer remote.Close()

	// Capture initial request/response packet samples (up to 4KB each) without blocking bidirectional relay
	var cSample, sSample bytes.Buffer
	var cMu, sMu sync.Mutex
	done := make(chan struct{}, 2)
	go func() {
		buf := make([]byte, 16*1024)
		for {
			n, rerr := clientConn.Read(buf)
			if n > 0 {
				cMu.Lock()
				if cSample.Len() < 4096 {
					rem := 4096 - cSample.Len()
					if n < rem {
						rem = n
					}
					cSample.Write(buf[:rem])
				}
				cMu.Unlock()
				if _, werr := remote.Write(buf[:n]); werr != nil {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	go func() {
		buf := make([]byte, 16*1024)
		for {
			n, rerr := remote.Read(buf)
			if n > 0 {
				sMu.Lock()
				if sSample.Len() < 4096 {
					rem := 4096 - sSample.Len()
					if n < rem {
						rem = n
					}
					sSample.Write(buf[:rem])
				}
				sMu.Unlock()
				if _, werr := clientConn.Write(buf[:n]); werr != nil {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	<-done

	code := 200
	dur := time.Since(t0).Milliseconds()
	cMu.Lock()
	reqBytes := append([]byte(nil), cSample.Bytes()...)
	cMu.Unlock()
	sMu.Lock()
	respBytes := append([]byte(nil), sSample.Bytes()...)
	sMu.Unlock()
	p.recordFlow(&FlowRecord{
		Scheme:       "socks5",
		URL:          "socks5://" + targetAddr,
		Method:       "SOCKS5",
		Host:         hostOnly,
		Path:         "/",
		FullPath:     "/" + targetAddr,
		StatusCode:   &code,
		StatusReason: "SOCKS5 Raw TCP Tunnel",
		ContentType:  "application/octet-stream",
		DurationMs:   &dur,
		Proto:        "SOCKS5/TCP",
		ViaSOCKS5:    true,
		Note:         "SOCKS5 Raw TCP Stream",
	}, reqBytes, respBytes)
}

// relayWebSocketWithFrames transparently relays both directions of an upgraded WebSocket
// while parsing RFC 6455 frames in real time and appending them to wsFramesPath (.ws.jsonl).
func relayWebSocketWithFrames(clientConn, remoteConn net.Conn, wsFramesPath string) int {
	var seq atomic.Uint64
	var writeMu sync.Mutex

	appendFrame := func(rec WSFrameRecord) {
		if wsFramesPath == "" {
			return
		}
		line, err := json.Marshal(rec)
		if err != nil {
			return
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		if f, err := os.OpenFile(wsFramesPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
			_, _ = f.Write(append(line, '\n'))
			_ = f.Close()
		}
	}

	relayOneWay := func(src, dst net.Conn, dir string) {
		pr, pw := io.Pipe()
		go func() {
			parseRFC6455Stream(pr, dir, &seq, appendFrame)
			_, _ = io.Copy(io.Discard, pr)
		}()
		buf := make([]byte, 32*1024)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				_, _ = pw.Write(buf[:n])
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		_ = pw.Close()
	}

	done := make(chan struct{}, 2)
	go func() {
		relayOneWay(clientConn, remoteConn, "send")
		done <- struct{}{}
	}()
	go func() {
		relayOneWay(remoteConn, clientConn, "recv")
		done <- struct{}{}
	}()
	<-done
	return int(seq.Load())
}

func parseRFC6455Stream(r io.Reader, dir string, seq *atomic.Uint64, emit func(WSFrameRecord)) {
	br := bufio.NewReaderSize(r, 32*1024)
	var fragBuf bytes.Buffer
	fragOpcode := 0
	fragCompressed := false

	for {
		hdr := make([]byte, 2)
		if _, err := io.ReadFull(br, hdr); err != nil {
			return
		}
		fin := (hdr[0] & 0x80) != 0
		rsv1 := (hdr[0] & 0x40) != 0
		opcode := int(hdr[0] & 0x0F)
		masked := (hdr[1] & 0x80) != 0
		payLen := uint64(hdr[1] & 0x7F)

		if payLen == 126 {
			ext := make([]byte, 2)
			if _, err := io.ReadFull(br, ext); err != nil {
				return
			}
			payLen = uint64(binary.BigEndian.Uint16(ext))
		} else if payLen == 127 {
			ext := make([]byte, 8)
			if _, err := io.ReadFull(br, ext); err != nil {
				return
			}
			payLen = binary.BigEndian.Uint64(ext)
		}

		// Sanity guard: if stream desyncs (> 16MB single frame), stop parsing without hurting tunnel
		if payLen > 16*1024*1024 {
			return
		}

		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(br, maskKey[:]); err != nil {
				return
			}
		}

		payload := make([]byte, payLen)
		if payLen > 0 {
			if _, err := io.ReadFull(br, payload); err != nil {
				return
			}
			if masked {
				for i := range payload {
					payload[i] ^= maskKey[i&3]
				}
			}
		}

		// Control frames (Close=8, Ping=9, Pong=10) may arrive mid-fragmentation
		if opcode >= 8 {
			emit(buildWSFrameRecord(seq.Add(1), dir, opcode, false, payload))
			continue
		}

		if opcode != 0 {
			fragBuf.Reset()
			fragOpcode = opcode
			fragCompressed = rsv1
		}
		if fragBuf.Len() < 512*1024 {
			rem := 512*1024 - fragBuf.Len()
			if len(payload) < rem {
				fragBuf.Write(payload)
			} else {
				fragBuf.Write(payload[:rem])
			}
		}

		if fin {
			fullPayload := append([]byte(nil), fragBuf.Bytes()...)
			if fragCompressed && len(fullPayload) > 0 {
				// RFC 7692 permessage-deflate appends 0x00 0x00 0xff 0xff before raw inflate
				withTail := append(fullPayload, 0x00, 0x00, 0xff, 0xff)
				fr := flate.NewReader(bytes.NewReader(withTail))
				if dec, err := io.ReadAll(io.LimitReader(fr, 512*1024)); err == nil && len(dec) > 0 {
					fullPayload = dec
				}
				_ = fr.Close()
			}
			useOp := fragOpcode
			if useOp == 0 {
				useOp = 1
			}
			emit(buildWSFrameRecord(seq.Add(1), dir, useOp, fragCompressed, fullPayload))
			fragBuf.Reset()
			fragOpcode = 0
			fragCompressed = false
		}
	}
}

func buildWSFrameRecord(seqNum uint64, dir string, opcode int, compressed bool, payload []byte) WSFrameRecord {
	now := time.Now()
	typeName := wsOpcodeName(opcode)
	preview := formatWSPayloadPreview(opcode, payload)
	maxB64Bytes := 32 * 1024
	b64Slice := payload
	if len(b64Slice) > maxB64Bytes {
		b64Slice = b64Slice[:maxB64Bytes]
	}
	return WSFrameRecord{
		Seq:        seqNum,
		Timestamp:  now.Format("15:04:05.000"),
		Epoch:      float64(now.UnixNano()) / 1e9,
		Direction:  dir,
		Opcode:     opcode,
		Type:       typeName,
		Compressed: compressed,
		Size:       len(payload),
		Preview:    preview,
		PayloadB64: base64.StdEncoding.EncodeToString(b64Slice),
	}
}

func wsOpcodeName(op int) string {
	switch op {
	case 1:
		return "text"
	case 2:
		return "binary"
	case 8:
		return "close"
	case 9:
		return "ping"
	case 10:
		return "pong"
	default:
		return fmt.Sprintf("op_%d", op)
	}
}

func formatWSPayloadPreview(opcode int, payload []byte) string {
	if len(payload) == 0 {
		return "(empty)"
	}
	if opcode == 8 && len(payload) >= 2 {
		code := binary.BigEndian.Uint16(payload[:2])
		reason := string(payload[2:])
		if reason != "" {
			return fmt.Sprintf("Close %d: %s", code, reason)
		}
		return fmt.Sprintf("Close %d", code)
	}
	if opcode == 1 || utf8.Valid(payload) {
		s := strings.TrimSpace(string(payload))
		if len(s) > 320 {
			s = s[:320] + "..."
		}
		return s
	}
	n := len(payload)
	if n > 48 {
		n = 48
	}
	return "[HEX] " + hex.EncodeToString(payload[:n])
}

// stripAltSvcForH3Downgrade detects HTTP/3 QUIC advertisements (`Alt-Svc: h3=...`),
// preserves original metadata in `X-MuProxy-Upstream-Alt-Svc` for RE inspection,
// and strips `Alt-Svc` / `Alternate-Protocol` so mobile apps stay on decrypted TCP TLS.
func stripAltSvcForH3Downgrade(respHeaders map[string]string) bool {
	h3Found := false
	for k, v := range respHeaders {
		kl := strings.ToLower(k)
		if kl == "alt-svc" || kl == "alternate-protocol" {
			vl := strings.ToLower(v)
			if strings.Contains(vl, "h3") || strings.Contains(vl, "quic") {
				h3Found = true
			}
			respHeaders["X-MuProxy-Upstream-Alt-Svc"] = v
			delete(respHeaders, k)
		}
	}
	return h3Found
}
