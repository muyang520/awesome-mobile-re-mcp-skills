package main

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

type ControlServer struct {
	Proxy    *ProxyEngine
	listener net.Listener
	server   *http.Server
}

func NewControlServer(proxy *ProxyEngine) *ControlServer {
	return &ControlServer{Proxy: proxy}
}

func (c *ControlServer) Start(listenAddr string) (int, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return 0, err
	}
	c.listener = ln
	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", c.handleHealth)
	mux.HandleFunc("/api/ca/info", c.handleCAInfo)
	mux.HandleFunc("/api/config", c.handleConfigBundle)
	mux.HandleFunc("/api/filter", c.handleFilter)
	mux.HandleFunc("/api/rules/rewrite", c.handleRewrites)
	mux.HandleFunc("/api/rules/breakpoint", c.handleBreakpoints)
	mux.HandleFunc("/api/breakpoints/pending", c.handlePendingBreakpoints)
	mux.HandleFunc("/api/breakpoints/resolve", c.handleResolveBreakpoint)
	mux.HandleFunc("/api/replay", c.handleReplay)
	mux.HandleFunc("/api/ws/frames", c.handleWSFrames)
	mux.HandleFunc("/api/flows/clear", c.handleClearFlows)

	c.server = &http.Server{Handler: mux}
	go func() {
		_ = c.server.Serve(ln)
	}()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func (c *ControlServer) Close() {
	if c.server != nil {
		_ = c.server.Close()
	}
	if c.listener != nil {
		_ = c.listener.Close()
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (c *ControlServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"engine":      "muproxy_go",
		"proxy_addr":  c.Proxy.ProxyAddr,
		"capture_dir": c.Proxy.CaptureDir,
		"ca_cert":     c.Proxy.CA.CertPath,
		"fingerprint": c.Proxy.CA.Fingerprint,
		"protocols":   []string{"http", "https", "http2", "websocket_frames", "socks5", "h3_downgrade"},
	})
}

func (c *ControlServer) handleCAInfo(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"ca_dir":           c.Proxy.CA.CADir,
		"ca_cert":          c.Proxy.CA.CertPath,
		"fingerprint":      c.Proxy.CA.Fingerprint,
		"not_after":        c.Proxy.CA.RootCert.NotAfter.Format("2006-01-02"),
		"portal_url":       "http://" + c.Proxy.ProxyAddr + "/cert",
		"ios_profile_url":  "http://" + c.Proxy.ProxyAddr + "/muproxy.mobileconfig",
		"android_cert_url": "http://" + c.Proxy.ProxyAddr + "/muproxy-ca.crt",
	})
}

func (c *ControlServer) handleConfigBundle(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		out := c.Proxy.Rules.ExportBundle()
		out["ok"] = true
		writeJSON(w, http.StatusOK, out)
		return
	}
	var b FullConfigBundle
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	c.Proxy.Rules.ApplyBundle(b)
	c.Proxy.ApplyTransportSettings()
	out := c.Proxy.Rules.ExportBundle()
	out["ok"] = true
	writeJSON(w, http.StatusOK, out)
}

func (c *ControlServer) handleFilter(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "filter": c.Proxy.Rules.GetFilter()})
		return
	}
	var f CaptureFilter
	if err := json.NewDecoder(r.Body).Decode(&f); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	c.Proxy.Rules.SetFilter(f)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "filter": c.Proxy.Rules.GetFilter()})
}

func (c *ControlServer) handleRewrites(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rules": c.Proxy.Rules.GetRewrites()})
		return
	}
	var req struct {
		Rules []RewriteRule `json:"rules"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	c.Proxy.Rules.SetRewrites(req.Rules)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rules": c.Proxy.Rules.GetRewrites()})
}

func (c *ControlServer) handleBreakpoints(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rules": c.Proxy.Rules.GetBreakpoints()})
		return
	}
	var req struct {
		Rules []BreakpointRule `json:"rules"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	c.Proxy.Rules.SetBreakpoints(req.Rules)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rules": c.Proxy.Rules.GetBreakpoints()})
}

func (c *ControlServer) handlePendingBreakpoints(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"pending": c.Proxy.Rules.ListPendingBreakpoints(),
	})
}

func (c *ControlServer) handleResolveBreakpoint(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID         string            `json:"id"`
		Action     string            `json:"action"`
		Method     string            `json:"method,omitempty"`
		StatusCode int               `json:"status_code,omitempty"`
		Headers    map[string]string `json:"headers,omitempty"`
		Body       *string           `json:"body,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if strings.TrimSpace(req.ID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "missing breakpoint id"})
		return
	}
	ok := c.Proxy.Rules.ResolveBreakpoint(req.ID, BreakpointDecision{
		Action:     req.Action,
		Method:     req.Method,
		StatusCode: req.StatusCode,
		Headers:    req.Headers,
		Body:       req.Body,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": ok, "resolved": ok})
}

func (c *ControlServer) handleReplay(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Method  string            `json:"method"`
		URL     string            `json:"url"`
		Headers map[string]string `json:"headers"`
		Body    string            `json:"body"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	rec, respBody, err := c.Proxy.ExecuteReplay(req.Method, req.URL, req.Headers, req.Body)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"flow":          rec,
		"response_body": respBody,
	})
}

func (c *ControlServer) handleWSFrames(w http.ResponseWriter, r *http.Request) {
	flowID := filepath.Base(strings.TrimSpace(r.URL.Query().Get("flow_id")))
	if flowID == "" || flowID == "." || flowID == "/" || c.Proxy.CaptureDir == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "missing flow_id"})
		return
	}
	wsPath := filepath.Join(c.Proxy.CaptureDir, "flows", flowID+".ws.jsonl")
	raw, err := os.ReadFile(wsPath)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "flow_id": flowID, "frames": []WSFrameRecord{}})
		return
	}
	frames := make([]WSFrameRecord, 0, 16)
	for _, ln := range strings.Split(string(raw), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		var fr WSFrameRecord
		if json.Unmarshal([]byte(ln), &fr) == nil {
			frames = append(frames, fr)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "flow_id": flowID, "frames": frames})
}

func (c *ControlServer) handleClearFlows(w http.ResponseWriter, r *http.Request) {
	removed := c.Proxy.ClearCaptures()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed_files": removed})
}
