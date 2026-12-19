package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ProxySettings holds ProxyPin-style global protocol switches.
type ProxySettings struct {
	EnableSSL         bool `json:"enable_ssl"`
	EnableSOCKS5      bool `json:"enable_socks5"`
	EnableHTTP2       bool `json:"enable_http2"`
	EnableH3Downgrade bool `json:"enable_h3_downgrade"`
}

// CaptureFilter matches the existing capture_config.json schema + explicit whitelist/blacklist toggles.
type CaptureFilter struct {
	Paused           bool     `json:"paused"`
	WhitelistEnabled *bool    `json:"whitelist_enabled,omitempty"`
	BlacklistEnabled *bool    `json:"blacklist_enabled,omitempty"`
	IncludeHosts     []string `json:"include_hosts"`
	ExcludeHosts     []string `json:"exclude_hosts"`
	PassthroughHosts []string `json:"passthrough_hosts,omitempty"`
	PathContains     string   `json:"path_contains"`
	Methods          []string `json:"methods"`
	CorrelationID    string   `json:"correlation_id"`
}

// HostRule maps a domain pattern to a custom IP or IP:Port without modifying /etc/hosts.
type HostRule struct {
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
	Domain  string `json:"domain"`
	Target  string `json:"target"` // e.g. "192.168.0.201" or "127.0.0.1:9000"
	Note    string `json:"note,omitempty"`
}

// BlockRule blocks matching requests/responses (ProxyPin RequestBlock equivalent).
type BlockRule struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Enabled     bool   `json:"enabled"`
	HostPattern string `json:"host_pattern"`
	PathPattern string `json:"path_pattern"`
	Method      string `json:"method,omitempty"`
	BlockType   string `json:"block_type"` // "block_request" (403) | "block_response" (502) | "drop_conn"
}

// WeakNetworkConfig simulates latency, jitter, bandwidth throttling, packet loss, and offline mode.
type WeakNetworkConfig struct {
	Enabled           bool   `json:"enabled"`
	Preset            string `json:"preset,omitempty"`
	URLPattern        string `json:"url_pattern,omitempty"`
	RequestLatencyMs  int    `json:"request_latency_ms"`
	ResponseLatencyMs int    `json:"response_latency_ms"`
	JitterMs          int    `json:"jitter_ms"`
	UploadKbps        int    `json:"upload_kbps"`
	DownloadKbps      int    `json:"download_kbps"`
	LossRatePct       int    `json:"loss_rate_pct"`
	Offline           bool   `json:"offline"`
}

// UpstreamProxyConfig chains traffic through an external HTTP/HTTPS or SOCKS5 proxy (e.g. Clash / Surge / BurpSuite).
type UpstreamProxyConfig struct {
	Enabled     bool     `json:"enabled"`
	ProxyURL    string   `json:"proxy_url"` // e.g. "http://127.0.0.1:7890" or "socks5://127.0.0.1:7890"
	BypassHosts []string `json:"bypass_hosts,omitempty"`
}

var defaultExcludeHosts = []string{
	"apple.com",
	"icloud.com",
	"mzstatic.com",
	"aaplimg.com",
	"apple-cloudkit.com",
	"crashlytics.com",
	"app-measurement.com",
}

var defaultPassthroughHosts = []string{
	"push.apple.com",
	"gateway.icloud.com",
	"ocsp.apple.com",
	"ocsp2.apple.com",
	"mesu.apple.com",
	"gdmf.apple.com",
	"gs.apple.com",
}

// RewriteRule defines a request/response modification, Map Local, or Map Remote rule.
type RewriteRule struct {
	ID              string            `json:"id"`
	Name            string            `json:"name"`
	Enabled         bool              `json:"enabled"`
	HostPattern     string            `json:"host_pattern"`
	PathPattern     string            `json:"path_pattern"`
	URLContains     string            `json:"url_contains,omitempty"` // Backward-compatible shorthand
	Method          string            `json:"method,omitempty"`
	Phase           string            `json:"phase"`            // "request" | "response" | "map_local" | "map_remote"
	Action          string            `json:"action,omitempty"` // Backward-compatible alias ("mock_response")
	SetHeaders      map[string]string `json:"set_headers,omitempty"`
	RemoveHeaders   []string          `json:"remove_headers,omitempty"`
	URLReplaceFrom  string            `json:"url_replace_from,omitempty"`
	URLReplaceTo    string            `json:"url_replace_to,omitempty"`
	ReplaceFrom     string            `json:"replace_from,omitempty"`
	ReplaceTo       string            `json:"replace_to,omitempty"`
	UseRegex        bool              `json:"use_regex,omitempty"`
	MockStatus      int               `json:"mock_status,omitempty"`
	StatusCode      int               `json:"status_code,omitempty"` // Backward-compatible alias
	MockContentType string            `json:"mock_content_type,omitempty"`
	MockBody        string            `json:"mock_body,omitempty"`
	Body            string            `json:"body,omitempty"` // Backward-compatible alias
	LocalFilePath   string            `json:"local_file_path,omitempty"`
	MapRemoteURL    string            `json:"map_remote_url,omitempty"`
}

// BreakpointRule triggers interactive pause on matching requests and/or responses.
type BreakpointRule struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Enabled       bool   `json:"enabled"`
	HostPattern   string `json:"host_pattern"`
	PathPattern   string `json:"path_pattern"`
	Method        string `json:"method,omitempty"`
	BreakRequest  bool   `json:"break_request"`
	BreakResponse bool   `json:"break_response"`
}

// PendingBreakpoint represents a currently paused in-flight request or response awaiting user action.
type PendingBreakpoint struct {
	ID         string            `json:"id"`
	RuleName   string            `json:"rule_name"`
	Phase      string            `json:"phase"` // "request" | "response"
	Method     string            `json:"method"`
	URL        string            `json:"url"`
	Host       string            `json:"host"`
	FullPath   string            `json:"full_path"`
	StatusCode int               `json:"status_code,omitempty"`
	Headers    map[string]string `json:"headers"`
	Body       string            `json:"body"`
	CreatedAt  int64             `json:"created_at"`

	ch chan BreakpointDecision
}

// BreakpointDecision is submitted by the desktop UI to resume or drop a paused request/response.
type BreakpointDecision struct {
	Action     string            `json:"action"` // "continue" | "drop"
	Method     string            `json:"method,omitempty"`
	StatusCode int               `json:"status_code,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       *string           `json:"body,omitempty"`
}

type FullConfigBundle struct {
	Settings      *ProxySettings       `json:"settings,omitempty"`
	Filter        *CaptureFilter       `json:"filter,omitempty"`
	Rewrites      *[]RewriteRule       `json:"rewrites,omitempty"`
	Breakpoints   *[]BreakpointRule    `json:"breakpoints,omitempty"`
	Blocks        *[]BlockRule         `json:"blocks,omitempty"`
	Hosts         *[]HostRule          `json:"hosts,omitempty"`
	WeakNetwork   *WeakNetworkConfig   `json:"weak_network,omitempty"`
	UpstreamProxy *UpstreamProxyConfig `json:"upstream_proxy,omitempty"`
}

type RuleEngine struct {
	captureDir string

	mu          sync.RWMutex
	settings    ProxySettings
	filter      CaptureFilter
	rewrites    []RewriteRule
	breakpoints []BreakpointRule
	blocks      []BlockRule
	hosts       []HostRule
	weakNet     WeakNetworkConfig
	upstream    UpstreamProxyConfig
	pending     map[string]*PendingBreakpoint
	cfgModTime  time.Time
}

func NewRuleEngine(captureDir string) *RuleEngine {
	re := &RuleEngine{
		captureDir: captureDir,
		settings: ProxySettings{
			EnableSSL:         true,
			EnableSOCKS5:      true,
			EnableHTTP2:       true,
			EnableH3Downgrade: true,
		},
		filter: CaptureFilter{
			ExcludeHosts:     append([]string(nil), defaultExcludeHosts...),
			PassthroughHosts: append([]string(nil), defaultPassthroughHosts...),
		},
		upstream: UpstreamProxyConfig{
			BypassHosts: []string{"127.0.0.1", "localhost", "192.168.*", "10.*"},
		},
		pending: make(map[string]*PendingBreakpoint),
	}
	re.ReloadFilterFromDisk()
	return re
}

func normalizeRewriteRule(r RewriteRule) RewriteRule {
	if r.ID == "" {
		r.ID = "rw_" + randHex(4)
	}
	if r.Phase == "" {
		if r.Action == "mock_response" || r.MockBody != "" || r.Body != "" || r.LocalFilePath != "" {
			r.Phase = "map_local"
		} else if r.MapRemoteURL != "" {
			r.Phase = "map_remote"
		} else {
			r.Phase = "response"
		}
	}
	if r.MockStatus <= 0 && r.StatusCode > 0 {
		r.MockStatus = r.StatusCode
	}
	if r.MockBody == "" && r.Body != "" {
		r.MockBody = r.Body
	}
	if r.PathPattern == "" && r.HostPattern == "" && strings.TrimSpace(r.URLContains) != "" {
		uc := strings.TrimSpace(r.URLContains)
		if strings.HasPrefix(uc, "http://") || strings.HasPrefix(uc, "https://") {
			if u, err := url.Parse(uc); err == nil {
				r.HostPattern = u.Host
				r.PathPattern = u.RequestURI()
			} else {
				r.PathPattern = uc
			}
		} else {
			r.PathPattern = uc
		}
	}
	if r.Name == "" {
		if r.PathPattern != "" {
			r.Name = r.PathPattern
		} else if r.HostPattern != "" {
			r.Name = r.HostPattern
		} else {
			r.Name = r.ID
		}
	}
	return r
}

func (re *RuleEngine) GetSettings() ProxySettings {
	re.mu.RLock()
	defer re.mu.RUnlock()
	return re.settings
}

func (re *RuleEngine) SetSettings(s ProxySettings) {
	re.mu.Lock()
	re.settings = s
	re.mu.Unlock()
}

func (re *RuleEngine) GetBlocks() []BlockRule {
	re.mu.RLock()
	defer re.mu.RUnlock()
	out := make([]BlockRule, len(re.blocks))
	copy(out, re.blocks)
	return out
}

func (re *RuleEngine) SetBlocks(list []BlockRule) {
	re.mu.Lock()
	defer re.mu.Unlock()
	out := make([]BlockRule, len(list))
	for i, b := range list {
		if b.ID == "" {
			b.ID = "blk_" + randHex(4)
		}
		if b.BlockType == "" {
			b.BlockType = "block_request"
		}
		out[i] = b
	}
	re.blocks = out
}

func (re *RuleEngine) GetHosts() []HostRule {
	re.mu.RLock()
	defer re.mu.RUnlock()
	out := make([]HostRule, len(re.hosts))
	copy(out, re.hosts)
	return out
}

func (re *RuleEngine) SetHosts(list []HostRule) {
	re.mu.Lock()
	defer re.mu.Unlock()
	out := make([]HostRule, len(list))
	for i, h := range list {
		if h.ID == "" {
			h.ID = "hst_" + randHex(4)
		}
		out[i] = h
	}
	re.hosts = out
}

func (re *RuleEngine) GetWeakNetwork() WeakNetworkConfig {
	re.mu.RLock()
	defer re.mu.RUnlock()
	return re.weakNet
}

func (re *RuleEngine) SetWeakNetwork(w WeakNetworkConfig) {
	re.mu.Lock()
	re.weakNet = w
	re.mu.Unlock()
}

func (re *RuleEngine) GetUpstreamProxy() UpstreamProxyConfig {
	re.mu.RLock()
	defer re.mu.RUnlock()
	return re.upstream
}

func (re *RuleEngine) SetUpstreamProxy(u UpstreamProxyConfig) {
	re.mu.Lock()
	re.upstream = u
	re.mu.Unlock()
}

func (re *RuleEngine) ExportBundle() map[string]any {
	f := re.GetFilter()
	re.mu.RLock()
	defer re.mu.RUnlock()
	return map[string]any{
		"settings":       re.settings,
		"filter":         f,
		"rewrites":       re.rewrites,
		"breakpoints":    re.breakpoints,
		"blocks":         re.blocks,
		"hosts":          re.hosts,
		"weak_network":   re.weakNet,
		"upstream_proxy": re.upstream,
	}
}

func (re *RuleEngine) ApplyBundle(b FullConfigBundle) {
	if b.Settings != nil {
		re.SetSettings(*b.Settings)
	}
	if b.Filter != nil {
		re.SetFilter(*b.Filter)
	}
	if b.Rewrites != nil {
		re.SetRewrites(*b.Rewrites)
	}
	if b.Breakpoints != nil {
		re.SetBreakpoints(*b.Breakpoints)
	}
	if b.Blocks != nil {
		re.SetBlocks(*b.Blocks)
	}
	if b.Hosts != nil {
		re.SetHosts(*b.Hosts)
	}
	if b.WeakNetwork != nil {
		re.SetWeakNetwork(*b.WeakNetwork)
	}
	if b.UpstreamProxy != nil {
		re.SetUpstreamProxy(*b.UpstreamProxy)
	}
}

func (re *RuleEngine) ReloadFilterFromDisk() {
	if re.captureDir == "" {
		return
	}
	p := filepath.Join(re.captureDir, "capture_config.json")
	info, err := os.Stat(p)
	if err != nil {
		return
	}
	re.mu.RLock()
	same := !info.ModTime().After(re.cfgModTime)
	re.mu.RUnlock()
	if same {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var diskCfg CaptureFilter
	if err := json.Unmarshal(raw, &diskCfg); err != nil {
		return
	}
	re.mu.Lock()
	if diskCfg.PassthroughHosts == nil {
		diskCfg.PassthroughHosts = append([]string(nil), defaultPassthroughHosts...)
	}
	re.filter = diskCfg
	re.cfgModTime = info.ModTime()
	re.mu.Unlock()
}

func (re *RuleEngine) GetFilter() CaptureFilter {
	re.ReloadFilterFromDisk()
	re.mu.RLock()
	defer re.mu.RUnlock()
	return re.filter
}

func (re *RuleEngine) SetFilter(f CaptureFilter) {
	re.mu.Lock()
	if f.PassthroughHosts == nil {
		f.PassthroughHosts = append([]string(nil), defaultPassthroughHosts...)
	}
	re.filter = f
	re.mu.Unlock()
	if re.captureDir != "" {
		_ = os.MkdirAll(re.captureDir, 0o755)
		p := filepath.Join(re.captureDir, "capture_config.json")
		if b, err := json.MarshalIndent(f, "", "  "); err == nil {
			tmp := p + ".tmp"
			if os.WriteFile(tmp, b, 0o644) == nil {
				_ = os.Rename(tmp, p)
				if info, err2 := os.Stat(p); err2 == nil {
					re.mu.Lock()
					re.cfgModTime = info.ModTime()
					re.mu.Unlock()
				}
			}
		}
	}
}

func (re *RuleEngine) IsPassthrough(host string) bool {
	s := re.GetSettings()
	if !s.EnableSSL {
		return true
	}
	f := re.GetFilter()
	return hostMatchesPatterns(host, f.PassthroughHosts)
}

func (re *RuleEngine) ShouldRecord(host, fullPath, method string) (bool, string) {
	f := re.GetFilter()
	if f.Paused {
		return false, ""
	}
	useBlack := f.BlacklistEnabled == nil || *f.BlacklistEnabled
	if useBlack && hostMatchesPatterns(host, f.ExcludeHosts) {
		return false, ""
	}
	useWhite := (f.WhitelistEnabled == nil && len(f.IncludeHosts) > 0) || (f.WhitelistEnabled != nil && *f.WhitelistEnabled && len(f.IncludeHosts) > 0)
	if useWhite && !hostMatchesPatterns(host, f.IncludeHosts) {
		return false, ""
	}
	if strings.TrimSpace(f.PathContains) != "" && !strings.Contains(fullPath, strings.TrimSpace(f.PathContains)) {
		return false, ""
	}
	if len(f.Methods) > 0 {
		matched := false
		mu := strings.ToUpper(method)
		for _, m := range f.Methods {
			if strings.ToUpper(strings.TrimSpace(m)) == mu {
				matched = true
				break
			}
		}
		if !matched {
			return false, ""
		}
	}
	return true, f.CorrelationID
}

// ResolveHostTarget checks ProxyPin-style Hosts rules and replaces target host (and optional port).
func (re *RuleEngine) ResolveHostTarget(targetAddr string) (string, string) {
	host, port, err := net.SplitHostPort(targetAddr)
	if err != nil {
		host = targetAddr
		port = ""
	}
	re.mu.RLock()
	defer re.mu.RUnlock()
	for _, hr := range re.hosts {
		if !hr.Enabled || strings.TrimSpace(hr.Domain) == "" || strings.TrimSpace(hr.Target) == "" {
			continue
		}
		if hostMatchesExactOrWildcard(host, hr.Domain) {
			tgt := strings.TrimSpace(hr.Target)
			if strings.Contains(tgt, ":") {
				return tgt, hr.Domain + " -> " + tgt
			}
			if port != "" {
				return net.JoinHostPort(tgt, port), hr.Domain + " -> " + tgt
			}
			return tgt, hr.Domain + " -> " + tgt
		}
	}
	return targetAddr, ""
}

// MatchUpstreamForHost returns the active upstream proxy URL if enabled and host is not bypassed.
func (re *RuleEngine) MatchUpstreamForHost(host string) string {
	re.mu.RLock()
	u := re.upstream
	re.mu.RUnlock()
	if !u.Enabled || strings.TrimSpace(u.ProxyURL) == "" {
		return ""
	}
	if hostMatchesPatterns(host, u.BypassHosts) {
		return ""
	}
	return strings.TrimSpace(u.ProxyURL)
}

func (re *RuleEngine) MatchBlock(phase, host, fullPath, method string) *BlockRule {
	re.mu.RLock()
	defer re.mu.RUnlock()
	for i := range re.blocks {
		b := re.blocks[i]
		if !b.Enabled {
			continue
		}
		bt := strings.ToLower(strings.TrimSpace(b.BlockType))
		if bt == "" {
			bt = "block_request"
		}
		if phase == "request" && bt != "block_request" && bt != "drop_conn" {
			continue
		}
		if phase == "response" && bt != "block_response" {
			continue
		}
		if ruleMatches(b.HostPattern, b.PathPattern, b.Method, host, fullPath, method) {
			cp := b
			return &cp
		}
	}
	return nil
}

func (re *RuleEngine) MatchWeakNetwork(fullURL string) *WeakNetworkConfig {
	re.mu.RLock()
	w := re.weakNet
	re.mu.RUnlock()
	if !w.Enabled {
		return nil
	}
	pat := strings.TrimSpace(w.URLPattern)
	if pat != "" && pat != "*" && !strings.Contains(strings.ToLower(fullURL), strings.ToLower(pat)) {
		return nil
	}
	return &w
}

func CalcWeakDelay(baseMs, jitterMs, bodyBytes, kbps int) time.Duration {
	totalMs := baseMs
	if jitterMs > 0 {
		if n, err := rand.Int(rand.Reader, big.NewInt(int64(jitterMs*2+1))); err == nil {
			totalMs += int(n.Int64()) - jitterMs
		}
	}
	if kbps > 0 && bodyBytes > 0 {
		// bytes * 8 bits / kbps = milliseconds
		totalMs += (bodyBytes * 8) / kbps
	}
	if totalMs <= 0 {
		return 0
	}
	if totalMs > 30000 {
		totalMs = 30000
	}
	return time.Duration(totalMs) * time.Millisecond
}

func ShouldSimulateLoss(lossPct int) bool {
	if lossPct <= 0 {
		return false
	}
	if lossPct >= 100 {
		return true
	}
	n, err := rand.Int(rand.Reader, big.NewInt(100))
	if err != nil {
		return false
	}
	return int(n.Int64()) < lossPct
}

func (re *RuleEngine) GetRewrites() []RewriteRule {
	re.mu.RLock()
	defer re.mu.RUnlock()
	out := make([]RewriteRule, len(re.rewrites))
	copy(out, re.rewrites)
	return out
}

func (re *RuleEngine) SetRewrites(rules []RewriteRule) {
	re.mu.Lock()
	defer re.mu.Unlock()
	out := make([]RewriteRule, len(rules))
	for i, r := range rules {
		out[i] = normalizeRewriteRule(r)
	}
	re.rewrites = out
}

func (re *RuleEngine) GetBreakpoints() []BreakpointRule {
	re.mu.RLock()
	defer re.mu.RUnlock()
	out := make([]BreakpointRule, len(re.breakpoints))
	copy(out, re.breakpoints)
	return out
}

func (re *RuleEngine) SetBreakpoints(rules []BreakpointRule) {
	re.mu.Lock()
	defer re.mu.Unlock()
	out := make([]BreakpointRule, len(rules))
	for i, r := range rules {
		if r.ID == "" {
			r.ID = "bp_" + randHex(4)
		}
		out[i] = r
	}
	re.breakpoints = out
}

func (re *RuleEngine) MatchMapLocal(host, fullPath, method string) *RewriteRule {
	re.mu.RLock()
	defer re.mu.RUnlock()
	for i := range re.rewrites {
		r := re.rewrites[i]
		if !r.Enabled || strings.ToLower(r.Phase) != "map_local" {
			continue
		}
		if ruleMatches(r.HostPattern, r.PathPattern, r.Method, host, fullPath, method) {
			cp := r
			return &cp
		}
	}
	return nil
}

func (re *RuleEngine) MatchMapRemote(host, fullPath, method string) *RewriteRule {
	re.mu.RLock()
	defer re.mu.RUnlock()
	for i := range re.rewrites {
		r := re.rewrites[i]
		if !r.Enabled || strings.ToLower(r.Phase) != "map_remote" || strings.TrimSpace(r.MapRemoteURL) == "" {
			continue
		}
		if ruleMatches(r.HostPattern, r.PathPattern, r.Method, host, fullPath, method) {
			cp := r
			return &cp
		}
	}
	return nil
}

func (re *RuleEngine) ApplyRewrites(phase, host, fullPath, method string, headers map[string]string, body []byte) (string, map[string]string, []byte, bool) {
	re.mu.RLock()
	rules := make([]RewriteRule, len(re.rewrites))
	copy(rules, re.rewrites)
	re.mu.RUnlock()

	modified := false
	curPath := fullPath
	for _, r := range rules {
		if !r.Enabled || strings.ToLower(r.Phase) != phase {
			continue
		}
		if !ruleMatches(r.HostPattern, r.PathPattern, r.Method, host, curPath, method) {
			continue
		}
		if phase == "request" && r.URLReplaceFrom != "" {
			var nextPath string
			if r.UseRegex {
				if rx, err := regexp.Compile(r.URLReplaceFrom); err == nil {
					nextPath = rx.ReplaceAllString(curPath, r.URLReplaceTo)
				} else {
					nextPath = curPath
				}
			} else {
				nextPath = strings.ReplaceAll(curPath, r.URLReplaceFrom, r.URLReplaceTo)
			}
			if nextPath != "" && nextPath != curPath {
				curPath = nextPath
				modified = true
			}
		}
		for _, rk := range r.RemoveHeaders {
			for hk := range headers {
				if strings.EqualFold(hk, rk) {
					delete(headers, hk)
					modified = true
				}
			}
		}
		for k, v := range r.SetHeaders {
			for hk := range headers {
				if strings.EqualFold(hk, k) && hk != k {
					delete(headers, hk)
				}
			}
			headers[k] = v
			modified = true
		}
		if r.ReplaceFrom != "" && len(body) > 0 {
			s := string(body)
			var next string
			if r.UseRegex {
				if rx, err := regexp.Compile(r.ReplaceFrom); err == nil {
					next = rx.ReplaceAllString(s, r.ReplaceTo)
				} else {
					next = s
				}
			} else {
				next = strings.ReplaceAll(s, r.ReplaceFrom, r.ReplaceTo)
			}
			if next != s {
				body = []byte(next)
				modified = true
			}
		}
	}
	return curPath, headers, body, modified
}

func (re *RuleEngine) MatchBreakpoint(phase, host, fullPath, method string) *BreakpointRule {
	re.mu.RLock()
	defer re.mu.RUnlock()
	for i := range re.breakpoints {
		r := re.breakpoints[i]
		if !r.Enabled {
			continue
		}
		if phase == "request" && !r.BreakRequest {
			continue
		}
		if phase == "response" && !r.BreakResponse {
			continue
		}
		if ruleMatches(r.HostPattern, r.PathPattern, r.Method, host, fullPath, method) {
			cp := r
			return &cp
		}
	}
	return nil
}

func (re *RuleEngine) WaitBreakpoint(bp *PendingBreakpoint, timeout time.Duration) (BreakpointDecision, bool) {
	if bp.ID == "" {
		bp.ID = "hit_" + randHex(5)
	}
	bp.CreatedAt = time.Now().Unix()
	bp.ch = make(chan BreakpointDecision, 1)

	re.mu.Lock()
	re.pending[bp.ID] = bp
	re.mu.Unlock()

	defer func() {
		re.mu.Lock()
		delete(re.pending, bp.ID)
		re.mu.Unlock()
	}()

	select {
	case dec := <-bp.ch:
		return dec, true
	case <-time.After(timeout):
		return BreakpointDecision{Action: "continue"}, false
	}
}

func (re *RuleEngine) ListPendingBreakpoints() []*PendingBreakpoint {
	re.mu.RLock()
	defer re.mu.RUnlock()
	out := make([]*PendingBreakpoint, 0, len(re.pending))
	for _, bp := range re.pending {
		out = append(out, bp)
	}
	return out
}

func (re *RuleEngine) ResolveBreakpoint(id string, dec BreakpointDecision) bool {
	re.mu.Lock()
	bp, ok := re.pending[id]
	re.mu.Unlock()
	if !ok {
		return false
	}
	select {
	case bp.ch <- dec:
		return true
	default:
		return false
	}
}

func (re *RuleEngine) ReleaseAllBreakpoints() {
	re.mu.Lock()
	list := make([]*PendingBreakpoint, 0, len(re.pending))
	for _, bp := range re.pending {
		list = append(list, bp)
	}
	re.mu.Unlock()
	for _, bp := range list {
		select {
		case bp.ch <- BreakpointDecision{Action: "continue"}:
		default:
		}
	}
}

func hostMatchesExactOrWildcard(host, pattern string) bool {
	h := strings.ToLower(normalizeHost(host))
	raw := strings.ToLower(strings.TrimSpace(pattern))
	if raw == "" {
		return false
	}
	if raw == "*" || h == raw {
		return true
	}
	if strings.HasPrefix(raw, "*.") {
		suf := strings.TrimPrefix(raw, "*.")
		return h == suf || strings.HasSuffix(h, "."+suf)
	}
	if strings.Contains(raw, "*") {
		rxStr := "^" + strings.ReplaceAll(regexp.QuoteMeta(raw), `\*`, ".*") + "$"
		if rx, err := regexp.Compile(rxStr); err == nil {
			return rx.MatchString(h)
		}
	}
	return h == raw
}

func hostMatchesPatterns(host string, patterns []string) bool {
	h := strings.ToLower(normalizeHost(host))
	for _, raw := range patterns {
		rawTrim := strings.TrimSpace(raw)
		if rawTrim == "" {
			continue
		}
		if hostMatchesExactOrWildcard(h, rawTrim) {
			return true
		}
		p := strings.TrimPrefix(strings.ToLower(rawTrim), "*.")
		if p != "" && (h == p || strings.HasSuffix(h, "."+p) || strings.Contains(h, p)) {
			return true
		}
	}
	return false
}

func ruleMatches(hostPat, pathPat, methodPat, host, fullPath, method string) bool {
	hp := strings.TrimSpace(hostPat)
	if hp != "" && hp != "*" && !hostMatchesPatterns(host, []string{hp}) {
		return false
	}
	pp := strings.TrimSpace(pathPat)
	if pp != "" && pp != "*" {
		fullURLCandidate := host + fullPath
		if !strings.Contains(strings.ToLower(fullPath), strings.ToLower(pp)) &&
			!strings.Contains(strings.ToLower(fullURLCandidate), strings.ToLower(pp)) {
			return false
		}
	}
	mp := strings.TrimSpace(methodPat)
	if mp != "" && !strings.EqualFold(mp, "ALL") && !strings.EqualFold(mp, method) {
		return false
	}
	return true
}

func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
