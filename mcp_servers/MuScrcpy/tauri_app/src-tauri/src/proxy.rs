use crate::path_env::{command_with_env, get_lan_ip, home_dir, resolve_muproxy_bin, which_bin};
use base64::Engine;
use chrono::Local;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::{AppHandle, Emitter};

const DEFAULT_EXCLUDED_HOSTS: &[&str] = &[
    "*.icloud.com",
    "*.apple.com",
    "*.mzstatic.com",
    "*.googleapis.com",
    "*.gstatic.com",
    "*.gvt1.com",
    "*.gvt2.com",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyStatus {
    pub running: bool,
    pub engine: String,
    pub https_decrypt: bool,
    pub system_proxy: bool,
    pub weak_net_active: bool,
    pub port: u16,
    pub control_port: u16,
    pub lan_ip: String,
    pub proxy_addr: String,
    pub capture_dir: String,
    pub ca_info: Value,
    pub flow_count: usize,
    pub rewrite_count: usize,
    pub breakpoint_count: usize,
    pub block_count: usize,
    pub host_count: usize,
    pub pending_breakpoints: usize,
    pub auto_purge_on_exit: bool,
}

pub struct ProxyManager {
    proc: Mutex<Option<Child>>,
    bridge_stop: Mutex<Option<Arc<AtomicBool>>>,
    capture_dir: Mutex<PathBuf>,
    tail_offset: Mutex<u64>,
    flows: Mutex<Vec<Value>>,
    public_port: AtomicU16,
    inner_port: AtomicU16,
    control_port: AtomicU16,
    ca_info: Mutex<Value>,
    proxy_settings: Mutex<Value>,
    filter_cfg: Mutex<Value>,
    rewrite_rules: Mutex<Vec<Value>>,
    breakpoint_rules: Mutex<Vec<Value>>,
    block_rules: Mutex<Vec<Value>>,
    host_rules: Mutex<Vec<Value>>,
    weak_network: Mutex<Value>,
    upstream_proxy: Mutex<Value>,
    pending_bp_count: AtomicU16,
    system_proxy_enabled: AtomicBool,
    auto_purge_on_exit: AtomicBool,
    http_client: reqwest::blocking::Client,
}

impl ProxyManager {
    pub fn new() -> Arc<Self> {
        let cap_root = home_dir().join(".muscrcpy_captures");
        let _ = fs::create_dir_all(&cap_root);
        let session_dir = cap_root.join(format!("cap_{}", Local::now().format("%Y%m%d_%H%M%S")));
        let _ = fs::create_dir_all(&session_dir);

        let db = crate::db::db();
        let default_settings = db.get_setting("proxy_protocol_settings").unwrap_or_else(|| {
            json!({
                "enable_ssl": true,
                "enable_socks5": true,
                "enable_http2": true,
                "enable_h3_downgrade": true
            })
        });
        let default_filter = db.get_setting("proxy_filter_config").unwrap_or_else(|| {
            json!({
                "paused": false,
                "whitelist_enabled": false,
                "blacklist_enabled": true,
                "include_hosts": [],
                "exclude_hosts": DEFAULT_EXCLUDED_HOSTS,
                "passthrough_hosts": [
                    "push.apple.com",
                    "gateway.icloud.com",
                    "ocsp.apple.com",
                    "ocsp2.apple.com",
                    "mesu.apple.com",
                    "gdmf.apple.com",
                    "gs.apple.com"
                ],
                "path_contains": "",
                "methods": [],
                "correlation_id": ""
            })
        });
        let saved_breakpoints = db
            .get_setting("proxy_breakpoint_rules")
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        let saved_blocks = db
            .get_setting("proxy_block_rules")
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        let saved_hosts = db
            .get_setting("proxy_host_rules")
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        let saved_weak_net = db.get_setting("proxy_weak_network").unwrap_or_else(|| {
            json!({
                "enabled": false,
                "preset": "custom",
                "url_pattern": "",
                "request_latency_ms": 0,
                "response_latency_ms": 300,
                "jitter_ms": 50,
                "upload_kbps": 0,
                "download_kbps": 0,
                "loss_rate_pct": 0,
                "offline": false
            })
        });
        let saved_upstream = db.get_setting("proxy_upstream_config").unwrap_or_else(|| {
            json!({
                "enabled": false,
                "proxy_url": "",
                "bypass_hosts": ["127.0.0.1", "localhost", "192.168.*", "10.*"]
            })
        });
        let saved_port = db
            .get_setting("proxy_port")
            .and_then(|v| v.as_u64())
            .unwrap_or(8080) as u16;
        let saved_auto_purge = db
            .get_setting("proxy_auto_purge_on_exit")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let saved_rules = db.load_rewrite_rules();

        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(12))
            .build()
            .unwrap_or_else(|_| reqwest::blocking::Client::new());

        Arc::new(Self {
            proc: Mutex::new(None),
            bridge_stop: Mutex::new(None),
            capture_dir: Mutex::new(session_dir),
            tail_offset: Mutex::new(0),
            flows: Mutex::new(Vec::new()),
            public_port: AtomicU16::new(saved_port),
            inner_port: AtomicU16::new(0),
            control_port: AtomicU16::new(0),
            ca_info: Mutex::new(json!({})),
            proxy_settings: Mutex::new(default_settings),
            filter_cfg: Mutex::new(default_filter),
            rewrite_rules: Mutex::new(saved_rules),
            breakpoint_rules: Mutex::new(saved_breakpoints),
            block_rules: Mutex::new(saved_blocks),
            host_rules: Mutex::new(saved_hosts),
            weak_network: Mutex::new(saved_weak_net),
            upstream_proxy: Mutex::new(saved_upstream),
            pending_bp_count: AtomicU16::new(0),
            system_proxy_enabled: AtomicBool::new(false),
            auto_purge_on_exit: AtomicBool::new(saved_auto_purge),
            http_client: client,
        })
    }

    pub fn is_running(&self) -> bool {
        let mut guard = self.proc.lock().unwrap();
        if let Some(ref mut child) = *guard {
            if matches!(child.try_wait(), Ok(None)) {
                return true;
            }
        }
        *guard = None;
        false
    }

    pub fn status(&self) -> ProxyStatus {
        let running = self.is_running();
        let port = self.public_port.load(Ordering::Relaxed);
        let lan = get_lan_ip();
        let ca = if running {
            self.ca_info.lock().unwrap().clone()
        } else {
            json!({
                "portal_url": format!("http://{lan}:{port}/cert"),
                "ios_profile_url": format!("http://{lan}:{port}/muproxy.mobileconfig"),
                "android_cert_url": format!("http://{lan}:{port}/muproxy-ca.crt"),
                "ca_cert": home_dir().join(".muscrcpy_ca/muproxy-ca.crt").to_string_lossy(),
                "fingerprint": ""
            })
        };
        let ssl_enabled = self
            .proxy_settings
            .lock()
            .unwrap()
            .get("enable_ssl")
            .and_then(|b| b.as_bool())
            .unwrap_or(true);
        let weak_on = self
            .weak_network
            .lock()
            .unwrap()
            .get("enabled")
            .and_then(|b| b.as_bool())
            .unwrap_or(false);
        ProxyStatus {
            running,
            engine: if running { "muproxy_go".into() } else { String::new() },
            https_decrypt: running && ssl_enabled,
            system_proxy: self.system_proxy_enabled.load(Ordering::Relaxed),
            weak_net_active: weak_on,
            port,
            control_port: if running {
                self.control_port.load(Ordering::Relaxed)
            } else {
                0
            },
            lan_ip: lan.clone(),
            proxy_addr: format!("{lan}:{port}"),
            capture_dir: self.capture_dir.lock().unwrap().to_string_lossy().to_string(),
            ca_info: ca,
            flow_count: self.flows.lock().unwrap().len(),
            rewrite_count: self
                .rewrite_rules
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.get("enabled").and_then(|b| b.as_bool()).unwrap_or(true))
                .count(),
            breakpoint_count: self
                .breakpoint_rules
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.get("enabled").and_then(|b| b.as_bool()).unwrap_or(true))
                .count(),
            block_count: self
                .block_rules
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.get("enabled").and_then(|b| b.as_bool()).unwrap_or(true))
                .count(),
            host_count: self
                .host_rules
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.get("enabled").and_then(|b| b.as_bool()).unwrap_or(true))
                .count(),
            pending_breakpoints: self.pending_bp_count.load(Ordering::Relaxed) as usize,
            auto_purge_on_exit: self.auto_purge_on_exit.load(Ordering::Relaxed),
        }
    }

    pub fn set_auto_purge(&self, enabled: bool) {
        self.auto_purge_on_exit.store(enabled, Ordering::Relaxed);
        crate::db::db().set_setting("proxy_auto_purge_on_exit", &json!(enabled));
    }

    fn write_capture_config(&self, dir: &Path, cfg: &Value) {
        let _ = fs::create_dir_all(dir);
        let p = dir.join("capture_config.json");
        if let Ok(s) = serde_json::to_string_pretty(cfg) {
            let _ = fs::write(p, s);
        }
    }

    pub fn start(&self, port: u16, custom_dir: Option<&str>) -> Result<ProxyStatus, String> {
        let bin = resolve_muproxy_bin()
            .ok_or_else(|| "未找到自研抓包内核 muproxy-core 二进制文件".to_string())?;

        if self.is_running() && self.public_port.load(Ordering::Relaxed) == port && custom_dir.is_none() {
            return Ok(self.status());
        }
        self.stop();

        let cap_dir = if let Some(d) = custom_dir.filter(|s| !s.trim().is_empty()) {
            PathBuf::from(d)
        } else {
            let cur = self.capture_dir.lock().unwrap().clone();
            cur
        };
        let _ = fs::create_dir_all(&cap_dir);
        *self.capture_dir.lock().unwrap() = cap_dir.clone();
        *self.tail_offset.lock().unwrap() = 0;
        self.flows.lock().unwrap().clear();

        let cfg = self.filter_cfg.lock().unwrap().clone();
        self.write_capture_config(&cap_dir, &cfg);

        // Bind external LAN listener in parent Tauri Rust process so macOS firewall trusts MuScrcpy once
        let std_listener = StdTcpListener::bind(format!("0.0.0.0:{port}"))
            .map_err(|e| format!("绑定代理端口 {port} 失败（可能被其他抓包工具占用）: {e}"))?;
        let bound_port = std_listener.local_addr().map_err(|e| e.to_string())?.port();
        let _ = std_listener.set_nonblocking(true);

        let lan_ip = get_lan_ip();
        let pub_addr = format!("{lan_ip}:{bound_port}");
        let log_file = File::create(cap_dir.join("muproxy.log")).map_err(|e| e.to_string())?;

        let mut child = command_with_env(&bin)
            .args([
                "--host",
                "127.0.0.1",
                "--port",
                "0",
                "--public-addr",
                &pub_addr,
                "--control-port",
                "0",
                "--capture-dir",
                &cap_dir.to_string_lossy(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::from(log_file))
            .spawn()
            .map_err(|e| format!("启动 muproxy-core 失败: {e}"))?;

        let mut ready_line = String::new();
        if let Some(stdout) = child.stdout.take() {
            let mut reader = BufReader::new(stdout);
            let _ = reader.read_line(&mut ready_line);
        }

        let ready: Value = serde_json::from_str(ready_line.trim()).map_err(|_| {
            let _ = child.kill();
            format!("muproxy-core 未返回就绪信息: {}", ready_line.trim())
        })?;
        if ready.get("ok").and_then(|b| b.as_bool()) != Some(true) {
            let _ = child.kill();
            return Err(format!("muproxy-core 启动报错: {ready}"));
        }

        let inner_p = ready.get("proxy_port").and_then(|n| n.as_u64()).unwrap_or(0) as u16;
        let ctrl_p = ready.get("control_port").and_then(|n| n.as_u64()).unwrap_or(0) as u16;

        // Start async LAN -> 127.0.0.1:inner_p TCP bridge
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_flag);
        tauri::async_runtime::spawn(async move {
            let Ok(listener) = tokio::net::TcpListener::from_std(std_listener) else {
                return;
            };
            while !stop_clone.load(Ordering::Relaxed) {
                match tokio::time::timeout(Duration::from_millis(250), listener.accept()).await {
                    Ok(Ok((mut inbound, _))) => {
                        let target = format!("127.0.0.1:{inner_p}");
                        tokio::spawn(async move {
                            let _ = inbound.set_nodelay(true);
                            if let Ok(mut outbound) = tokio::net::TcpStream::connect(&target).await {
                                let _ = outbound.set_nodelay(true);
                                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                            }
                        });
                    }
                    Ok(Err(_)) => break,
                    Err(_) => continue,
                }
            }
        });

        self.public_port.store(bound_port, Ordering::Relaxed);
        crate::db::db().set_setting("proxy_port", &json!(bound_port));
        self.inner_port.store(inner_p, Ordering::Relaxed);
        self.control_port.store(ctrl_p, Ordering::Relaxed);
        *self.ca_info.lock().unwrap() = json!({
            "ca_cert": ready.get("ca_cert").and_then(|s| s.as_str()).unwrap_or(""),
            "fingerprint": ready.get("fingerprint").and_then(|s| s.as_str()).unwrap_or(""),
            "portal_url": format!("http://{pub_addr}/cert"),
            "ios_profile_url": format!("http://{pub_addr}/muproxy.mobileconfig"),
            "android_cert_url": format!("http://{pub_addr}/muproxy-ca.crt"),
        });
        *self.bridge_stop.lock().unwrap() = Some(stop_flag);
        *self.proc.lock().unwrap() = Some(child);

        // Push full persisted ProxyPin-style configuration bundle into Go muproxy-core!
        self.push_full_bundle_to_core();

        Ok(self.status())
    }

    pub fn stop(&self) -> ProxyStatus {
        if self.system_proxy_enabled.load(Ordering::Relaxed) {
            let _ = self.set_system_proxy(false);
        }
        if let Some(flag) = self.bridge_stop.lock().unwrap().take() {
            flag.store(true, Ordering::Relaxed);
        }
        if let Some(mut child) = self.proc.lock().unwrap().take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.inner_port.store(0, Ordering::Relaxed);
        self.control_port.store(0, Ordering::Relaxed);
        self.pending_bp_count.store(0, Ordering::Relaxed);
        self.status()
    }

    pub fn start_tailer_loop(self: &Arc<Self>, app: AppHandle) {
        let mgr = Arc::clone(self);
        tauri::async_runtime::spawn(async move {
            let mut last_bp_ids: Vec<String> = Vec::new();
            loop {
                tokio::time::sleep(Duration::from_millis(240)).await;
                let new_batch = mgr.poll_new_flows();
                if !new_batch.is_empty() {
                    let _ = app.emit("traffic://flows", json!({ "flows": new_batch }));
                }

                // Poll pending interactive breakpoints from Go muproxy-core when breakpoint rules exist
                let has_bp_rules = !mgr.breakpoint_rules.lock().unwrap().is_empty();
                let prev_cnt = mgr.pending_bp_count.load(Ordering::Relaxed);
                if (has_bp_rules || prev_cnt > 0) && mgr.is_running() {
                    let pending = mgr.list_pending_breakpoints();
                    let cur_ids: Vec<String> = pending
                        .iter()
                        .filter_map(|p| p.get("id").and_then(|s| s.as_str()).map(|s| s.to_string()))
                        .collect();
                    mgr.pending_bp_count.store(cur_ids.len() as u16, Ordering::Relaxed);
                    if cur_ids != last_bp_ids {
                        last_bp_ids = cur_ids;
                        let _ = app.emit("traffic://breakpoints", json!({ "pending": pending }));
                    }
                }
            }
        });
    }

    pub fn poll_new_flows(&self) -> Vec<Value> {
        let cap_dir = self.capture_dir.lock().unwrap().clone();
        let index_path = cap_dir.join("flows.jsonl");
        if !index_path.is_file() {
            return Vec::new();
        }
        let Ok(meta) = fs::metadata(&index_path) else {
            return Vec::new();
        };
        let mut offset_guard = self.tail_offset.lock().unwrap();
        if meta.len() < *offset_guard {
            *offset_guard = 0;
        }
        if meta.len() == *offset_guard {
            return Vec::new();
        }
        let Ok(mut file) = File::open(&index_path) else {
            return Vec::new();
        };
        if file.seek(SeekFrom::Start(*offset_guard)).is_err() {
            return Vec::new();
        }
        let mut reader = BufReader::new(file);
        let mut added = Vec::new();
        let mut line = String::new();
        while let Ok(bytes_read) = reader.read_line(&mut line) {
            if bytes_read == 0 {
                break;
            }
            if !line.ends_with('\n') {
                // Incomplete write; wait for next tick
                break;
            }
            *offset_guard += bytes_read as u64;
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                    added.push(val);
                }
            }
            line.clear();
        }
        if !added.is_empty() {
            let mut flows = self.flows.lock().unwrap();
            flows.extend(added.clone());
            if flows.len() > 8000 {
                let drain_n = flows.len() - 8000;
                flows.drain(0..drain_n);
            }
        }
        added
    }

    pub fn list_flows(&self, limit: Option<usize>, host_filter: Option<&str>, path_filter: Option<&str>) -> Vec<Value> {
        let _ = self.poll_new_flows();
        let flows = self.flows.lock().unwrap();
        let hf = host_filter.unwrap_or("").trim().to_lowercase();
        let pf = path_filter.unwrap_or("").trim().to_lowercase();
        let filtered: Vec<Value> = flows
            .iter()
            .filter(|f| {
                if !hf.is_empty() {
                    let h = f.get("host").and_then(|s| s.as_str()).unwrap_or("").to_lowercase();
                    if !h.contains(&hf) {
                        return false;
                    }
                }
                if !pf.is_empty() {
                    let p = f
                        .get("full_path")
                        .or_else(|| f.get("url"))
                        .and_then(|s| s.as_str())
                        .unwrap_or("")
                        .to_lowercase();
                    if !p.contains(&pf) {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();

        if let Some(lim) = limit {
            if filtered.len() > lim {
                return filtered[filtered.len() - lim..].to_vec();
            }
        }
        filtered
    }

    pub fn find_flow(&self, flow_id: &str) -> Option<Value> {
        let _ = self.poll_new_flows();
        let flows = self.flows.lock().unwrap();
        flows
            .iter()
            .rev()
            .find(|f| {
                f.get("flow_id")
                    .or_else(|| f.get("id"))
                    .and_then(|s| s.as_str())
                    == Some(flow_id)
            })
            .cloned()
    }

    pub fn read_flow_detail(&self, flow_id: &str) -> Result<Value, String> {
        let flow = self
            .find_flow(flow_id)
            .ok_or_else(|| format!("未找到流量记录: {flow_id}"))?;
        let raw_req_path = flow.get("raw_http_path").and_then(|s| s.as_str()).unwrap_or("");
        let raw_resp_path = flow.get("raw_resp_path").and_then(|s| s.as_str()).unwrap_or("");

        let (req_line, req_file_hdrs, mut req_body_bytes) = parse_raw_http_file(raw_req_path);
        let (resp_line, resp_file_hdrs, mut resp_body_bytes) = parse_raw_http_file(raw_resp_path);

        let req_headers = flow
            .get("request_headers")
            .filter(|h| h.is_object() && !h.as_object().unwrap().is_empty())
            .cloned()
            .unwrap_or_else(|| json!(req_file_hdrs));
        let resp_headers = flow
            .get("response_headers")
            .filter(|h| h.is_object() && !h.as_object().unwrap().is_empty())
            .cloned()
            .unwrap_or_else(|| json!(resp_file_hdrs));

        let req_ct = header_ci(&req_headers, "content-type");
        let req_enc = header_ci(&req_headers, "content-encoding");
        let mut resp_ct = flow
            .get("content_type")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string();
        if resp_ct.is_empty() {
            resp_ct = header_ci(&resp_headers, "content-type");
        }
        let resp_enc = header_ci(&resp_headers, "content-encoding");

        if !req_enc.is_empty() {
            req_body_bytes = decompress_http_body(&req_body_bytes, &req_enc);
        }
        if !resp_enc.is_empty() {
            resp_body_bytes = decompress_http_body(&resp_body_bytes, &resp_enc);
        }

        let req_body_preview = format_body_preview(&req_body_bytes, &req_ct);
        let resp_body_preview = format_body_preview(&resp_body_bytes, &resp_ct);
        let req_body_raw = String::from_utf8_lossy(&req_body_bytes).to_string();
        let ws_frames = self.read_ws_frames(&flow, 400);
        let curl = build_curl_command(&flow, &req_headers, &req_body_raw);

        Ok(json!({
            "ok": true,
            "flow": flow,
            "request_line": req_line,
            "request_headers": req_headers,
            "request_body": req_body_preview,
            "request_body_raw": req_body_raw,
            "response_line": resp_line,
            "response_headers": resp_headers,
            "response_body": resp_body_preview,
            "ws_frames": ws_frames,
            "curl": curl,
        }))
    }

    fn read_ws_frames(&self, flow: &Value, limit: usize) -> Vec<Value> {
        let mut ws_path = flow
            .get("ws_frames_path")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string();
        if ws_path.is_empty() {
            if let Some(rp) = flow.get("raw_http_path").and_then(|s| s.as_str()) {
                if let Some(stem) = rp.strip_suffix(".req.http").or_else(|| rp.strip_suffix(".http")) {
                    let cand = format!("{stem}.ws.jsonl");
                    if Path::new(&cand).is_file() {
                        ws_path = cand;
                    }
                }
            }
        }
        if ws_path.is_empty() || !Path::new(&ws_path).is_file() {
            return Vec::new();
        }
        let Ok(file) = File::open(&ws_path) else {
            return Vec::new();
        };
        let reader = BufReader::new(file);
        let mut out = Vec::new();
        for ln in reader.lines().flatten() {
            let t = ln.trim();
            if t.is_empty() {
                continue;
            }
            if let Ok(mut fr) = serde_json::from_str::<Value>(t) {
                let b64 = fr
                    .get("payload_b64")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .to_string();
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(b64)
                    .unwrap_or_default();
                let opcode = fr.get("opcode").and_then(|n| n.as_u64()).unwrap_or(1);
                let ct_hint = if opcode == 1 && (raw.starts_with(b"{") || raw.starts_with(b"[")) {
                    "application/json"
                } else if opcode == 2 {
                    "application/octet-stream"
                } else {
                    "text/plain"
                };
                let decoded = if !raw.is_empty() {
                    format_body_preview(&raw, ct_hint)
                } else {
                    fr.get("preview")
                        .and_then(|s| s.as_str())
                        .unwrap_or("(empty)")
                        .to_string()
                };
                if let Some(obj) = fr.as_object_mut() {
                    obj.insert("decoded_body".into(), json!(decoded));
                }
                out.push(fr);
                if out.len() >= limit {
                    break;
                }
            }
        }
        out
    }

    pub fn diff_flows(&self, flow_id_a: &str, flow_id_b: &str) -> Result<Value, String> {
        let a = self.read_flow_detail(flow_id_a)?;
        let b = self.read_flow_detail(flow_id_b)?;
        let hdr_a = a.get("request_headers").and_then(|v| v.as_object()).cloned().unwrap_or_default();
        let hdr_b = b.get("request_headers").and_then(|v| v.as_object()).cloned().unwrap_or_default();

        let mut all_keys: HashSet<String> = hdr_a.keys().cloned().collect();
        all_keys.extend(hdr_b.keys().cloned());

        let mut changed_headers = Vec::new();
        let mut static_headers = Vec::new();
        for k in all_keys {
            let va = hdr_a.get(&k).and_then(|v| v.as_str()).unwrap_or("");
            let vb = hdr_b.get(&k).and_then(|v| v.as_str()).unwrap_or("");
            if va == vb {
                static_headers.push(k);
            } else {
                changed_headers.push(json!({
                    "header": k,
                    "flow_a": va,
                    "flow_b": vb,
                }));
            }
        }

        let url_a = a.pointer("/flow/url").and_then(|s| s.as_str()).unwrap_or("");
        let url_b = b.pointer("/flow/url").and_then(|s| s.as_str()).unwrap_or("");
        let qa = parse_query_map(url_a);
        let qb = parse_query_map(url_b);
        let mut q_keys: HashSet<String> = qa.keys().cloned().collect();
        q_keys.extend(qb.keys().cloned());
        let mut changed_query = Vec::new();
        for k in q_keys {
            let va = qa.get(&k).cloned().unwrap_or_default();
            let vb = qb.get(&k).cloned().unwrap_or_default();
            if va != vb {
                changed_query.push(json!({"param": k, "flow_a": va, "flow_b": vb}));
            }
        }

        Ok(json!({
            "ok": true,
            "flow_a": flow_id_a,
            "flow_b": flow_id_b,
            "changed_headers": changed_headers,
            "static_headers_count": static_headers.len(),
            "changed_query_params": changed_query,
            "body_changed": a.get("request_body_raw") != b.get("request_body_raw"),
        }))
    }

    pub fn update_filter(&self, updates: Value) -> Result<Value, String> {
        let mut cfg = self.filter_cfg.lock().unwrap();
        if let (Some(base_obj), Some(up_obj)) = (cfg.as_object_mut(), updates.as_object()) {
            for (k, v) in up_obj {
                base_obj.insert(k.clone(), v.clone());
            }
        }
        let cloned = cfg.clone();
        drop(cfg);

        let dir = self.capture_dir.lock().unwrap().clone();
        self.write_capture_config(&dir, &cloned);
        crate::db::db().set_setting("proxy_filter_config", &cloned);

        let ctrl = self.control_port.load(Ordering::Relaxed);
        if self.is_running() && ctrl > 0 {
            let _ = self
                .http_client
                .post(format!("http://127.0.0.1:{ctrl}/api/filter"))
                .json(&cloned)
                .send();
        }
        Ok(json!({"ok": true, "filter": cloned}))
    }

    pub fn get_rewrite_rules(&self) -> Vec<Value> {
        self.rewrite_rules.lock().unwrap().clone()
    }

    pub fn set_rewrite_rules(&self, rules: Vec<Value>) -> Result<Value, String> {
        *self.rewrite_rules.lock().unwrap() = rules.clone();
        let ctrl = self.control_port.load(Ordering::Relaxed);
        if self.is_running() && ctrl > 0 {
            if let Ok(r) = self
                .http_client
                .post(format!("http://127.0.0.1:{ctrl}/api/rules/rewrite"))
                .json(&json!({"rules": rules}))
                .send()
            {
                if let Ok(v) = r.json::<Value>() {
                    if let Some(arr) = v.get("rules").and_then(|a| a.as_array()) {
                        *self.rewrite_rules.lock().unwrap() = arr.clone();
                    }
                }
            }
        }
        let current = self.get_rewrite_rules();
        crate::db::db().save_rewrite_rules(&current);
        Ok(json!({"ok": true, "rules": current}))
    }

    pub fn get_full_config(&self) -> Value {
        json!({
            "ok": true,
            "port": self.public_port.load(Ordering::Relaxed),
            "system_proxy": self.system_proxy_enabled.load(Ordering::Relaxed),
            "auto_purge_on_exit": self.auto_purge_on_exit.load(Ordering::Relaxed),
            "settings": self.proxy_settings.lock().unwrap().clone(),
            "filter": self.filter_cfg.lock().unwrap().clone(),
            "rewrites": self.rewrite_rules.lock().unwrap().clone(),
            "breakpoints": self.breakpoint_rules.lock().unwrap().clone(),
            "blocks": self.block_rules.lock().unwrap().clone(),
            "hosts": self.host_rules.lock().unwrap().clone(),
            "weak_network": self.weak_network.lock().unwrap().clone(),
            "upstream_proxy": self.upstream_proxy.lock().unwrap().clone(),
            "ca_info": self.status().ca_info,
        })
    }

    fn push_full_bundle_to_core(&self) {
        let ctrl = self.control_port.load(Ordering::Relaxed);
        if !self.is_running() || ctrl == 0 {
            return;
        }
        let payload = json!({
            "settings": self.proxy_settings.lock().unwrap().clone(),
            "filter": self.filter_cfg.lock().unwrap().clone(),
            "rewrites": self.rewrite_rules.lock().unwrap().clone(),
            "breakpoints": self.breakpoint_rules.lock().unwrap().clone(),
            "blocks": self.block_rules.lock().unwrap().clone(),
            "hosts": self.host_rules.lock().unwrap().clone(),
            "weak_network": self.weak_network.lock().unwrap().clone(),
            "upstream_proxy": self.upstream_proxy.lock().unwrap().clone(),
        });
        if let Ok(resp) = self
            .http_client
            .post(format!("http://127.0.0.1:{ctrl}/api/config"))
            .json(&payload)
            .send()
        {
            if let Ok(v) = resp.json::<Value>() {
                if let Some(arr) = v.get("rewrites").and_then(|a| a.as_array()) {
                    *self.rewrite_rules.lock().unwrap() = arr.clone();
                }
                if let Some(arr) = v.get("breakpoints").and_then(|a| a.as_array()) {
                    *self.breakpoint_rules.lock().unwrap() = arr.clone();
                }
                if let Some(arr) = v.get("blocks").and_then(|a| a.as_array()) {
                    *self.block_rules.lock().unwrap() = arr.clone();
                }
                if let Some(arr) = v.get("hosts").and_then(|a| a.as_array()) {
                    *self.host_rules.lock().unwrap() = arr.clone();
                }
            }
        }
    }

    pub fn save_full_config(&self, updates: Value) -> Result<Value, String> {
        let db = crate::db::db();
        if let Some(s) = updates.get("settings") {
            *self.proxy_settings.lock().unwrap() = s.clone();
            db.set_setting("proxy_protocol_settings", s);
        }
        if let Some(f) = updates.get("filter") {
            *self.filter_cfg.lock().unwrap() = f.clone();
            let dir = self.capture_dir.lock().unwrap().clone();
            self.write_capture_config(&dir, f);
            db.set_setting("proxy_filter_config", f);
        }
        if let Some(rw) = updates.get("rewrites").and_then(|v| v.as_array()) {
            *self.rewrite_rules.lock().unwrap() = rw.clone();
            db.save_rewrite_rules(rw);
        }
        if let Some(bp) = updates.get("breakpoints").and_then(|v| v.as_array()) {
            *self.breakpoint_rules.lock().unwrap() = bp.clone();
            db.set_setting("proxy_breakpoint_rules", &json!(bp));
        }
        if let Some(blk) = updates.get("blocks").and_then(|v| v.as_array()) {
            *self.block_rules.lock().unwrap() = blk.clone();
            db.set_setting("proxy_block_rules", &json!(blk));
        }
        if let Some(hst) = updates.get("hosts").and_then(|v| v.as_array()) {
            *self.host_rules.lock().unwrap() = hst.clone();
            db.set_setting("proxy_host_rules", &json!(hst));
        }
        if let Some(wn) = updates.get("weak_network") {
            *self.weak_network.lock().unwrap() = wn.clone();
            db.set_setting("proxy_weak_network", wn);
        }
        if let Some(up) = updates.get("upstream_proxy") {
            *self.upstream_proxy.lock().unwrap() = up.clone();
            db.set_setting("proxy_upstream_config", up);
        }
        if let Some(ap) = updates.get("auto_purge_on_exit").and_then(|b| b.as_bool()) {
            self.set_auto_purge(ap);
        }

        self.push_full_bundle_to_core();
        // Re-persist normalized rule IDs back to SQLite
        db.save_rewrite_rules(&self.rewrite_rules.lock().unwrap());
        db.set_setting("proxy_breakpoint_rules", &json!(*self.breakpoint_rules.lock().unwrap()));
        db.set_setting("proxy_block_rules", &json!(*self.block_rules.lock().unwrap()));
        db.set_setting("proxy_host_rules", &json!(*self.host_rules.lock().unwrap()));

        Ok(self.get_full_config())
    }

    pub fn list_pending_breakpoints(&self) -> Vec<Value> {
        let ctrl = self.control_port.load(Ordering::Relaxed);
        if !self.is_running() || ctrl == 0 {
            return Vec::new();
        }
        if let Ok(resp) = self
            .http_client
            .get(format!("http://127.0.0.1:{ctrl}/api/breakpoints/pending"))
            .send()
        {
            if let Ok(v) = resp.json::<Value>() {
                if let Some(arr) = v.get("pending").and_then(|a| a.as_array()) {
                    return arr.clone();
                }
            }
        }
        Vec::new()
    }

    pub fn resolve_breakpoint(&self, decision: Value) -> Result<Value, String> {
        let ctrl = self.control_port.load(Ordering::Relaxed);
        if !self.is_running() || ctrl == 0 {
            return Err("MuProxy 未运行".into());
        }
        let resp = self
            .http_client
            .post(format!("http://127.0.0.1:{ctrl}/api/breakpoints/resolve"))
            .json(&decision)
            .send()
            .map_err(|e| format!("提交断点决策失败: {e}"))?;
        resp.json::<Value>().map_err(|e| e.to_string())
    }

    pub fn set_system_proxy(&self, enable: bool) -> Result<Value, String> {
        let port = self.public_port.load(Ordering::Relaxed);
        #[cfg(target_os = "macos")]
        {
            let out = command_with_env("networksetup")
                .arg("-listallnetworkservices")
                .output()
                .map_err(|e| format!("调用 networksetup 失败: {e}"))?;
            let raw = String::from_utf8_lossy(&out.stdout);
            let mut touched = Vec::new();
            for line in raw.lines() {
                let svc = line.trim();
                if svc.is_empty() || svc.starts_with("An asterisk") || svc.starts_with('*') {
                    continue;
                }
                let lower = svc.to_lowercase();
                if !(lower.contains("wi-fi")
                    || lower.contains("ethernet")
                    || lower.contains("lan")
                    || lower.contains("usb")
                    || lower.contains("bridge"))
                {
                    continue;
                }
                // Only configure services that currently have an IP or are primary Wi-Fi
                if enable {
                    let _ = command_with_env("networksetup")
                        .args(["-setwebproxy", svc, "127.0.0.1", &port.to_string()])
                        .output();
                    let _ = command_with_env("networksetup")
                        .args(["-setsecurewebproxy", svc, "127.0.0.1", &port.to_string()])
                        .output();
                    let _ = command_with_env("networksetup")
                        .args(["-setsocksfirewallproxy", svc, "127.0.0.1", &port.to_string()])
                        .output();
                    let _ = command_with_env("networksetup")
                        .args(["-setwebproxystate", svc, "on"])
                        .output();
                    let _ = command_with_env("networksetup")
                        .args(["-setsecurewebproxystate", svc, "on"])
                        .output();
                    let _ = command_with_env("networksetup")
                        .args(["-setsocksfirewallproxystate", svc, "on"])
                        .output();
                } else {
                    let _ = command_with_env("networksetup")
                        .args(["-setwebproxystate", svc, "off"])
                        .output();
                    let _ = command_with_env("networksetup")
                        .args(["-setsecurewebproxystate", svc, "off"])
                        .output();
                    let _ = command_with_env("networksetup")
                        .args(["-setsocksfirewallproxystate", svc, "off"])
                        .output();
                }
                touched.push(svc.to_string());
            }
            self.system_proxy_enabled.store(enable, Ordering::Relaxed);
            return Ok(json!({
                "ok": true,
                "enabled": enable,
                "services": touched,
                "message": if enable {
                    format!("已开启本机系统全局代理 (127.0.0.1:{port} · HTTP/HTTPS/SOCKS5)")
                } else {
                    "已关闭本机系统全局代理".to_string()
                }
            }));
        }
        #[cfg(target_os = "windows")]
        {
            let val = if enable { "1" } else { "0" };
            let _ = command_with_env("reg")
                .args([
                    "add",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                    "/v",
                    "ProxyEnable",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    val,
                    "/f",
                ])
                .output();
            if enable {
                let _ = command_with_env("reg")
                    .args([
                        "add",
                        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                        "/v",
                        "ProxyServer",
                        "/t",
                        "REG_SZ",
                        "/d",
                        &format!("127.0.0.1:{port}"),
                        "/f",
                    ])
                    .output();
            }
            self.system_proxy_enabled.store(enable, Ordering::Relaxed);
            return Ok(json!({
                "ok": true,
                "enabled": enable,
                "message": if enable {
                    format!("已开启 Windows 系统代理 (127.0.0.1:{port})")
                } else {
                    "已关闭 Windows 系统代理".to_string()
                }
            }));
        }
        #[cfg(target_os = "linux")]
        {
            self.system_proxy_enabled.store(enable, Ordering::Relaxed);
            return Ok(json!({
                "ok": true,
                "enabled": enable,
                "message": format!("Linux 请将环境变量设为 http://127.0.0.1:{port}")
            }));
        }
    }

    pub fn trust_local_ca(&self) -> Result<Value, String> {
        let ca_pem = self.ensure_ca_cert()?;
        #[cfg(target_os = "macos")]
        {
            let keychain = home_dir().join("Library/Keychains/login.keychain-db");
            let out = command_with_env("security")
                .args([
                    "add-trusted-cert",
                    "-d",
                    "-r",
                    "trustRoot",
                    "-k",
                    &keychain.to_string_lossy(),
                    &ca_pem.to_string_lossy(),
                ])
                .output()
                .map_err(|e| format!("调用 macOS security 失败: {e}"))?;
            if out.status.success() {
                return Ok(json!({
                    "ok": true,
                    "path": ca_pem.to_string_lossy(),
                    "message": "已将 MuProxy 根证书安装并信任到本机 macOS 登录钥匙串！"
                }));
            }
            // Fallback: open certificate in Keychain Access UI for user confirmation
            let _ = command_with_env("open").arg(&ca_pem).spawn();
            return Ok(json!({
                "ok": true,
                "path": ca_pem.to_string_lossy(),
                "message": "已在 macOS「钥匙串访问」中打开根证书，请双击将「使用此证书时」设为「始终信任」。"
            }));
        }
        #[cfg(not(target_os = "macos"))]
        {
            Ok(json!({
                "ok": true,
                "path": ca_pem.to_string_lossy(),
                "message": format!("根证书路径: {}", ca_pem.to_string_lossy())
            }))
        }
    }

    pub fn export_har_to_desktop(&self) -> Result<Value, String> {
        let flows = self.list_flows(Some(2000), None, None);
        if flows.is_empty() {
            return Err("当前抓包列表为空，暂无可导出的报文".into());
        }
        let mut entries = Vec::with_capacity(flows.len());
        for f in &flows {
            let fid = f
                .get("flow_id")
                .or_else(|| f.get("id"))
                .and_then(|s| s.as_str())
                .unwrap_or("");
            let detail = self.read_flow_detail(fid).unwrap_or_else(|_| json!({}));
            let req_hdr_obj = detail
                .get("request_headers")
                .and_then(|v| v.as_object())
                .cloned()
                .unwrap_or_default();
            let resp_hdr_obj = detail
                .get("response_headers")
                .and_then(|v| v.as_object())
                .cloned()
                .unwrap_or_default();
            let req_headers_arr: Vec<Value> = req_hdr_obj
                .iter()
                .map(|(k, v)| json!({"name": k, "value": v.as_str().unwrap_or("")}))
                .collect();
            let resp_headers_arr: Vec<Value> = resp_hdr_obj
                .iter()
                .map(|(k, v)| json!({"name": k, "value": v.as_str().unwrap_or("")}))
                .collect();
            let req_body = detail
                .get("request_body_raw")
                .and_then(|s| s.as_str())
                .unwrap_or("");
            let resp_body = detail
                .get("response_body")
                .and_then(|s| s.as_str())
                .unwrap_or("");
            let status = f.get("status_code").and_then(|n| n.as_i64()).unwrap_or(0);
            let dur = f.get("duration_ms").and_then(|n| n.as_i64()).unwrap_or(0);
            let started = f
                .get("captured_at")
                .and_then(|s| s.as_str())
                .unwrap_or("2026-01-01T00:00:00.000Z");
            let ct = f
                .get("content_type")
                .and_then(|s| s.as_str())
                .unwrap_or("text/plain");

            entries.push(json!({
                "startedDateTime": started,
                "time": dur,
                "request": {
                    "method": f.get("method").and_then(|s| s.as_str()).unwrap_or("GET"),
                    "url": f.get("url").and_then(|s| s.as_str()).unwrap_or(""),
                    "httpVersion": f.get("proto").and_then(|s| s.as_str()).unwrap_or("HTTP/1.1"),
                    "headers": req_headers_arr,
                    "queryString": [],
                    "headersSize": -1,
                    "bodySize": req_body.len(),
                    "postData": {
                        "mimeType": header_ci(&json!(req_hdr_obj), "content-type"),
                        "text": req_body,
                    }
                },
                "response": {
                    "status": status,
                    "statusText": f.get("status_reason").and_then(|s| s.as_str()).unwrap_or(""),
                    "httpVersion": f.get("proto").and_then(|s| s.as_str()).unwrap_or("HTTP/1.1"),
                    "headers": resp_headers_arr,
                    "content": {
                        "size": resp_body.len(),
                        "mimeType": ct,
                        "text": resp_body,
                    },
                    "redirectURL": "",
                    "headersSize": -1,
                    "bodySize": resp_body.len()
                },
                "cache": {},
                "timings": { "send": 0, "wait": dur, "receive": 0 }
            }));
        }

        let har = json!({
            "log": {
                "version": "1.2",
                "creator": { "name": "MuScrcpy MuProxy", "version": "2.0" },
                "entries": entries,
            }
        });
        let desktop = dirs::desktop_dir().unwrap_or_else(home_dir);
        let ts = Local::now().format("%Y%m%d_%H%M%S");
        let out_path = desktop.join(format!("MuProxy_Capture_{ts}.har"));
        let pretty = serde_json::to_string_pretty(&har).map_err(|e| e.to_string())?;
        fs::write(&out_path, pretty).map_err(|e| e.to_string())?;
        Ok(json!({
            "ok": true,
            "count": flows.len(),
            "path": out_path.to_string_lossy(),
            "message": format!("已导出 {} 条抓包记录至桌面: {}", flows.len(), out_path.file_name().unwrap_or_default().to_string_lossy())
        }))
    }

    pub fn replay_request(
        &self,
        method: &str,
        url: &str,
        headers: HashMap<String, String>,
        body: &str,
    ) -> Result<Value, String> {
        let ctrl = self.control_port.load(Ordering::Relaxed);
        if self.is_running() && ctrl > 0 {
            let resp = self
                .http_client
                .post(format!("http://127.0.0.1:{ctrl}/api/replay"))
                .json(&json!({
                    "method": method.to_uppercase(),
                    "url": url,
                    "headers": headers,
                    "body": body,
                }))
                .send()
                .map_err(|e| format!("重发请求失败: {e}"))?;
            return resp.json::<Value>().map_err(|e| e.to_string());
        }

        // Direct fallback replay via reqwest if MuProxy is paused/stopped
        let m = reqwest::Method::from_bytes(method.to_uppercase().as_bytes())
            .map_err(|e| e.to_string())?;
        let t0 = std::time::Instant::now();
        let mut req = self.http_client.request(m, url);
        for (k, v) in &headers {
            let kl = k.to_lowercase();
            if kl != "host" && kl != "content-length" {
                req = req.header(k, v);
            }
        }
        if !body.is_empty() && !matches!(method.to_uppercase().as_str(), "GET" | "HEAD") {
            req = req.body(body.to_string());
        }
        let resp = req.send().map_err(|e| e.to_string())?;
        let status = resp.status().as_u16();
        let mut rh = HashMap::new();
        for (k, v) in resp.headers() {
            if let Ok(s) = v.to_str() {
                rh.insert(k.to_string(), s.to_string());
            }
        }
        let enc = rh
            .get("content-encoding")
            .or_else(|| rh.get("Content-Encoding"))
            .cloned()
            .unwrap_or_default();
        let bytes = resp.bytes().map_err(|e| e.to_string())?;
        let dec = decompress_http_body(&bytes, &enc);
        Ok(json!({
            "ok": true,
            "flow": {
                "method": method.to_uppercase(),
                "url": url,
                "status_code": status,
                "duration_ms": t0.elapsed().as_millis() as u64,
                "response_headers": rh,
            },
            "response_body": String::from_utf8_lossy(&dec),
        }))
    }

    pub fn delete_flows(&self, flow_ids: Vec<String>) -> Result<Value, String> {
        let id_set: HashSet<String> = flow_ids.into_iter().collect();
        if id_set.is_empty() {
            return Ok(json!({"ok": true, "deleted_count": 0, "freed_bytes": 0}));
        }
        let mut freed_bytes = 0u64;
        let mut deleted_count = 0usize;

        {
            let mut flows = self.flows.lock().unwrap();
            flows.retain(|f| {
                let fid = f
                    .get("flow_id")
                    .or_else(|| f.get("id"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("");
                if id_set.contains(fid) {
                    freed_bytes += remove_flow_artifacts(f);
                    deleted_count += 1;
                    false
                } else {
                    true
                }
            });
        }

        // Rewrite flows.jsonl on disk with zero residue
        let cap_dir = self.capture_dir.lock().unwrap().clone();
        let idx_path = cap_dir.join("flows.jsonl");
        if idx_path.is_file() {
            if let Ok(raw) = fs::read_to_string(&idx_path) {
                let mut kept = Vec::new();
                for ln in raw.lines() {
                    let t = ln.trim();
                    if t.is_empty() {
                        continue;
                    }
                    if let Ok(obj) = serde_json::from_str::<Value>(t) {
                        let fid = obj
                            .get("flow_id")
                            .or_else(|| obj.get("id"))
                            .and_then(|s| s.as_str())
                            .unwrap_or("");
                        if id_set.contains(fid) {
                            freed_bytes += remove_flow_artifacts(&obj);
                            continue;
                        }
                    }
                    kept.push(t.to_string());
                }
                if kept.is_empty() {
                    let _ = fs::remove_file(&idx_path);
                    *self.tail_offset.lock().unwrap() = 0;
                } else {
                    let content = format!("{}\n", kept.join("\n"));
                    *self.tail_offset.lock().unwrap() = content.len() as u64;
                    let _ = fs::write(&idx_path, content);
                }
            }
        }

        Ok(json!({
            "ok": true,
            "deleted_count": deleted_count,
            "freed_bytes": freed_bytes,
        }))
    }

    pub fn clear_flows(&self, purge_history: bool) -> Result<Value, String> {
        let ctrl = self.control_port.load(Ordering::Relaxed);
        if self.is_running() && ctrl > 0 {
            let _ = self
                .http_client
                .post(format!("http://127.0.0.1:{ctrl}/api/flows/clear"))
                .json(&json!({}))
                .send();
        }

        self.flows.lock().unwrap().clear();
        *self.tail_offset.lock().unwrap() = 0;

        let active_dir = self.capture_dir.lock().unwrap().clone();
        let (mut freed_bytes, mut removed_files) = wipe_single_capture_dir(&active_dir);
        let mut removed_dirs = 0usize;

        if purge_history {
            let cap_root = home_dir().join(".muscrcpy_captures");
            if let Ok(entries) = fs::read_dir(&cap_root) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path == active_dir {
                        continue;
                    }
                    if path.is_dir() {
                        let (b, f, _) = dir_stats(&path);
                        freed_bytes += b;
                        removed_files += f;
                        let _ = fs::remove_dir_all(&path);
                        removed_dirs += 1;
                    } else if path.is_file() {
                        freed_bytes += fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                        removed_files += 1;
                        let _ = fs::remove_file(&path);
                    }
                }
            }
        }

        Ok(json!({
            "ok": true,
            "freed_bytes": freed_bytes,
            "removed_files": removed_files,
            "removed_dirs": removed_dirs,
        }))
    }

    pub fn inspect_local_cache(&self) -> Value {
        let home = home_dir();
        let cap_root = home.join(".muscrcpy_captures");
        let sess_root = home.join(".muscrcpy_sessions");
        let re_sess_root = home.join(".muscrcpy_re_sessions");

        let (cb, cf, cd) = dir_stats(&cap_root);
        let (sb1, sf1, sd1) = dir_stats(&sess_root);
        let (sb2, sf2, sd2) = dir_stats(&re_sess_root);

        json!({
            "ok": true,
            "captures_path": cap_root.to_string_lossy(),
            "captures": { "bytes": cb, "files": cf, "dirs": cd },
            "sessions_path": sess_root.to_string_lossy(),
            "sessions": { "bytes": sb1 + sb2, "files": sf1 + sf2, "dirs": sd1 + sd2 },
            "total_bytes": cb + sb1 + sb2,
            "total_files": cf + sf1 + sf2,
            "auto_purge_on_exit": self.auto_purge_on_exit.load(Ordering::Relaxed),
        })
    }

    pub fn clean_local_cache(&self, target: &str) -> Result<Value, String> {
        let mut freed_bytes = 0u64;
        let mut removed_files = 0usize;
        let mut removed_dirs = 0usize;

        if target == "all" || target == "captures" {
            let r = self.clear_flows(true)?;
            freed_bytes += r.get("freed_bytes").and_then(|n| n.as_u64()).unwrap_or(0);
            removed_files += r.get("removed_files").and_then(|n| n.as_u64()).unwrap_or(0) as usize;
            removed_dirs += r.get("removed_dirs").and_then(|n| n.as_u64()).unwrap_or(0) as usize;
        }
        if target == "all" || target == "sessions" {
            let home = home_dir();
            for p in [home.join(".muscrcpy_sessions"), home.join(".muscrcpy_re_sessions")] {
                if p.is_dir() {
                    let (b, f, d) = dir_stats(&p);
                    freed_bytes += b;
                    removed_files += f;
                    removed_dirs += d;
                    let _ = fs::remove_dir_all(&p);
                }
            }
        }
        Ok(json!({
            "ok": true,
            "target": target,
            "freed_bytes": freed_bytes,
            "removed_files": removed_files,
            "removed_dirs": removed_dirs,
            "freed_mb": (freed_bytes as f64 / (1024.0 * 1024.0) * 100.0).round() / 100.0,
        }))
    }

    pub fn set_android_proxy(&self, serial: &str, enable: bool) -> Result<Value, String> {
        let adb = which_bin("adb").ok_or_else(|| "未找到 adb 命令".to_string())?;
        let port = self.public_port.load(Ordering::Relaxed);
        let lan = get_lan_ip();

        if !enable {
            let _ = command_with_env(&adb)
                .args(["-s", serial, "shell", "settings", "put", "global", "http_proxy", ":0"])
                .output();
            let _ = command_with_env(&adb)
                .args(["-s", serial, "shell", "settings", "delete", "global", "http_proxy"])
                .output();
            let _ = command_with_env(&adb)
                .args(["-s", serial, "reverse", "--remove-all"])
                .output();
            return Ok(json!({
                "ok": true,
                "enabled": false,
                "message": "已清除 Android 系统全局代理并移除端口转发"
            }));
        }

        // Prefer zero-firewall `adb reverse tcp:<port> tcp:<port>` + 127.0.0.1:<port>
        let rev = command_with_env(&adb)
            .args(["-s", serial, "reverse", &format!("tcp:{port}"), &format!("tcp:{port}")])
            .output();
        let proxy_target = if rev.map(|o| o.status.success()).unwrap_or(false) {
            format!("127.0.0.1:{port}")
        } else {
            format!("{lan}:{port}")
        };

        let out = command_with_env(&adb)
            .args(["-s", serial, "shell", "settings", "put", "global", "http_proxy", &proxy_target])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(json!({
            "ok": true,
            "enabled": true,
            "proxy": proxy_target,
            "message": format!("已将 Android 流量指向 MuProxy ({proxy_target})")
        }))
    }

    pub fn install_android_system_ca(&self, serial: &str) -> Result<Value, String> {
        let adb = which_bin("adb").ok_or_else(|| "未找到 adb 命令".to_string())?;
        let ca_pem = self.ensure_ca_cert()?;
        let hash = compute_subject_hash_old(&ca_pem)
            .ok_or_else(|| "无法计算根证书 OpenSSL subject_hash_old".to_string())?;
        let cert_name = format!("{hash}.0");

        let su_out = command_with_env(&adb)
            .args(["-s", serial, "shell", "su -c id"])
            .output()
            .map_err(|e| e.to_string())?;
        let has_root = su_out.status.success()
            && String::from_utf8_lossy(&su_out.stdout).contains("uid=0");

        if has_root {
            let remote_tmp = format!("/data/local/tmp/{cert_name}");
            let push = command_with_env(&adb)
                .args(["-s", serial, "push", &ca_pem.to_string_lossy(), &remote_tmp])
                .output()
                .map_err(|e| e.to_string())?;
            if !push.status.success() {
                return Err(format!("推送证书失败: {}", String::from_utf8_lossy(&push.stderr)));
            }

            let script = format!(
                "CERT={cert_name}; TMP={remote_tmp}; \
                mkdir -p /data/misc/user/0/cacerts-added 2>/dev/null; \
                cp $TMP /data/misc/user/0/cacerts-added/$CERT 2>/dev/null && chmod 644 /data/misc/user/0/cacerts-added/$CERT; \
                for mod in /data/adb/modules/MoveCertificate /data/adb/modules/movecert /data/adb/modules/AlwaysTrustUserCerts; do \
                  if [ -d \"$mod\" ]; then mkdir -p \"$mod/system/etc/security/cacerts\" 2>/dev/null; cp $TMP \"$mod/system/etc/security/cacerts/$CERT\" 2>/dev/null && chmod 644 \"$mod/system/etc/security/cacerts/$CERT\"; fi; \
                done; \
                if [ -d /apex/com.android.conscrypt/cacerts ]; then \
                  if ! cp $TMP /apex/com.android.conscrypt/cacerts/$CERT 2>/dev/null; then \
                    STAGE=/data/local/tmp/mu_apex_cacerts; rm -rf $STAGE; mkdir -p $STAGE; \
                    mount -t tmpfs tmpfs $STAGE && cp -a /apex/com.android.conscrypt/cacerts/* $STAGE/ 2>/dev/null; \
                    cp $TMP $STAGE/$CERT && chown -R root:root $STAGE && chmod 755 $STAGE && chmod 644 $STAGE/*; \
                    chcon -R u:object_r:system_file:s0 $STAGE 2>/dev/null || true; \
                    mount --bind $STAGE /apex/com.android.conscrypt/cacerts; \
                    for zp in $(pidof zygote zygote64 2>/dev/null); do nsenter --mount=/proc/$zp/ns/mnt -- /bin/mount --bind $STAGE /apex/com.android.conscrypt/cacerts 2>/dev/null || true; done; \
                  fi; \
                  for adir in /apex/com.android.conscrypt*/cacerts; do \
                    if [ -d \"$adir\" ]; then cp $TMP \"$adir/$CERT\" 2>/dev/null && chmod 644 \"$adir/$CERT\" && chcon u:object_r:system_file:s0 \"$adir/$CERT\" 2>/dev/null || true; fi; \
                  done; \
                fi; \
                if [ -d /system/etc/security/cacerts ] && [ ! -f /system/etc/security/cacerts/$CERT ]; then \
                  cp $TMP /system/etc/security/cacerts/$CERT 2>/dev/null || ( \
                    if [ ! -d /apex/com.android.conscrypt/cacerts ]; then \
                      S2=/data/local/tmp/mu_sys_cacerts; rm -rf $S2; mkdir -p $S2; \
                      mount -t tmpfs tmpfs $S2 && cp -a /system/etc/security/cacerts/* $S2/ 2>/dev/null; \
                      cp $TMP $S2/$CERT && chmod 644 $S2/* && chcon -R u:object_r:system_file:s0 $S2 2>/dev/null; \
                      mount --bind $S2 /system/etc/security/cacerts 2>/dev/null || true; \
                    fi \
                  ); \
                  chmod 644 /system/etc/security/cacerts/$CERT 2>/dev/null || true; \
                fi; \
                rm -f $TMP; \
                ls -1 /apex/com.android.conscrypt/cacerts/$CERT /system/etc/security/cacerts/$CERT /data/misc/user/0/cacerts-added/$CERT 2>/dev/null"
            );

            let quoted = format!("su -c '{}'", script.replace('\'', "'\\''"));
            let ins = command_with_env(&adb)
                .args(["-s", serial, "shell", &quoted])
                .output()
                .map_err(|e| e.to_string())?;
            let found: Vec<String> = String::from_utf8_lossy(&ins.stdout)
                .lines()
                .map(|s| s.trim().to_string())
                .filter(|s| s.contains(&cert_name))
                .collect();
            let sys_ok = found
                .iter()
                .any(|p| p.contains("/apex/") || p.contains("/system/etc/security/cacerts/"));
            if !found.is_empty() {
                return Ok(json!({
                    "ok": true,
                    "system_trusted": sys_ok,
                    "cert_hash": cert_name,
                    "installed_paths": found,
                    "message": if sys_ok {
                        format!("已一键将 MuProxy 根证书 ({cert_name}) 注入 Android 系统级受信任目录 (含 Android 14+ APEX + Zygote 命名空间)！")
                    } else {
                        format!("已装入用户证书目录 ({cert_name})")
                    }
                }));
            }
        }

        // Non-root fallback: push to Download & open system installer UI
        let dl = "/sdcard/Download/MuProxy-Root-CA.crt";
        let _ = command_with_env(&adb)
            .args(["-s", serial, "push", &ca_pem.to_string_lossy(), dl])
            .output();
        let _ = command_with_env(&adb)
            .args([
                "-s",
                serial,
                "shell",
                "am",
                "start",
                "-a",
                "android.credentials.INSTALL",
                "-t",
                "application/x-x509-ca-cert",
                "-d",
                &format!("file://{dl}"),
                "--es",
                "name",
                "MuProxy Root CA",
            ])
            .output();
        Ok(json!({
            "ok": true,
            "system_trusted": false,
            "cert_hash": cert_name,
            "installed_paths": [dl],
            "message": "设备未授予 adb su 权限，已推送证书并弹出 Android 系统安装框，请在手机上点击确认安装。"
        }))
    }

    pub fn clear_android_app_cache(
        &self,
        serial: &str,
        package_name: Option<&str>,
        full_reset: bool,
        relaunch: bool,
    ) -> Result<Value, String> {
        let adb = which_bin("adb").ok_or_else(|| "未找到 adb 命令".to_string())?;
        let mut pkg = package_name.unwrap_or("").trim().to_string();
        if pkg.is_empty() {
            let out = command_with_env(&adb)
                .args([
                    "-s",
                    serial,
                    "shell",
                    "dumpsys activity activities | grep -E 'topResumedActivity|mResumedActivity' | head -n 5",
                ])
                .output()
                .map_err(|e| e.to_string())?;
            let s = String::from_utf8_lossy(&out.stdout);
            let ignore: HashSet<&str> = [
                "com.android.systemui",
                "com.miui.home",
                "com.android.launcher",
                "com.android.launcher3",
            ]
            .into_iter()
            .collect();
            if let Ok(re) = Regex::new(r"([a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)+)/") {
                for cap in re.captures_iter(&s) {
                    let cand = &cap[1];
                    if !ignore.contains(cand) {
                        pkg = cand.to_string();
                        break;
                    }
                }
            }
        }
        if pkg.is_empty() {
            return Err("未检测到前台第三方 App，请先在手机打开目标 App 或输入包名".into());
        }

        if full_reset {
            let _ = command_with_env(&adb)
                .args(["-s", serial, "shell", "pm", "clear", &pkg])
                .output();
        } else {
            let _ = command_with_env(&adb)
                .args(["-s", serial, "shell", "am", "force-stop", &pkg])
                .output();
            let _ = command_with_env(&adb)
                .args(["-s", serial, "shell", "pm", "clear", "--cache-only", &pkg])
                .output();
            let rm_cmd = format!(
                "su -c 'rm -rf /data/data/{pkg}/cache/* /data/data/{pkg}/code_cache/* /data/data/{pkg}/app_webview/Default/Cache/* /data/user_de/0/{pkg}/cache/* /sdcard/Android/data/{pkg}/cache/* 2>/dev/null || true'"
            );
            let _ = command_with_env(&adb)
                .args(["-s", serial, "shell", &rm_cmd])
                .output();
        }
        if relaunch {
            let _ = command_with_env(&adb)
                .args([
                    "-s",
                    serial,
                    "shell",
                    "monkey",
                    "-p",
                    &pkg,
                    "-c",
                    "android.intent.category.LAUNCHER",
                    "1",
                ])
                .output();
        }
        Ok(json!({
            "ok": true,
            "package": pkg,
            "full_reset": full_reset,
            "relaunched": relaunch,
            "message": if full_reset {
                format!("已重置 {pkg} 全部数据并冷启动")
            } else {
                format!("已清除 {pkg} 网络/QUIC/WebView 缓存（保留登录态）并重新冷启动")
            }
        }))
    }

    fn ensure_ca_cert(&self) -> Result<PathBuf, String> {
        let ca_cert = home_dir().join(".muscrcpy_ca/muproxy-ca.crt");
        if ca_cert.is_file() {
            return Ok(ca_cert);
        }
        let _ = self.start(self.public_port.load(Ordering::Relaxed), None)?;
        if ca_cert.is_file() {
            Ok(ca_cert)
        } else {
            Err("未能生成 muproxy-ca.crt 根证书".into())
        }
    }

    pub fn shutdown(&self) {
        self.stop();
        if self.auto_purge_on_exit.load(Ordering::Relaxed) {
            let _ = self.clean_local_cache("captures");
        }
    }
}

fn header_ci(headers: &Value, name: &str) -> String {
    if let Some(obj) = headers.as_object() {
        for (k, v) in obj {
            if k.eq_ignore_ascii_case(name) {
                return v.as_str().unwrap_or("").to_string();
            }
        }
    }
    String::new()
}

fn parse_raw_http_file(path: &str) -> (String, HashMap<String, String>, Vec<u8>) {
    if path.is_empty() || !Path::new(path).is_file() {
        return (String::new(), HashMap::new(), Vec::new());
    }
    let Ok(bytes) = fs::read(path) else {
        return (String::new(), HashMap::new(), Vec::new());
    };
    let (hdr_slice, body_slice) = if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
        (&bytes[..pos], &bytes[pos + 4..])
    } else if let Some(pos) = bytes.windows(2).position(|w| w == b"\n\n") {
        (&bytes[..pos], &bytes[pos + 2..])
    } else {
        (&bytes[..], &[][..])
    };
    let hdr_str = String::from_utf8_lossy(hdr_slice);
    let mut lines = hdr_str.lines();
    let first = lines.next().unwrap_or("").trim().to_string();
    let mut map = HashMap::new();
    for ln in lines {
        if let Some((k, v)) = ln.split_once(':') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    (first, map, body_slice.to_vec())
}

fn decompress_http_body(raw: &[u8], encoding: &str) -> Vec<u8> {
    if raw.is_empty() {
        return Vec::new();
    }
    let enc = encoding.to_lowercase();
    if enc.contains("gzip") || raw.starts_with(&[0x1f, 0x8b]) {
        let mut dec = GzDecoder::new(raw);
        let mut out = Vec::new();
        if dec.read_to_end(&mut out).is_ok() && !out.is_empty() {
            return out;
        }
    } else if enc.contains("br") {
        let mut out = Vec::new();
        if brotli::BrotliDecompress(&mut std::io::Cursor::new(raw), &mut out).is_ok() && !out.is_empty() {
            return out;
        }
    } else if enc.contains("deflate") {
        let mut out = Vec::new();
        if ZlibDecoder::new(raw).read_to_end(&mut out).is_ok() && !out.is_empty() {
            return out;
        }
        out.clear();
        if DeflateDecoder::new(raw).read_to_end(&mut out).is_ok() && !out.is_empty() {
            return out;
        }
    }
    raw.to_vec()
}

fn format_body_preview(body: &[u8], content_type: &str) -> String {
    if body.is_empty() {
        return String::new();
    }
    let ct = content_type.to_lowercase();
    if ct.contains("json") || body.starts_with(b"{") || body.starts_with(b"[") {
        if let Ok(v) = serde_json::from_slice::<Value>(body) {
            if let Ok(pretty) = serde_json::to_string_pretty(&v) {
                return truncate_chars(&pretty, 24000);
            }
        }
    }
    if ct.contains("protobuf") || ct.contains("grpc") || ct.contains("x-protobuf") {
        if let Some(pb) = try_decode_protobuf_wire(body) {
            return pb;
        }
    }
    match std::str::from_utf8(body) {
        Ok(s) => truncate_chars(s, 24000),
        Err(_) => {
            if let Some(pb) = try_decode_protobuf_wire(body) {
                return format!("[Protobuf Wire 自动拆解 · {} bytes]\n{}", body.len(), pb);
            }
            let sample = &body[..body.len().min(512)];
            format!(
                "[Binary Payload · {} bytes]\n{}",
                body.len(),
                hex_dump(sample)
            )
        }
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let head: String = s.chars().take(max_chars).collect();
        format!("{head}\n\n... [已截断，总长 {} 字符]", s.len())
    }
}

fn hex_dump(data: &[u8]) -> String {
    let mut out = String::new();
    for (i, chunk) in data.chunks(16).enumerate() {
        let hex_part: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        let ascii_part: String = chunk
            .iter()
            .map(|&b| if (0x20..=0x7e).contains(&b) { b as char } else { '.' })
            .collect();
        out.push_str(&format!("{:04x}  {:<48}  {}\n", i * 16, hex_part.join(" "), ascii_part));
    }
    out
}

fn read_varint(buf: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut res = 0u64;
    let mut shift = 0u32;
    while pos < buf.len() && shift < 64 {
        let b = buf[pos];
        pos += 1;
        res |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some((res, pos));
        }
        shift += 7;
    }
    None
}

pub fn try_decode_protobuf_wire(buf: &[u8]) -> Option<String> {
    if buf.is_empty() || buf.len() > 65536 {
        return None;
    }
    let mut pos = 0usize;
    let mut lines = Vec::new();
    let mut count = 0usize;
    while pos < buf.len() && count < 80 {
        let (tag, next_p) = read_varint(buf, pos)?;
        pos = next_p;
        let field_no = tag >> 3;
        let wire_type = tag & 0x07;
        if field_no == 0 || field_no > 536_870_911 {
            return None;
        }
        match wire_type {
            0 => {
                let (val, np) = read_varint(buf, pos)?;
                pos = np;
                lines.push(format!("field #{field_no} [varint] = {val}"));
            }
            1 => {
                if pos + 8 > buf.len() {
                    return None;
                }
                let val = u64::from_le_bytes(buf[pos..pos + 8].try_into().ok()?);
                pos += 8;
                lines.push(format!("field #{field_no} [fixed64] = 0x{val:016x}"));
            }
            2 => {
                let (len, np) = read_varint(buf, pos)?;
                let l = len as usize;
                if np + l > buf.len() {
                    return None;
                }
                let slice = &buf[np..np + l];
                pos = np + l;
                if let Ok(s) = std::str::from_utf8(slice) {
                    if s.chars().all(|c| !c.is_control() || c == '\n' || c == '\t') {
                        lines.push(format!("field #{field_no} [string, {l}B] = {:?}", truncate_chars(s, 200)));
                    } else {
                        lines.push(format!("field #{field_no} [bytes, {l}B] = {}", hex::encode(&slice[..slice.len().min(32)])));
                    }
                } else {
                    lines.push(format!("field #{field_no} [bytes, {l}B] = {}", hex::encode(&slice[..slice.len().min(32)])));
                }
            }
            5 => {
                if pos + 4 > buf.len() {
                    return None;
                }
                let val = u32::from_le_bytes(buf[pos..pos + 4].try_into().ok()?);
                pos += 4;
                lines.push(format!("field #{field_no} [fixed32] = 0x{val:08x}"));
            }
            _ => return None,
        }
        count += 1;
    }
    if lines.len() >= 2 && pos == buf.len() {
        Some(lines.join("\n"))
    } else {
        None
    }
}

fn build_curl_command(flow: &Value, req_headers: &Value, raw_body: &str) -> String {
    let method = flow.get("method").and_then(|s| s.as_str()).unwrap_or("GET");
    let url = flow.get("url").and_then(|s| s.as_str()).unwrap_or("");
    let mut parts = vec![format!("curl -X {method} '{}'", url.replace('\'', "'\\''"))];
    if let Some(obj) = req_headers.as_object() {
        for (k, v) in obj {
            let kl = k.to_lowercase();
            if kl == "content-length" || kl == "host" {
                continue;
            }
            let vs = v.as_str().unwrap_or("");
            parts.push(format!("  -H '{}: {}'", k, vs.replace('\'', "'\\''")));
        }
    }
    if !raw_body.is_empty() && !matches!(method, "GET" | "HEAD") {
        parts.push(format!("  --data-raw '{}'", raw_body.replace('\'', "'\\''")));
    }
    parts.join(" \\\n")
}

fn parse_query_map(url: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some((_, q)) = url.split_once('?') {
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let dk = urlencoding::decode(k).map(|s| s.into_owned()).unwrap_or_else(|_| k.to_string());
            let dv = urlencoding::decode(v).map(|s| s.into_owned()).unwrap_or_else(|_| v.to_string());
            map.insert(dk, dv);
        }
    }
    map
}

fn remove_flow_artifacts(flow: &Value) -> u64 {
    let mut freed = 0u64;
    let mut cands = HashSet::new();
    for key in ["raw_http_path", "raw_resp_path", "ws_frames_path"] {
        if let Some(p) = flow.get(key).and_then(|s| s.as_str()) {
            if !p.is_empty() {
                cands.insert(p.to_string());
                if let Some(stem) = p.strip_suffix(".req.http").or_else(|| p.strip_suffix(".http")) {
                    cands.insert(format!("{stem}.resp.http"));
                    cands.insert(format!("{stem}.ws.jsonl"));
                }
            }
        }
    }
    for fp in cands {
        let path = Path::new(&fp);
        if path.is_file() {
            freed += fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            let _ = fs::remove_file(path);
        }
    }
    freed
}

fn wipe_single_capture_dir(dir: &Path) -> (u64, usize) {
    let mut freed = 0u64;
    let mut files = 0usize;
    if !dir.is_dir() {
        return (0, 0);
    }
    let flows_sub = dir.join("flows");
    if flows_sub.is_dir() {
        let (b, f, _) = dir_stats(&flows_sub);
        freed += b;
        files += f;
        let _ = fs::remove_dir_all(&flows_sub);
        let _ = fs::create_dir_all(&flows_sub);
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "capture_config.json" || !p.is_file() {
                continue;
            }
            freed += fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            files += 1;
            if name == "muproxy.log" {
                let _ = File::create(&p);
            } else {
                let _ = fs::remove_file(&p);
            }
        }
    }
    (freed, files)
}

fn dir_stats(root: &Path) -> (u64, usize, usize) {
    if !root.is_dir() {
        return (0, 0, 0);
    }
    let mut bytes = 0u64;
    let mut files = 0usize;
    let mut dirs = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else { continue };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.file_name().and_then(|s| s.to_str()) == Some(".DS_Store") {
                continue;
            }
            if p.is_dir() {
                dirs += 1;
                stack.push(p);
            } else if p.is_file() {
                files += 1;
                bytes += fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            }
        }
    }
    (bytes, files, dirs)
}

fn compute_subject_hash_old(pem_path: &Path) -> Option<String> {
    if let Some(openssl) = which_bin("openssl") {
        if let Ok(out) = command_with_env(openssl)
            .args([
                "x509",
                "-inform",
                "PEM",
                "-subject_hash_old",
                "-in",
                &pem_path.to_string_lossy(),
                "-noout",
            ])
            .output()
        {
            let h = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_lowercase();
            if out.status.success() && h.len() == 8 {
                return Some(h);
            }
        }
    }
    // Pure Rust ASN.1 DER X.509 Subject MD5 fallback (OpenSSL -subject_hash_old compatible!)
    let raw_pem = fs::read_to_string(pem_path).ok()?;
    let b64: String = raw_pem
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let (_, c_val, _) = asn1_tlv(&der, 0)?;
    let (_, tbs_val, tbs_end) = asn1_tlv(&der, c_val)?;
    let mut pos = tbs_val;
    let (tag, _, next_p) = asn1_tlv(&der, pos)?;
    if tag == 0xA0 {
        pos = next_p;
    }
    for _ in 0..4 {
        let (_, _, np) = asn1_tlv(&der, pos)?;
        pos = np;
    }
    if pos < tbs_end {
        let (_, _, subj_end) = asn1_tlv(&der, pos)?;
        use md5::{Digest, Md5};
        let digest = Md5::digest(&der[pos..subj_end]);
        let val = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
        return Some(format!("{val:08x}"));
    }
    None
}

fn asn1_tlv(buf: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    if pos + 2 > buf.len() {
        return None;
    }
    let tag = buf[pos];
    let b1 = buf[pos + 1];
    let (len, val_start) = if b1 & 0x80 == 0 {
        (b1 as usize, pos + 2)
    } else {
        let n = (b1 & 0x7f) as usize;
        if n == 0 || n > 4 || pos + 2 + n > buf.len() {
            return None;
        }
        let mut l = 0usize;
        for i in 0..n {
            l = (l << 8) | (buf[pos + 2 + i] as usize);
        }
        (l, pos + 2 + n)
    };
    if val_start + len > buf.len() {
        return None;
    }
    Some((tag, val_start, val_start + len))
}
