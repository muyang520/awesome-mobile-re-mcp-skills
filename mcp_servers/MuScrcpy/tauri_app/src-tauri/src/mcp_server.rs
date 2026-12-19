use crate::cli_agent::{AiTurnRequest, CliAgentManager};
use crate::fleet::FleetManager;
use crate::proxy::ProxyManager;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use tauri::{AppHandle, Emitter};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub struct EmbeddedMcpServer {
    pub port: AtomicU16,
    app: AppHandle,
    fleet: Arc<FleetManager>,
    proxy: Arc<ProxyManager>,
    agent: Arc<CliAgentManager>,
}

impl EmbeddedMcpServer {
    pub fn start(
        app: AppHandle,
        fleet: Arc<FleetManager>,
        proxy: Arc<ProxyManager>,
        agent: Arc<CliAgentManager>,
        preferred_port: u16,
    ) -> Arc<Self> {
        let srv = Arc::new(Self {
            port: AtomicU16::new(preferred_port),
            app,
            fleet,
            proxy,
            agent,
        });
        let srv_clone = Arc::clone(&srv);

        tauri::async_runtime::spawn(async move {
            let listener = match TcpListener::bind(format!("127.0.0.1:{preferred_port}")).await {
                Ok(l) => l,
                Err(_) => match TcpListener::bind("127.0.0.1:0").await {
                    Ok(l) => l,
                    Err(_) => return,
                },
            };
            if let Ok(addr) = listener.local_addr() {
                srv_clone.port.store(addr.port(), Ordering::Relaxed);
            }
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let s = Arc::clone(&srv_clone);
                tokio::spawn(async move {
                    s.handle_conn(stream).await;
                });
            }
        });

        srv
    }

    pub fn mcp_url(&self) -> String {
        format!("http://127.0.0.1:{}/mcp", self.port.load(Ordering::Relaxed))
    }

    async fn handle_conn(self: Arc<Self>, mut stream: TcpStream) {
        let _ = stream.set_nodelay(true);
        // Support HTTP/1.1 keep-alive for fast sequential MCP calls from Claude/Codex CLI
        loop {
            let mut buf = Vec::with_capacity(8192);
            let mut chunk = [0u8; 4096];
            let hdr_end;
            loop {
                let Ok(Ok(n)) = tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    stream.read(&mut chunk),
                )
                .await
                else {
                    return;
                };
                if n == 0 {
                    return;
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    hdr_end = pos;
                    break;
                }
                if buf.len() > 65536 {
                    return;
                }
            }

            let hdr_text = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
            let mut lines = hdr_text.lines();
            let req_line = lines.next().unwrap_or("");
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_uppercase();
            let path = parts.next().unwrap_or("/");

            let mut content_len = 0usize;
            let mut accept_sse = false;
            let mut conn_close = false;
            for ln in lines {
                if let Some((k, v)) = ln.split_once(':') {
                    let kl = k.trim().to_lowercase();
                    let vt = v.trim();
                    if kl == "content-length" {
                        content_len = vt.parse::<usize>().unwrap_or(0);
                    } else if kl == "accept" && vt.contains("text/event-stream") {
                        accept_sse = true;
                    } else if kl == "connection" && vt.eq_ignore_ascii_case("close") {
                        conn_close = true;
                    }
                }
            }

            let body_start = hdr_end + 4;
            while buf.len() < body_start + content_len {
                let Ok(n) = stream.read(&mut chunk).await else {
                    return;
                };
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            let body_bytes = if buf.len() >= body_start + content_len {
                &buf[body_start..body_start + content_len]
            } else {
                &buf[body_start..]
            };

            if method == "OPTIONS" {
                let resp = "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Accept, Mcp-Session-Id\r\nContent-Length: 0\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
                if conn_close {
                    return;
                }
                continue;
            }

            if method == "DELETE" {
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
                return;
            }

            if method == "GET" {
                if path == "/api/hub_selftest" {
                    let port = self.port.load(Ordering::Relaxed);
                    let payload = tokio::task::spawn_blocking(move || {
                        json!({
                            "ok": true,
                            "db": crate::db::db().stats(),
                            "settings": crate::db::db().get_all_settings(),
                            "hub": crate::ai_hub::get_hub_overview(port),
                            "conversations": crate::conversations::list_conversations(false),
                        })
                    })
                    .await
                    .unwrap_or_else(|_| json!({ "ok": false }));
                    let info = serde_json::to_vec(&payload).unwrap_or_default();
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                        info.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes()).await;
                    let _ = stream.write_all(&info).await;
                } else if path.starts_with("/mcp") && accept_sse {
                    // Per MCP Streamable HTTP spec, 405 signals stateless JSON-RPC POST mode cleanly
                    let resp = "HTTP/1.1 405 Method Not Allowed\r\nAllow: POST, OPTIONS\r\nContent-Length: 0\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else {
                    let info = serde_json::to_vec(&json!({
                        "ok": true,
                        "server": "muscrcpy-mcp",
                        "version": "2.0.0-rust",
                        "endpoint": self.mcp_url(),
                        "tools_count": mcp_tools_schema().as_array().map(|a| a.len()).unwrap_or(15),
                    }))
                    .unwrap_or_default();
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: {}\r\n\r\n",
                        info.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes()).await;
                    let _ = stream.write_all(&info).await;
                }
                if conn_close {
                    return;
                }
                continue;
            }

            if method == "POST" && path == "/api/ai_selftest" {
                let req_val: Value = serde_json::from_slice(body_bytes).unwrap_or_else(|_| json!({}));
                let cli = req_val
                    .get("cli")
                    .and_then(|s| s.as_str())
                    .unwrap_or("claude")
                    .to_string();
                let prompt = req_val
                    .get("prompt")
                    .and_then(|s| s.as_str())
                    .unwrap_or("你好，请简短介绍你的逆向能力")
                    .to_string();
                let model = req_val
                    .get("model")
                    .and_then(|s| s.as_str())
                    .unwrap_or("default")
                    .to_string();
                let effort = req_val
                    .get("effort")
                    .and_then(|s| s.as_str())
                    .unwrap_or("low")
                    .to_string();
                let inject_ui = req_val
                    .get("inject_ui")
                    .and_then(|b| b.as_bool())
                    .unwrap_or(true);

                if inject_ui {
                    let _ = self.app.emit(
                        "ai://inject_user_turn",
                        json!({
                            "cli": cli,
                            "prompt": prompt,
                            "model": model,
                            "effort": effort,
                        }),
                    );
                }

                let turn_req = AiTurnRequest {
                    cli,
                    prompt,
                    model,
                    effort,
                    target_device: String::new(),
                    context_packet: None,
                    image_path: None,
                    resume_session_id: None,
                    history_messages: None,
                };
                let port = self.port.load(Ordering::Relaxed);
                let start_res = self.agent.send_turn(self.app.clone(), turn_req, port).await;
                let out_json = match start_res {
                    Err(e) => json!({ "ok": false, "error": e }),
                    Ok(_) => {
                        let t0 = std::time::Instant::now();
                        while self.agent.is_busy().await && t0.elapsed().as_secs() < 55 {
                            tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                        }
                        let trace = self.agent.recent_trace().await;
                        let mut text_acc = String::new();
                        let mut thinking_acc = String::new();
                        let mut tools_called = Vec::new();
                        let mut errors = Vec::new();
                        for ev in &trace {
                            match ev.get("kind").and_then(|k| k.as_str()).unwrap_or("") {
                                "text_delta" => {
                                    if let Some(t) = ev.get("text").and_then(|s| s.as_str()) {
                                        text_acc.push_str(t);
                                    }
                                }
                                "thinking_delta" => {
                                    if let Some(t) = ev.get("text").and_then(|s| s.as_str()) {
                                        thinking_acc.push_str(t);
                                    }
                                }
                                "tool_call" | "tool_start" => {
                                    if let Some(n) = ev.get("tool_name").and_then(|s| s.as_str()) {
                                        if !tools_called.contains(&n.to_string()) {
                                            tools_called.push(n.to_string());
                                        }
                                    }
                                }
                                "error" => {
                                    if let Some(m) = ev.get("message").and_then(|s| s.as_str()) {
                                        errors.push(m.to_string());
                                    }
                                }
                                _ => {}
                            }
                        }
                        json!({
                            "ok": errors.is_empty() && !text_acc.is_empty(),
                            "elapsed_ms": t0.elapsed().as_millis() as u64,
                            "event_count": trace.len(),
                            "tools_called": tools_called,
                            "thinking_len": thinking_acc.len(),
                            "reply": text_acc,
                            "errors": errors,
                        })
                    }
                };
                let out_bytes = serde_json::to_vec(&out_json).unwrap_or_default();
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    out_bytes.len()
                );
                let _ = stream.write_all(hdr.as_bytes()).await;
                let _ = stream.write_all(&out_bytes).await;
                return;
            }

            // POST /mcp JSON-RPC 2.0
            let Ok(rpc) = serde_json::from_slice::<Value>(body_bytes) else {
                let err = br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}"#;
                let hdr = format!(
                    "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    err.len()
                );
                let _ = stream.write_all(hdr.as_bytes()).await;
                let _ = stream.write_all(err).await;
                return;
            };

            let s_exec = Arc::clone(&self);
            let reply_opt = tokio::task::spawn_blocking(move || s_exec.dispatch_rpc(rpc))
                .await
                .unwrap_or(None);

            match reply_opt {
                None => {
                    // Notification (e.g., notifications/initialized) -> 202 Accepted
                    let resp = "HTTP/1.1 202 Accepted\r\nMcp-Session-Id: muscrcpy-rust-v2\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
                Some(reply_val) => {
                    let out = serde_json::to_vec(&reply_val).unwrap_or_default();
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: muscrcpy-rust-v2\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: {}\r\n\r\n",
                        out.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes()).await;
                    let _ = stream.write_all(&out).await;
                }
            }

            if conn_close {
                return;
            }
        }
    }

    fn dispatch_rpc(&self, req: Value) -> Option<Value> {
        let id = req.get("id").cloned();
        let rpc_method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
        if id.is_none() || rpc_method.starts_with("notifications/") {
            return None;
        }
        let req_id = id.unwrap_or(Value::Null);
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        let result = match rpc_method {
            "initialize" => {
                let client_proto = params
                    .get("protocolVersion")
                    .and_then(|s| s.as_str())
                    .unwrap_or("2024-11-05");
                Ok(json!({
                    "protocolVersion": client_proto,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "muscrcpy-mcp",
                        "version": "2.0.0"
                    }
                }))
            }
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({
                "tools": mcp_tools_schema()
            })),
            "tools/call" => {
                let tool_name = params.get("name").and_then(|s| s.as_str()).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                match self.execute_tool(tool_name, &args) {
                    Ok(val) => {
                        let text = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
                        Ok(json!({
                            "content": [{ "type": "text", "text": text }],
                            "isError": false
                        }))
                    }
                    Err(err_msg) => Ok(json!({
                        "content": [{ "type": "text", "text": format!("{{\"ok\":false,\"error\":{:?}}}", err_msg) }],
                        "isError": true
                    })),
                }
            }
            other => Err(json!({
                "code": -32601,
                "message": format!("Method not found: {other}")
            })),
        };

        match result {
            Ok(res) => Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": res
            })),
            Err(err_obj) => Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": err_obj
            })),
        }
    }

    pub fn execute_tool(&self, name: &str, args: &Value) -> Result<Value, String> {
        match name {
            "muscrcpy_devices_list" => {
                let devs = self.fleet.discover_devices();
                Ok(json!({ "ok": true, "count": devs.len(), "devices": devs }))
            }
            "muscrcpy_screen_observe" | "muscrcpy_device_observe" => {
                let dev_id = args.get("device_id").and_then(|s| s.as_str());
                let inc_b64 = args.get("include_base64").and_then(|b| b.as_bool()).unwrap_or(false);
                self.fleet.screen_observe(dev_id, inc_b64)
            }
            "muscrcpy_device_act" => {
                let dev_id = args.get("device_id").and_then(|s| s.as_str()).unwrap_or("");
                let action = args.get("action").and_then(|s| s.as_str()).unwrap_or("tap");
                self.fleet.device_act(dev_id, action, args)
            }
            "muscrcpy_apps_list" => {
                let dev_id = args.get("device_id").and_then(|s| s.as_str());
                self.fleet.list_apps(dev_id)
            }
            "muscrcpy_frida_dump_ipa" => {
                let dev_id = args.get("device_id").and_then(|s| s.as_str());
                let bid = args.get("bundle_id").and_then(|s| s.as_str());
                let fhost = args.get("frida_host").and_then(|s| s.as_str());
                self.fleet.frida_dump_ipa(dev_id, bid, fhost)
            }
            "muscrcpy_proxy_status" => Ok(serde_json::to_value(self.proxy.status()).unwrap_or(json!({}))),
            "muscrcpy_proxy_control" => {
                let op = args.get("operation").and_then(|s| s.as_str()).unwrap_or("status");
                match op {
                    "start" => {
                        let port = args.get("port").and_then(|n| n.as_u64()).unwrap_or(8080) as u16;
                        let st = self.proxy.start(port, None)?;
                        Ok(serde_json::to_value(st).unwrap_or(json!({})))
                    }
                    "stop" => {
                        let st = self.proxy.stop();
                        Ok(serde_json::to_value(st).unwrap_or(json!({})))
                    }
                    "filter" => self.proxy.update_filter(args.clone()),
                    _ => Ok(serde_json::to_value(self.proxy.status()).unwrap_or(json!({}))),
                }
            }
            "muscrcpy_traffic_list" => {
                let limit = args.get("limit").and_then(|n| n.as_u64()).unwrap_or(40) as usize;
                let host = args.get("host_contains").and_then(|s| s.as_str());
                let path = args.get("path_contains").and_then(|s| s.as_str());
                let list = self.proxy.list_flows(Some(limit), host, path);
                let compact: Vec<Value> = list
                    .into_iter()
                    .map(|f| {
                        json!({
                            "flow_id": f.get("flow_id").or_else(|| f.get("id")),
                            "method": f.get("method"),
                            "status_code": f.get("status_code"),
                            "host": f.get("host"),
                            "full_path": f.get("full_path"),
                            "url": f.get("url"),
                            "content_type": f.get("content_type"),
                            "duration_ms": f.get("duration_ms"),
                            "captured_at": f.get("captured_at"),
                        })
                    })
                    .collect();
                Ok(json!({ "ok": true, "count": compact.len(), "flows": compact }))
            }
            "muscrcpy_traffic_detail" => {
                let fid = args
                    .get("flow_id")
                    .and_then(|s| s.as_str())
                    .ok_or_else(|| "缺少 flow_id 参数".to_string())?;
                self.proxy.read_flow_detail(fid)
            }
            "muscrcpy_traffic_diff" => {
                let fa = args
                    .get("flow_id_a")
                    .and_then(|s| s.as_str())
                    .ok_or_else(|| "缺少 flow_id_a".to_string())?;
                let fb = args
                    .get("flow_id_b")
                    .and_then(|s| s.as_str())
                    .ok_or_else(|| "缺少 flow_id_b".to_string())?;
                self.proxy.diff_flows(fa, fb)
            }
            "muscrcpy_traffic_replay" => {
                let method = args.get("method").and_then(|s| s.as_str()).unwrap_or("GET");
                let url = args
                    .get("url")
                    .and_then(|s| s.as_str())
                    .ok_or_else(|| "缺少 url 参数".to_string())?;
                let mut hdrs = HashMap::new();
                if let Some(obj) = args.get("headers").and_then(|h| h.as_object()) {
                    for (k, v) in obj {
                        if let Some(s) = v.as_str() {
                            hdrs.insert(k.clone(), s.to_string());
                        }
                    }
                }
                let body = args.get("body").and_then(|s| s.as_str()).unwrap_or("");
                self.proxy.replay_request(method, url, hdrs, body)
            }
            "muscrcpy_rewrite_rules" => {
                if let Some(rules) = args.get("rules").and_then(|r| r.as_array()) {
                    self.proxy.set_rewrite_rules(rules.clone())
                } else {
                    Ok(json!({ "ok": true, "rules": self.proxy.get_rewrite_rules() }))
                }
            }
            "muscrcpy_traffic_clear" => {
                let purge = args.get("purge_history").and_then(|b| b.as_bool()).unwrap_or(true);
                self.proxy.clear_flows(purge)
            }
            "muscrcpy_android_proxy_setup" | "muscrcpy_android_cert" => {
                let dev = self.fleet.resolve_device(args.get("device_id").and_then(|s| s.as_str()))?;
                if dev.platform != "android" {
                    return Err("请选择 Android 设备".into());
                }
                let install_ca = args.get("install_system_ca").and_then(|b| b.as_bool()).unwrap_or(false);
                let enable_proxy = args.get("enable_proxy").and_then(|b| b.as_bool()).unwrap_or(true);
                let mut out = json!({"ok": true, "serial": dev.serial});
                if install_ca {
                    out["ca_result"] = self.proxy.install_android_system_ca(&dev.serial)?;
                }
                out["proxy_result"] = self.proxy.set_android_proxy(&dev.serial, enable_proxy)?;
                Ok(out)
            }
            "muscrcpy_android_app_cache_clear" => {
                let dev = self.fleet.resolve_device(args.get("device_id").and_then(|s| s.as_str()))?;
                if dev.platform != "android" {
                    return Err("仅支持 Android 设备清除应用缓存".into());
                }
                let pkg = args.get("package_name").and_then(|s| s.as_str());
                let full = args.get("full_reset").and_then(|b| b.as_bool()).unwrap_or(false);
                let rel = args.get("relaunch").and_then(|b| b.as_bool()).unwrap_or(true);
                self.proxy.clear_android_app_cache(&dev.serial, pkg, full, rel)
            }
            other => Err(format!("未知 MCP 工具: {other}")),
        }
    }
}

fn mcp_tools_schema() -> Value {
    json!([
        {
            "name": "muscrcpy_devices_list",
            "description": "列出当前所有已连接的 iOS (USB/Wi-Fi) 与 Android (USB/Wi-Fi ADB) 真机设备及状态",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "muscrcpy_screen_observe",
            "description": "获取指定 iOS / Android 真机的实时高清截图路径与当前前台 App (Bundle ID / Activity)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "description": "设备 ID / 别名 / IP，留空自动选当前在线设备" },
                    "include_base64": { "type": "boolean", "description": "是否同时返回 base64 图像数据" }
                }
            }
        },
        {
            "name": "muscrcpy_device_act",
            "description": "操控 iOS / Android 真机执行触控或应用动作: tap / long_press / swipe / type / press (home,back,wake,lock,enter) / launch_app / terminate_app",
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "device_id": { "type": "string" },
                    "action": { "type": "string", "enum": ["tap", "long_press", "swipe", "type", "press", "launch_app", "terminate_app"] },
                    "x": { "type": "number" },
                    "y": { "type": "number" },
                    "x1": { "type": "number" },
                    "y1": { "type": "number" },
                    "x2": { "type": "number" },
                    "y2": { "type": "number" },
                    "duration_ms": { "type": "integer" },
                    "text": { "type": "string" },
                    "key": { "type": "string" },
                    "bundle_id": { "type": "string" },
                    "app_id": { "type": "string" }
                }
            }
        },
        {
            "name": "muscrcpy_apps_list",
            "description": "列出目标真机上已安装的应用包名 (Android Package / iOS Bundle ID)",
            "inputSchema": {
                "type": "object",
                "properties": { "device_id": { "type": "string" } }
            }
        },
        {
            "name": "muscrcpy_frida_dump_ipa",
            "description": "对越狱 iOS 设备当前前台 App 或指定 bundle_id 执行 Frida 一键内存脱壳生成已解密 .ipa",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string" },
                    "bundle_id": { "type": "string", "description": "目标 Bundle ID，留空则自动砸壳当前前台 App" },
                    "frida_host": { "type": "string", "description": "可选远程 frida-server 地址如 192.168.0.117:27042" }
                }
            }
        },
        {
            "name": "muscrcpy_proxy_status",
            "description": "查询自研 MuProxy HTTPS/HTTP2/WS/SOCKS5/H3 抓包引擎状态、端口、证书地址与流量计数",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "muscrcpy_proxy_control",
            "description": "启动/停止 MuProxy 抓包引擎或动态更新域名/路径过滤规则",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "operation": { "type": "string", "enum": ["start", "stop", "filter", "status"] },
                    "port": { "type": "integer" },
                    "paused": { "type": "boolean" },
                    "include_hosts": { "type": "array", "items": { "type": "string" } },
                    "path_contains": { "type": "string" }
                }
            }
        },
        {
            "name": "muscrcpy_traffic_list",
            "description": "检索 MuProxy 已捕获的 HTTP/HTTPS/WS 流量摘要列表，支持按域名与路径过滤",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "default": 40 },
                    "host_contains": { "type": "string" },
                    "path_contains": { "type": "string" }
                }
            }
        },
        {
            "name": "muscrcpy_traffic_detail",
            "description": "读取单条流量的完整请求头、响应头、自动解压后的请求体/响应体 (含 JSON/Protobuf Wire 拆解)、WebSocket 单帧记录以及一键 cURL",
            "inputSchema": {
                "type": "object",
                "required": ["flow_id"],
                "properties": { "flow_id": { "type": "string" } }
            }
        },
        {
            "name": "muscrcpy_traffic_diff",
            "description": "A/B 对比两条流量的请求头、Query 参数与请求体差异，快速锁定 sign / token / nonce 动态签名字段与静态指纹字段",
            "inputSchema": {
                "type": "object",
                "required": ["flow_id_a", "flow_id_b"],
                "properties": {
                    "flow_id_a": { "type": "string" },
                    "flow_id_b": { "type": "string" }
                }
            }
        },
        {
            "name": "muscrcpy_traffic_replay",
            "description": "修改并重发 HTTP/HTTPS 请求 (用于 1:1 校验算法还原出的签名是否被服务端返回 200 放行)",
            "inputSchema": {
                "type": "object",
                "required": ["url"],
                "properties": {
                    "method": { "type": "string", "default": "GET" },
                    "url": { "type": "string" },
                    "headers": { "type": "object" },
                    "body": { "type": "string" }
                }
            }
        },
        {
            "name": "muscrcpy_rewrite_rules",
            "description": "查看或更新 MuProxy 实时响应重写 / Map Local / Mock 规则",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "rules": { "type": "array", "items": { "type": "object" } }
                }
            }
        },
        {
            "name": "muscrcpy_traffic_clear",
            "description": "一键清空当前抓包列表并物理删除磁盘上的原始报文与历史日志（零残留）",
            "inputSchema": {
                "type": "object",
                "properties": { "purge_history": { "type": "boolean", "default": true } }
            }
        },
        {
            "name": "muscrcpy_android_proxy_setup",
            "description": "一键将 Android 真机代理绑定到 MuProxy (adb reverse 零防火墙隧道)，可选一键注入 Android 7-15 系统级受信任根证书 (含 Android 14+ APEX + Zygote 命名空间)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string" },
                    "enable_proxy": { "type": "boolean", "default": true },
                    "install_system_ca": { "type": "boolean", "default": false }
                }
            }
        },
        {
            "name": "muscrcpy_android_app_cache_clear",
            "description": "一键清理 Android 目标 App 的网络/DNS/QUIC/OkHttp/WebView 缓存（默认保留登录态）并重新冷启动触发首屏发包",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string" },
                    "package_name": { "type": "string", "description": "留空则自动识别前台 App" },
                    "full_reset": { "type": "boolean", "default": false },
                    "relaunch": { "type": "boolean", "default": true }
                }
            }
        }
    ])
}
