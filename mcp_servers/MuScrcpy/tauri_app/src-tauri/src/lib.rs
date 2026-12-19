pub mod ai_hub;
pub mod cli_agent;
pub mod conversations;
pub mod db;
pub mod fleet;
pub mod mcp_server;
pub mod path_env;
pub mod proxy;

use ai_hub::{AiProviderProfile, CustomMcpEntry};
use base64::Engine;
use cli_agent::{AiTurnRequest, CliAgentManager};
use conversations::{ConversationRecord, ConversationSummary};
use fleet::{FleetDevice, FleetManager, MirrorOptions};
use hmac::{Hmac, Mac};
use mcp_server::EmbeddedMcpServer;
use md5::Md5;
use path_env::{check_environment, command_with_env, discover_official_clis, get_lan_ip};
use proxy::{ProxyManager, ProxyStatus};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tauri::{AppHandle, Manager, State};

pub struct AppState {
    pub fleet: Arc<FleetManager>,
    pub proxy: Arc<ProxyManager>,
    pub mcp: Arc<EmbeddedMcpServer>,
    pub agent: Arc<CliAgentManager>,
}

#[tauri::command]
async fn get_bootstrap_state(state: State<'_, AppState>) -> Result<Value, String> {
    let fleet = Arc::clone(&state.fleet);
    let proxy = Arc::clone(&state.proxy);
    let mcp_port = state.mcp.port.load(Ordering::Relaxed);
    let mcp_url = state.mcp.mcp_url();
    let ai_st = state.agent.status().await;

    let (devices, proxy_st, hub_ov, convs, settings, db_info) = tokio::task::spawn_blocking(move || {
        let database = db::db();
        let ui_settings = database.get_all_settings();
        let inc_native = ui_settings
            .get("ai_include_all_native_history")
            .and_then(|b| b.as_bool())
            .unwrap_or(false);
        let devs = fleet.discover_devices();
        let pst = proxy.status();
        let hub = ai_hub::get_hub_overview(mcp_port);
        let cs = conversations::list_conversations(inc_native);
        let dbi = database.stats();
        (devs, pst, hub, cs, ui_settings, dbi)
    })
    .await
    .map_err(|e| e.to_string())?;

    Ok(json!({
        "ok": true,
        "mcp_url": mcp_url,
        "lan_ip": get_lan_ip(),
        "devices": devices,
        "proxy": proxy_st,
        "ai": ai_st,
        "ai_hub": hub_ov,
        "conversations": convs,
        "settings": settings,
        "db_info": db_info,
    }))
}

#[tauri::command]
async fn check_env(state: State<'_, AppState>) -> Result<Value, String> {
    let port = state.mcp.port.load(Ordering::Relaxed);
    tokio::task::spawn_blocking(move || check_environment(port))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn open_external_target(target: String) -> Result<Value, String> {
    let t = target.trim().to_string();
    if t.is_empty() {
        return Err("目标路径为空".into());
    }
    tokio::task::spawn_blocking(move || {
        #[cfg(target_os = "macos")]
        let _ = command_with_env("open").arg(&t).spawn();
        #[cfg(target_os = "windows")]
        let _ = command_with_env("cmd").args(["/C", "start", "", &t]).spawn();
        #[cfg(target_os = "linux")]
        let _ = command_with_env("xdg-open").arg(&t).spawn();
        json!({ "ok": true })
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn pick_package_file() -> Result<Value, String> {
    tokio::task::spawn_blocking(|| {
        #[cfg(target_os = "macos")]
        {
            let script = r#"POSIX path of (choose file with prompt "选择要安装的 .apk 或 .ipa 安装包")"#.to_string();
            if let Ok(out) = command_with_env("osascript").args(["-e", &script]).output() {
                if out.status.success() {
                    let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if !p.is_empty() {
                        return json!({ "ok": true, "path": p });
                    }
                }
            }
            json!({ "ok": false, "cancelled": true })
        }
        #[cfg(target_os = "windows")]
        {
            let ps = "Add-Type -AssemblyName System.Windows.Forms; $f = New-Object System.Windows.Forms.OpenFileDialog; $f.Filter = 'Mobile Packages (*.apk;*.ipa)|*.apk;*.ipa|All Files (*.*)|*.*'; if ($f.ShowDialog() -eq 'OK') { Write-Output $f.FileName }";
            if let Ok(out) = command_with_env("powershell").args(["-NoProfile", "-Command", ps]).output() {
                let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !p.is_empty() {
                    return json!({ "ok": true, "path": p });
                }
            }
            json!({ "ok": false, "cancelled": true })
        }
        #[cfg(target_os = "linux")]
        {
            if let Ok(out) = command_with_env("zenity")
                .args(["--file-selection", "--title=选择 .apk 或 .ipa 安装包"])
                .output()
            {
                let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !p.is_empty() {
                    return json!({ "ok": true, "path": p });
                }
            }
            json!({ "ok": false, "cancelled": true })
        }
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn reverse_codec_transform(op: String, input: String, secret: Option<String>) -> Result<Value, String> {
    let raw = input.as_str();
    let key = secret.unwrap_or_default();
    let out = match op.as_str() {
        "b64_encode" => base64::engine::general_purpose::STANDARD.encode(raw.as_bytes()),
        "b64_decode" => {
            let clean: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(&clean)
                .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(clean.trim_end_matches('=')))
                .map_err(|e| format!("Base64 解码失败: {e}"))?;
            match String::from_utf8(bytes.clone()) {
                Ok(s) => s,
                Err(_) => format!("[Binary {} bytes]\nHex: {}", bytes.len(), hex::encode(&bytes)),
            }
        }
        "url_encode" => urlencoding::encode(raw).into_owned(),
        "url_decode" => urlencoding::decode(raw)
            .map(|s| s.into_owned())
            .map_err(|e| format!("URL 解码失败: {e}"))?,
        "hex_encode" => hex::encode(raw.as_bytes()),
        "hex_decode" => {
            let clean: String = raw
                .replace("0x", "")
                .chars()
                .filter(|c| c.is_ascii_hexdigit())
                .collect();
            let bytes = hex::decode(&clean).map_err(|e| format!("Hex 解码失败: {e}"))?;
            match String::from_utf8(bytes.clone()) {
                Ok(s) => s,
                Err(_) => {
                    if let Some(pb) = proxy::try_decode_protobuf_wire(&bytes) {
                        format!("[检测到 Protobuf Wire 结构]\n{pb}")
                    } else {
                        format!("[不可打印字节 {} bytes]\n{:?}", bytes.len(), bytes)
                    }
                }
            }
        }
        "hashes" => {
            let md5_hex = format!("{:x}", Md5::digest(raw.as_bytes()));
            let sha256_hex = hex::encode(Sha256::digest(raw.as_bytes()));
            let mut res = format!(
                "MD5 (lower)   : {md5_hex}\nMD5 (UPPER)   : {}\nSHA-256       : {sha256_hex}",
                md5_hex.to_uppercase()
            );
            if !key.is_empty() {
                type HmacSha256 = Hmac<Sha256>;
                type HmacMd5 = Hmac<Md5>;
                if let Ok(mut mac) = HmacSha256::new_from_slice(key.as_bytes()) {
                    mac.update(raw.as_bytes());
                    let bytes = mac.finalize().into_bytes();
                    res.push_str(&format!(
                        "\nHMAC-SHA256   : {}\nHMAC-SHA256 B64: {}",
                        hex::encode(bytes),
                        base64::engine::general_purpose::STANDARD.encode(bytes)
                    ));
                }
                if let Ok(mut mac) = HmacMd5::new_from_slice(key.as_bytes()) {
                    mac.update(raw.as_bytes());
                    let bytes = mac.finalize().into_bytes();
                    res.push_str(&format!("\nHMAC-MD5      : {}", hex::encode(bytes)));
                }
            }
            res
        }
        "jwt_decode" => {
            let parts: Vec<&str> = raw.trim().split('.').collect();
            if parts.len() < 2 {
                return Err("无效的 JWT 格式（至少应包含 Header.Payload 两段）".into());
            }
            let dec_part = |seg: &str| -> String {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(seg.trim_end_matches('='))
                    .ok()
                    .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                    .and_then(|v| serde_json::to_string_pretty(&v).ok())
                    .unwrap_or_else(|| "(无法解析)".into())
            };
            format!(
                "// Header\n{}\n\n// Payload\n{}\n\n// Signature\n{}",
                dec_part(parts[0]),
                dec_part(parts[1]),
                parts.get(2).copied().unwrap_or("(none)")
            )
        }
        "protobuf_decode" => {
            let clean: String = raw
                .replace("0x", "")
                .chars()
                .filter(|c| c.is_ascii_hexdigit())
                .collect();
            let bytes = if clean.len() >= 4 && clean.len() % 2 == 0 && raw.chars().all(|c| c.is_ascii_hexdigit() || c.is_whitespace() || c == 'x') {
                hex::decode(&clean).map_err(|e| format!("Hex 解析失败: {e}"))?
            } else {
                base64::engine::general_purpose::STANDARD
                    .decode(raw.trim())
                    .map_err(|_| "请输入 Hex 十六进制或 Base64 编码的 Protobuf 数据".to_string())?
            };
            proxy::try_decode_protobuf_wire(&bytes)
                .ok_or_else(|| "数据不符合合法的 Protobuf Wire 格式".to_string())?
        }
        "json_pretty" => {
            let v: Value = serde_json::from_str(raw).map_err(|e| format!("JSON 语法错误: {e}"))?;
            serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?
        }
        "timestamp" => {
            let t = raw.trim();
            if t.is_empty() {
                let now = chrono::Utc::now();
                format!(
                    "当前秒级时间戳  : {}\n当前毫秒时间戳  : {}\nUTC 时间        : {}\n本地时间        : {}",
                    now.timestamp(),
                    now.timestamp_millis(),
                    now.to_rfc3339(),
                    chrono::Local::now().format("%Y-%m-%d %H:%M:%S")
                )
            } else if let Ok(num) = t.parse::<i64>() {
                let (secs, nsecs) = if num > 1_000_000_000_000 {
                    (num / 1000, ((num % 1000) * 1_000_000) as u32)
                } else {
                    (num, 0)
                };
                if let Some(dt) = chrono::DateTime::from_timestamp(secs, nsecs) {
                    let local_dt: chrono::DateTime<chrono::Local> = dt.into();
                    format!(
                        "本地时间 : {}\nUTC 时间 : {}\n秒级     : {}\n毫秒级   : {}",
                        local_dt.format("%Y-%m-%d %H:%M:%S%.3f"),
                        dt.to_rfc3339(),
                        secs,
                        secs * 1000 + (nsecs as i64 / 1_000_000)
                    )
                } else {
                    "超出有效时间戳范围".into()
                }
            } else {
                "请输入整数 Unix 时间戳（留空则输出当前时间戳）".into()
            }
        }
        other => return Err(format!("未知转换类型: {other}")),
    };
    Ok(json!({ "ok": true, "output": out }))
}

// ──────────────── Fleet Commands ────────────────

#[tauri::command]
async fn discover_devices(state: State<'_, AppState>) -> Result<Vec<FleetDevice>, String> {
    let fleet = Arc::clone(&state.fleet);
    tokio::task::spawn_blocking(move || fleet.discover_devices())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn set_device_alias(
    state: State<'_, AppState>,
    device_id: String,
    alias: String,
) -> Result<Value, String> {
    let fleet = Arc::clone(&state.fleet);
    tokio::task::spawn_blocking(move || fleet.set_device_alias(&device_id, &alias))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn add_ios_wifi(
    state: State<'_, AppState>,
    ip: String,
    token: String,
    alias: String,
) -> Result<Value, String> {
    let fleet = Arc::clone(&state.fleet);
    tokio::task::spawn_blocking(move || fleet.add_ios_wifi(&ip, &token, &alias))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn pair_ios_usb_to_wifi(
    state: State<'_, AppState>,
    device_id: Option<String>,
) -> Result<Value, String> {
    let fleet = Arc::clone(&state.fleet);
    tokio::task::spawn_blocking(move || fleet.pair_ios_usb_to_wifi(device_id.as_deref()))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn add_android_wifi(
    state: State<'_, AppState>,
    addr: String,
    alias: String,
) -> Result<Value, String> {
    let fleet = Arc::clone(&state.fleet);
    tokio::task::spawn_blocking(move || fleet.add_android_wifi(&addr, &alias))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn remove_device(state: State<'_, AppState>, device_id: String) -> Result<Value, String> {
    let fleet = Arc::clone(&state.fleet);
    tokio::task::spawn_blocking(move || fleet.remove_device(&device_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn start_mirror(
    state: State<'_, AppState>,
    device_id: String,
    options: Option<MirrorOptions>,
) -> Result<Value, String> {
    let fleet = Arc::clone(&state.fleet);
    let opts = options.unwrap_or_default();
    tokio::task::spawn_blocking(move || fleet.start_mirror(&device_id, opts))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn tile_mirrors(
    state: State<'_, AppState>,
    device_ids: Vec<String>,
    options: Option<MirrorOptions>,
) -> Result<Value, String> {
    let fleet = Arc::clone(&state.fleet);
    let opts = options.unwrap_or_default();
    tokio::task::spawn_blocking(move || fleet.tile_mirrors(device_ids, opts))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn stop_mirror(state: State<'_, AppState>, device_id: String) -> Result<Value, String> {
    let fleet = Arc::clone(&state.fleet);
    tokio::task::spawn_blocking(move || fleet.stop_mirror(&device_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn stop_all_mirrors(state: State<'_, AppState>) -> Result<Value, String> {
    let fleet = Arc::clone(&state.fleet);
    tokio::task::spawn_blocking(move || fleet.stop_all_mirrors())
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn device_act(
    state: State<'_, AppState>,
    device_id: String,
    action: String,
    params: Value,
) -> Result<Value, String> {
    let fleet = Arc::clone(&state.fleet);
    tokio::task::spawn_blocking(move || fleet.device_act(&device_id, &action, &params))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn screen_observe(
    state: State<'_, AppState>,
    device_id: Option<String>,
    include_b64: Option<bool>,
) -> Result<Value, String> {
    let fleet = Arc::clone(&state.fleet);
    tokio::task::spawn_blocking(move || {
        fleet.screen_observe(device_id.as_deref(), include_b64.unwrap_or(false))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn install_package(
    state: State<'_, AppState>,
    device_ids: Vec<String>,
    pkg_path: String,
) -> Result<Value, String> {
    let fleet = Arc::clone(&state.fleet);
    tokio::task::spawn_blocking(move || fleet.install_package(device_ids, &pkg_path))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn start_recording(state: State<'_, AppState>, device_id: String) -> Result<Value, String> {
    let fleet = Arc::clone(&state.fleet);
    tokio::task::spawn_blocking(move || fleet.start_recording(&device_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn stop_recording(state: State<'_, AppState>, device_id: String) -> Result<Value, String> {
    let fleet = Arc::clone(&state.fleet);
    tokio::task::spawn_blocking(move || fleet.stop_recording(&device_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn frida_dump_ipa(
    state: State<'_, AppState>,
    device_id: Option<String>,
    bundle_id: Option<String>,
    frida_host: Option<String>,
) -> Result<Value, String> {
    let fleet = Arc::clone(&state.fleet);
    tokio::task::spawn_blocking(move || {
        fleet.frida_dump_ipa(
            device_id.as_deref(),
            bundle_id.as_deref(),
            frida_host.as_deref(),
        )
    })
    .await
    .map_err(|e| e.to_string())?
}

// ──────────────── MuProxy & Cache Commands ────────────────

#[tauri::command]
fn proxy_status(state: State<'_, AppState>) -> ProxyStatus {
    state.proxy.status()
}

#[tauri::command]
async fn proxy_start(state: State<'_, AppState>, port: Option<u16>) -> Result<ProxyStatus, String> {
    let proxy = Arc::clone(&state.proxy);
    let p = port.unwrap_or(8080);
    tokio::task::spawn_blocking(move || proxy.start(p, None))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn proxy_stop(state: State<'_, AppState>) -> Result<ProxyStatus, String> {
    let proxy = Arc::clone(&state.proxy);
    tokio::task::spawn_blocking(move || proxy.stop())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn proxy_update_filter(state: State<'_, AppState>, updates: Value) -> Result<Value, String> {
    let proxy = Arc::clone(&state.proxy);
    tokio::task::spawn_blocking(move || proxy.update_filter(updates))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn traffic_list(
    state: State<'_, AppState>,
    limit: Option<usize>,
    host_filter: Option<String>,
    path_filter: Option<String>,
) -> Result<Vec<Value>, String> {
    let proxy = Arc::clone(&state.proxy);
    tokio::task::spawn_blocking(move || {
        proxy.list_flows(limit, host_filter.as_deref(), path_filter.as_deref())
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn traffic_detail(state: State<'_, AppState>, flow_id: String) -> Result<Value, String> {
    let proxy = Arc::clone(&state.proxy);
    tokio::task::spawn_blocking(move || proxy.read_flow_detail(&flow_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn traffic_diff(
    state: State<'_, AppState>,
    flow_id_a: String,
    flow_id_b: String,
) -> Result<Value, String> {
    let proxy = Arc::clone(&state.proxy);
    tokio::task::spawn_blocking(move || proxy.diff_flows(&flow_id_a, &flow_id_b))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn traffic_replay(
    state: State<'_, AppState>,
    method: String,
    url: String,
    headers: HashMap<String, String>,
    body: String,
) -> Result<Value, String> {
    let proxy = Arc::clone(&state.proxy);
    tokio::task::spawn_blocking(move || proxy.replay_request(&method, &url, headers, &body))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn traffic_delete(
    state: State<'_, AppState>,
    flow_ids: Vec<String>,
) -> Result<Value, String> {
    let proxy = Arc::clone(&state.proxy);
    tokio::task::spawn_blocking(move || proxy.delete_flows(flow_ids))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn traffic_clear(
    state: State<'_, AppState>,
    purge_history: Option<bool>,
) -> Result<Value, String> {
    let proxy = Arc::clone(&state.proxy);
    tokio::task::spawn_blocking(move || proxy.clear_flows(purge_history.unwrap_or(true)))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn get_rewrite_rules(state: State<'_, AppState>) -> Vec<Value> {
    state.proxy.get_rewrite_rules()
}

#[tauri::command]
async fn set_rewrite_rules(
    state: State<'_, AppState>,
    rules: Vec<Value>,
) -> Result<Value, String> {
    let proxy = Arc::clone(&state.proxy);
    tokio::task::spawn_blocking(move || proxy.set_rewrite_rules(rules))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn proxy_get_full_config(state: State<'_, AppState>) -> Result<Value, String> {
    let proxy = Arc::clone(&state.proxy);
    tokio::task::spawn_blocking(move || proxy.get_full_config())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn proxy_save_full_config(
    state: State<'_, AppState>,
    updates: Value,
) -> Result<Value, String> {
    let proxy = Arc::clone(&state.proxy);
    tokio::task::spawn_blocking(move || proxy.save_full_config(updates))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn proxy_list_pending_breakpoints(state: State<'_, AppState>) -> Result<Vec<Value>, String> {
    let proxy = Arc::clone(&state.proxy);
    tokio::task::spawn_blocking(move || proxy.list_pending_breakpoints())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn proxy_resolve_breakpoint(
    state: State<'_, AppState>,
    decision: Value,
) -> Result<Value, String> {
    let proxy = Arc::clone(&state.proxy);
    tokio::task::spawn_blocking(move || proxy.resolve_breakpoint(decision))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn proxy_set_system_proxy(
    state: State<'_, AppState>,
    enable: bool,
) -> Result<Value, String> {
    let proxy = Arc::clone(&state.proxy);
    tokio::task::spawn_blocking(move || proxy.set_system_proxy(enable))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn proxy_trust_local_ca(state: State<'_, AppState>) -> Result<Value, String> {
    let proxy = Arc::clone(&state.proxy);
    tokio::task::spawn_blocking(move || proxy.trust_local_ca())
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn traffic_export_har(state: State<'_, AppState>) -> Result<Value, String> {
    let proxy = Arc::clone(&state.proxy);
    tokio::task::spawn_blocking(move || proxy.export_har_to_desktop())
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn android_set_proxy(
    state: State<'_, AppState>,
    device_id: Option<String>,
    enable: bool,
) -> Result<Value, String> {
    let fleet = Arc::clone(&state.fleet);
    let proxy = Arc::clone(&state.proxy);
    tokio::task::spawn_blocking(move || {
        let dev = fleet.resolve_device(device_id.as_deref())?;
        if dev.platform != "android" {
            return Err("当前选中的不是 Android 设备".into());
        }
        proxy.set_android_proxy(&dev.serial, enable)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn android_install_ca(
    state: State<'_, AppState>,
    device_id: Option<String>,
) -> Result<Value, String> {
    let fleet = Arc::clone(&state.fleet);
    let proxy = Arc::clone(&state.proxy);
    tokio::task::spawn_blocking(move || {
        let dev = fleet.resolve_device(device_id.as_deref())?;
        if dev.platform != "android" {
            return Err("当前选中的不是 Android 设备".into());
        }
        proxy.install_android_system_ca(&dev.serial)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn android_clear_app_cache(
    state: State<'_, AppState>,
    device_id: Option<String>,
    package_name: Option<String>,
    full_reset: Option<bool>,
    relaunch: Option<bool>,
) -> Result<Value, String> {
    let fleet = Arc::clone(&state.fleet);
    let proxy = Arc::clone(&state.proxy);
    tokio::task::spawn_blocking(move || {
        let dev = fleet.resolve_device(device_id.as_deref())?;
        if dev.platform != "android" {
            return Err("当前选中的不是 Android 设备".into());
        }
        proxy.clear_android_app_cache(
            &dev.serial,
            package_name.as_deref(),
            full_reset.unwrap_or(false),
            relaunch.unwrap_or(true),
        )
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn inspect_cache(state: State<'_, AppState>) -> Result<Value, String> {
    let proxy = Arc::clone(&state.proxy);
    tokio::task::spawn_blocking(move || proxy.inspect_local_cache())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn clean_cache(state: State<'_, AppState>, target: String) -> Result<Value, String> {
    let proxy = Arc::clone(&state.proxy);
    tokio::task::spawn_blocking(move || proxy.clean_local_cache(&target))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn set_auto_purge(state: State<'_, AppState>, enabled: bool) -> Value {
    state.proxy.set_auto_purge(enabled);
    json!({ "ok": true, "auto_purge_on_exit": enabled })
}

// ──────────────── Official CLI Agent Commands ────────────────

#[tauri::command]
async fn ai_status(state: State<'_, AppState>) -> Result<Value, String> {
    Ok(state.agent.status().await)
}

#[tauri::command]
async fn ai_refresh_clis() -> Result<Value, String> {
    let clis = tokio::task::spawn_blocking(discover_official_clis)
        .await
        .map_err(|e| e.to_string())?;
    Ok(json!({ "ok": true, "clis": clis }))
}

#[tauri::command]
async fn ai_send_turn(
    app: AppHandle,
    state: State<'_, AppState>,
    request: AiTurnRequest,
) -> Result<Value, String> {
    let mcp_port = state.mcp.port.load(Ordering::Relaxed);
    state.agent.send_turn(app, request, mcp_port).await
}

#[tauri::command]
async fn ai_stop_turn(app: AppHandle, state: State<'_, AppState>) -> Result<Value, String> {
    Ok(state.agent.stop_turn(Some(&app)).await)
}

#[tauri::command]
async fn ai_reset_session(state: State<'_, AppState>) -> Result<Value, String> {
    Ok(state.agent.reset_session().await)
}

#[tauri::command]
async fn ai_bind_session(
    state: State<'_, AppState>,
    cli: String,
    session_id: String,
) -> Result<Value, String> {
    Ok(state.agent.bind_resume_session(&cli, &session_id).await)
}

// ──────────────── AI Provider Hub & Conversation History Commands ────────────────

#[tauri::command]
async fn ai_hub_overview(state: State<'_, AppState>) -> Result<Value, String> {
    let port = state.mcp.port.load(Ordering::Relaxed);
    tokio::task::spawn_blocking(move || ai_hub::get_hub_overview(port))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn ai_hub_upsert_provider(
    state: State<'_, AppState>,
    profile: AiProviderProfile,
    activate: bool,
) -> Result<Value, String> {
    if activate {
        let _ = state.agent.stop_turn(None).await;
    }
    tokio::task::spawn_blocking(move || ai_hub::upsert_provider(profile, activate))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ai_hub_delete_provider(
    state: State<'_, AppState>,
    provider_id: String,
) -> Result<Value, String> {
    let _ = state.agent.stop_turn(None).await;
    tokio::task::spawn_blocking(move || ai_hub::delete_provider(&provider_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ai_hub_activate_provider(
    state: State<'_, AppState>,
    engine: String,
    provider_id: String,
) -> Result<Value, String> {
    let _ = state.agent.stop_turn(None).await;
    tokio::task::spawn_blocking(move || ai_hub::activate_provider(&engine, &provider_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ai_hub_test_provider(
    provider_id: Option<String>,
    base_url: String,
    api_key: String,
) -> Result<Value, String> {
    ai_hub::test_provider_endpoint(provider_id, base_url, api_key).await
}

#[tauri::command]
async fn ai_hub_sync_to_native(provider_id: String) -> Result<Value, String> {
    tokio::task::spawn_blocking(move || ai_hub::sync_provider_to_native_cli(&provider_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ai_hub_save_preferences(
    custom_system_prompt: String,
    auto_approve_tools: bool,
    custom_mcps: Option<Vec<CustomMcpEntry>>,
) -> Result<Value, String> {
    tokio::task::spawn_blocking(move || {
        ai_hub::save_agent_preferences(custom_system_prompt, auto_approve_tools, custom_mcps)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ai_conversations_list(
    include_all_native: Option<bool>,
) -> Result<Vec<ConversationSummary>, String> {
    let inc = include_all_native.unwrap_or(false);
    tokio::task::spawn_blocking(move || conversations::list_conversations(inc))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn ai_conversation_load(
    state: State<'_, AppState>,
    conversation_id: String,
) -> Result<ConversationRecord, String> {
    let rec = tokio::task::spawn_blocking(move || conversations::load_conversation(&conversation_id))
        .await
        .map_err(|e| e.to_string())??;
    if !rec.cli_session_id.is_empty() {
        let _ = state
            .agent
            .bind_resume_session(&rec.cli, &rec.cli_session_id)
            .await;
    }
    Ok(rec)
}

#[tauri::command]
async fn ai_conversation_save(record: ConversationRecord) -> Result<ConversationSummary, String> {
    tokio::task::spawn_blocking(move || conversations::save_conversation(record))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ai_conversation_rename(
    conversation_id: String,
    title: Option<String>,
    pinned: Option<bool>,
) -> Result<ConversationSummary, String> {
    tokio::task::spawn_blocking(move || {
        conversations::rename_or_pin_conversation(&conversation_id, title, pinned)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ai_conversation_delete(conversation_id: String) -> Result<Value, String> {
    tokio::task::spawn_blocking(move || conversations::delete_conversation(&conversation_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ai_conversations_clear(include_all_native: Option<bool>) -> Result<Value, String> {
    let inc = include_all_native.unwrap_or(false);
    tokio::task::spawn_blocking(move || conversations::clear_all_unpinned_conversations(inc))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ai_export_markdown(title: String, markdown: String) -> Result<Value, String> {
    tokio::task::spawn_blocking(move || {
        let dir = dirs::desktop_dir().unwrap_or_else(path_env::home_dir);
        let safe_title: String = title
            .chars()
            .take(28)
            .map(|c| {
                if c.is_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let ts = chrono::Local::now().format("%Y%m%d_%H%M%S");
        let out = dir.join(format!("MuScrcpy_RE_{safe_title}_{ts}.md"));
        std::fs::write(&out, markdown).map_err(|e| e.to_string())?;
        Ok(json!({ "ok": true, "path": out.to_string_lossy() }))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn app_get_settings() -> Result<Value, String> {
    tokio::task::spawn_blocking(|| db::db().get_all_settings())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn app_save_settings(updates: Value) -> Result<Value, String> {
    tokio::task::spawn_blocking(move || {
        let database = db::db();
        if let Some(map) = updates.as_object() {
            database.set_settings_batch(map);
        }
        json!({
            "ok": true,
            "settings": database.get_all_settings(),
        })
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn app_db_stats() -> Result<Value, String> {
    tokio::task::spawn_blocking(|| db::db().stats())
        .await
        .map_err(|e| e.to_string())
}

pub fn run() {
    // Initialize SQLite database & run automatic legacy migrations on boot
    let _ = db::db();

    let fleet = FleetManager::new();
    let proxy = ProxyManager::new();
    let agent = CliAgentManager::new();

    let fleet_exit = Arc::clone(&fleet);
    let proxy_exit = Arc::clone(&proxy);
    let agent_exit = Arc::clone(&agent);

    let app = tauri::Builder::default()
        .setup(move |app| {
            let mcp = EmbeddedMcpServer::start(
                app.handle().clone(),
                Arc::clone(&fleet),
                Arc::clone(&proxy),
                Arc::clone(&agent),
                18099,
            );
            proxy.start_tailer_loop(app.handle().clone());

            // Auto-start MuProxy on persisted SQLite port in background (non-blocking)
            let proxy_boot = Arc::clone(&proxy);
            tauri::async_runtime::spawn(async move {
                let saved_port = db::db()
                    .get_setting("proxy_port")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(8080) as u16;
                let _ = tokio::task::spawn_blocking(move || proxy_boot.start(saved_port, None)).await;
            });

            app.manage(AppState {
                fleet: Arc::clone(&fleet),
                proxy: Arc::clone(&proxy),
                mcp,
                agent: Arc::clone(&agent),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_bootstrap_state,
            check_env,
            open_external_target,
            pick_package_file,
            reverse_codec_transform,
            discover_devices,
            set_device_alias,
            add_ios_wifi,
            pair_ios_usb_to_wifi,
            add_android_wifi,
            remove_device,
            start_mirror,
            tile_mirrors,
            stop_mirror,
            stop_all_mirrors,
            device_act,
            screen_observe,
            install_package,
            start_recording,
            stop_recording,
            frida_dump_ipa,
            proxy_status,
            proxy_start,
            proxy_stop,
            proxy_update_filter,
            traffic_list,
            traffic_detail,
            traffic_diff,
            traffic_replay,
            traffic_delete,
            traffic_clear,
            get_rewrite_rules,
            set_rewrite_rules,
            proxy_get_full_config,
            proxy_save_full_config,
            proxy_list_pending_breakpoints,
            proxy_resolve_breakpoint,
            proxy_set_system_proxy,
            proxy_trust_local_ca,
            traffic_export_har,
            android_set_proxy,
            android_install_ca,
            android_clear_app_cache,
            inspect_cache,
            clean_cache,
            set_auto_purge,
            ai_status,
            ai_refresh_clis,
            ai_send_turn,
            ai_stop_turn,
            ai_reset_session,
            ai_bind_session,
            ai_hub_overview,
            ai_hub_upsert_provider,
            ai_hub_delete_provider,
            ai_hub_activate_provider,
            ai_hub_test_provider,
            ai_hub_sync_to_native,
            ai_hub_save_preferences,
            ai_conversations_list,
            ai_conversation_load,
            ai_conversation_save,
            ai_conversation_rename,
            ai_conversation_delete,
            ai_conversations_clear,
            ai_export_markdown,
            app_get_settings,
            app_save_settings,
            app_db_stats,
        ])
        .build(tauri::generate_context!())
        .expect("error while building MuScrcpy Tauri application");

    app.run(move |_app_handle, event| {
        if let tauri::RunEvent::Exit = event {
            fleet_exit.shutdown();
            proxy_exit.shutdown();
            tauri::async_runtime::block_on(agent_exit.shutdown());
        }
    });
}
