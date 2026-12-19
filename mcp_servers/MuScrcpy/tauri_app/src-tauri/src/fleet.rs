use crate::path_env::{
    command_with_env, discover_frida_pythons, home_dir, resolve_frida_dump_script,
    resolve_ios_scrcpy_bin, which_bin,
};
use base64::Engine;
use chrono::Local;
use plist::{Dictionary, Value as PlistValue};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::net::UnixStream;

const USBMUX_UNIX_PATH: &str = "/var/run/usbmuxd";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsbIosEntry {
    pub device_id: u64,
    pub udid: String,
    pub product_id: u64,
    pub family: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetDevice {
    pub id: String,
    pub platform: String, // "ios" | "android"
    pub alias: String,
    pub name: String,
    pub model: String,
    pub os_version: String,
    pub transport: String, // "usb" | "wifi"
    pub online: bool,
    pub usb_connected: bool,
    pub usb_watch_only: bool,
    pub udid: String,
    pub serial: String,
    pub wifi_ip: String,
    pub wifi_port: u16,
    pub agent_url: String,
    pub agent_version: String,
    pub jb_scheme: String,
    pub has_token: bool,
    pub mirroring: bool,
    pub recording: bool,
    pub screen_width: u32,
    pub screen_height: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MirrorOptions {
    pub width: Option<u32>,
    pub bitrate: Option<u32>,
    pub fps: Option<u32>,
    pub max_height: Option<u32>,
    pub always_on_top: Option<bool>,
    pub invert_scroll: Option<bool>,
    pub usb_watch: Option<bool>,
    pub pos_x: Option<i32>,
    pub pos_y: Option<i32>,
    pub group_sync: Option<bool>,
    pub master_id: Option<String>,
}

impl Default for MirrorOptions {
    fn default() -> Self {
        Self {
            width: Some(3840),
            bitrate: Some(16_000_000),
            fps: Some(60),
            max_height: Some(820),
            always_on_top: Some(false),
            invert_scroll: Some(false),
            usb_watch: Some(false),
            pos_x: None,
            pos_y: None,
            group_sync: Some(false),
            master_id: None,
        }
    }
}

struct ActiveRecorder {
    platform: String,
    output_path: PathBuf,
    temp_mkv: Option<PathBuf>,
    stop_flag: Arc<AtomicBool>,
    child: Option<Child>,
    worker: Option<thread::JoinHandle<()>>,
}

trait ReadWriteStream: Read + Write + Send {}
impl<T: Read + Write + Send> ReadWriteStream for T {}

fn open_usbmux_stream(timeout: Duration) -> Result<Box<dyn ReadWriteStream>, String> {
    #[cfg(unix)]
    {
        if !Path::new(USBMUX_UNIX_PATH).exists() {
            return Err("usbmuxd socket not found".to_string());
        }
        let s = UnixStream::connect(USBMUX_UNIX_PATH).map_err(|e| e.to_string())?;
        let _ = s.set_read_timeout(Some(timeout));
        let _ = s.set_write_timeout(Some(timeout));
        Ok(Box::new(s))
    }
    #[cfg(not(unix))]
    {
        let addr = "127.0.0.1:27015".parse().unwrap();
        let s = TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())?;
        let _ = s.set_read_timeout(Some(timeout));
        let _ = s.set_write_timeout(Some(timeout));
        Ok(Box::new(s))
    }
}

fn send_usbmux_plist(
    stream: &mut dyn ReadWriteStream,
    dict: Dictionary,
    tag: u32,
) -> Result<(), String> {
    let mut xml_buf = Vec::new();
    PlistValue::Dictionary(dict)
        .to_writer_xml(&mut xml_buf)
        .map_err(|e| e.to_string())?;
    let total_len = (16 + xml_buf.len()) as u32;
    let mut pkt = Vec::with_capacity(16 + xml_buf.len());
    pkt.extend_from_slice(&total_len.to_le_bytes());
    pkt.extend_from_slice(&1u32.to_le_bytes()); // version = 1 (plist)
    pkt.extend_from_slice(&8u32.to_le_bytes()); // msg = 8 (plist)
    pkt.extend_from_slice(&tag.to_le_bytes());
    pkt.extend_from_slice(&xml_buf);
    stream.write_all(&pkt).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())
}

fn recv_usbmux_plist(stream: &mut dyn ReadWriteStream) -> Result<Dictionary, String> {
    let mut hdr = [0u8; 16];
    stream.read_exact(&mut hdr).map_err(|e| e.to_string())?;
    let total_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    if !(16..=4 * 1024 * 1024).contains(&total_len) {
        return Err(format!("Invalid usbmuxd packet size: {total_len}"));
    }
    let mut body = vec![0u8; total_len - 16];
    stream.read_exact(&mut body).map_err(|e| e.to_string())?;
    let val = PlistValue::from_reader_xml(&body[..]).map_err(|e| e.to_string())?;
    val.into_dictionary()
        .ok_or_else(|| "usbmuxd response is not a dictionary".to_string())
}

pub fn list_usb_ios_devices() -> Vec<UsbIosEntry> {
    let mut stream = match open_usbmux_stream(Duration::from_millis(1800)) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let mut req = Dictionary::new();
    req.insert("MessageType".into(), PlistValue::String("ListDevices".into()));
    req.insert("ClientVersionString".into(), PlistValue::String("muscrcpy-rust".into()));
    req.insert("ProgName".into(), PlistValue::String("MuScrcpy".into()));
    req.insert("kLibUSBMuxVersion".into(), PlistValue::Integer(3.into()));

    if send_usbmux_plist(&mut *stream, req, 1).is_err() {
        return Vec::new();
    }
    let resp = match recv_usbmux_plist(&mut *stream) {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };

    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    if let Some(PlistValue::Array(arr)) = resp.get("DeviceList") {
        for item in arr {
            let Some(d) = item.as_dictionary() else { continue };
            let Some(props) = d.get("Properties").and_then(|p| p.as_dictionary()) else {
                continue;
            };
            let conn = props
                .get("ConnectionType")
                .and_then(|v| v.as_string())
                .unwrap_or("USB");
            if !conn.eq_ignore_ascii_case("usb") {
                continue;
            }
            let udid = props
                .get("SerialNumber")
                .and_then(|v| v.as_string())
                .unwrap_or("")
                .trim()
                .to_string();
            let dev_id = d
                .get("DeviceID")
                .or_else(|| props.get("DeviceID"))
                .and_then(|v| v.as_unsigned_integer());
            let Some(device_id) = dev_id else { continue };
            if udid.is_empty() || !seen.insert(udid.clone()) {
                continue;
            }
            let pid = props
                .get("ProductID")
                .and_then(|v| v.as_unsigned_integer())
                .unwrap_or(0);
            let family = match pid {
                0x12A8 => "iPhone",
                0x12AB => "iPad",
                0x12AA => "iPod touch",
                _ => "iPhone",
            }
            .to_string();
            out.push(UsbIosEntry {
                device_id,
                udid,
                product_id: pid,
                family,
            });
        }
    }
    out
}

#[cfg(not(unix))]
fn connect_usbmux_tcp(device_id: u64, remote_port: u16) -> Result<TcpStream, String> {
    let addr = "127.0.0.1:27015".parse().unwrap();
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_millis(2500))
        .map_err(|e| e.to_string())?;
    let port_be = remote_port.to_be() as u64;
    let mut req = Dictionary::new();
    req.insert("MessageType".into(), PlistValue::String("Connect".into()));
    req.insert("ClientVersionString".into(), PlistValue::String("muscrcpy-rust".into()));
    req.insert("ProgName".into(), PlistValue::String("MuScrcpy".into()));
    req.insert("kLibUSBMuxVersion".into(), PlistValue::Integer(3.into()));
    req.insert("DeviceID".into(), PlistValue::Integer(device_id.into()));
    req.insert("PortNumber".into(), PlistValue::Integer(port_be.into()));

    send_usbmux_plist(&mut s, req, 2)?;
    let resp = recv_usbmux_plist(&mut s)?;
    let num = resp
        .get("Number")
        .and_then(|v| v.as_signed_integer())
        .unwrap_or(-1);
    if num != 0 {
        return Err(format!("usbmuxd Connect failed with code {num}"));
    }
    Ok(s)
}

struct UsbmuxLoopbackBridge {
    local_port: u16,
    device_id: Arc<Mutex<u64>>,
    stop_flag: Arc<AtomicBool>,
}

impl UsbmuxLoopbackBridge {
    fn start(initial_device_id: u64, remote_port: u16) -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let local_port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let _ = listener.set_nonblocking(true);
        let device_id = Arc::new(Mutex::new(initial_device_id));
        let dev_id_clone = Arc::clone(&device_id);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_flag);

        thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((client, _)) => {
                        let cur_dev_id = *dev_id_clone.lock().unwrap();
                        thread::spawn(move || {
                            let _ = client.set_nodelay(true);
                            let _ = client.set_nonblocking(false);
                            #[cfg(unix)]
                            {
                                if let Ok(s) = UnixStream::connect(USBMUX_UNIX_PATH) {
                                    let mut s_box: Box<dyn ReadWriteStream> = Box::new(s.try_clone().unwrap());
                                    let port_be = remote_port.to_be() as u64;
                                    let mut req = Dictionary::new();
                                    req.insert("MessageType".into(), PlistValue::String("Connect".into()));
                                    req.insert("ClientVersionString".into(), PlistValue::String("muscrcpy-rust".into()));
                                    req.insert("ProgName".into(), PlistValue::String("MuScrcpy".into()));
                                    req.insert("kLibUSBMuxVersion".into(), PlistValue::Integer(3.into()));
                                    req.insert("DeviceID".into(), PlistValue::Integer(cur_dev_id.into()));
                                    req.insert("PortNumber".into(), PlistValue::Integer(port_be.into()));
                                    if send_usbmux_plist(&mut *s_box, req, 2).is_ok() {
                                        if let Ok(resp) = recv_usbmux_plist(&mut *s_box) {
                                            if resp.get("Number").and_then(|v| v.as_signed_integer()) == Some(0) {
                                                let mut c_read = client.try_clone().unwrap();
                                                let mut c_write = client;
                                                let mut u_read = s.try_clone().unwrap();
                                                let mut u_write = s;
                                                let t1 = thread::spawn(move || {
                                                    let _ = std::io::copy(&mut c_read, &mut u_write);
                                                    let _ = u_write.shutdown(std::net::Shutdown::Write);
                                                });
                                                let _ = std::io::copy(&mut u_read, &mut c_write);
                                                let _ = c_write.shutdown(std::net::Shutdown::Write);
                                                let _ = t1.join();
                                            }
                                        }
                                    }
                                }
                            }
                            #[cfg(not(unix))]
                            {
                                if let Ok(s) = connect_usbmux_tcp(cur_dev_id, remote_port) {
                                    let mut c_read = client.try_clone().unwrap();
                                    let mut c_write = client;
                                    let mut u_read = s.try_clone().unwrap();
                                    let mut u_write = s;
                                    let t1 = thread::spawn(move || {
                                        let _ = std::io::copy(&mut c_read, &mut u_write);
                                        let _ = u_write.shutdown(std::net::Shutdown::Write);
                                    });
                                    let _ = std::io::copy(&mut u_read, &mut c_write);
                                    let _ = c_write.shutdown(std::net::Shutdown::Write);
                                    let _ = t1.join();
                                }
                            }
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            local_port,
            device_id,
            stop_flag,
        })
    }

    fn update_device_id(&self, new_id: u64) {
        *self.device_id.lock().unwrap() = new_id;
    }
}

fn pretty_ios_model(id: &str) -> String {
    match id {
        "iPhone14,2" => "iPhone 13 Pro".into(),
        "iPhone14,3" => "iPhone 13 Pro Max".into(),
        "iPhone14,5" => "iPhone 13".into(),
        "iPhone14,4" => "iPhone 13 mini".into(),
        "iPhone15,2" => "iPhone 14 Pro".into(),
        "iPhone15,3" => "iPhone 14 Pro Max".into(),
        "iPhone15,4" => "iPhone 15".into(),
        "iPhone16,1" => "iPhone 15 Pro".into(),
        "iPhone16,2" => "iPhone 15 Pro Max".into(),
        "iPhone17,1" => "iPhone 16 Pro".into(),
        "iPhone17,2" => "iPhone 16 Pro Max".into(),
        "iPhone13,3" => "iPhone 12 Pro".into(),
        "iPhone13,4" => "iPhone 12 Pro Max".into(),
        "iPhone12,3" => "iPhone 11 Pro".into(),
        _ => id.to_string(),
    }
}

pub struct FleetManager {
    registry_path: PathBuf,
    legacy_wifi_path: PathBuf,
    usb_bridges: Mutex<HashMap<String, UsbmuxLoopbackBridge>>,
    devices_cache: Mutex<HashMap<String, FleetDevice>>,
    tokens_cache: Mutex<HashMap<String, String>>,
    mirrors: Mutex<HashMap<String, Child>>,
    recorders: Mutex<HashMap<String, ActiveRecorder>>,
    sync_hub_port: Mutex<Option<u16>>,
    sync_followers: Arc<Mutex<Vec<String>>>,
    sync_master: Arc<Mutex<String>>,
    http_client: reqwest::blocking::Client,
}

impl FleetManager {
    pub fn new() -> Arc<Self> {
        let home = home_dir();
        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(Duration::from_millis(1600))
            .build()
            .unwrap_or_else(|_| reqwest::blocking::Client::new());

        let mgr = Arc::new(Self {
            registry_path: home.join(".ios_re_fleet.json"),
            legacy_wifi_path: home.join(".ios_re_wifi.json"),
            usb_bridges: Mutex::new(HashMap::new()),
            devices_cache: Mutex::new(HashMap::new()),
            tokens_cache: Mutex::new(HashMap::new()),
            mirrors: Mutex::new(HashMap::new()),
            recorders: Mutex::new(HashMap::new()),
            sync_hub_port: Mutex::new(None),
            sync_followers: Arc::new(Mutex::new(Vec::new())),
            sync_master: Arc::new(Mutex::new(String::new())),
            http_client: client,
        });
        mgr.start_sync_hub();
        mgr
    }

    fn start_sync_hub(self: &Arc<Self>) {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        *self.sync_hub_port.lock().unwrap() = Some(addr.port());
        let weak_mgr = Arc::downgrade(self);

        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let Some(mgr) = weak_mgr.upgrade() else { break };
                thread::spawn(move || {
                    mgr.handle_sync_hub_conn(stream);
                });
            }
        });
    }

    fn handle_sync_hub_conn(&self, mut stream: TcpStream) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = [0u8; 8192];
        let Ok(n) = stream.read(&mut buf) else { return };
        if n == 0 {
            return;
        }
        let raw = String::from_utf8_lossy(&buf[..n]);
        if let Some(idx) = raw.find("\r\n\r\n") {
            let body = &raw[idx + 4..];
            if let Ok(ev) = serde_json::from_str::<Value>(body) {
                let followers = self.sync_followers.lock().unwrap().clone();
                for fid in followers {
                    let ev_clone = ev.clone();
                    let _ = self.forward_sync_event(&fid, &ev_clone);
                }
            }
        }
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}");
    }

    fn forward_sync_event(&self, device_id: &str, ev: &Value) -> Result<(), String> {
        let dev = self
            .devices_cache
            .lock()
            .unwrap()
            .get(device_id)
            .cloned()
            .ok_or_else(|| "follower offline".to_string())?;
        let action = ev.get("type").or_else(|| ev.get("action")).and_then(|v| v.as_str()).unwrap_or("");
        let rx = ev.get("rx").and_then(|v| v.as_f64());
        let ry = ev.get("ry").and_then(|v| v.as_f64());
        let w = if dev.screen_width > 0 { dev.screen_width as f64 } else { 390.0 };
        let h = if dev.screen_height > 0 { dev.screen_height as f64 } else { 844.0 };
        match action {
            "tap" => {
                let x = rx.map(|r| (r * w) as i32).or_else(|| ev.get("x").and_then(|v| v.as_i64()).map(|v| v as i32)).unwrap_or(180);
                let y = ry.map(|r| (r * h) as i32).or_else(|| ev.get("y").and_then(|v| v.as_i64()).map(|v| v as i32)).unwrap_or(400);
                let _ = self.device_act(device_id, "tap", &json!({"x": x, "y": y}));
            }
            "swipe" => {
                let rx2 = ev.get("rx2").and_then(|v| v.as_f64());
                let ry2 = ev.get("ry2").and_then(|v| v.as_f64());
                let x1 = rx.map(|r| (r * w) as i32).unwrap_or(180);
                let y1 = ry.map(|r| (r * h) as i32).unwrap_or(550);
                let x2 = rx2.map(|r| (r * w) as i32).unwrap_or(180);
                let y2 = ry2.map(|r| (r * h) as i32).unwrap_or(200);
                let _ = self.device_act(device_id, "swipe", &json!({"x1": x1, "y1": y1, "x2": x2, "y2": y2, "duration_ms": 220}));
            }
            "type" | "text" => {
                if let Some(txt) = ev.get("text").and_then(|v| v.as_str()) {
                    let _ = self.device_act(device_id, "type", &json!({"text": txt}));
                }
            }
            "press" | "key" => {
                if let Some(k) = ev.get("key").and_then(|v| v.as_str()) {
                    let _ = self.device_act(device_id, "press", &json!({"key": k}));
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn load_registry(&self) -> Value {
        let db_map = crate::db::db().load_fleet_devices_map();
        let mut obj = serde_json::Map::new();
        for (k, v) in db_map {
            obj.insert(k, v);
        }
        json!({
            "version": 2,
            "devices": Value::Object(obj)
        })
    }

    fn save_registry(&self, reg: &Value) -> Result<(), String> {
        if let Some(devs) = reg.get("devices").and_then(|d| d.as_object()) {
            let db = crate::db::db();
            for (k, v) in devs {
                let mut cloned = v.clone();
                if let Some(o) = cloned.as_object_mut() {
                    o.entry("id").or_insert_with(|| json!(k));
                }
                db.upsert_fleet_device(&cloned);
            }
        }
        Ok(())
    }

    fn probe_ios_agent(&self, url: &str, token: &str) -> Option<Value> {
        let target = format!("{}/health", url.trim_end_matches('/'));
        let mut req = self.http_client.get(&target);
        if !token.is_empty() {
            req = req.header("X-Auth-Token", token);
        }
        let resp = req.send().ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let val: Value = resp.json().ok()?;
        let agent = val.get("agent").and_then(|a| a.as_str()).unwrap_or("");
        if agent == "ios-re-agent" || agent == "mu_ios_agent" {
            Some(val)
        } else {
            None
        }
    }

    fn ensure_usb_bridge_url(&self, udid: &str, device_id: u64) -> Option<String> {
        let mut bridges = self.usb_bridges.lock().unwrap();
        if let Some(b) = bridges.get(udid) {
            b.update_device_id(device_id);
            return Some(format!("http://127.0.0.1:{}", b.local_port));
        }
        if let Ok(b) = UsbmuxLoopbackBridge::start(device_id, 8099) {
            let url = format!("http://127.0.0.1:{}", b.local_port);
            bridges.insert(udid.to_string(), b);
            return Some(url);
        }
        None
    }

    fn refresh_mirror_states(&self) {
        let mut mirrors = self.mirrors.lock().unwrap();
        mirrors.retain(|_, child| matches!(child.try_wait(), Ok(None)));
    }

    pub fn discover_devices(&self) -> Vec<FleetDevice> {
        self.refresh_mirror_states();
        let active_mirrors: std::collections::HashSet<String> = self
            .mirrors
            .lock()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        let active_recorders: std::collections::HashSet<String> = self
            .recorders
            .lock()
            .unwrap()
            .keys()
            .cloned()
            .collect();

        let reg = self.load_registry();
        let saved_map = reg
            .get("devices")
            .and_then(|d| d.as_object())
            .cloned()
            .unwrap_or_default();

        let mut results: Vec<FleetDevice> = Vec::new();
        let mut tokens: HashMap<String, String> = HashMap::new();
        let mut seen_udids = std::collections::HashSet::new();
        let mut seen_agent_urls = std::collections::HashSet::new();

        // 1. USB iOS devices via native usbmuxd
        for usb in list_usb_ios_devices() {
            seen_udids.insert(usb.udid.clone());
            let saved = saved_map.get(&usb.udid);
            let alias = saved
                .and_then(|s| s.get("alias"))
                .and_then(|a| a.as_str())
                .unwrap_or("")
                .to_string();
            let saved_tok = saved
                .and_then(|s| s.get("token"))
                .and_then(|t| t.as_str())
                .unwrap_or("")
                .to_string();

            let bridge_url = self.ensure_usb_bridge_url(&usb.udid, usb.device_id).unwrap_or_default();
            let health = if !bridge_url.is_empty() {
                self.probe_ios_agent(&bridge_url, "")
            } else {
                None
            };

            let (online, usb_watch_only, model, os_ver, agent_ver, jb_scheme, sw, sh) =
                if let Some(ref h) = health {
                    let mid = h.get("model_identifier").and_then(|s| s.as_str()).unwrap_or(&usb.family);
                    let mpretty = pretty_ios_model(mid);
                    let ios_v = h.get("ios_version").and_then(|s| s.as_str()).unwrap_or("");
                    let ver = h.get("version").and_then(|s| s.as_str()).unwrap_or("");
                    let jb = h.get("jb_scheme").and_then(|s| s.as_str()).unwrap_or("");
                    let w = h.get("screen_width").and_then(|n| n.as_u64()).unwrap_or(390) as u32;
                    let ht = h.get("screen_height").and_then(|n| n.as_u64()).unwrap_or(844) as u32;
                    (
                        true,
                        false,
                        mpretty,
                        if ios_v.is_empty() { "iOS".into() } else { format!("iOS {ios_v}") },
                        ver.to_string(),
                        jb.to_string(),
                        w,
                        ht,
                    )
                } else {
                    // Unjailbroken USB iPhone on macOS supports 60FPS CoreMediaIO --usb-watch!
                    let watch_ok = cfg!(target_os = "macos");
                    (
                        watch_ok,
                        watch_ok,
                        usb.family.clone(),
                        "iOS (USB 免越狱直连)".into(),
                        String::new(),
                        String::new(),
                        390,
                        844,
                    )
                };

            if !saved_tok.is_empty() {
                tokens.insert(usb.udid.clone(), saved_tok.clone());
            }
            results.push(FleetDevice {
                id: usb.udid.clone(),
                platform: "ios".into(),
                alias: if alias.is_empty() { model.clone() } else { alias },
                name: model.clone(),
                model,
                os_version: os_ver,
                transport: "usb".into(),
                online,
                usb_connected: true,
                usb_watch_only,
                udid: usb.udid.clone(),
                serial: String::new(),
                wifi_ip: saved
                    .and_then(|s| s.get("wifi_ip"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .into(),
                wifi_port: saved
                    .and_then(|s| s.get("wifi_port"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(8099) as u16,
                agent_url: bridge_url,
                agent_version: agent_ver,
                jb_scheme,
                has_token: !saved_tok.is_empty(),
                mirroring: active_mirrors.contains(&usb.udid),
                recording: active_recorders.contains(&usb.udid),
                screen_width: sw,
                screen_height: sh,
            });
        }

        // 2. Saved Wi-Fi iOS devices (~/.ios_re_fleet.json)
        for (key, val) in &saved_map {
            let plat = val.get("platform").and_then(|p| p.as_str()).unwrap_or("ios");
            if plat != "ios" {
                continue;
            }
            let udid = val.get("udid").and_then(|u| u.as_str()).unwrap_or("").to_string();
            if !udid.is_empty() && seen_udids.contains(&udid) {
                continue;
            }
            let url = val
                .get("agent_url")
                .or_else(|| val.get("wifi_url"))
                .and_then(|u| u.as_str())
                .unwrap_or("")
                .trim_end_matches('/')
                .to_string();
            if url.is_empty() || !seen_agent_urls.insert(url.clone()) {
                continue;
            }
            let tok = val.get("token").and_then(|t| t.as_str()).unwrap_or("").to_string();
            let health = self.probe_ios_agent(&url, &tok);
            let online = health.is_some();
            let model_raw = health
                .as_ref()
                .and_then(|h| h.get("model_identifier"))
                .and_then(|s| s.as_str())
                .or_else(|| val.get("model").and_then(|s| s.as_str()))
                .unwrap_or("iPhone");
            let model = pretty_ios_model(model_raw);
            let ios_v = health
                .as_ref()
                .and_then(|h| h.get("ios_version"))
                .and_then(|s| s.as_str())
                .or_else(|| val.get("ios_version").and_then(|s| s.as_str()))
                .unwrap_or("");
            let agent_ver = health
                .as_ref()
                .and_then(|h| h.get("version"))
                .and_then(|s| s.as_str())
                .unwrap_or("")
                .to_string();
            let jb = health
                .as_ref()
                .and_then(|h| h.get("jb_scheme"))
                .and_then(|s| s.as_str())
                .or_else(|| val.get("jb_scheme").and_then(|s| s.as_str()))
                .unwrap_or("")
                .to_string();
            let sw = health
                .as_ref()
                .and_then(|h| h.get("screen_width"))
                .and_then(|n| n.as_u64())
                .unwrap_or(390) as u32;
            let sh = health
                .as_ref()
                .and_then(|h| h.get("screen_height"))
                .and_then(|n| n.as_u64())
                .unwrap_or(844) as u32;

            let host_part = url
                .trim_start_matches("http://")
                .trim_start_matches("https://");
            let (wifi_ip, wifi_port) = if let Some((h, p)) = host_part.split_once(':') {
                (h.to_string(), p.parse::<u16>().unwrap_or(8099))
            } else {
                (host_part.to_string(), 8099)
            };

            let id = val
                .get("id")
                .and_then(|s| s.as_str())
                .unwrap_or(key)
                .to_string();
            let alias = val
                .get("alias")
                .and_then(|a| a.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&model)
                .to_string();

            if !tok.is_empty() {
                tokens.insert(id.clone(), tok.clone());
            }

            results.push(FleetDevice {
                id: id.clone(),
                platform: "ios".into(),
                alias,
                name: model.clone(),
                model,
                os_version: if ios_v.is_empty() {
                    "iOS".into()
                } else if ios_v.starts_with("iOS") {
                    ios_v.to_string()
                } else {
                    format!("iOS {ios_v}")
                },
                transport: "wifi".into(),
                online,
                usb_connected: false,
                usb_watch_only: false,
                udid,
                serial: String::new(),
                wifi_ip,
                wifi_port,
                agent_url: url,
                agent_version: agent_ver,
                jb_scheme: jb,
                has_token: !tok.is_empty(),
                mirroring: active_mirrors.contains(&id),
                recording: active_recorders.contains(&id),
                screen_width: sw,
                screen_height: sh,
            });
        }

        // 3. Android USB & Wi-Fi ADB devices
        let mut seen_serials = std::collections::HashSet::new();
        if let Some(adb) = which_bin("adb") {
            if let Ok(out) = command_with_env(&adb).args(["devices", "-l"]).output() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines().skip(1) {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('*') {
                        continue;
                    }
                    let parts: Vec<&str> = trimmed.split_whitespace().collect();
                    if parts.len() < 2 {
                        continue;
                    }
                    let serial = parts[0].to_string();
                    let state = parts[1];
                    seen_serials.insert(serial.clone());
                    let online = state == "device";
                    let is_wifi = serial.contains(':') && !serial.starts_with("emulator-");

                    let mut model = parts
                        .iter()
                        .find_map(|p| p.strip_prefix("model:"))
                        .unwrap_or(&serial)
                        .replace('_', " ");
                    let mut os_version = "Android".to_string();
                    let mut sw = 1080u32;
                    let mut sh = 2400u32;

                    if online {
                        if let Ok(ro) = command_with_env(&adb)
                            .args(["-s", &serial, "shell", "getprop ro.product.marketname; getprop ro.product.model; getprop ro.build.version.release"])
                            .output()
                        {
                            let lines: Vec<String> = String::from_utf8_lossy(&ro.stdout)
                                .lines()
                                .map(|s| s.trim().to_string())
                                .collect();
                            if let Some(mkt) = lines.first().filter(|s| !s.is_empty()) {
                                model = mkt.clone();
                            } else if let Some(mdl) = lines.get(1).filter(|s| !s.is_empty()) {
                                model = mdl.clone();
                            }
                            if let Some(ver) = lines.get(2).filter(|s| !s.is_empty()) {
                                os_version = format!("Android {ver}");
                            }
                        }
                        if let Ok(wm) = command_with_env(&adb)
                            .args(["-s", &serial, "shell", "wm", "size"])
                            .output()
                        {
                            let s = String::from_utf8_lossy(&wm.stdout);
                            if let Some(re) = Regex::new(r"(\d+)x(\d+)").ok() {
                                if let Some(cap) = re.captures(&s) {
                                    sw = cap[1].parse().unwrap_or(1080);
                                    sh = cap[2].parse().unwrap_or(2400);
                                }
                            }
                        }
                    }

                    let saved = saved_map.get(&serial);
                    let alias = saved
                        .and_then(|s| s.get("alias"))
                        .and_then(|a| a.as_str())
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or(&model)
                        .to_string();

                    let (wifi_ip, wifi_port) = if is_wifi {
                        let (h, p) = serial.split_once(':').unwrap_or((&serial, "5555"));
                        (h.to_string(), p.parse().unwrap_or(5555))
                    } else {
                        (String::new(), 5555)
                    };

                    results.push(FleetDevice {
                        id: serial.clone(),
                        platform: "android".into(),
                        alias,
                        name: model.clone(),
                        model,
                        os_version,
                        transport: if is_wifi { "wifi".into() } else { "usb".into() },
                        online,
                        usb_connected: !is_wifi && online,
                        usb_watch_only: false,
                        udid: String::new(),
                        serial: serial.clone(),
                        wifi_ip,
                        wifi_port,
                        agent_url: String::new(),
                        agent_version: String::new(),
                        jb_scheme: String::new(),
                        has_token: false,
                        mirroring: active_mirrors.contains(&serial),
                        recording: active_recorders.contains(&serial),
                        screen_width: sw,
                        screen_height: sh,
                    });
                }
            }
        }

        // Also surface saved offline Android Wi-Fi entries so user can 1-click reconnect
        for (key, val) in &saved_map {
            if val.get("platform").and_then(|p| p.as_str()) != Some("android") {
                continue;
            }
            let serial = val
                .get("serial")
                .or_else(|| val.get("id"))
                .and_then(|s| s.as_str())
                .unwrap_or(key)
                .to_string();
            if seen_serials.contains(&serial) {
                continue;
            }
            let model = val
                .get("model")
                .and_then(|m| m.as_str())
                .unwrap_or(&serial)
                .to_string();
            let alias = val
                .get("alias")
                .and_then(|a| a.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(&model)
                .to_string();
            results.push(FleetDevice {
                id: serial.clone(),
                platform: "android".into(),
                alias,
                name: model.clone(),
                model,
                os_version: val
                    .get("os_version")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Android")
                    .to_string(),
                transport: "wifi".into(),
                online: false,
                usb_connected: false,
                usb_watch_only: false,
                udid: String::new(),
                serial,
                wifi_ip: val.get("wifi_ip").and_then(|v| v.as_str()).unwrap_or("").into(),
                wifi_port: val.get("wifi_port").and_then(|v| v.as_u64()).unwrap_or(5555) as u16,
                agent_url: String::new(),
                agent_version: String::new(),
                jb_scheme: String::new(),
                has_token: false,
                mirroring: false,
                recording: false,
                screen_width: 1080,
                screen_height: 2400,
            });
        }

        // Update internal caches
        {
            let mut dc = self.devices_cache.lock().unwrap();
            dc.clear();
            for d in &results {
                dc.insert(d.id.clone(), d.clone());
            }
        }
        *self.tokens_cache.lock().unwrap() = tokens;

        results
    }

    pub fn resolve_device(&self, query: Option<&str>) -> Result<FleetDevice, String> {
        let mut list = self.devices_cache.lock().unwrap().values().cloned().collect::<Vec<_>>();
        if list.is_empty() {
            list = self.discover_devices();
        }
        let q = query.unwrap_or("").trim();
        if q.is_empty() {
            return list
                .iter()
                .find(|d| d.online)
                .or_else(|| list.first())
                .cloned()
                .ok_or_else(|| "当前未发现已连接的 iOS 或 Android 设备".to_string());
        }
        let ql = q.to_lowercase();
        list.into_iter()
            .find(|d| {
                d.id.to_lowercase() == ql
                    || d.alias.to_lowercase() == ql
                    || d.udid.to_lowercase() == ql
                    || d.serial.to_lowercase() == ql
                    || (!d.wifi_ip.is_empty() && d.wifi_ip == q)
                    || d.platform.to_lowercase() == ql && d.online
            })
            .ok_or_else(|| format!("未找到匹配设备: {q}"))
    }

    fn token_for(&self, device_id: &str) -> String {
        self.tokens_cache
            .lock()
            .unwrap()
            .get(device_id)
            .cloned()
            .unwrap_or_default()
    }

    pub fn set_device_alias(&self, device_id: &str, alias: &str) -> Result<Value, String> {
        let mut reg = self.load_registry();
        let cur = self.devices_cache.lock().unwrap().get(device_id).cloned();
        let tok = self.token_for(device_id);
        if let Some(devs) = reg.get_mut("devices").and_then(|d| d.as_object_mut()) {
            let entry = devs.entry(device_id.to_string()).or_insert_with(|| json!({"id": device_id}));
            if let Some(obj) = entry.as_object_mut() {
                obj.insert("alias".into(), json!(alias.trim()));
                if let Some(d) = cur {
                    obj.entry("platform").or_insert(json!(d.platform));
                    if !d.udid.is_empty() {
                        obj.entry("udid").or_insert(json!(d.udid));
                    }
                    if !d.serial.is_empty() {
                        obj.entry("serial").or_insert(json!(d.serial));
                    }
                    if !d.agent_url.is_empty() && !d.agent_url.starts_with("http://127.0.0.1:") {
                        obj.entry("agent_url").or_insert(json!(d.agent_url));
                    }
                    if !tok.is_empty() {
                        obj.entry("token").or_insert(json!(tok));
                    }
                }
            }
        }
        self.save_registry(&reg)?;
        Ok(json!({"ok": true, "id": device_id, "alias": alias.trim()}))
    }

    pub fn add_ios_wifi(&self, ip_or_addr: &str, token: &str, alias: &str) -> Result<Value, String> {
        let raw = ip_or_addr
            .trim()
            .trim_start_matches("http://")
            .trim_start_matches("https://")
            .trim_end_matches('/');
        if raw.is_empty() {
            return Err("请输入 iPhone 的局域网 IP 地址".into());
        }
        let (host, port) = if let Some((h, p)) = raw.split_once(':') {
            (h.trim(), p.trim().parse::<u16>().unwrap_or(8099))
        } else {
            (raw, 8099)
        };
        let url = format!("http://{host}:{port}");
        let tok = token.trim();
        let health = self.probe_ios_agent(&url, tok).ok_or_else(|| {
            format!("无法连接到 {url}/health，请检查 iPhone Wi-Fi IP、mu_ios_agent 是否运行以及 Token 是否正确")
        })?;
        let model_id = health
            .get("model_identifier")
            .and_then(|s| s.as_str())
            .unwrap_or("iPhone");
        let model = pretty_ios_model(model_id);
        let id = if port == 8099 {
            format!("wifi-{host}")
        } else {
            format!("wifi-{host}-{port}")
        };
        let mut reg = self.load_registry();
        if let Some(devs) = reg.get_mut("devices").and_then(|d| d.as_object_mut()) {
            devs.insert(
                id.clone(),
                json!({
                    "id": id,
                    "platform": "ios",
                    "alias": if alias.trim().is_empty() { &model } else { alias.trim() },
                    "name": model,
                    "model": model,
                    "ios_version": health.get("ios_version").and_then(|s| s.as_str()).unwrap_or(""),
                    "jb_scheme": health.get("jb_scheme").and_then(|s| s.as_str()).unwrap_or(""),
                    "wifi_ip": host,
                    "wifi_port": port,
                    "agent_url": url,
                    "token": tok,
                }),
            );
        }
        self.save_registry(&reg)?;
        let _ = self.discover_devices();
        Ok(json!({"ok": true, "id": id, "agent_url": url}))
    }

    pub fn pair_ios_usb_to_wifi(&self, device_id: Option<&str>) -> Result<Value, String> {
        let dev = self.resolve_device(device_id)?;
        if dev.platform != "ios" {
            return Err("请选择一台通过 USB 连接的越狱 iOS 设备进行无线配对".into());
        }
        if dev.agent_url.is_empty() {
            return Err("未检测到手机上的 mu_ios_agent (:8099)，请确认已安装越狱插件".into());
        }
        let pair_url = format!("{}/wifi/pair", dev.agent_url.trim_end_matches('/'));
        let resp = self
            .http_client
            .post(&pair_url)
            .json(&json!({}))
            .send()
            .or_else(|_| self.http_client.get(&pair_url).send())
            .map_err(|e| format!("请求 USB 设备无线配对接口失败: {e}"))?;
        let data: Value = resp.json().map_err(|e| e.to_string())?;
        let wifi_ip = data
            .get("wifi_ip")
            .or_else(|| data.get("ip"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let port = data
            .get("port")
            .and_then(|v| v.as_u64())
            .unwrap_or(8099) as u16;
        let token = data
            .get("token")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if wifi_ip.is_empty() {
            return Err(format!("未获取到 iPhone Wi-Fi IP，请确认手机已连局域网 Wi-Fi ({data})"));
        }
        let wifi_url = format!("http://{wifi_ip}:{port}");
        let mut reg = self.load_registry();
        let save_id = if !dev.udid.is_empty() {
            dev.udid.clone()
        } else {
            format!("wifi-{wifi_ip}")
        };
        if let Some(devs) = reg.get_mut("devices").and_then(|d| d.as_object_mut()) {
            devs.insert(
                save_id.clone(),
                json!({
                    "id": save_id,
                    "platform": "ios",
                    "udid": dev.udid,
                    "alias": dev.alias,
                    "name": dev.name,
                    "model": dev.model,
                    "wifi_ip": wifi_ip,
                    "wifi_port": port,
                    "agent_url": wifi_url,
                    "token": token,
                }),
            );
        }
        self.save_registry(&reg)?;
        let _ = self.discover_devices();
        Ok(json!({
            "ok": true,
            "wifi_ip": wifi_ip,
            "agent_url": wifi_url,
            "message": format!("已配对无线投屏 ({wifi_url})，拔掉数据线也可 60FPS 投屏与控制！")
        }))
    }

    pub fn add_android_wifi(&self, addr: &str, alias: &str) -> Result<Value, String> {
        let adb = which_bin("adb").ok_or_else(|| "未找到 adb 命令，请先安装 Android Platform Tools".to_string())?;
        let raw = addr.trim();
        if raw.is_empty() {
            return Err("请输入 Android 设备的 IP:端口 (例如 192.168.0.112:5555)".into());
        }
        let target = if raw.contains(':') {
            raw.to_string()
        } else {
            format!("{raw}:5555")
        };
        let out = command_with_env(&adb)
            .args(["connect", &target])
            .output()
            .map_err(|e| e.to_string())?;
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !stdout.contains("connected to") && !stdout.contains("already connected") {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("ADB 无线连接失败: {stdout} {stderr}"));
        }
        let (ip, port_s) = target.split_once(':').unwrap_or((&target, "5555"));
        let mut reg = self.load_registry();
        if let Some(devs) = reg.get_mut("devices").and_then(|d| d.as_object_mut()) {
            devs.insert(
                target.clone(),
                json!({
                    "id": target,
                    "platform": "android",
                    "serial": target,
                    "alias": alias.trim(),
                    "wifi_ip": ip,
                    "wifi_port": port_s.parse::<u16>().unwrap_or(5555),
                }),
            );
        }
        let _ = self.save_registry(&reg);
        let _ = self.discover_devices();
        Ok(json!({"ok": true, "serial": target, "output": stdout}))
    }

    pub fn remove_device(&self, device_id: &str) -> Result<Value, String> {
        let _ = self.stop_mirror(device_id);
        let dev = self.devices_cache.lock().unwrap().get(device_id).cloned();
        crate::db::db().delete_fleet_device(
            device_id,
            dev.as_ref().map(|d| d.agent_url.as_str()),
        );
        if let Some(d) = dev {
            if d.platform == "android" && d.serial.contains(':') {
                if let Some(adb) = which_bin("adb") {
                    let _ = command_with_env(adb).args(["disconnect", &d.serial]).output();
                }
            }
        }
        let _ = self.discover_devices();
        Ok(json!({"ok": true, "id": device_id}))
    }

    pub fn start_mirror(&self, device_id: &str, opts: MirrorOptions) -> Result<Value, String> {
        let dev = self.resolve_device(Some(device_id))?;
        if !dev.online {
            return Err(format!("设备 {} 当前离线，无法启动投屏", dev.alias));
        }
        let _ = self.stop_mirror(&dev.id);

        let width = opts.width.unwrap_or(3840);
        let bitrate = opts.bitrate.unwrap_or(16_000_000);
        let fps = opts.fps.unwrap_or(60);
        let max_h = opts.max_height.unwrap_or(820);
        let top = opts.always_on_top.unwrap_or(false);
        let inv = opts.invert_scroll.unwrap_or(false);
        let title = if dev.alias.is_empty() { dev.name.clone() } else { dev.alias.clone() };

        let child = if dev.platform == "android" {
            let scrcpy = which_bin("scrcpy").ok_or_else(|| {
                "未在 PATH 中找到 scrcpy，请执行 `brew install scrcpy` 后重试".to_string()
            })?;
            let mut cmd = command_with_env(&scrcpy);
            cmd.args(["-s", &dev.serial, "--max-fps", &fps.to_string(), "--window-title", &title]);
            if width > 0 && width < 3840 {
                cmd.args(["--max-size", &width.to_string()]);
            }
            if bitrate > 0 {
                cmd.args(["--video-bit-rate", &bitrate.to_string()]);
            }
            if let Some(px) = opts.pos_x {
                cmd.args(["--window-x", &px.to_string()]);
            }
            if let Some(py) = opts.pos_y {
                cmd.args(["--window-y", &py.to_string()]);
            }
            if top {
                cmd.arg("--always-on-top");
            }
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| format!("启动 Android scrcpy 失败: {e}"))?
        } else {
            let bin = resolve_ios_scrcpy_bin()
                .ok_or_else(|| "未找到原生 ios-scrcpy 60FPS 投屏引擎二进制文件".to_string())?;
            let mut cmd = command_with_env(&bin);
            if let Some(parent) = bin.parent() {
                cmd.env("DYLD_LIBRARY_PATH", parent);
            }
            cmd.args(["--max-height", &max_h.to_string(), "--title", &title]);
            let use_usb_watch = opts.usb_watch.unwrap_or(false) || dev.usb_watch_only;
            if use_usb_watch {
                cmd.arg("--usb-watch");
            } else {
                if dev.agent_url.is_empty() {
                    return Err("iOS 设备缺少 mu_ios_agent 地址".into());
                }
                cmd.args([
                    "--agent-url",
                    &dev.agent_url,
                    "--fps",
                    &fps.to_string(),
                    "--width",
                    &width.to_string(),
                    "--bitrate",
                    &bitrate.to_string(),
                ]);
                let tok = self.token_for(&dev.id);
                if !tok.is_empty() && !dev.agent_url.starts_with("http://127.0.0.1:") {
                    cmd.args(["--token", &tok]);
                }
                if opts.group_sync.unwrap_or(false) && opts.master_id.as_deref() == Some(dev.id.as_str()) {
                    if let Some(hp) = *self.sync_hub_port.lock().unwrap() {
                        cmd.args(["--sync-hub", &format!("http://127.0.0.1:{hp}/event")]);
                    }
                }
            }
            if let Some(px) = opts.pos_x {
                cmd.args(["--pos-x", &px.to_string()]);
            }
            if let Some(py) = opts.pos_y {
                cmd.args(["--pos-y", &py.to_string()]);
            }
            if top {
                cmd.arg("--always-on-top");
            }
            if inv {
                cmd.arg("--invert-scroll");
            }
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| format!("启动 iOS 60FPS 投屏失败: {e}"))?
        };

        let pid = child.id();
        self.mirrors.lock().unwrap().insert(dev.id.clone(), child);
        Ok(json!({
            "ok": true,
            "id": dev.id,
            "pid": pid,
            "title": title,
            "platform": dev.platform
        }))
    }

    pub fn tile_mirrors(&self, device_ids: Vec<String>, mut opts: MirrorOptions) -> Result<Value, String> {
        let all = self.discover_devices();
        let targets: Vec<FleetDevice> = if device_ids.is_empty() {
            all.into_iter().filter(|d| d.online).collect()
        } else {
            all.into_iter()
                .filter(|d| d.online && device_ids.contains(&d.id))
                .collect()
        };
        if targets.is_empty() {
            return Err("当前没有在线设备可供平铺投屏".into());
        }

        if opts.group_sync.unwrap_or(false) {
            let master = opts
                .master_id
                .clone()
                .unwrap_or_else(|| targets[0].id.clone());
            *self.sync_master.lock().unwrap() = master.clone();
            let followers: Vec<String> = targets
                .iter()
                .filter(|d| d.id != master)
                .map(|d| d.id.clone())
                .collect();
            *self.sync_followers.lock().unwrap() = followers;
            opts.master_id = Some(master);
        } else {
            self.sync_followers.lock().unwrap().clear();
        }

        let cols = 4i32;
        let win_w = 370i32;
        let win_h = 740i32;
        let mut launched = Vec::new();
        for (idx, dev) in targets.iter().enumerate() {
            let col = (idx as i32) % cols;
            let row = (idx as i32) / cols;
            let mut d_opts = opts.clone();
            d_opts.pos_x = Some(40 + col * (win_w + 18));
            d_opts.pos_y = Some(48 + row * (win_h + 36));
            d_opts.max_height = Some(720);
            if let Ok(r) = self.start_mirror(&dev.id, d_opts) {
                launched.push(r);
            }
        }
        Ok(json!({
            "ok": true,
            "count": launched.len(),
            "launched": launched
        }))
    }

    pub fn stop_mirror(&self, device_id: &str) -> Result<Value, String> {
        if let Some(mut child) = self.mirrors.lock().unwrap().remove(device_id) {
            let _ = child.kill();
            let _ = child.wait();
        }
        Ok(json!({"ok": true, "id": device_id}))
    }

    pub fn stop_all_mirrors(&self) -> Result<Value, String> {
        let mut mirrors = self.mirrors.lock().unwrap();
        let count = mirrors.len();
        for (_, mut child) in mirrors.drain() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.sync_followers.lock().unwrap().clear();
        Ok(json!({"ok": true, "stopped": count}))
    }

    pub fn device_act(&self, device_id: &str, action: &str, params: &Value) -> Result<Value, String> {
        let dev = self.resolve_device(if device_id.is_empty() { None } else { Some(device_id) })?;
        if dev.platform == "ios" {
            if dev.agent_url.is_empty() {
                return Err("iOS 免越狱只读投屏模式不支持触控注入，越狱设备请确认 mu_ios_agent 已启动".into());
            }
            let base = dev.agent_url.trim_end_matches('/');
            let tok = self.token_for(&dev.id);
            let post = |path: &str, body: Value| -> Result<Value, String> {
                let mut req = self.http_client.post(format!("{base}{path}")).json(&body);
                if !tok.is_empty() && !base.starts_with("http://127.0.0.1:") {
                    req = req.header("X-Auth-Token", &tok);
                }
                let r = req.send().map_err(|e| e.to_string())?;
                r.json::<Value>().map_err(|e| e.to_string())
            };

            match action {
                "tap" => {
                    let x = params.get("x").and_then(|v| v.as_f64()).unwrap_or(180.0);
                    let y = params.get("y").and_then(|v| v.as_f64()).unwrap_or(360.0);
                    post("/tap", json!({"x": x, "y": y}))
                }
                "long_press" => {
                    let x = params.get("x").and_then(|v| v.as_f64()).unwrap_or(180.0);
                    let y = params.get("y").and_then(|v| v.as_f64()).unwrap_or(360.0);
                    let dur = params.get("duration_ms").and_then(|v| v.as_u64()).unwrap_or(800);
                    post("/long_press", json!({"x": x, "y": y, "duration_ms": dur}))
                }
                "swipe" => {
                    let x1 = params.get("x1").and_then(|v| v.as_f64()).unwrap_or(190.0);
                    let y1 = params.get("y1").and_then(|v| v.as_f64()).unwrap_or(620.0);
                    let x2 = params.get("x2").and_then(|v| v.as_f64()).unwrap_or(190.0);
                    let y2 = params.get("y2").and_then(|v| v.as_f64()).unwrap_or(200.0);
                    let dur = params.get("duration_ms").and_then(|v| v.as_u64()).unwrap_or(280);
                    post("/swipe", json!({"x1": x1, "y1": y1, "x2": x2, "y2": y2, "duration_ms": dur}))
                }
                "type" => {
                    let txt = params.get("text").and_then(|v| v.as_str()).unwrap_or("");
                    post("/type", json!({"text": txt}))
                }
                "press" => {
                    let key = params.get("key").and_then(|v| v.as_str()).unwrap_or("home").to_lowercase();
                    if key == "wake" {
                        post("/wake", json!({}))
                    } else if key == "back" {
                        let mid_y = if dev.screen_height > 0 { (dev.screen_height / 2) as f64 } else { 420.0 };
                        let end_x = if dev.screen_width > 0 { dev.screen_width as f64 * 0.72 } else { 280.0 };
                        post("/swipe", json!({"x1": 6.0, "y1": mid_y, "x2": end_x, "y2": mid_y, "duration_ms": 220}))
                    } else {
                        post("/press", json!({"key": key}))
                    }
                }
                "launch_app" => {
                    let bid = params
                        .get("bundle_id")
                        .or_else(|| params.get("app_id"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    post("/app/launch", json!({"bundle_id": bid}))
                }
                "terminate_app" => {
                    let bid = params
                        .get("bundle_id")
                        .or_else(|| params.get("app_id"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    post("/app/terminate", json!({"bundle_id": bid}))
                }
                other => Err(format!("不支持的 iOS 动作: {other}")),
            }
        } else {
            let adb = which_bin("adb").ok_or_else(|| "未找到 adb 命令".to_string())?;
            let run_adb = |args: &[&str]| -> Result<String, String> {
                let out = command_with_env(&adb)
                    .arg("-s")
                    .arg(&dev.serial)
                    .args(args)
                    .output()
                    .map_err(|e| e.to_string())?;
                Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
            };
            match action {
                "tap" => {
                    let x = params.get("x").and_then(|v| v.as_i64()).unwrap_or(540).to_string();
                    let y = params.get("y").and_then(|v| v.as_i64()).unwrap_or(1200).to_string();
                    run_adb(&["shell", "input", "tap", &x, &y])?;
                    Ok(json!({"ok": true, "action": "tap"}))
                }
                "long_press" => {
                    let x = params.get("x").and_then(|v| v.as_i64()).unwrap_or(540).to_string();
                    let y = params.get("y").and_then(|v| v.as_i64()).unwrap_or(1200).to_string();
                    let dur = params.get("duration_ms").and_then(|v| v.as_u64()).unwrap_or(800).to_string();
                    run_adb(&["shell", "input", "swipe", &x, &y, &x, &y, &dur])?;
                    Ok(json!({"ok": true, "action": "long_press"}))
                }
                "swipe" => {
                    let x1 = params.get("x1").and_then(|v| v.as_i64()).unwrap_or(540).to_string();
                    let y1 = params.get("y1").and_then(|v| v.as_i64()).unwrap_or(1600).to_string();
                    let x2 = params.get("x2").and_then(|v| v.as_i64()).unwrap_or(540).to_string();
                    let y2 = params.get("y2").and_then(|v| v.as_i64()).unwrap_or(500).to_string();
                    let dur = params.get("duration_ms").and_then(|v| v.as_u64()).unwrap_or(300).to_string();
                    run_adb(&["shell", "input", "swipe", &x1, &y1, &x2, &y2, &dur])?;
                    Ok(json!({"ok": true, "action": "swipe"}))
                }
                "type" => {
                    let txt = params.get("text").and_then(|v| v.as_str()).unwrap_or("");
                    if txt.is_ascii() {
                        let escaped = txt.replace(' ', "%s");
                        run_adb(&["shell", "input", "text", &escaped])?;
                    } else {
                        // Unicode clipboard paste fallback
                        let _ = run_adb(&["shell", "cmd", "clipboard", "set-text", txt]);
                        let _ = run_adb(&["shell", "input", "keyevent", "279"]);
                    }
                    Ok(json!({"ok": true, "action": "type"}))
                }
                "press" => {
                    let key = params.get("key").and_then(|v| v.as_str()).unwrap_or("home").to_lowercase();
                    let code = match key.as_str() {
                        "home" => "3",
                        "back" => "4",
                        "enter" => "66",
                        "backspace" => "67",
                        "wake" => "224",
                        "lock" | "power" => "26",
                        "volume_up" => "24",
                        "volume_down" => "25",
                        "app_switch" | "recent" => "187",
                        _ => "3",
                    };
                    run_adb(&["shell", "input", "keyevent", code])?;
                    Ok(json!({"ok": true, "action": "press", "key": key}))
                }
                "launch_app" => {
                    let pkg = params
                        .get("app_id")
                        .or_else(|| params.get("bundle_id"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    run_adb(&["shell", "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1"])?;
                    Ok(json!({"ok": true, "action": "launch_app", "package": pkg}))
                }
                "terminate_app" => {
                    let pkg = params
                        .get("app_id")
                        .or_else(|| params.get("bundle_id"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    run_adb(&["shell", "am", "force-stop", pkg])?;
                    Ok(json!({"ok": true, "action": "terminate_app", "package": pkg}))
                }
                other => Err(format!("不支持的 Android 动作: {other}")),
            }
        }
    }

    pub fn screen_observe(&self, device_id: Option<&str>, include_b64: bool) -> Result<Value, String> {
        let dev = self.resolve_device(device_id)?;
        let out_dir = std::env::temp_dir().join("muscrcpy_screens");
        let _ = fs::create_dir_all(&out_dir);
        let ts = Local::now().format("%Y%m%d_%H%M%S_%3f");
        let mut frontmost = String::new();
        let mut img_path: Option<PathBuf> = None;

        if dev.platform == "ios" {
            if !dev.agent_url.is_empty() {
                let base = dev.agent_url.trim_end_matches('/');
                let tok = self.token_for(&dev.id);
                let mut req_fm = self.http_client.get(format!("{base}/app/frontmost"));
                let mut req_img = self.http_client.get(format!("{base}/screenshot"));
                if !tok.is_empty() && !base.starts_with("http://127.0.0.1:") {
                    req_fm = req_fm.header("X-Auth-Token", &tok);
                    req_img = req_img.header("X-Auth-Token", &tok);
                }
                if let Ok(r) = req_fm.send() {
                    if let Ok(v) = r.json::<Value>() {
                        frontmost = v
                            .get("bundle_id")
                            .and_then(|s| s.as_str())
                            .unwrap_or("")
                            .to_string();
                    }
                }
                if let Ok(r) = req_img.send() {
                    if r.status().is_success() {
                        let ct = r
                            .headers()
                            .get("content-type")
                            .and_then(|h| h.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        if let Ok(bytes) = r.bytes() {
                            if !bytes.is_empty() {
                                let ext = if ct.contains("png") { "png" } else { "jpg" };
                                let p = out_dir.join(format!("ios_{ts}.{ext}"));
                                if fs::write(&p, &bytes).is_ok() {
                                    img_path = Some(p);
                                }
                            }
                        }
                    }
                }
            }
        } else if let Some(adb) = which_bin("adb") {
            let p = out_dir.join(format!("android_{ts}.png"));
            if let Ok(out) = command_with_env(&adb)
                .args(["-s", &dev.serial, "exec-out", "screencap", "-p"])
                .output()
            {
                if out.status.success() && out.stdout.len() > 128 {
                    if fs::write(&p, &out.stdout).is_ok() {
                        img_path = Some(p);
                    }
                }
            }
            if let Ok(out) = command_with_env(&adb)
                .args([
                    "-s",
                    &dev.serial,
                    "shell",
                    "dumpsys activity activities | grep -E 'topResumedActivity|mResumedActivity' | head -n 3",
                ])
                .output()
            {
                frontmost = String::from_utf8_lossy(&out.stdout).trim().to_string();
            }
        }

        let b64 = if include_b64 {
            img_path
                .as_ref()
                .and_then(|p| fs::read(p).ok())
                .map(|b| base64::engine::general_purpose::STANDARD.encode(b))
                .unwrap_or_default()
        } else {
            String::new()
        };

        Ok(json!({
            "ok": img_path.is_some(),
            "device_id": dev.id,
            "platform": dev.platform,
            "alias": dev.alias,
            "screen_width": dev.screen_width,
            "screen_height": dev.screen_height,
            "frontmost": frontmost,
            "screenshot_path": img_path.map(|p| p.to_string_lossy().to_string()).unwrap_or_default(),
            "image_base64": b64,
        }))
    }

    pub fn list_apps(&self, device_id: Option<&str>) -> Result<Value, String> {
        let dev = self.resolve_device(device_id)?;
        if dev.platform == "android" {
            let adb = which_bin("adb").ok_or_else(|| "未找到 adb 命令".to_string())?;
            let out = command_with_env(&adb)
                .args(["-s", &dev.serial, "shell", "pm", "list", "packages", "-3"])
                .output()
                .map_err(|e| e.to_string())?;
            let pkgs: Vec<Value> = String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter_map(|ln| ln.trim().strip_prefix("package:"))
                .map(|p| json!({"app_id": p, "name": p}))
                .collect();
            Ok(json!({"ok": true, "platform": "android", "count": pkgs.len(), "apps": pkgs}))
        } else {
            if let Some(frida_ps) = which_bin("frida-ps") {
                let mut cmd = command_with_env(&frida_ps);
                if !dev.udid.is_empty() {
                    cmd.args(["-D", &dev.udid, "-ai"]);
                } else {
                    cmd.arg("-Uai");
                }
                if let Ok(out) = cmd.output() {
                    if out.status.success() {
                        let mut apps = Vec::new();
                        for ln in String::from_utf8_lossy(&out.stdout).lines() {
                            let t = ln.trim();
                            if t.is_empty() || t.to_lowercase().starts_with("pid ") || t.starts_with('-') {
                                continue;
                            }
                            let cols: Vec<&str> = t.split("  ").map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
                            if cols.len() >= 3 {
                                apps.push(json!({
                                    "pid": cols[0].parse::<u32>().ok(),
                                    "name": cols[1],
                                    "bundle_id": cols[2],
                                }));
                            }
                        }
                        return Ok(json!({"ok": true, "platform": "ios", "source": "frida-ps", "count": apps.len(), "apps": apps}));
                    }
                }
            }
            if !dev.agent_url.is_empty() {
                let base = dev.agent_url.trim_end_matches('/');
                let tok = self.token_for(&dev.id);
                let mut req = self.http_client.get(format!("{base}/app/frontmost"));
                if !tok.is_empty() && !base.starts_with("http://127.0.0.1:") {
                    req = req.header("X-Auth-Token", &tok);
                }
                if let Ok(r) = req.send() {
                    if let Ok(v) = r.json::<Value>() {
                        return Ok(json!({"ok": true, "platform": "ios", "source": "mu_ios_agent_frontmost", "frontmost": v}));
                    }
                }
            }
            Err("未找到 frida-ps 或 USB 连接，无法枚举全部 iOS 应用".into())
        }
    }

    pub fn install_package(&self, device_ids: Vec<String>, pkg_path: &str) -> Result<Value, String> {
        let path = Path::new(pkg_path.trim());
        if !path.is_file() {
            return Err(format!("安装包文件不存在: {pkg_path}"));
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();
        if ext != "apk" && ext != "ipa" {
            return Err("仅支持 .apk (Android) 或 .ipa (iOS) 安装包".into());
        }

        let all = self.discover_devices();
        let targets: Vec<FleetDevice> = all
            .into_iter()
            .filter(|d| {
                d.online
                    && (device_ids.is_empty() || device_ids.contains(&d.id))
                    && ((ext == "apk" && d.platform == "android") || (ext == "ipa" && d.platform == "ios"))
            })
            .collect();
        if targets.is_empty() {
            return Err(format!(
                "未找到在线且平台匹配的 {} 设备",
                if ext == "apk" { "Android" } else { "iOS" }
            ));
        }

        let mut results = Vec::new();
        for dev in targets {
            if ext == "apk" {
                let Some(adb) = which_bin("adb") else {
                    results.push(json!({"device": dev.alias, "ok": false, "error": "未找到 adb"}));
                    continue;
                };
                let out = command_with_env(&adb)
                    .args(["-s", &dev.serial, "install", "-r", "-d", pkg_path])
                    .output()
                    .map_err(|e| e.to_string())?;
                let combined = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                if out.status.success() && combined.contains("Success") {
                    results.push(json!({"device": dev.alias, "ok": true, "message": "APK 安装成功"}));
                } else {
                    // MIUI / Root pm install fallback
                    let remote = "/data/local/tmp/muscrcpy_install.apk";
                    let _ = command_with_env(&adb).args(["-s", &dev.serial, "push", pkg_path, remote]).output();
                    let su_ins = command_with_env(&adb)
                        .args(["-s", &dev.serial, "shell", &format!("su -c 'pm install -r -d {remote} && rm -f {remote}'")])
                        .output();
                    if let Ok(r2) = su_ins {
                        let c2 = String::from_utf8_lossy(&r2.stdout).to_string();
                        if c2.contains("Success") {
                            results.push(json!({"device": dev.alias, "ok": true, "message": "APK 通过 Root 静默安装成功"}));
                            continue;
                        }
                    }
                    results.push(json!({"device": dev.alias, "ok": false, "error": combined.trim()}));
                }
            } else {
                // iOS .ipa installation requires USB UDID
                let udid = if !dev.udid.is_empty() {
                    dev.udid.clone()
                } else {
                    list_usb_ios_devices()
                        .first()
                        .map(|u| u.udid.clone())
                        .unwrap_or_default()
                };
                if udid.is_empty() {
                    results.push(json!({
                        "device": dev.alias,
                        "ok": false,
                        "error": "安装 .ipa 需要插上 USB 数据线（Wi-Fi 模式不支持 lockdownd 安装）"
                    }));
                    continue;
                }
                if let Some(ideviceinstaller) = which_bin("ideviceinstaller") {
                    if let Ok(out) = command_with_env(ideviceinstaller)
                        .args(["-u", &udid, "-i", pkg_path])
                        .output()
                    {
                        let txt = format!(
                            "{}\n{}",
                            String::from_utf8_lossy(&out.stdout),
                            String::from_utf8_lossy(&out.stderr)
                        );
                        if out.status.success() && (txt.contains("Complete") || txt.contains("Installed")) {
                            results.push(json!({"device": dev.alias, "ok": true, "message": "IPA 安装完成"}));
                            continue;
                        }
                    }
                }
                if let Some(pmd3) = which_bin("pymobiledevice3") {
                    // Try subcommand --udid first (pymobiledevice3 v4+), then top-level fallback
                    let mut out = command_with_env(&pmd3)
                        .args(["apps", "install", "--udid", &udid, pkg_path])
                        .output()
                        .map_err(|e| e.to_string())?;
                    let mut err_s = String::from_utf8_lossy(&out.stderr).to_string();
                    if !out.status.success() && err_s.contains("No such option: --udid") {
                        out = command_with_env(&pmd3)
                            .args(["--udid", &udid, "apps", "install", pkg_path])
                            .output()
                            .map_err(|e| e.to_string())?;
                        err_s = String::from_utf8_lossy(&out.stderr).to_string();
                    }
                    if out.status.success() && !err_s.to_lowercase().contains("error") {
                        results.push(json!({"device": dev.alias, "ok": true, "message": "IPA 安装完成"}));
                    } else {
                        results.push(json!({"device": dev.alias, "ok": false, "error": err_s.trim()}));
                    }
                } else {
                    results.push(json!({"device": dev.alias, "ok": false, "error": "未找到 pymobiledevice3 或 ideviceinstaller"}));
                }
            }
        }
        let all_ok = results.iter().all(|r| r.get("ok").and_then(|b| b.as_bool()) == Some(true));
        Ok(json!({"ok": all_ok, "results": results}))
    }

    pub fn start_recording(&self, device_id: &str) -> Result<Value, String> {
        let dev = self.resolve_device(Some(device_id))?;
        if self.recorders.lock().unwrap().contains_key(&dev.id) {
            return Err("该设备已在录制中".into());
        }
        let desktop = dirs::desktop_dir().unwrap_or_else(home_dir);
        let safe_alias: String = dev
            .alias
            .chars()
            .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        let ts = Local::now().format("%Y%m%d_%H%M%S");
        let out_mp4 = desktop.join(format!("MuScrcpy_{safe_alias}_{ts}.mp4"));

        if dev.platform == "android" {
            let scrcpy = which_bin("scrcpy").ok_or_else(|| "未找到 scrcpy，无法录制 Android 屏幕".to_string())?;
            let has_ffmpeg = which_bin("ffmpeg").is_some();
            let (rec_fmt, rec_target, tmp_mkv) = if has_ffmpeg {
                let mkv = out_mp4.with_extension("tmp.mkv");
                ("mkv", mkv.clone(), Some(mkv))
            } else {
                ("mp4", out_mp4.clone(), None)
            };
            let child = command_with_env(&scrcpy)
                .args([
                    "-s",
                    &dev.serial,
                    "--no-playback",
                    "--no-audio",
                    &format!("--record-format={rec_fmt}"),
                    "--record",
                    &rec_target.to_string_lossy(),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| format!("启动 Android 录屏失败: {e}"))?;
            self.recorders.lock().unwrap().insert(
                dev.id.clone(),
                ActiveRecorder {
                    platform: "android".into(),
                    output_path: out_mp4.clone(),
                    temp_mkv: tmp_mkv,
                    stop_flag: Arc::new(AtomicBool::new(false)),
                    child: Some(child),
                    worker: None,
                },
            );
        } else {
            let ffmpeg = which_bin("ffmpeg").ok_or_else(|| "录制 iOS MP4 需要本机安装 ffmpeg (`brew install ffmpeg`)".to_string())?;
            if dev.agent_url.is_empty() {
                return Err("该 iOS 设备未启动 mu_ios_agent，无法录制 H.264 视频流".into());
            }
            let host_port = dev
                .agent_url
                .trim_start_matches("http://")
                .trim_start_matches("https://")
                .trim_end_matches('/')
                .to_string();
            let tok = self.token_for(&dev.id);
            let stop_flag = Arc::new(AtomicBool::new(false));
            let stop_clone = Arc::clone(&stop_flag);
            let out_clone = out_mp4.clone();

            let worker = thread::spawn(move || {
                let Ok(mut ff) = command_with_env(&ffmpeg)
                    .args([
                        "-y",
                        "-hide_banner",
                        "-loglevel",
                        "error",
                        "-f",
                        "h264",
                        "-r",
                        "60",
                        "-i",
                        "pipe:0",
                        "-c:v",
                        "copy",
                        "-movflags",
                        "+faststart",
                        &out_clone.to_string_lossy(),
                    ])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                else {
                    return;
                };
                if let Ok(mut sock) = TcpStream::connect(&host_port) {
                    let _ = sock.set_read_timeout(Some(Duration::from_millis(800)));
                    let auth = if !tok.is_empty() && !host_port.starts_with("127.0.0.1:") {
                        format!("X-Auth-Token: {tok}\r\n")
                    } else {
                        String::new()
                    };
                    let req = format!(
                        "GET /stream/h264?raw=1&fps=60&width=1080&bitrate=12000000 HTTP/1.1\r\nHost: {host_port}\r\n{auth}Connection: close\r\n\r\n"
                    );
                    if sock.write_all(req.as_bytes()).is_ok() {
                        let mut hdr = Vec::new();
                        let mut chunk = [0u8; 4096];
                        let mut sep_pos = None;
                        while hdr.len() < 8192 && !stop_clone.load(Ordering::Relaxed) {
                            if let Ok(n) = sock.read(&mut chunk) {
                                if n == 0 {
                                    break;
                                }
                                hdr.extend_from_slice(&chunk[..n]);
                                if let Some(p) = hdr.windows(4).position(|w| w == b"\r\n\r\n") {
                                    sep_pos = Some(p + 4);
                                    break;
                                }
                            }
                        }
                        if let (Some(start), Some(mut stdin)) = (sep_pos, ff.stdin.take()) {
                            if start < hdr.len() {
                                let _ = stdin.write_all(&hdr[start..]);
                            }
                            let mut buf = [0u8; 65536];
                            while !stop_clone.load(Ordering::Relaxed) {
                                match sock.read(&mut buf) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        if stdin.write_all(&buf[..n]).is_err() {
                                            break;
                                        }
                                    }
                                    Err(ref e)
                                        if e.kind() == std::io::ErrorKind::WouldBlock
                                            || e.kind() == std::io::ErrorKind::TimedOut =>
                                    {
                                        continue;
                                    }
                                    Err(_) => break,
                                }
                            }
                            drop(stdin);
                        }
                    }
                }
                let _ = ff.wait();
            });

            self.recorders.lock().unwrap().insert(
                dev.id.clone(),
                ActiveRecorder {
                    platform: "ios".into(),
                    output_path: out_mp4.clone(),
                    temp_mkv: None,
                    stop_flag,
                    child: None,
                    worker: Some(worker),
                },
            );
        }

        Ok(json!({
            "ok": true,
            "id": dev.id,
            "output_path": out_mp4.to_string_lossy()
        }))
    }

    pub fn stop_recording(&self, device_id: &str) -> Result<Value, String> {
        let Some(mut rec) = self.recorders.lock().unwrap().remove(device_id) else {
            return Err("该设备当前未在录制".into());
        };
        rec.stop_flag.store(true, Ordering::Relaxed);
        if let Some(mut child) = rec.child.take() {
            #[cfg(unix)]
            {
                let _ = command_with_env("kill")
                    .args(["-INT", &child.id().to_string()])
                    .output();
                thread::sleep(Duration::from_millis(600));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(w) = rec.worker.take() {
            let _ = w.join();
        }
        if rec.platform == "android" {
            if let (Some(mkv), Some(ffmpeg)) = (rec.temp_mkv.as_ref(), which_bin("ffmpeg")) {
                if mkv.is_file() {
                    let _ = command_with_env(ffmpeg)
                        .args([
                            "-y",
                            "-hide_banner",
                            "-loglevel",
                            "error",
                            "-i",
                            &mkv.to_string_lossy(),
                            "-c",
                            "copy",
                            "-movflags",
                            "+faststart",
                            &rec.output_path.to_string_lossy(),
                        ])
                        .output();
                    let _ = fs::remove_file(mkv);
                }
            }
        }
        Ok(json!({
            "ok": rec.output_path.is_file(),
            "output_path": rec.output_path.to_string_lossy()
        }))
    }

    pub fn frida_dump_ipa(
        &self,
        device_id: Option<&str>,
        bundle_id: Option<&str>,
        frida_host: Option<&str>,
    ) -> Result<Value, String> {
        let dev = self.resolve_device(device_id)?;
        if dev.platform != "ios" {
            return Err("一键 Frida 砸壳仅适用于越狱 iOS 设备".into());
        }
        let script = resolve_frida_dump_script()
            .ok_or_else(|| "未找到 frida_dump_ipa.py 砸壳脚本".to_string())?;
        let envs = discover_frida_pythons();
        if envs.is_empty() {
            return Err("本机未检测到安装了 `frida` 模块的 Python 环境 (`pip install frida`)".into());
        }

        let mut target_bid = bundle_id.unwrap_or("").trim().to_string();
        if target_bid.is_empty() && !dev.agent_url.is_empty() {
            let base = dev.agent_url.trim_end_matches('/');
            let tok = self.token_for(&dev.id);
            let mut req = self.http_client.get(format!("{base}/app/frontmost"));
            if !tok.is_empty() && !base.starts_with("http://127.0.0.1:") {
                req = req.header("X-Auth-Token", &tok);
            }
            if let Ok(r) = req.send() {
                if let Ok(v) = r.json::<Value>() {
                    target_bid = v
                        .get("bundle_id")
                        .and_then(|s| s.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_string();
                }
            }
        }
        if target_bid.is_empty() || target_bid == "com.apple.springboard" {
            return Err("未检测到前台第三方 App，请先在 iPhone 上打开要砸壳的目标 App 或手动输入 Bundle ID".into());
        }

        let mut host_arg = frida_host.unwrap_or("").trim().to_string();
        if host_arg.is_empty() && dev.udid.is_empty() && !dev.wifi_ip.is_empty() {
            // Probe remote frida-server on Wi-Fi IP:27042
            let cand = format!("{}:27042", dev.wifi_ip);
            if let Ok(addr) = cand.parse() {
                if TcpStream::connect_timeout(&addr, Duration::from_millis(700)).is_ok() {
                    host_arg = cand;
                }
            }
            if host_arg.is_empty() && list_usb_ios_devices().is_empty() {
                return Err(format!(
                    "Frida 砸壳需要插上 USB 数据线，或在手机终端启动 `frida-server -l 0.0.0.0:27042`（当前未插线且 {}:27042 未开放）",
                    dev.wifi_ip
                ));
            }
        }

        let out_dir = dirs::desktop_dir()
            .unwrap_or_else(home_dir)
            .join("MuScrcpy_Dumps");
        let _ = fs::create_dir_all(&out_dir);
        let out_ipa = out_dir.join(format!("{target_bid}_decrypted.ipa"));

        let mut last_err = String::new();
        for env_py in &envs {
            let mut cmd = command_with_env(&env_py.python);
            cmd.arg(&script)
                .args(["--bundle-id", &target_bid, "--output", &out_ipa.to_string_lossy()]);
            if !host_arg.is_empty() {
                cmd.args(["--host", &host_arg]);
            } else if !dev.udid.is_empty() {
                cmd.args(["--udid", &dev.udid]);
            }
            let out = cmd.output().map_err(|e| e.to_string())?;
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if out.status.success() && out_ipa.is_file() {
                let parsed = serde_json::from_str::<Value>(&stdout).unwrap_or_else(|_| {
                    json!({
                        "ok": true,
                        "bundle_id": target_bid,
                        "ipa_path": out_ipa.to_string_lossy()
                    })
                });
                return Ok(parsed);
            }
            last_err = if !stdout.is_empty() { stdout } else { stderr };
            // Retry next Frida major version if protocol mismatch
            if !last_err.to_lowercase().contains("protocol") && !last_err.to_lowercase().contains("incompatible") {
                break;
            }
        }
        Err(format!("Frida 砸壳失败: {last_err}"))
    }

    pub fn shutdown(&self) {
        let _ = self.stop_all_mirrors();
        let rec_ids: Vec<String> = self.recorders.lock().unwrap().keys().cloned().collect();
        for id in rec_ids {
            let _ = self.stop_recording(&id);
        }
        for (_, b) in self.usb_bridges.lock().unwrap().drain() {
            b.stop_flag.store(true, Ordering::Relaxed);
        }
    }
}
