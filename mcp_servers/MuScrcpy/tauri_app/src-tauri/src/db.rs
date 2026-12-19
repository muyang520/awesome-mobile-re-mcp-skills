use crate::path_env::home_dir;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

pub struct AppDatabase {
    conn: Mutex<Connection>,
    pub path: PathBuf,
}

pub fn db_file_path() -> PathBuf {
    let dir = home_dir().join(".muscrcpy");
    let _ = fs::create_dir_all(&dir);
    dir.join("muscrcpy.db")
}

pub fn db() -> &'static AppDatabase {
    static INSTANCE: OnceLock<AppDatabase> = OnceLock::new();
    INSTANCE.get_or_init(|| {
        let path = db_file_path();
        let conn = Connection::open(&path).expect("failed to open ~/.muscrcpy/muscrcpy.db");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        let _ = conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS fleet_devices (
                id TEXT PRIMARY KEY,
                platform TEXT NOT NULL,
                udid TEXT NOT NULL DEFAULT '',
                serial TEXT NOT NULL DEFAULT '',
                alias TEXT NOT NULL DEFAULT '',
                name TEXT NOT NULL DEFAULT '',
                model TEXT NOT NULL DEFAULT '',
                os_version TEXT NOT NULL DEFAULT '',
                jb_scheme TEXT NOT NULL DEFAULT '',
                wifi_ip TEXT NOT NULL DEFAULT '',
                wifi_port INTEGER NOT NULL DEFAULT 0,
                agent_url TEXT NOT NULL DEFAULT '',
                token TEXT NOT NULL DEFAULT '',
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS proxy_rewrite_rules (
                id TEXT PRIMARY KEY,
                sort_order INTEGER NOT NULL DEFAULT 0,
                rule_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ai_providers (
                id TEXT PRIMARY KEY,
                engine TEXT NOT NULL,
                name TEXT NOT NULL,
                kind TEXT NOT NULL,
                protocol TEXT NOT NULL,
                base_url TEXT NOT NULL,
                api_key TEXT NOT NULL DEFAULT '',
                default_model TEXT NOT NULL DEFAULT '',
                opus_model TEXT NOT NULL DEFAULT '',
                sonnet_model TEXT NOT NULL DEFAULT '',
                haiku_model TEXT NOT NULL DEFAULT '',
                models_json TEXT NOT NULL DEFAULT '[]',
                notes TEXT NOT NULL DEFAULT '',
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ai_custom_mcps (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                transport TEXT NOT NULL,
                url TEXT NOT NULL DEFAULT '',
                command TEXT NOT NULL DEFAULT '',
                args_json TEXT NOT NULL DEFAULT '[]',
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ai_conversations (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                pinned INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                cli TEXT NOT NULL,
                provider_id TEXT NOT NULL DEFAULT '',
                model TEXT NOT NULL DEFAULT '',
                effort TEXT NOT NULL DEFAULT '',
                cli_session_id TEXT NOT NULL DEFAULT '',
                target_device TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT 'muscrcpy',
                messages_json TEXT NOT NULL DEFAULT '[]'
            );

            CREATE TABLE IF NOT EXISTS ai_deleted_sessions (
                session_key TEXT PRIMARY KEY,
                deleted_at INTEGER NOT NULL
            );
            ",
        );

        let database = AppDatabase {
            conn: Mutex::new(conn),
            path,
        };
        database.run_legacy_migrations_once();
        database
    })
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

impl AppDatabase {
    pub fn with_conn<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&Connection) -> R,
    {
        let guard = self.conn.lock().unwrap();
        f(&guard)
    }

    pub fn get_setting(&self, key: &str) -> Option<Value> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT value_json FROM app_settings WHERE key = ?1",
                params![key],
                |row| row.get::<_, String>(0),
            )
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        })
    }

    pub fn set_setting(&self, key: &str, val: &Value) {
        let s = serde_json::to_string(val).unwrap_or_else(|_| "null".to_string());
        let ts = now_ms();
        self.with_conn(|conn| {
            let _ = conn.execute(
                "INSERT INTO app_settings (key, value_json, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
                params![key, s, ts],
            );
        });
    }

    pub fn set_settings_batch(&self, map: &serde_json::Map<String, Value>) {
        let ts = now_ms();
        self.with_conn(|conn| {
            for (k, v) in map {
                let s = serde_json::to_string(v).unwrap_or_else(|_| "null".to_string());
                let _ = conn.execute(
                    "INSERT INTO app_settings (key, value_json, updated_at)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
                    params![k, s, ts],
                );
            }
        });
    }

    pub fn get_all_settings(&self) -> Value {
        let mut out = default_ui_settings();
        self.with_conn(|conn| {
            if let Ok(mut stmt) = conn.prepare("SELECT key, value_json FROM app_settings") {
                if let Ok(rows) = stmt.query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                }) {
                    if let Some(obj) = out.as_object_mut() {
                        for r in rows.flatten() {
                            if let Ok(v) = serde_json::from_str::<Value>(&r.1) {
                                obj.insert(r.0, v);
                            }
                        }
                    }
                }
            }
        });
        out
    }

    // ──────────────── Fleet Devices SQLite Persistence ────────────────

    pub fn load_fleet_devices_map(&self) -> HashMap<String, Value> {
        let mut map = HashMap::new();
        self.with_conn(|conn| {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT id, platform, udid, serial, alias, name, model, os_version, jb_scheme, wifi_ip, wifi_port, agent_url, token
                 FROM fleet_devices ORDER BY updated_at DESC",
            ) {
                if let Ok(rows) = stmt.query_map([], |row| {
                    let id: String = row.get(0)?;
                    let val = json!({
                        "id": id,
                        "platform": row.get::<_, String>(1)?,
                        "udid": row.get::<_, String>(2)?,
                        "serial": row.get::<_, String>(3)?,
                        "alias": row.get::<_, String>(4)?,
                        "name": row.get::<_, String>(5)?,
                        "model": row.get::<_, String>(6)?,
                        "os_version": row.get::<_, String>(7)?,
                        "ios_version": row.get::<_, String>(7)?,
                        "jb_scheme": row.get::<_, String>(8)?,
                        "wifi_ip": row.get::<_, String>(9)?,
                        "wifi_port": row.get::<_, i64>(10)?,
                        "agent_url": row.get::<_, String>(11)?,
                        "token": row.get::<_, String>(12)?,
                    });
                    Ok((id, val))
                }) {
                    for (id, v) in rows.flatten() {
                        map.insert(id, v);
                    }
                }
            }
        });
        map
    }

    pub fn upsert_fleet_device(&self, entry: &Value) {
        let Some(id) = entry.get("id").and_then(|s| s.as_str()).filter(|s| !s.is_empty()) else {
            return;
        };
        let str_field = |k: &str| -> String {
            entry
                .get(k)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        let os_ver = {
            let o = str_field("os_version");
            if o.is_empty() {
                str_field("ios_version")
            } else {
                o
            }
        };
        let port = entry
            .get("wifi_port")
            .and_then(|n| n.as_i64())
            .unwrap_or(0);
        let ts = now_ms();

        self.with_conn(|conn| {
            let _ = conn.execute(
                "INSERT INTO fleet_devices (
                    id, platform, udid, serial, alias, name, model, os_version, jb_scheme, wifi_ip, wifi_port, agent_url, token, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                 ON CONFLICT(id) DO UPDATE SET
                    platform = CASE WHEN excluded.platform != '' THEN excluded.platform ELSE fleet_devices.platform END,
                    udid = CASE WHEN excluded.udid != '' THEN excluded.udid ELSE fleet_devices.udid END,
                    serial = CASE WHEN excluded.serial != '' THEN excluded.serial ELSE fleet_devices.serial END,
                    alias = excluded.alias,
                    name = CASE WHEN excluded.name != '' THEN excluded.name ELSE fleet_devices.name END,
                    model = CASE WHEN excluded.model != '' THEN excluded.model ELSE fleet_devices.model END,
                    os_version = CASE WHEN excluded.os_version != '' THEN excluded.os_version ELSE fleet_devices.os_version END,
                    jb_scheme = CASE WHEN excluded.jb_scheme != '' THEN excluded.jb_scheme ELSE fleet_devices.jb_scheme END,
                    wifi_ip = CASE WHEN excluded.wifi_ip != '' THEN excluded.wifi_ip ELSE fleet_devices.wifi_ip END,
                    wifi_port = CASE WHEN excluded.wifi_port > 0 THEN excluded.wifi_port ELSE fleet_devices.wifi_port END,
                    agent_url = CASE WHEN excluded.agent_url != '' THEN excluded.agent_url ELSE fleet_devices.agent_url END,
                    token = CASE WHEN excluded.token != '' THEN excluded.token ELSE fleet_devices.token END,
                    updated_at = excluded.updated_at",
                params![
                    id,
                    str_field("platform"),
                    str_field("udid"),
                    str_field("serial"),
                    str_field("alias"),
                    str_field("name"),
                    str_field("model"),
                    os_ver,
                    str_field("jb_scheme"),
                    str_field("wifi_ip"),
                    port,
                    str_field("agent_url"),
                    str_field("token"),
                    ts
                ],
            );
        });
    }

    pub fn delete_fleet_device(&self, id: &str, agent_url: Option<&str>) {
        self.with_conn(|conn| {
            let _ = conn.execute("DELETE FROM fleet_devices WHERE id = ?1", params![id]);
            if let Some(u) = agent_url.filter(|s| !s.is_empty()) {
                let _ = conn.execute(
                    "DELETE FROM fleet_devices WHERE agent_url = ?1",
                    params![u],
                );
            }
        });
    }

    // ──────────────── MuProxy Rewrite Rules SQLite Persistence ────────────────

    pub fn load_rewrite_rules(&self) -> Vec<Value> {
        let mut out = Vec::new();
        self.with_conn(|conn| {
            if let Ok(mut stmt) =
                conn.prepare("SELECT rule_json FROM proxy_rewrite_rules ORDER BY sort_order ASC")
            {
                if let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0)) {
                    for s in rows.flatten() {
                        if let Ok(v) = serde_json::from_str::<Value>(&s) {
                            out.push(v);
                        }
                    }
                }
            }
        });
        out
    }

    pub fn save_rewrite_rules(&self, rules: &[Value]) {
        let ts = now_ms();
        self.with_conn(|conn| {
            let _ = conn.execute("DELETE FROM proxy_rewrite_rules", []);
            for (idx, r) in rules.iter().enumerate() {
                let id = r
                    .get("id")
                    .and_then(|s| s.as_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("rw-{ts}-{idx}"));
                let raw = serde_json::to_string(r).unwrap_or_else(|_| "{}".into());
                let _ = conn.execute(
                    "INSERT INTO proxy_rewrite_rules (id, sort_order, rule_json, updated_at)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![id, idx as i64, raw, ts],
                );
            }
        });
    }

    // ──────────────── One-time Automatic Migration from Legacy JSON Files ────────────────

    fn run_legacy_migrations_once(&self) {
        if self
            .get_setting("_sqlite_migrated_v1")
            .and_then(|v| v.as_bool())
            == Some(true)
        {
            return;
        }

        let home = home_dir();

        // 1. Migrate ~/.ios_re_fleet.json & ~/.ios_re_wifi.json
        let fleet_json = home.join(".ios_re_fleet.json");
        if let Ok(raw) = fs::read_to_string(&fleet_json) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if let Some(devs) = v.get("devices").and_then(|d| d.as_object()) {
                    for (k, dv) in devs {
                        let mut cloned = dv.clone();
                        if let Some(obj) = cloned.as_object_mut() {
                            obj.entry("id").or_insert_with(|| json!(k));
                        }
                        self.upsert_fleet_device(&cloned);
                    }
                }
            }
        }
        let legacy_wifi = home.join(".ios_re_wifi.json");
        if let Ok(raw) = fs::read_to_string(&legacy_wifi) {
            if let Ok(leg) = serde_json::from_str::<Value>(&raw) {
                if let Some(url) = leg.get("agent_url").and_then(|u| u.as_str()) {
                    if !url.trim().is_empty() {
                        let udid = leg
                            .get("udid")
                            .and_then(|u| u.as_str())
                            .unwrap_or("")
                            .trim();
                        let key = if !udid.is_empty() {
                            udid.to_string()
                        } else {
                            format!(
                                "wifi-{}",
                                url.trim_start_matches("http://")
                                    .split(':')
                                    .next()
                                    .unwrap_or("ios")
                            )
                        };
                        self.upsert_fleet_device(&json!({
                            "id": key,
                            "platform": "ios",
                            "udid": udid,
                            "alias": leg.get("alias").and_then(|a| a.as_str()).unwrap_or("iPhone-WiFi"),
                            "agent_url": url.trim_end_matches('/'),
                            "token": leg.get("token").and_then(|t| t.as_str()).unwrap_or(""),
                        }));
                    }
                }
            }
        }

        // 2. Migrate ~/.muscrcpy/ai_hub.json if present
        let hub_json = home.join(".muscrcpy/ai_hub.json");
        if let Ok(raw) = fs::read_to_string(&hub_json) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if let Some(eng) = v.get("active_engine").and_then(|s| s.as_str()) {
                    self.set_setting("ai_active_engine", &json!(eng));
                }
                if let Some(ap) = v.get("active_providers") {
                    self.set_setting("ai_active_providers", ap);
                }
                if let Some(sp) = v.get("custom_system_prompt") {
                    self.set_setting("ai_custom_system_prompt", sp);
                }
                if let Some(aa) = v.get("auto_approve_tools") {
                    self.set_setting("ai_auto_approve_tools", aa);
                }
                if let Some(provs) = v.get("providers").and_then(|a| a.as_array()) {
                    let ts = now_ms();
                    self.with_conn(|conn| {
                        for p in provs {
                            let id = p.get("id").and_then(|s| s.as_str()).unwrap_or("");
                            if id.is_empty() {
                                continue;
                            }
                            let models_s = serde_json::to_string(
                                p.get("models").unwrap_or(&json!([])),
                            )
                            .unwrap_or_else(|_| "[]".into());
                            let _ = conn.execute(
                                "INSERT OR REPLACE INTO ai_providers (
                                    id, engine, name, kind, protocol, base_url, api_key, default_model,
                                    opus_model, sonnet_model, haiku_model, models_json, notes, updated_at
                                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                                params![
                                    id,
                                    p.get("engine").and_then(|s| s.as_str()).unwrap_or("claude"),
                                    p.get("name").and_then(|s| s.as_str()).unwrap_or(id),
                                    p.get("kind").and_then(|s| s.as_str()).unwrap_or("custom"),
                                    p.get("protocol").and_then(|s| s.as_str()).unwrap_or("anthropic"),
                                    p.get("base_url").and_then(|s| s.as_str()).unwrap_or(""),
                                    p.get("api_key").and_then(|s| s.as_str()).unwrap_or(""),
                                    p.get("default_model").and_then(|s| s.as_str()).unwrap_or(""),
                                    p.get("opus_model").and_then(|s| s.as_str()).unwrap_or(""),
                                    p.get("sonnet_model").and_then(|s| s.as_str()).unwrap_or(""),
                                    p.get("haiku_model").and_then(|s| s.as_str()).unwrap_or(""),
                                    models_s,
                                    p.get("notes").and_then(|s| s.as_str()).unwrap_or(""),
                                    ts
                                ],
                            );
                        }
                    });
                }
            }
        }

        // 3. Migrate ~/.muscrcpy/conversations/*.json if present
        let conv_dir = home.join(".muscrcpy/conversations");
        if let Ok(entries) = fs::read_dir(&conv_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                let fname = entry.file_name().to_string_lossy().to_string();
                if fname == "_deleted_ids.json" {
                    if let Ok(raw) = fs::read_to_string(&p) {
                        if let Ok(ids) = serde_json::from_str::<Vec<String>>(&raw) {
                            let ts = now_ms();
                            self.with_conn(|conn| {
                                for k in ids {
                                    let _ = conn.execute(
                                        "INSERT OR IGNORE INTO ai_deleted_sessions (session_key, deleted_at) VALUES (?1, ?2)",
                                        params![k, ts],
                                    );
                                }
                            });
                        }
                    }
                    continue;
                }
                if fname.starts_with('_') || !fname.ends_with(".json") {
                    continue;
                }
                if let Ok(raw) = fs::read_to_string(&p) {
                    if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                        let id = v.get("id").and_then(|s| s.as_str()).unwrap_or("");
                        if id.is_empty() {
                            continue;
                        }
                        let msgs_s = serde_json::to_string(
                            v.get("messages").unwrap_or(&json!([])),
                        )
                        .unwrap_or_else(|_| "[]".into());
                        self.with_conn(|conn| {
                            let _ = conn.execute(
                                "INSERT OR REPLACE INTO ai_conversations (
                                    id, title, pinned, created_at, updated_at, cli, provider_id,
                                    model, effort, cli_session_id, target_device, source, messages_json
                                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                                params![
                                    id,
                                    v.get("title").and_then(|s| s.as_str()).unwrap_or("历史对话"),
                                    if v.get("pinned").and_then(|b| b.as_bool()) == Some(true) { 1 } else { 0 },
                                    v.get("created_at").and_then(|n| n.as_i64()).unwrap_or_else(now_ms),
                                    v.get("updated_at").and_then(|n| n.as_i64()).unwrap_or_else(now_ms),
                                    v.get("cli").and_then(|s| s.as_str()).unwrap_or("claude"),
                                    v.get("provider_id").and_then(|s| s.as_str()).unwrap_or(""),
                                    v.get("model").and_then(|s| s.as_str()).unwrap_or(""),
                                    v.get("effort").and_then(|s| s.as_str()).unwrap_or(""),
                                    v.get("cli_session_id").and_then(|s| s.as_str()).unwrap_or(""),
                                    v.get("target_device").and_then(|s| s.as_str()).unwrap_or(""),
                                    v.get("source").and_then(|s| s.as_str()).unwrap_or("muscrcpy"),
                                    msgs_s
                                ],
                            );
                        });
                    }
                }
            }
        }

        self.set_setting("_sqlite_migrated_v1", &json!(true));
    }

    pub fn stats(&self) -> Value {
        let size_bytes = fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        let (settings_cnt, dev_cnt, prov_cnt, conv_cnt, rule_cnt) = self.with_conn(|conn| {
            let count_of = |tbl: &str| -> i64 {
                conn.query_row(&format!("SELECT COUNT(*) FROM {tbl}"), [], |r| r.get(0))
                    .unwrap_or(0)
            };
            (
                count_of("app_settings"),
                count_of("fleet_devices"),
                count_of("ai_providers"),
                count_of("ai_conversations"),
                count_of("proxy_rewrite_rules"),
            )
        });
        json!({
            "path": self.path.to_string_lossy(),
            "size_bytes": size_bytes,
            "settings_count": settings_cnt,
            "devices_count": dev_cnt,
            "providers_count": prov_cnt,
            "conversations_count": conv_cnt,
            "rewrite_rules_count": rule_cnt,
        })
    }
}

pub fn default_ui_settings() -> Value {
    json!({
        "theme_mode": "system",
        "sidebar_collapsed": false,
        "active_main_tab": "devices",
        "right_dock_mode": "ai",
        "right_dock_width": 475,
        "right_split_top_pct": 44,
        "mirror_quality_idx": 0,
        "mirror_always_on_top": false,
        "mirror_group_sync": false,
        "proxy_port": 8080,
        "proxy_auto_purge_on_exit": false,
        "traffic_auto_scroll": true,
        "traffic_show_domain_tree": false,
        "traffic_split_vertical": false,
        "traffic_method_filter": "ALL",
        "ai_active_engine": "claude",
        "ai_selected_model": "default",
        "ai_selected_effort": "medium",
        "ai_target_device": "",
        "ai_include_all_native_history": false
    })
}
