use crate::path_env::{home_dir, resolve_skills_dir, which_bin};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiProviderProfile {
    pub id: String,
    pub engine: String, // "claude" | "codex" | "gemini" | "muagent"
    pub name: String,
    pub kind: String, // "native" | "official" | "custom"
    pub base_url: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub default_model: String,
    #[serde(default)]
    pub opus_model: String,
    #[serde(default)]
    pub sonnet_model: String,
    #[serde(default)]
    pub haiku_model: String,
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default)]
    pub protocol: String, // "anthropic" | "openai_chat" | "openai_responses"
    #[serde(default)]
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomMcpEntry {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub transport: String, // "http" | "stdio"
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiHubConfig {
    pub version: u32,
    pub active_engine: String, // "claude" | "codex" | "muagent" | "gemini"
    pub active_providers: HashMap<String, String>, // engine -> provider_id
    pub providers: Vec<AiProviderProfile>,
    pub custom_mcps: Vec<CustomMcpEntry>,
    pub custom_system_prompt: String,
    pub auto_approve_tools: bool,
}

impl Default for AiHubConfig {
    fn default() -> Self {
        let mut active = HashMap::new();
        active.insert("claude".into(), "native-claude".into());
        active.insert("codex".into(), "native-codex".into());
        active.insert("gemini".into(), "native-gemini".into());
        active.insert("muagent".into(), "muagent-default".into());

        Self {
            version: 1,
            active_engine: "claude".into(),
            active_providers: active,
            providers: Vec::new(),
            custom_mcps: Vec::new(),
            custom_system_prompt: String::new(),
            auto_approve_tools: true,
        }
    }
}

pub fn muscrcpy_data_dir() -> PathBuf {
    let p = home_dir().join(".muscrcpy");
    let _ = fs::create_dir_all(&p);
    p
}

pub fn load_hub_config() -> AiHubConfig {
    let database = crate::db::db();
    let mut cfg = AiHubConfig::default();

    if let Some(eng) = database
        .get_setting("ai_active_engine")
        .and_then(|v| v.as_str().map(|s| s.to_string()))
    {
        if !eng.trim().is_empty() {
            cfg.active_engine = eng;
        }
    }
    if let Some(ap) = database
        .get_setting("ai_active_providers")
        .and_then(|v| serde_json::from_value::<HashMap<String, String>>(v).ok())
    {
        for (k, v) in ap {
            cfg.active_providers.insert(k, v);
        }
    }
    if let Some(sp) = database
        .get_setting("ai_custom_system_prompt")
        .and_then(|v| v.as_str().map(|s| s.to_string()))
    {
        cfg.custom_system_prompt = sp;
    }
    if let Some(aa) = database
        .get_setting("ai_auto_approve_tools")
        .and_then(|v| v.as_bool())
    {
        cfg.auto_approve_tools = aa;
    }

    database.with_conn(|conn| {
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, engine, name, kind, protocol, base_url, api_key, default_model,
                    opus_model, sonnet_model, haiku_model, models_json, notes
             FROM ai_providers ORDER BY updated_at ASC",
        ) {
            if let Ok(rows) = stmt.query_map([], |row| {
                let models_raw: String = row.get(11)?;
                let models: Vec<String> = serde_json::from_str(&models_raw).unwrap_or_default();
                Ok(AiProviderProfile {
                    id: row.get(0)?,
                    engine: row.get(1)?,
                    name: row.get(2)?,
                    kind: row.get(3)?,
                    protocol: row.get(4)?,
                    base_url: row.get(5)?,
                    api_key: row.get(6)?,
                    default_model: row.get(7)?,
                    opus_model: row.get(8)?,
                    sonnet_model: row.get(9)?,
                    haiku_model: row.get(10)?,
                    models,
                    notes: row.get(12)?,
                })
            }) {
                cfg.providers = rows.flatten().collect();
            }
        }

        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, name, enabled, transport, url, command, args_json
             FROM ai_custom_mcps ORDER BY updated_at ASC",
        ) {
            if let Ok(rows) = stmt.query_map([], |row| {
                let args_raw: String = row.get(6)?;
                let args: Vec<String> = serde_json::from_str(&args_raw).unwrap_or_default();
                Ok(CustomMcpEntry {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    enabled: row.get::<_, i64>(2)? != 0,
                    transport: row.get(3)?,
                    url: row.get(4)?,
                    command: row.get(5)?,
                    args,
                })
            }) {
                cfg.custom_mcps = rows.flatten().collect();
            }
        }
    });

    for (eng, def_id) in [
        ("claude", "native-claude"),
        ("codex", "native-codex"),
        ("gemini", "native-gemini"),
    ] {
        cfg.active_providers
            .entry(eng.to_string())
            .or_insert_with(|| def_id.to_string());
    }
    cfg
}

pub fn save_hub_config(cfg: &AiHubConfig) -> Result<(), String> {
    let database = crate::db::db();
    database.set_setting("ai_active_engine", &json!(cfg.active_engine));
    database.set_setting("ai_active_providers", &json!(cfg.active_providers));
    database.set_setting("ai_custom_system_prompt", &json!(cfg.custom_system_prompt));
    database.set_setting("ai_auto_approve_tools", &json!(cfg.auto_approve_tools));

    let ts = chrono::Utc::now().timestamp_millis();
    database.with_conn(|conn| {
        let _ = conn.execute("DELETE FROM ai_providers", []);
        for p in &cfg.providers {
            let models_json = serde_json::to_string(&p.models).unwrap_or_else(|_| "[]".into());
            let _ = conn.execute(
                "INSERT INTO ai_providers (
                    id, engine, name, kind, protocol, base_url, api_key, default_model,
                    opus_model, sonnet_model, haiku_model, models_json, notes, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                rusqlite::params![
                    p.id,
                    p.engine,
                    p.name,
                    p.kind,
                    p.protocol,
                    p.base_url,
                    p.api_key,
                    p.default_model,
                    p.opus_model,
                    p.sonnet_model,
                    p.haiku_model,
                    models_json,
                    p.notes,
                    ts
                ],
            );
        }

        let _ = conn.execute("DELETE FROM ai_custom_mcps", []);
        for m in &cfg.custom_mcps {
            let args_json = serde_json::to_string(&m.args).unwrap_or_else(|_| "[]".into());
            let _ = conn.execute(
                "INSERT INTO ai_custom_mcps (
                    id, name, enabled, transport, url, command, args_json, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                rusqlite::params![
                    m.id,
                    m.name,
                    if m.enabled { 1 } else { 0 },
                    m.transport,
                    m.url,
                    m.command,
                    args_json,
                    ts
                ],
            );
        }
    });
    Ok(())
}

/// Read Claude Code's OWN native config (`~/.claude/settings.json`).
/// Zero interaction with any external switcher tool.
pub fn inspect_native_claude() -> Value {
    let settings_path = home_dir().join(".claude/settings.json");
    let mut base_url = String::new();
    let mut has_key = false;
    let mut primary_model = String::new();
    let mut opus_model = String::new();
    let mut sonnet_model = String::new();
    let mut haiku_model = String::new();
    let mut models: Vec<String> = Vec::new();

    if let Ok(raw) = fs::read_to_string(&settings_path) {
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            if let Some(env_obj) = v.get("env").and_then(|e| e.as_object()) {
                base_url = env_obj
                    .get("ANTHROPIC_BASE_URL")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let tok = env_obj
                    .get("ANTHROPIC_AUTH_TOKEN")
                    .or_else(|| env_obj.get("ANTHROPIC_API_KEY"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .trim();
                has_key = !tok.is_empty();

                primary_model = env_obj
                    .get("ANTHROPIC_MODEL")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                opus_model = env_obj
                    .get("ANTHROPIC_DEFAULT_OPUS_MODEL")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                sonnet_model = env_obj
                    .get("ANTHROPIC_DEFAULT_SONNET_MODEL")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                haiku_model = env_obj
                    .get("ANTHROPIC_DEFAULT_HAIKU_MODEL")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
            }
            if let Some(top_m) = v.get("model").and_then(|s| s.as_str()) {
                if primary_model.is_empty() && !top_m.trim().is_empty() {
                    primary_model = top_m.trim().to_string();
                }
            }
        }
    }

    for m in [&primary_model, &opus_model, &sonnet_model, &haiku_model] {
        if !m.is_empty() && !models.contains(m) {
            models.push((*m).clone());
        }
    }
    for builtin in [
        "claude-opus-4-8",
        "claude-sonnet-4-6",
        "claude-haiku-4-5",
        "opus",
        "sonnet",
        "haiku",
    ] {
        if !models.iter().any(|x| x == builtin) {
            models.push(builtin.to_string());
        }
    }

    json!({
        "id": "native-claude",
        "engine": "claude",
        "name": "Claude 本机原生配置 (~/.claude/settings.json)",
        "kind": "native",
        "installed": which_bin("claude").is_some(),
        "base_url": if base_url.is_empty() { "https://api.anthropic.com (官方 OAuth)" } else { &base_url },
        "has_credentials": has_key || which_bin("claude").is_some(),
        "default_model": primary_model,
        "opus_model": opus_model,
        "sonnet_model": sonnet_model,
        "haiku_model": haiku_model,
        "models": models,
        "reachable": true,
        "health_note": "",
    })
}

/// Read OpenAI Codex's OWN native config (`~/.codex/config.toml` & `~/.codex/models_cache.json`).
/// Explicitly ignores any non-native third-party catalog files.
pub fn inspect_native_codex() -> Value {
    let cfg_path = home_dir().join(".codex/config.toml");
    let cache_path = home_dir().join(".codex/models_cache.json");

    let mut active_provider = "openai".to_string();
    let mut model = String::new();
    let mut effort = "medium".to_string();
    let mut provider_urls: HashMap<String, String> = HashMap::new();
    let mut current_section = String::new();

    if let Ok(raw) = fs::read_to_string(&cfg_path) {
        for line in raw.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if t.starts_with('[') && t.ends_with(']') {
                current_section = t[1..t.len() - 1].trim().to_string();
                continue;
            }
            if let Some((k, v)) = t.split_once('=') {
                let key = k.trim();
                let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
                if current_section.is_empty() {
                    match key {
                        "model_provider" => active_provider = val,
                        "model" => model = val,
                        "model_reasoning_effort" => effort = val,
                        _ => {}
                    }
                } else if let Some(p_name) = current_section.strip_prefix("model_providers.") {
                    if key == "base_url" {
                        provider_urls.insert(p_name.trim().to_string(), val);
                    }
                }
            }
        }
    }

    let base_url = provider_urls
        .get(&active_provider)
        .cloned()
        .unwrap_or_else(|| "https://api.openai.com/v1".to_string());

    // Check if native config points to a closed 127.0.0.1 port
    let mut reachable = true;
    let mut health_note = String::new();
    if let Some(after) = base_url
        .strip_prefix("http://127.0.0.1:")
        .or_else(|| base_url.strip_prefix("http://localhost:"))
    {
        let port_str = after.split('/').next().unwrap_or("");
        if let Ok(port) = port_str.parse::<u16>() {
            let addr = format!("127.0.0.1:{port}").parse().unwrap();
            if TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_err() {
                reachable = false;
                health_note = format!(
                    "~/.codex/config.toml 当前指向本地端口 127.0.0.1:{port}（未启动）。可在「供应商中心」一键添加并启用直连供应商！"
                );
            }
        }
    }

    // Read Codex's OWN native models_cache.json
    let mut models: Vec<String> = Vec::new();
    if !model.is_empty() && !model.starts_with("cn:") {
        models.push(model.clone());
    }
    if let Ok(raw) = fs::read_to_string(&cache_path) {
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            if let Some(arr) = v.get("models").and_then(|m| m.as_array()) {
                for item in arr {
                    if let Some(slug) = item
                        .get("slug")
                        .or_else(|| item.get("id"))
                        .and_then(|s| s.as_str())
                    {
                        let s = slug.trim().to_string();
                        if !s.is_empty() && !models.contains(&s) {
                            models.push(s);
                        }
                    }
                }
            }
        }
    }
    for builtin in ["gpt-5.4", "gpt-5.3-codex", "gpt-5.4-mini", "o3", "o4-mini"] {
        if !models.iter().any(|m| m == builtin) {
            models.push(builtin.to_string());
        }
    }
    let clean_default_model = if model.starts_with("cn:") && !reachable {
        models.first().cloned().unwrap_or_else(|| "gpt-5.4".into())
    } else {
        model
    };

    json!({
        "id": "native-codex",
        "engine": "codex",
        "name": "Codex 本机原生配置 (~/.codex/config.toml)",
        "kind": "native",
        "installed": which_bin("codex").is_some(),
        "base_url": base_url,
        "active_provider": active_provider,
        "default_model": clean_default_model,
        "effort": effort,
        "models": models,
        "reachable": reachable,
        "health_note": health_note,
    })
}

pub fn inspect_native_gemini() -> Value {
    let settings_path = home_dir().join(".gemini/settings.json");
    let has_cfg = settings_path.is_file();
    json!({
        "id": "native-gemini",
        "engine": "gemini",
        "name": "Gemini 本机原生配置 (~/.gemini/settings.json)",
        "kind": "native",
        "installed": which_bin("gemini").is_some(),
        "base_url": "https://generativelanguage.googleapis.com",
        "has_credentials": has_cfg,
        "default_model": "gemini-2.5-pro",
        "models": ["gemini-2.5-pro", "gemini-2.5-flash"],
        "reachable": true,
        "health_note": "",
    })
}

/// Discover native MCP servers configured in `~/.claude.json` so the user can view them alongside `muscrcpy-mcp`.
pub fn inspect_discovered_mcps(mcp_port: u16) -> Vec<Value> {
    let mut out = vec![json!({
        "id": "muscrcpy-mcp",
        "name": "muscrcpy-mcp (内置真机与抓包逆向总线)",
        "builtin": true,
        "enabled": true,
        "transport": "http",
        "detail": format!("http://127.0.0.1:{mcp_port}/mcp · 15 项工具"),
    })];

    let claude_json = home_dir().join(".claude.json");
    if let Ok(raw) = fs::read_to_string(&claude_json) {
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            if let Some(servers) = v.get("mcpServers").and_then(|m| m.as_object()) {
                for (name, cfg) in servers {
                    if name == "muscrcpy-mcp" {
                        continue;
                    }
                    let t = cfg
                        .get("type")
                        .and_then(|s| s.as_str())
                        .unwrap_or("stdio")
                        .to_string();
                    let detail = if let Some(u) = cfg.get("url").and_then(|s| s.as_str()) {
                        u.to_string()
                    } else {
                        cfg.get("command")
                            .and_then(|s| s.as_str())
                            .unwrap_or("stdio")
                            .to_string()
                    };
                    out.push(json!({
                        "id": format!("native-{name}"),
                        "name": name,
                        "builtin": false,
                        "native": true,
                        "enabled": true,
                        "transport": t,
                        "detail": detail,
                    }));
                }
            }
        }
    }
    out
}

/// List all 9 bundled Mobile Reverse Engineering Skills with human-readable titles & descriptions.
pub fn list_bundled_skills() -> Vec<Value> {
    let mut list = Vec::new();
    let Some(skills_root) = resolve_skills_dir() else {
        return list;
    };
    let Ok(entries) = fs::read_dir(&skills_root) else {
        return list;
    };
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir() && p.join("SKILL.md").is_file())
        .collect();
    dirs.sort();

    for dir in dirs {
        let slug = dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let md_path = dir.join("SKILL.md");
        let raw = fs::read_to_string(&md_path).unwrap_or_default();
        let mut desc = String::new();
        for ln in raw.lines().take(20) {
            let t = ln.trim();
            if let Some(d) = t.strip_prefix("description:") {
                desc = d.trim().trim_matches('"').trim_matches('\'').to_string();
                break;
            }
        }
        if desc.is_empty() {
            desc = raw
                .lines()
                .find(|l| !l.trim().is_empty() && !l.starts_with("---") && !l.starts_with('#'))
                .unwrap_or("移动端逆向工程专项技能")
                .trim()
                .to_string();
        }
        list.push(json!({
            "id": slug,
            "path": md_path.to_string_lossy(),
            "description": desc,
        }));
    }
    list
}

fn mask_secret(s: &str) -> String {
    let t = s.trim();
    if t.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = t.chars().collect();
    if chars.len() <= 8 {
        return "••••••••".to_string();
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{}••••{}", prefix, suffix)
}

/// Full snapshot for the Frontend AI Hub & Composer dropdowns (all API keys safely masked!).
pub fn get_hub_overview(mcp_port: u16) -> Value {
    let cfg = load_hub_config();
    let native_claude = inspect_native_claude();
    let native_codex = inspect_native_codex();
    let native_gemini = inspect_native_gemini();

    let masked_providers: Vec<Value> = cfg
        .providers
        .iter()
        .map(|p| {
            json!({
                "id": p.id,
                "engine": p.engine,
                "name": p.name,
                "kind": p.kind,
                "base_url": p.base_url,
                "api_key_masked": mask_secret(&p.api_key),
                "has_api_key": !p.api_key.trim().is_empty(),
                "default_model": p.default_model,
                "opus_model": p.opus_model,
                "sonnet_model": p.sonnet_model,
                "haiku_model": p.haiku_model,
                "models": p.models,
                "protocol": p.protocol,
                "notes": p.notes,
            })
        })
        .collect();

    let mut mcps = inspect_discovered_mcps(mcp_port);
    for cm in &cfg.custom_mcps {
        mcps.push(json!({
            "id": cm.id,
            "name": cm.name,
            "builtin": false,
            "native": false,
            "enabled": cm.enabled,
            "transport": cm.transport,
            "url": cm.url,
            "command": cm.command,
            "args": cm.args,
            "detail": if cm.transport == "http" { cm.url.clone() } else { cm.command.clone() },
        }));
    }

    json!({
        "ok": true,
        "active_engine": cfg.active_engine,
        "active_providers": cfg.active_providers,
        "native": {
            "claude": native_claude,
            "codex": native_codex,
            "gemini": native_gemini,
        },
        "providers": masked_providers,
        "mcps": mcps,
        "skills": list_bundled_skills(),
        "custom_system_prompt": cfg.custom_system_prompt,
        "auto_approve_tools": cfg.auto_approve_tools,
        "presets": provider_presets(),
    })
}

pub fn provider_presets() -> Value {
    json!([
        {
            "id": "preset-anthropic-relay",
            "name": "NewAPI / OneAPI 聚合中转 (Claude)",
            "engine": "claude",
            "kind": "custom",
            "protocol": "anthropic",
            "base_url": "https://api.dzt.cool",
            "default_model": "claude-opus-4-8",
            "opus_model": "claude-opus-4-8",
            "sonnet_model": "claude-sonnet-4-6",
            "haiku_model": "claude-haiku-4-5",
            "models": ["claude-opus-4-8", "claude-sonnet-4-6", "claude-haiku-4-5"]
        },
        {
            "id": "preset-deepseek-claude",
            "name": "DeepSeek 官方直连 (Claude 兼容协议)",
            "engine": "claude",
            "kind": "custom",
            "protocol": "anthropic",
            "base_url": "https://api.deepseek.com/anthropic",
            "default_model": "deepseek-reasoner",
            "opus_model": "deepseek-reasoner",
            "sonnet_model": "deepseek-chat",
            "haiku_model": "deepseek-chat",
            "models": ["deepseek-reasoner", "deepseek-chat"]
        },
        {
            "id": "preset-glm-claude",
            "name": "智谱 GLM Coding 直连 (Claude 兼容协议)",
            "engine": "claude",
            "kind": "custom",
            "protocol": "anthropic",
            "base_url": "https://open.bigmodel.cn/api/anthropic",
            "default_model": "glm-4.7",
            "opus_model": "glm-4.7",
            "sonnet_model": "glm-4.7",
            "haiku_model": "glm-4.5-air",
            "models": ["glm-4.7", "glm-4.5-air"]
        },
        {
            "id": "preset-kimi-claude",
            "name": "Kimi Moonshot 直连 (Claude 兼容协议)",
            "engine": "claude",
            "kind": "custom",
            "protocol": "anthropic",
            "base_url": "https://api.moonshot.cn/anthropic",
            "default_model": "kimi-k2.5",
            "opus_model": "kimi-k2.5",
            "sonnet_model": "kimi-k2.5",
            "haiku_model": "kimi-k2.5",
            "models": ["kimi-k2.5"]
        },
        {
            "id": "preset-codex-relay",
            "name": "OpenAI / Responses 中转站 (Codex)",
            "engine": "codex",
            "kind": "custom",
            "protocol": "openai_responses",
            "base_url": "https://api.openai.com/v1",
            "default_model": "gpt-5.4",
            "models": ["gpt-5.4", "gpt-5.3-codex", "gpt-5.4-mini", "o3"]
        },
        {
            "id": "preset-muagent-openai",
            "name": "通用 OpenAI / DeepSeek / Ollama 直连 (内置 MuAgent · 免装 CLI)",
            "engine": "muagent",
            "kind": "custom",
            "protocol": "openai_chat",
            "base_url": "https://api.deepseek.com/v1",
            "default_model": "deepseek-chat",
            "models": ["deepseek-chat", "deepseek-reasoner", "gpt-4.1", "qwen3-coder-plus"]
        },
        {
            "id": "preset-muagent-anthropic",
            "name": "通用 Anthropic / Claude 协议直连 (内置 MuAgent · 免装 CLI)",
            "engine": "muagent",
            "kind": "custom",
            "protocol": "anthropic",
            "base_url": "https://api.dzt.cool",
            "default_model": "claude-opus-4-8",
            "models": ["claude-opus-4-8", "claude-sonnet-4-6"]
        }
    ])
}

pub fn upsert_provider(mut profile: AiProviderProfile, activate: bool) -> Result<Value, String> {
    let mut cfg = load_hub_config();
    if profile.id.trim().is_empty() {
        profile.id = format!("prov-{}", chrono::Utc::now().timestamp_millis());
    }
    if let Some(existing) = cfg.providers.iter_mut().find(|p| p.id == profile.id) {
        // Preserve existing stored api_key if user didn't re-enter it during edit
        if profile.api_key.trim().is_empty() || profile.api_key.contains('•') {
            profile.api_key = existing.api_key.clone();
        }
        *existing = profile.clone();
    } else {
        cfg.providers.push(profile.clone());
    }
    if activate {
        cfg.active_providers
            .insert(profile.engine.clone(), profile.id.clone());
        cfg.active_engine = profile.engine.clone();
    }
    save_hub_config(&cfg)?;
    Ok(json!({ "ok": true, "id": profile.id }))
}

pub fn delete_provider(provider_id: &str) -> Result<Value, String> {
    let mut cfg = load_hub_config();
    cfg.providers.retain(|p| p.id != provider_id);
    for (eng, act_id) in cfg.active_providers.iter_mut() {
        if act_id == provider_id {
            *act_id = format!("native-{eng}");
        }
    }
    save_hub_config(&cfg)?;
    Ok(json!({ "ok": true }))
}

pub fn activate_provider(engine: &str, provider_id: &str) -> Result<Value, String> {
    let mut cfg = load_hub_config();
    cfg.active_engine = engine.to_string();
    cfg.active_providers
        .insert(engine.to_string(), provider_id.to_string());
    save_hub_config(&cfg)?;
    Ok(json!({ "ok": true, "engine": engine, "provider_id": provider_id }))
}

pub fn save_agent_preferences(
    custom_system_prompt: String,
    auto_approve_tools: bool,
    custom_mcps: Option<Vec<CustomMcpEntry>>,
) -> Result<Value, String> {
    let mut cfg = load_hub_config();
    cfg.custom_system_prompt = custom_system_prompt;
    cfg.auto_approve_tools = auto_approve_tools;
    if let Some(mcps) = custom_mcps {
        cfg.custom_mcps = mcps;
    }
    save_hub_config(&cfg)?;
    Ok(json!({ "ok": true }))
}

/// Optional 1-click write of a MuScrcpy Provider Card into the host's native CLI config
/// (`~/.claude/settings.json` or `~/.codex/config.toml`), with automatic timestamped backup!
pub fn sync_provider_to_native_cli(provider_id: &str) -> Result<Value, String> {
    let cfg = load_hub_config();
    let prov = cfg
        .providers
        .iter()
        .find(|p| p.id == provider_id)
        .ok_or_else(|| "未找到该自定义供应商".to_string())?;

    let backup_dir = muscrcpy_data_dir().join("backups");
    let _ = fs::create_dir_all(&backup_dir);
    let ts = chrono::Local::now().format("%Y%m%d_%H%M%S");

    if prov.engine == "claude" {
        let target = home_dir().join(".claude/settings.json");
        if target.is_file() {
            let _ = fs::copy(&target, backup_dir.join(format!("claude_settings_{ts}.json")));
        }
        let mut root: Value = fs::read_to_string(&target)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| json!({}));
        if !root.is_object() {
            root = json!({});
        }
        let obj = root.as_object_mut().unwrap();
        let env_val = obj.entry("env").or_insert_with(|| json!({}));
        if let Some(env_obj) = env_val.as_object_mut() {
            if !prov.base_url.trim().is_empty() {
                env_obj.insert("ANTHROPIC_BASE_URL".into(), json!(prov.base_url.trim()));
            }
            if !prov.api_key.trim().is_empty() {
                env_obj.insert("ANTHROPIC_AUTH_TOKEN".into(), json!(prov.api_key.trim()));
            }
            if !prov.default_model.trim().is_empty() {
                env_obj.insert("ANTHROPIC_MODEL".into(), json!(prov.default_model.trim()));
            }
            if !prov.opus_model.trim().is_empty() {
                env_obj.insert(
                    "ANTHROPIC_DEFAULT_OPUS_MODEL".into(),
                    json!(prov.opus_model.trim()),
                );
            }
            if !prov.sonnet_model.trim().is_empty() {
                env_obj.insert(
                    "ANTHROPIC_DEFAULT_SONNET_MODEL".into(),
                    json!(prov.sonnet_model.trim()),
                );
            }
            if !prov.haiku_model.trim().is_empty() {
                env_obj.insert(
                    "ANTHROPIC_DEFAULT_HAIKU_MODEL".into(),
                    json!(prov.haiku_model.trim()),
                );
            }
        }
        if let Some(p) = target.parent() {
            let _ = fs::create_dir_all(p);
        }
        fs::write(
            &target,
            serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        Ok(json!({
            "ok": true,
            "message": format!("已将「{}」写入本机 ~/.claude/settings.json（原文件已自动备份）", prov.name)
        }))
    } else if prov.engine == "codex" {
        let target = home_dir().join(".codex/config.toml");
        if target.is_file() {
            let _ = fs::copy(&target, backup_dir.join(format!("codex_config_{ts}.toml")));
        }
        // Cleanly update or append [model_providers.muscrcpy] while removing broken catalog lines
        let existing = fs::read_to_string(&target).unwrap_or_default();
        let mut kept_lines: Vec<String> = Vec::new();
        let mut skip_muscrcpy_sec = false;
        for ln in existing.lines() {
            let t = ln.trim();
            if t.starts_with('[') && t.ends_with(']') {
                skip_muscrcpy_sec = t == "[model_providers.muscrcpy]";
            }
            if skip_muscrcpy_sec {
                continue;
            }
            if t.starts_with("model_provider ")
                || t.starts_with("model_provider=")
                || t.starts_with("model ")
                || t.starts_with("model=")
                || t.starts_with("model_catalog_json")
            {
                continue;
            }
            kept_lines.push(ln.to_string());
        }
        let mdl = if prov.default_model.trim().is_empty() {
            "gpt-5.4"
        } else {
            prov.default_model.trim()
        };
        let mut header = vec![
            "model_provider = \"muscrcpy\"".to_string(),
            format!("model = \"{mdl}\""),
        ];
        header.extend(kept_lines);
        header.push(String::new());
        header.push("[model_providers.muscrcpy]".into());
        header.push("name = \"muscrcpy\"".into());
        header.push(format!("base_url = \"{}\"", prov.base_url.trim()));
        header.push("wire_api = \"responses\"".into());
        if !prov.api_key.trim().is_empty() {
            header.push(format!(
                "experimental_bearer_token = \"{}\"",
                prov.api_key.trim()
            ));
        }
        header.push("requires_openai_auth = false".into());
        if let Some(p) = target.parent() {
            let _ = fs::create_dir_all(p);
        }
        fs::write(&target, header.join("\n") + "\n").map_err(|e| e.to_string())?;
        Ok(json!({
            "ok": true,
            "message": format!("已将「{}」写入本机 ~/.codex/config.toml（原文件已自动备份）", prov.name)
        }))
    } else {
        Err("内置直连供应商无需写入外部 CLI 配置文件，点击「启用」即可直接在 MuScrcpy 内生效".into())
    }
}

/// Test connectivity & fetch `/v1/models` list from a provider endpoint (either saved provider_id or unsaved draft!).
pub async fn test_provider_endpoint(
    provider_id: Option<String>,
    mut base_url: String,
    mut api_key: String,
) -> Result<Value, String> {
    if let Some(pid) = provider_id.as_deref().filter(|s| !s.is_empty()) {
        if pid == "native-claude" {
            let raw = fs::read_to_string(home_dir().join(".claude/settings.json")).unwrap_or_default();
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if base_url.trim().is_empty() {
                    base_url = v
                        .pointer("/env/ANTHROPIC_BASE_URL")
                        .and_then(|s| s.as_str())
                        .unwrap_or("https://api.anthropic.com")
                        .to_string();
                }
                if api_key.trim().is_empty() || api_key.contains('•') {
                    api_key = v
                        .pointer("/env/ANTHROPIC_AUTH_TOKEN")
                        .or_else(|| v.pointer("/env/ANTHROPIC_API_KEY"))
                        .and_then(|s| s.as_str())
                        .unwrap_or("")
                        .to_string();
                }
            }
        } else {
            let cfg = load_hub_config();
            if let Some(saved) = cfg.providers.iter().find(|p| p.id == pid) {
                if base_url.trim().is_empty() {
                    base_url = saved.base_url.clone();
                }
                if api_key.trim().is_empty() || api_key.contains('•') {
                    api_key = saved.api_key.clone();
                }
            }
        }
    }

    let clean_base = base_url
        .trim()
        .trim_end_matches('/')
        .trim_end_matches("/messages")
        .trim_end_matches("/chat/completions")
        .trim_end_matches("/responses")
        .to_string();
    if clean_base.is_empty() || !clean_base.starts_with("http") {
        return Err("请输入有效的 HTTP/HTTPS API Base URL".into());
    }

    let models_url = if clean_base.ends_with("/v1") {
        format!("{clean_base}/models")
    } else {
        format!("{clean_base}/v1/models")
    };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| e.to_string())?;

    let t0 = Instant::now();
    let mut req = client.get(&models_url);
    if !api_key.trim().is_empty() && !api_key.contains('•') {
        req = req
            .header("Authorization", format!("Bearer {}", api_key.trim()))
            .header("x-api-key", api_key.trim())
            .header("anthropic-version", "2023-06-01");
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("连接失败 ({models_url}): {e}"))?;
    let latency_ms = t0.elapsed().as_millis() as u64;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();

    let mut discovered_models: Vec<String> = Vec::new();
    if let Ok(v) = serde_json::from_str::<Value>(&text) {
        if let Some(arr) = v.get("data").or_else(|| v.get("models")).and_then(|d| d.as_array()) {
            for item in arr {
                if let Some(id) = item.get("id").or_else(|| item.get("name")).and_then(|s| s.as_str()) {
                    discovered_models.push(id.to_string());
                }
            }
        }
    }

    // Persist discovered models back onto saved provider if applicable
    if !discovered_models.is_empty() {
        if let Some(pid) = provider_id.as_deref() {
            let mut cfg = load_hub_config();
            if let Some(p) = cfg.providers.iter_mut().find(|x| x.id == pid) {
                for m in &discovered_models {
                    if !p.models.contains(m) && p.models.len() < 60 {
                        p.models.push(m.clone());
                    }
                }
                let _ = save_hub_config(&cfg);
            }
        }
    }

    let ok = (200..300).contains(&status) || (status == 404 && latency_ms > 0);
    Ok(json!({
        "ok": ok,
        "status": status,
        "latency_ms": latency_ms,
        "models": discovered_models,
        "message": if !discovered_models.is_empty() {
            format!("连通正常 ({latency_ms}ms) · 拉取到 {} 个模型", discovered_models.len())
        } else if (200..500).contains(&status) && status != 401 && status != 403 {
            format!("端点可达 (HTTP {status} · {latency_ms}ms)")
        } else {
            format!("鉴权或接口返回 HTTP {status} ({latency_ms}ms)")
        }
    }))
}

pub fn resolve_active_provider(engine: &str) -> Option<AiProviderProfile> {
    let cfg = load_hub_config();
    let act_id = cfg.active_providers.get(engine)?;
    if act_id.starts_with("native-") {
        return None;
    }
    cfg.providers.into_iter().find(|p| &p.id == act_id)
}

pub fn find_claude_native_session_files(session_id: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    if session_id.trim().is_empty() {
        return found;
    }
    let projects_dir = home_dir().join(".claude/projects");
    let target_name = format!("{}.jsonl", session_id.trim());
    if let Ok(entries) = fs::read_dir(projects_dir) {
        for entry in entries.flatten() {
            let cand = entry.path().join(&target_name);
            if cand.is_file() {
                found.push(cand);
            }
        }
    }
    found
}

pub fn find_codex_native_session_files(thread_id: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let tid = thread_id.trim();
    if tid.is_empty() {
        return found;
    }
    let root = home_dir().join(".codex/sessions");
    walk_matching_files(&root, tid, &mut found);
    found
}

fn walk_matching_files(dir: &Path, needle: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            walk_matching_files(&p, needle, out);
        } else if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
            if name.ends_with(".jsonl") && name.contains(needle) {
                out.push(p);
            }
        }
    }
}
