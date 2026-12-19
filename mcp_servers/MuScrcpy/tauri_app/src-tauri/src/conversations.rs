use crate::ai_hub::{find_claude_native_session_files, find_codex_native_session_files};
use crate::path_env::{home_dir, resolve_skills_dir};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversationRecord {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub pinned: bool,
    pub created_at: i64,
    pub updated_at: i64,
    pub cli: String,
    #[serde(default)]
    pub provider_id: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub effort: String,
    #[serde(default)]
    pub cli_session_id: String,
    #[serde(default)]
    pub target_device: String,
    #[serde(default)]
    pub source: String, // "muscrcpy" | "native_claude" | "native_codex"
    #[serde(default)]
    pub messages: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversationSummary {
    pub id: String,
    pub title: String,
    pub pinned: bool,
    pub created_at: i64,
    pub updated_at: i64,
    pub cli: String,
    pub provider_id: String,
    pub model: String,
    pub effort: String,
    pub cli_session_id: String,
    pub message_count: usize,
    pub preview: String,
    pub source: String,
}

fn load_deleted_set() -> HashSet<String> {
    let mut set = HashSet::new();
    crate::db::db().with_conn(|conn| {
        if let Ok(mut stmt) = conn.prepare("SELECT session_key FROM ai_deleted_sessions") {
            if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                for k in rows.flatten() {
                    set.insert(k);
                }
            }
        }
    });
    set
}

fn add_to_deleted_set(ids: &[String]) {
    let ts = chrono::Utc::now().timestamp_millis();
    crate::db::db().with_conn(|conn| {
        for id in ids {
            let clean = id.trim();
            if !clean.is_empty() {
                let _ = conn.execute(
                    "INSERT OR REPLACE INTO ai_deleted_sessions (session_key, deleted_at) VALUES (?1, ?2)",
                    rusqlite::params![clean, ts],
                );
            }
        }
    });
}

fn to_summary(rec: &ConversationRecord) -> ConversationSummary {
    let mut preview = String::new();
    for m in rec.messages.iter().rev() {
        if let Some(c) = m.get("content").and_then(|s| s.as_str()) {
            let clean = c.trim().replace('\n', " ");
            if !clean.is_empty() {
                preview = clean.chars().take(72).collect();
                break;
            }
        }
    }
    ConversationSummary {
        id: rec.id.clone(),
        title: rec.title.clone(),
        pinned: rec.pinned,
        created_at: rec.created_at,
        updated_at: rec.updated_at,
        cli: rec.cli.clone(),
        provider_id: rec.provider_id.clone(),
        model: rec.model.clone(),
        effort: rec.effort.clone(),
        cli_session_id: rec.cli_session_id.clone(),
        message_count: rec.messages.len(),
        preview,
        source: if rec.source.is_empty() {
            "muscrcpy".into()
        } else {
            rec.source.clone()
        },
    }
}

pub fn save_conversation(mut rec: ConversationRecord) -> Result<ConversationSummary, String> {
    if rec.id.trim().is_empty() {
        rec.id = format!("conv-{}", chrono::Utc::now().timestamp_millis());
    }
    let now = chrono::Utc::now().timestamp_millis();
    if rec.created_at <= 0 {
        rec.created_at = now;
    }
    rec.updated_at = now;

    if rec.title.trim().is_empty() || rec.title == "新逆向对话" {
        if let Some(first_user) = rec
            .messages
            .iter()
            .find(|m| m.get("role").and_then(|r| r.as_str()) == Some("user"))
        {
            if let Some(txt) = first_user.get("content").and_then(|s| s.as_str()) {
                let first_line = txt.lines().next().unwrap_or("").trim();
                if !first_line.is_empty() {
                    let chars: Vec<char> = first_line.chars().collect();
                    rec.title = if chars.len() > 30 {
                        format!("{}…", chars[..30].iter().collect::<String>())
                    } else {
                        first_line.to_string()
                    };
                }
            }
        }
    }
    if rec.title.trim().is_empty() {
        rec.title = "新逆向对话".into();
    }
    if rec.source.is_empty() {
        rec.source = "muscrcpy".into();
    }

    let msgs_json = serde_json::to_string(&rec.messages).map_err(|e| e.to_string())?;
    crate::db::db().with_conn(|conn| {
        conn.execute(
            "INSERT INTO ai_conversations (
                id, title, pinned, created_at, updated_at, cli, provider_id,
                model, effort, cli_session_id, target_device, source, messages_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(id) DO UPDATE SET
                title = excluded.title,
                pinned = excluded.pinned,
                updated_at = excluded.updated_at,
                cli = excluded.cli,
                provider_id = excluded.provider_id,
                model = excluded.model,
                effort = excluded.effort,
                cli_session_id = CASE WHEN excluded.cli_session_id != '' THEN excluded.cli_session_id ELSE ai_conversations.cli_session_id END,
                target_device = excluded.target_device,
                source = excluded.source,
                messages_json = excluded.messages_json",
            rusqlite::params![
                rec.id,
                rec.title,
                if rec.pinned { 1 } else { 0 },
                rec.created_at,
                rec.updated_at,
                rec.cli,
                rec.provider_id,
                rec.model,
                rec.effort,
                rec.cli_session_id,
                rec.target_device,
                rec.source,
                msgs_json,
            ],
        )
        .map_err(|e| e.to_string())
    })?;

    Ok(to_summary(&rec))
}

pub fn list_conversations(include_all_native: bool) -> Vec<ConversationSummary> {
    let deleted = load_deleted_set();
    let mut list: Vec<ConversationSummary> = Vec::new();
    let mut covered_cli_sids: HashSet<String> = HashSet::new();

    // 1. Load MuScrcpy SQLite-persisted conversations
    crate::db::db().with_conn(|conn| {
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, title, pinned, created_at, updated_at, cli, provider_id,
                    model, effort, cli_session_id, target_device, source, messages_json
             FROM ai_conversations ORDER BY pinned DESC, updated_at DESC",
        ) {
            if let Ok(rows) = stmt.query_map([], |row| {
                let msgs_raw: String = row.get(12)?;
                let messages: Vec<Value> = serde_json::from_str(&msgs_raw).unwrap_or_default();
                Ok(ConversationRecord {
                    id: row.get(0)?,
                    title: row.get(1)?,
                    pinned: row.get::<_, i64>(2)? != 0,
                    created_at: row.get(3)?,
                    updated_at: row.get(4)?,
                    cli: row.get(5)?,
                    provider_id: row.get(6)?,
                    model: row.get(7)?,
                    effort: row.get(8)?,
                    cli_session_id: row.get(9)?,
                    target_device: row.get(10)?,
                    source: row.get(11)?,
                    messages,
                })
            }) {
                for rec in rows.flatten() {
                    if deleted.contains(&rec.id) {
                        continue;
                    }
                    if !rec.cli_session_id.is_empty() {
                        covered_cli_sids.insert(rec.cli_session_id.clone());
                    }
                    if !rec.messages.is_empty() {
                        list.push(to_summary(&rec));
                    }
                }
            }
        }
    });

    // 2. Discover native Claude sessions so existing CLI conversations can be viewed, resumed, or deleted!
    for native_rec in discover_native_claude_sessions(include_all_native) {
        if deleted.contains(&native_rec.id)
            || (!native_rec.cli_session_id.is_empty()
                && (deleted.contains(&native_rec.cli_session_id)
                    || covered_cli_sids.contains(&native_rec.cli_session_id)))
        {
            continue;
        }
        covered_cli_sids.insert(native_rec.cli_session_id.clone());
        list.push(to_summary(&native_rec));
    }

    list.sort_by(|a, b| {
        b.pinned
            .cmp(&a.pinned)
            .then_with(|| b.updated_at.cmp(&a.updated_at))
    });
    list
}

pub fn load_conversation(id: &str) -> Result<ConversationRecord, String> {
    let from_db = crate::db::db().with_conn(|conn| {
        conn.query_row(
            "SELECT id, title, pinned, created_at, updated_at, cli, provider_id,
                    model, effort, cli_session_id, target_device, source, messages_json
             FROM ai_conversations WHERE id = ?1",
            rusqlite::params![id],
            |row| {
                let msgs_raw: String = row.get(12)?;
                let messages: Vec<Value> = serde_json::from_str(&msgs_raw).unwrap_or_default();
                Ok(ConversationRecord {
                    id: row.get(0)?,
                    title: row.get(1)?,
                    pinned: row.get::<_, i64>(2)? != 0,
                    created_at: row.get(3)?,
                    updated_at: row.get(4)?,
                    cli: row.get(5)?,
                    provider_id: row.get(6)?,
                    model: row.get(7)?,
                    effort: row.get(8)?,
                    cli_session_id: row.get(9)?,
                    target_device: row.get(10)?,
                    source: row.get(11)?,
                    messages,
                })
            },
        )
        .ok()
    });
    if let Some(rec) = from_db {
        return Ok(rec);
    }
    if let Some(sid) = id.strip_prefix("native-claude-") {
        for fp in find_claude_native_session_files(sid) {
            if let Some(rec) = parse_claude_session_file(&fp) {
                return Ok(rec);
            }
        }
    }
    Err(format!("未找到历史会话: {id}"))
}

pub fn rename_or_pin_conversation(
    id: &str,
    new_title: Option<String>,
    pinned: Option<bool>,
) -> Result<ConversationSummary, String> {
    let mut rec = load_conversation(id)?;
    if let Some(t) = new_title {
        if !t.trim().is_empty() {
            rec.title = t.trim().to_string();
        }
    }
    if let Some(pin) = pinned {
        rec.pinned = pin;
    }
    save_conversation(rec)
}

pub fn delete_conversation(id: &str) -> Result<Value, String> {
    let mut cli_sid = crate::db::db()
        .with_conn(|conn| {
            let sid: Option<String> = conn
                .query_row(
                    "SELECT cli_session_id FROM ai_conversations WHERE id = ?1",
                    rusqlite::params![id],
                    |r| r.get(0),
                )
                .ok();
            let _ = conn.execute(
                "DELETE FROM ai_conversations WHERE id = ?1",
                rusqlite::params![id],
            );
            sid
        })
        .unwrap_or_default();

    if cli_sid.is_empty() {
        if let Some(sid) = id.strip_prefix("native-claude-") {
            cli_sid = sid.to_string();
        } else if let Some(tid) = id.strip_prefix("native-codex-") {
            cli_sid = tid.to_string();
        }
    }

    let mut removed_native_files = 0usize;
    if !cli_sid.is_empty() {
        for fp in find_claude_native_session_files(&cli_sid) {
            if fs::remove_file(&fp).is_ok() {
                removed_native_files += 1;
            }
        }
        for fp in find_codex_native_session_files(&cli_sid) {
            if fs::remove_file(&fp).is_ok() {
                removed_native_files += 1;
            }
        }
    }

    add_to_deleted_set(&[id.to_string(), cli_sid]);
    Ok(json!({
        "ok": true,
        "id": id,
        "removed_native_files": removed_native_files,
    }))
}

pub fn clear_all_unpinned_conversations(include_all_native: bool) -> Result<Value, String> {
    let all = list_conversations(include_all_native);
    let mut deleted_count = 0usize;
    for item in all {
        if !item.pinned {
            let _ = delete_conversation(&item.id);
            deleted_count += 1;
        }
    }
    Ok(json!({ "ok": true, "deleted_count": deleted_count }))
}

fn discover_native_claude_sessions(include_all_projects: bool) -> Vec<ConversationRecord> {
    let projects_root = home_dir().join(".claude/projects");
    let Ok(dirs) = fs::read_dir(&projects_root) else {
        return Vec::new();
    };

    let skills_slug = resolve_skills_dir()
        .map(|p| {
            p.to_string_lossy()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                .collect::<String>()
        })
        .unwrap_or_default();

    let mut candidate_files: Vec<(i64, PathBuf)> = Vec::new();
    for d in dirs.flatten() {
        let dp = d.path();
        if !dp.is_dir() {
            continue;
        }
        let dname = d.file_name().to_string_lossy().to_string();
        let is_muscrcpy_proj =
            dname.contains("MuScrcpy") || dname.contains("mobile-re") || (!skills_slug.is_empty() && dname == skills_slug);
        if !include_all_projects && !is_muscrcpy_proj {
            continue;
        }
        if let Ok(files) = fs::read_dir(&dp) {
            for f in files.flatten() {
                let fp = f.path();
                if fp.extension().and_then(|s| s.to_str()) != Some("jsonl") {
                    continue;
                }
                let mtime_ms = fs::metadata(&fp)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0);
                candidate_files.push((mtime_ms, fp));
            }
        }
    }

    candidate_files.sort_by(|a, b| b.0.cmp(&a.0));
    let mut out = Vec::new();
    for (_, fp) in candidate_files.into_iter().take(40) {
        if let Some(rec) = parse_claude_session_file(&fp) {
            out.push(rec);
        }
    }
    out
}

fn parse_claude_session_file(path: &Path) -> Option<ConversationRecord> {
    let session_id = path.file_stem()?.to_str()?.trim().to_string();
    if session_id.is_empty() {
        return None;
    }
    let mtime_ms = fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or_else(|| chrono::Utc::now().timestamp_millis());

    let raw = fs::read_to_string(path).ok()?;
    let mut ai_title = String::new();
    let mut detected_model = String::new();
    let mut messages: Vec<Value> = Vec::new();
    let mut tool_index_map: HashMap<String, (usize, usize)> = HashMap::new(); // tool_id -> (msg_idx, block_idx)

    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let Ok(ev) = serde_json::from_str::<Value>(t) else {
            continue;
        };
        let ev_type = ev.get("type").and_then(|s| s.as_str()).unwrap_or("");
        match ev_type {
            "ai-title" => {
                if let Some(title) = ev.get("aiTitle").or_else(|| ev.get("title")).and_then(|s| s.as_str()) {
                    if !title.trim().is_empty() {
                        ai_title = title.trim().to_string();
                    }
                }
            }
            "user" => {
                let content_val = ev.pointer("/message/content");
                if let Some(txt) = content_val.and_then(|c| c.as_str()) {
                    let clean = txt.trim();
                    if clean.is_empty() || clean.starts_with("[Image: original ") {
                        continue;
                    }
                    messages.push(json!({
                        "id": format!("u-{}", messages.len()),
                        "role": "user",
                        "content": clean,
                    }));
                } else if let Some(arr) = content_val.and_then(|c| c.as_array()) {
                    // May contain tool_result blocks or user text blocks
                    let mut user_texts = Vec::new();
                    for item in arr {
                        let itype = item.get("type").and_then(|s| s.as_str()).unwrap_or("");
                        if itype == "tool_result" {
                            let tid = item
                                .get("tool_use_id")
                                .and_then(|s| s.as_str())
                                .unwrap_or("");
                            let is_err = item
                                .get("is_error")
                                .and_then(|b| b.as_bool())
                                .unwrap_or(false);
                            let prev = extract_tool_result_preview(item.get("content"));
                            if let Some(&(m_idx, b_idx)) = tool_index_map.get(tid) {
                                if let Some(blk) = messages
                                    .get_mut(m_idx)
                                    .and_then(|m| m.get_mut("blocks"))
                                    .and_then(|b| b.as_array_mut())
                                    .and_then(|a| a.get_mut(b_idx))
                                {
                                    if let Some(tool_obj) = blk.get_mut("tool").and_then(|x| x.as_object_mut()) {
                                        tool_obj.insert("done".into(), json!(true));
                                        tool_obj.insert("isError".into(), json!(is_err));
                                        tool_obj.insert("resultPreview".into(), json!(prev));
                                    }
                                }
                            }
                        } else if itype == "text" {
                            if let Some(tx) = item.get("text").and_then(|s| s.as_str()) {
                                if !tx.trim().is_empty() && !tx.starts_with("[Image: original ") {
                                    user_texts.push(tx.trim().to_string());
                                }
                            }
                        }
                    }
                    if !user_texts.is_empty() {
                        messages.push(json!({
                            "id": format!("u-{}", messages.len()),
                            "role": "user",
                            "content": user_texts.join("\n"),
                        }));
                    }
                }
            }
            "assistant" => {
                if let Some(m) = ev.pointer("/message/model").and_then(|s| s.as_str()) {
                    if !m.is_empty() {
                        detected_model = m.to_string();
                    }
                }
                let Some(arr) = ev.pointer("/message/content").and_then(|c| c.as_array()) else {
                    continue;
                };
                // Merge consecutive assistant rows into one assistant turn bubble!
                let need_new = messages
                    .last()
                    .and_then(|m| m.get("role"))
                    .and_then(|r| r.as_str())
                    != Some("assistant");
                if need_new {
                    messages.push(json!({
                        "id": format!("a-{}", messages.len()),
                        "role": "assistant",
                        "cli": "claude",
                        "model": detected_model,
                        "content": "",
                        "blocks": [],
                        "streaming": false,
                    }));
                }
                let m_idx = messages.len() - 1;
                for block in arr {
                    let btype = block.get("type").and_then(|s| s.as_str()).unwrap_or("");
                    match btype {
                        "thinking" => {
                            let th = block.get("thinking").and_then(|s| s.as_str()).unwrap_or("");
                            if !th.trim().is_empty() {
                                let blks = messages[m_idx]["blocks"].as_array_mut().unwrap();
                                blks.push(json!({
                                    "kind": "thinking",
                                    "id": format!("th-{m_idx}-{}", blks.len()),
                                    "text": th,
                                }));
                            }
                        }
                        "tool_use" => {
                            let tid = block
                                .get("id")
                                .and_then(|s| s.as_str())
                                .unwrap_or("tool")
                                .to_string();
                            let tname = block
                                .get("name")
                                .and_then(|s| s.as_str())
                                .unwrap_or("tool")
                                .to_string();
                            let input = block.get("input").cloned().unwrap_or(Value::Null);
                            let blks = messages[m_idx]["blocks"].as_array_mut().unwrap();
                            let b_idx = blks.len();
                            blks.push(json!({
                                "kind": "tool",
                                "id": format!("tl-{tid}"),
                                "tool": {
                                    "id": tid,
                                    "name": tname,
                                    "input": input,
                                    "done": true,
                                    "isError": false,
                                }
                            }));
                            tool_index_map.insert(tid, (m_idx, b_idx));
                        }
                        "text" => {
                            let tx = block.get("text").and_then(|s| s.as_str()).unwrap_or("");
                            if !tx.trim().is_empty() {
                                let prev_c = messages[m_idx]["content"].as_str().unwrap_or("").to_string();
                                messages[m_idx]["content"] = json!(if prev_c.is_empty() {
                                    tx.to_string()
                                } else {
                                    format!("{prev_c}\n\n{tx}")
                                });
                                let blks = messages[m_idx]["blocks"].as_array_mut().unwrap();
                                blks.push(json!({
                                    "kind": "text",
                                    "id": format!("tx-{m_idx}-{}", blks.len()),
                                    "text": tx,
                                }));
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    if messages.is_empty() {
        return None;
    }

    // Filter out trivial 1-character automated self-test probes
    if messages.len() <= 2 {
        let first_u = messages[0].get("content").and_then(|s| s.as_str()).unwrap_or("");
        if matches!(first_u, "只回复OK" | "回复1" | "hi" | "回复1个字:好") {
            return None;
        }
    }

    let title = if !ai_title.is_empty() {
        ai_title
    } else {
        let first_u = messages
            .iter()
            .find(|m| m.get("role").and_then(|r| r.as_str()) == Some("user"))
            .and_then(|m| m.get("content"))
            .and_then(|s| s.as_str())
            .unwrap_or("Claude 历史会话");
        let first_ln = first_u.lines().next().unwrap_or("").trim();
        let chars: Vec<char> = first_ln.chars().collect();
        if chars.len() > 30 {
            format!("{}…", chars[..30].iter().collect::<String>())
        } else if chars.is_empty() {
            "Claude 历史会话".into()
        } else {
            first_ln.to_string()
        }
    };

    Some(ConversationRecord {
        id: format!("native-claude-{session_id}"),
        title,
        pinned: false,
        created_at: mtime_ms,
        updated_at: mtime_ms,
        cli: "claude".into(),
        provider_id: "native-claude".into(),
        model: detected_model,
        effort: "medium".into(),
        cli_session_id: session_id,
        target_device: String::new(),
        source: "native_claude".into(),
        messages,
    })
}

fn extract_tool_result_preview(val: Option<&Value>) -> String {
    let Some(v) = val else {
        return String::new();
    };
    let raw = if let Some(s) = v.as_str() {
        s.to_string()
    } else if let Some(arr) = v.as_array() {
        arr.iter()
            .filter_map(|item| {
                if item.get("type").and_then(|t| t.as_str()) == Some("image") {
                    Some("[真机屏幕截图图像]".to_string())
                } else {
                    item.get("text").and_then(|s| s.as_str()).map(|s| s.to_string())
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        v.to_string()
    };
    let trimmed = raw.trim();
    if trimmed.chars().count() <= 360 {
        trimmed.to_string()
    } else {
        let head: String = trimmed.chars().take(360).collect();
        format!("{head} ...")
    }
}
