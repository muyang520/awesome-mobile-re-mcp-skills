use crate::ai_hub::{load_hub_config, resolve_active_provider, AiProviderProfile};
use crate::path_env::{
    discover_official_clis, home_dir, resolve_skills_dir, tokio_command_with_env, which_bin,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin};
use tokio::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiTurnRequest {
    pub cli: String,                    // "claude" | "codex" | "muagent" | "gemini" | "opencode"
    pub prompt: String,
    pub model: String,                  // "default" or explicit model id
    pub effort: String,                 // "low" | "medium" | "high" | "xhigh"
    pub target_device: String,          // optional device id/alias hint
    pub context_packet: Option<String>, // optional attached packet summary
    #[serde(default)]
    pub image_path: Option<String>,     // optional attached device screenshot path
    #[serde(default)]
    pub resume_session_id: Option<String>, // historical CLI session_id / thread_id to resume
    #[serde(default)]
    pub history_messages: Option<Vec<Value>>, // conversation history for stateless/MuAgent continuation
}

struct WarmClaudeSession {
    child: Child,
    stdin: ChildStdin,
    provider_key: String,
    session_id: Arc<Mutex<String>>,
    model: String,
    effort: String,
    mcp_port: u16,
}

pub struct CliAgentManager {
    warm_claude: Mutex<Option<WarmClaudeSession>>,
    active_oneshot: Mutex<Option<Child>>,
    abort_flag: Arc<Mutex<bool>>,
    claude_session_id: Arc<Mutex<String>>,
    codex_thread_id: Arc<Mutex<String>>,
    busy: Arc<Mutex<bool>>,
    last_turn_events: Arc<Mutex<Vec<Value>>>,
}

impl CliAgentManager {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            warm_claude: Mutex::new(None),
            active_oneshot: Mutex::new(None),
            abort_flag: Arc::new(Mutex::new(false)),
            claude_session_id: Arc::new(Mutex::new(String::new())),
            codex_thread_id: Arc::new(Mutex::new(String::new())),
            busy: Arc::new(Mutex::new(false)),
            last_turn_events: Arc::new(Mutex::new(Vec::new())),
        })
    }

    async fn emit_event(app: &AppHandle, trace: &Arc<Mutex<Vec<Value>>>, payload: Value) {
        {
            let mut log = trace.lock().await;
            if log.len() < 500 {
                log.push(payload.clone());
            }
        }
        let _ = app.emit("ai://event", payload);
    }

    pub async fn status(&self) -> Value {
        let clis = discover_official_clis();
        let claude_sid = self.claude_session_id.lock().await.clone();
        let codex_tid = self.codex_thread_id.lock().await.clone();
        let is_busy = *self.busy.lock().await;
        json!({
            "ok": true,
            "busy": is_busy,
            "claude_session_id": claude_sid,
            "codex_thread_id": codex_tid,
            "clis": clis,
        })
    }

    pub async fn is_busy(&self) -> bool {
        *self.busy.lock().await
    }

    pub async fn recent_trace(&self) -> Vec<Value> {
        self.last_turn_events.lock().await.clone()
    }

    pub async fn bind_resume_session(&self, cli: &str, session_id: &str) -> Value {
        // Kill existing warm session if switching to a different historical session
        if let Some(mut warm) = self.warm_claude.lock().await.take() {
            let _ = warm.child.kill().await;
        }
        if cli == "codex" {
            *self.codex_thread_id.lock().await = session_id.trim().to_string();
        } else {
            *self.claude_session_id.lock().await = session_id.trim().to_string();
        }
        json!({ "ok": true, "cli": cli, "session_id": session_id })
    }

    pub async fn reset_session(&self) -> Value {
        self.stop_turn(None).await;
        if let Some(mut warm) = self.warm_claude.lock().await.take() {
            let _ = warm.child.kill().await;
        }
        self.claude_session_id.lock().await.clear();
        self.codex_thread_id.lock().await.clear();
        self.last_turn_events.lock().await.clear();
        json!({ "ok": true })
    }

    pub async fn stop_turn(&self, app: Option<&AppHandle>) -> Value {
        *self.abort_flag.lock().await = true;
        if let Some(mut warm) = self.warm_claude.lock().await.take() {
            let _ = warm.child.kill().await;
        }
        if let Some(mut child) = self.active_oneshot.lock().await.take() {
            let _ = child.kill().await;
        }
        *self.busy.lock().await = false;
        if let Some(a) = app {
            Self::emit_event(
                a,
                &self.last_turn_events,
                json!({
                    "kind": "turn_done",
                    "stopped": true,
                }),
            )
            .await;
        }
        json!({ "ok": true, "stopped": true })
    }

    pub async fn send_turn(
        self: &Arc<Self>,
        app: AppHandle,
        req: AiTurnRequest,
        mcp_port: u16,
    ) -> Result<Value, String> {
        {
            let mut b = self.busy.lock().await;
            if *b {
                return Err("当前上一轮推理仍在执行中，可点击「停止」后再发送".into());
            }
            *b = true;
        }
        *self.abort_flag.lock().await = false;
        self.last_turn_events.lock().await.clear();

        let full_prompt = compose_user_prompt(&req);
        let cli_id = if req.cli.trim().is_empty() {
            "claude".to_string()
        } else {
            req.cli.trim().to_lowercase()
        };

        // Sync requested historical resume_session_id if provided
        if let Some(ref rsid) = req.resume_session_id {
            let clean_rsid = rsid.trim();
            if !clean_rsid.is_empty() {
                if cli_id == "codex" {
                    *self.codex_thread_id.lock().await = clean_rsid.to_string();
                } else if cli_id == "claude" {
                    *self.claude_session_id.lock().await = clean_rsid.to_string();
                }
            }
        }

        Self::emit_event(
            &app,
            &self.last_turn_events,
            json!({
                "kind": "turn_start",
                "cli": cli_id,
                "model": req.model,
                "effort": req.effort,
            }),
        )
        .await;

        let mgr = Arc::clone(self);
        let app_clone = app.clone();
        tauri::async_runtime::spawn(async move {
            let res = match cli_id.as_str() {
                "claude" => mgr.run_claude_turn(&app_clone, &req, &full_prompt, mcp_port).await,
                "codex" => mgr.run_codex_turn(&app_clone, &req, &full_prompt, mcp_port).await,
                "muagent" => mgr.run_muagent_turn(&app_clone, &req, &full_prompt, mcp_port).await,
                "gemini" => {
                    mgr.run_generic_cli_turn(&app_clone, "gemini", &req, &full_prompt, mcp_port)
                        .await
                }
                "opencode" => {
                    mgr.run_generic_cli_turn(&app_clone, "opencode", &req, &full_prompt, mcp_port)
                        .await
                }
                other => Err(format!("不支持的引擎类型: {other}")),
            };
            if let Err(err_msg) = res {
                *mgr.busy.lock().await = false;
                Self::emit_event(
                    &app_clone,
                    &mgr.last_turn_events,
                    json!({
                        "kind": "error",
                        "message": err_msg,
                    }),
                )
                .await;
                Self::emit_event(
                    &app_clone,
                    &mgr.last_turn_events,
                    json!({
                        "kind": "turn_done",
                        "is_error": true,
                    }),
                )
                .await;
            }
        });

        Ok(json!({ "ok": true, "started": true }))
    }

    async fn run_claude_turn(
        self: &Arc<Self>,
        app: &AppHandle,
        req: &AiTurnRequest,
        full_prompt: &str,
        mcp_port: u16,
    ) -> Result<(), String> {
        let claude_bin = which_bin("claude").ok_or_else(|| {
            "本机未安装 `claude` CLI。可执行 `npm install -g @anthropic-ai/claude-code`，或切换到「MuAgent (内置直连)」免 CLI 直接对话！".to_string()
        })?;

        let hub_cfg = load_hub_config();
        let active_prov = resolve_active_provider("claude");
        let prov_fingerprint = active_prov
            .as_ref()
            .map(|p| format!("{}:{}:{}", p.id, p.base_url, p.default_model))
            .unwrap_or_else(|| "native-claude".to_string());

        let mut norm_model = req.model.trim().to_string();
        if (norm_model.is_empty() || norm_model == "default")
            && active_prov
                .as_ref()
                .map(|p| !p.default_model.trim().is_empty())
                .unwrap_or(false)
        {
            norm_model = active_prov.as_ref().unwrap().default_model.trim().to_string();
        }

        let norm_effort = match req.effort.trim().to_lowercase().as_str() {
            "low" => "low",
            "medium" => "medium",
            "xhigh" | "max" => "max",
            _ => "high",
        }
        .to_string();

        let target_sid = self.claude_session_id.lock().await.clone();

        let mut need_spawn = true;
        {
            let mut guard = self.warm_claude.lock().await;
            if let Some(ref mut warm) = *guard {
                let alive = matches!(warm.child.try_wait(), Ok(None));
                let warm_sid = warm.session_id.lock().await.clone();
                let sid_matches =
                    target_sid.is_empty() || warm_sid.is_empty() || warm_sid == target_sid;
                if alive
                    && sid_matches
                    && warm.provider_key == prov_fingerprint
                    && warm.model == norm_model
                    && warm.effort == norm_effort
                    && warm.mcp_port == mcp_port
                {
                    need_spawn = false;
                } else {
                    let _ = warm.child.kill().await;
                    *guard = None;
                }
            }
        }

        if need_spawn {
            let prov_label = active_prov
                .as_ref()
                .map(|p| p.name.as_str())
                .unwrap_or("本机原生配置");
            Self::emit_event(
                app,
                &self.last_turn_events,
                json!({
                    "kind": "status",
                    "phase": "spawning",
                    "detail": format!("正在启动 Claude Code ({prov_label})..."),
                }),
            )
            .await;

            // Build MCP servers map (built-in muscrcpy-mcp + user-configured custom MCPs)
            let mut mcp_servers_map = serde_json::Map::new();
            mcp_servers_map.insert(
                "muscrcpy-mcp".into(),
                json!({
                    "type": "http",
                    "url": format!("http://127.0.0.1:{mcp_port}/mcp")
                }),
            );
            for cm in &hub_cfg.custom_mcps {
                if !cm.enabled || cm.name.trim().is_empty() {
                    continue;
                }
                if cm.transport == "http" && !cm.url.trim().is_empty() {
                    mcp_servers_map.insert(
                        cm.name.trim().to_string(),
                        json!({ "type": "http", "url": cm.url.trim() }),
                    );
                } else if cm.transport == "stdio" && !cm.command.trim().is_empty() {
                    mcp_servers_map.insert(
                        cm.name.trim().to_string(),
                        json!({
                            "type": "stdio",
                            "command": cm.command.trim(),
                            "args": cm.args,
                        }),
                    );
                }
            }
            let mcp_cfg = json!({ "mcpServers": mcp_servers_map }).to_string();

            let mut sys_hint = format!(
                "You are MuScrcpy Reverse-Engineering AI Agent. \
                Live iOS/Android devices and MuProxy HTTPS/HTTP2/WS/SOCKS5 MITM capture are mounted via `muscrcpy-mcp` (`http://127.0.0.1:{mcp_port}/mcp`). \
                Use `muscrcpy_*` tools directly to observe/control phones, inspect/diff/replay captured packets, dump FairPlay IPAs, or clear caches. \
                Respond clearly in Chinese with structured Markdown tables and executable 1:1 verification scripts when analyzing signatures/headers."
            );
            if !hub_cfg.custom_system_prompt.trim().is_empty() {
                sys_hint.push_str("\n\n[用户自定义提示词]\n");
                sys_hint.push_str(hub_cfg.custom_system_prompt.trim());
            }

            let mut cmd = tokio_command_with_env(&claude_bin);
            cmd.current_dir(resolve_skills_dir().unwrap_or_else(home_dir));

            // Inject custom provider credentials directly into child process env + --settings override!
            if let Some(ref prov) = active_prov {
                let mut settings_env = serde_json::Map::new();
                if !prov.base_url.trim().is_empty() {
                    cmd.env("ANTHROPIC_BASE_URL", prov.base_url.trim());
                    settings_env.insert("ANTHROPIC_BASE_URL".into(), json!(prov.base_url.trim()));
                }
                if !prov.api_key.trim().is_empty() {
                    cmd.env("ANTHROPIC_AUTH_TOKEN", prov.api_key.trim());
                    settings_env.insert("ANTHROPIC_AUTH_TOKEN".into(), json!(prov.api_key.trim()));
                }
                if !prov.default_model.trim().is_empty() {
                    cmd.env("ANTHROPIC_MODEL", prov.default_model.trim());
                    settings_env.insert("ANTHROPIC_MODEL".into(), json!(prov.default_model.trim()));
                }
                if !prov.opus_model.trim().is_empty() {
                    cmd.env("ANTHROPIC_DEFAULT_OPUS_MODEL", prov.opus_model.trim());
                    settings_env.insert(
                        "ANTHROPIC_DEFAULT_OPUS_MODEL".into(),
                        json!(prov.opus_model.trim()),
                    );
                }
                if !prov.sonnet_model.trim().is_empty() {
                    cmd.env("ANTHROPIC_DEFAULT_SONNET_MODEL", prov.sonnet_model.trim());
                    settings_env.insert(
                        "ANTHROPIC_DEFAULT_SONNET_MODEL".into(),
                        json!(prov.sonnet_model.trim()),
                    );
                }
                if !prov.haiku_model.trim().is_empty() {
                    cmd.env("ANTHROPIC_DEFAULT_HAIKU_MODEL", prov.haiku_model.trim());
                    settings_env.insert(
                        "ANTHROPIC_DEFAULT_HAIKU_MODEL".into(),
                        json!(prov.haiku_model.trim()),
                    );
                }
                if !settings_env.is_empty() {
                    let inline_settings = json!({ "env": settings_env }).to_string();
                    cmd.args(["--settings", &inline_settings]);
                }
            }

            cmd.args([
                "-p",
                "--verbose",
                "--input-format",
                "stream-json",
                "--output-format",
                "stream-json",
                "--include-partial-messages",
                "--mcp-config",
                &mcp_cfg,
                "--append-system-prompt",
                &sys_hint,
                "--effort",
                &norm_effort,
            ]);
            if hub_cfg.auto_approve_tools {
                cmd.arg("--dangerously-skip-permissions");
            } else {
                cmd.args([
                    "--allowedTools",
                    "mcp__muscrcpy-mcp__*,mcp__ida-pro-mcp__*,Read,Grep,Glob,Skill",
                ]);
            }

            if !norm_model.is_empty() && norm_model != "default" {
                cmd.args(["--model", &norm_model]);
            }
            if let Some(skills_dir) = resolve_skills_dir() {
                cmd.args(["--add-dir", &skills_dir.to_string_lossy()]);
            }
            if !target_sid.is_empty() {
                cmd.args(["--resume", &target_sid]);
            }

            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            let mut child = cmd
                .spawn()
                .map_err(|e| format!("启动 Claude CLI 失败: {e}"))?;
            let stdin = child
                .stdin
                .take()
                .ok_or_else(|| "无法打开 Claude CLI stdin".to_string())?;
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| "无法打开 Claude CLI stdout".to_string())?;
            let stderr = child.stderr.take();

            let last_stderr = Arc::new(Mutex::new(String::new()));
            if let Some(err_pipe) = stderr {
                let err_buf = Arc::clone(&last_stderr);
                tokio::spawn(async move {
                    let mut lines = BufReader::new(err_pipe).lines();
                    while let Ok(Some(ln)) = lines.next_line().await {
                        let t = ln.trim();
                        if !t.is_empty()
                            && !t.contains("ExperimentalWarning")
                            && !t.contains("punycode")
                        {
                            let mut g = err_buf.lock().await;
                            if !g.is_empty() {
                                g.push('\n');
                            }
                            g.push_str(t);
                        }
                    }
                });
            }

            let warm_sid_cell = Arc::new(Mutex::new(target_sid));
            let warm_sid_writer = Arc::clone(&warm_sid_cell);
            let app_out = app.clone();
            let sid_store = Arc::clone(&self.claude_session_id);
            let busy_store = Arc::clone(&self.busy);
            let trace_store = Arc::clone(&self.last_turn_events);
            let err_reader = Arc::clone(&last_stderr);

            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                let mut emitted_delta_in_msg = false;
                let mut any_output_in_turn = false;

                while let Ok(Some(line)) = lines.next_line().await {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let Ok(ev) = serde_json::from_str::<Value>(trimmed) else {
                        continue;
                    };
                    let ev_type = ev.get("type").and_then(|s| s.as_str()).unwrap_or("");
                    match ev_type {
                        "system" => {
                            let subtype = ev.get("subtype").and_then(|s| s.as_str()).unwrap_or("");
                            if subtype == "init" {
                                if let Some(sid) = ev.get("session_id").and_then(|s| s.as_str()) {
                                    *sid_store.lock().await = sid.to_string();
                                    *warm_sid_writer.lock().await = sid.to_string();
                                }
                                Self::emit_event(
                                    &app_out,
                                    &trace_store,
                                    json!({
                                        "kind": "session_init",
                                        "cli": "claude",
                                        "session_id": ev.get("session_id"),
                                        "model": ev.get("model"),
                                        "mcp_servers": ev.get("mcp_servers"),
                                    }),
                                )
                                .await;
                            } else if subtype == "status" {
                                let st = ev.get("status").and_then(|s| s.as_str()).unwrap_or("");
                                Self::emit_event(
                                    &app_out,
                                    &trace_store,
                                    json!({
                                        "kind": "status",
                                        "phase": st,
                                        "detail": if st == "requesting" { "正在请求模型生成响应..." } else { st },
                                    }),
                                )
                                .await;
                            } else if subtype == "thinking_tokens" {
                                if let Some(toks) = ev.get("estimated_tokens").and_then(|n| n.as_u64()) {
                                    Self::emit_event(
                                        &app_out,
                                        &trace_store,
                                        json!({
                                            "kind": "thinking_tokens",
                                            "tokens": toks,
                                        }),
                                    )
                                    .await;
                                }
                            }
                        }
                        "stream_event" => {
                            if let Some(inner) = ev.get("event") {
                                let itype = inner.get("type").and_then(|s| s.as_str()).unwrap_or("");
                                if itype == "message_start" {
                                    emitted_delta_in_msg = false;
                                } else if itype == "content_block_start" {
                                    if let Some(cb) = inner.get("content_block") {
                                        let cb_type = cb.get("type").and_then(|s| s.as_str()).unwrap_or("");
                                        if cb_type == "tool_use" {
                                            Self::emit_event(
                                                &app_out,
                                                &trace_store,
                                                json!({
                                                    "kind": "tool_start",
                                                    "tool_id": cb.get("id"),
                                                    "tool_name": cb.get("name"),
                                                }),
                                            )
                                            .await;
                                        } else if cb_type == "text" {
                                            Self::emit_event(
                                                &app_out,
                                                &trace_store,
                                                json!({ "kind": "text_block_start" }),
                                            )
                                            .await;
                                        } else if cb_type == "thinking" {
                                            Self::emit_event(
                                                &app_out,
                                                &trace_store,
                                                json!({ "kind": "thinking_block_start" }),
                                            )
                                            .await;
                                        }
                                    }
                                } else if itype == "content_block_delta" {
                                    if let Some(delta) = inner.get("delta") {
                                        let dtype = delta.get("type").and_then(|s| s.as_str()).unwrap_or("");
                                        if dtype == "thinking_delta" {
                                            if let Some(th) = delta.get("thinking").and_then(|s| s.as_str()) {
                                                if !th.is_empty() {
                                                    any_output_in_turn = true;
                                                    Self::emit_event(
                                                        &app_out,
                                                        &trace_store,
                                                        json!({
                                                            "kind": "thinking_delta",
                                                            "text": th,
                                                        }),
                                                    )
                                                    .await;
                                                }
                                            }
                                        } else if dtype == "text_delta" {
                                            if let Some(tx) = delta.get("text").and_then(|s| s.as_str()) {
                                                if !tx.is_empty() {
                                                    emitted_delta_in_msg = true;
                                                    any_output_in_turn = true;
                                                    Self::emit_event(
                                                        &app_out,
                                                        &trace_store,
                                                        json!({
                                                            "kind": "text_delta",
                                                            "text": tx,
                                                        }),
                                                    )
                                                    .await;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        "assistant" => {
                            if let Some(arr) = ev.pointer("/message/content").and_then(|c| c.as_array()) {
                                for block in arr {
                                    let btype = block.get("type").and_then(|s| s.as_str()).unwrap_or("");
                                    if btype == "tool_use" {
                                        any_output_in_turn = true;
                                        Self::emit_event(
                                            &app_out,
                                            &trace_store,
                                            json!({
                                                "kind": "tool_call",
                                                "tool_id": block.get("id"),
                                                "tool_name": block.get("name"),
                                                "input": block.get("input"),
                                            }),
                                        )
                                        .await;
                                    } else if btype == "text" && !emitted_delta_in_msg {
                                        if let Some(txt) = block.get("text").and_then(|s| s.as_str()) {
                                            if !txt.is_empty() {
                                                any_output_in_turn = true;
                                                Self::emit_event(
                                                    &app_out,
                                                    &trace_store,
                                                    json!({ "kind": "text_block_start" }),
                                                )
                                                .await;
                                                Self::emit_event(
                                                    &app_out,
                                                    &trace_store,
                                                    json!({
                                                        "kind": "text_delta",
                                                        "text": txt,
                                                    }),
                                                )
                                                .await;
                                            }
                                        }
                                    }
                                }
                            }
                            emitted_delta_in_msg = false;
                        }
                        "user" => {
                            if let Some(arr) = ev.pointer("/message/content").and_then(|c| c.as_array()) {
                                for block in arr {
                                    if block.get("type").and_then(|s| s.as_str()) == Some("tool_result") {
                                        let preview = summarize_tool_result_content(block.get("content"));
                                        Self::emit_event(
                                            &app_out,
                                            &trace_store,
                                            json!({
                                                "kind": "tool_result",
                                                "tool_id": block.get("tool_use_id"),
                                                "is_error": block.get("is_error").and_then(|b| b.as_bool()).unwrap_or(false),
                                                "preview": preview,
                                            }),
                                        )
                                        .await;
                                    }
                                }
                            }
                        }
                        "result" => {
                            if let Some(sid) = ev.get("session_id").and_then(|s| s.as_str()) {
                                *sid_store.lock().await = sid.to_string();
                                *warm_sid_writer.lock().await = sid.to_string();
                            }
                            let is_err = ev.get("is_error").and_then(|b| b.as_bool()).unwrap_or(false);
                            if let Some(res_txt) = ev.get("result").and_then(|s| s.as_str()) {
                                if !res_txt.is_empty() && (!any_output_in_turn || is_err) {
                                    if is_err {
                                        Self::emit_event(
                                            &app_out,
                                            &trace_store,
                                            json!({
                                                "kind": "error",
                                                "message": res_txt,
                                            }),
                                        )
                                        .await;
                                    } else {
                                        Self::emit_event(
                                            &app_out,
                                            &trace_store,
                                            json!({
                                                "kind": "text_delta",
                                                "text": res_txt,
                                            }),
                                        )
                                        .await;
                                    }
                                }
                            }
                            emitted_delta_in_msg = false;
                            any_output_in_turn = false;
                            *busy_store.lock().await = false;
                            Self::emit_event(
                                &app_out,
                                &trace_store,
                                json!({
                                    "kind": "turn_done",
                                    "session_id": ev.get("session_id"),
                                    "duration_ms": ev.get("duration_ms"),
                                    "is_error": is_err,
                                }),
                            )
                            .await;
                        }
                        _ => {}
                    }
                }

                if *busy_store.lock().await {
                    let err_txt = err_reader.lock().await.clone();
                    if !err_txt.is_empty() {
                        sid_store.lock().await.clear();
                        Self::emit_event(
                            &app_out,
                            &trace_store,
                            json!({
                                "kind": "error",
                                "message": err_txt,
                            }),
                        )
                        .await;
                    }
                    *busy_store.lock().await = false;
                    Self::emit_event(
                        &app_out,
                        &trace_store,
                        json!({
                            "kind": "turn_done",
                            "is_error": !err_txt.is_empty(),
                        }),
                    )
                    .await;
                }
            });

            *self.warm_claude.lock().await = Some(WarmClaudeSession {
                child,
                stdin,
                provider_key: prov_fingerprint,
                session_id: warm_sid_cell,
                model: norm_model,
                effort: norm_effort,
                mcp_port,
            });
        } else {
            Self::emit_event(
                app,
                &self.last_turn_events,
                json!({
                    "kind": "status",
                    "phase": "requesting",
                    "detail": "正在通过热驻留会话发送...",
                }),
            )
            .await;
        }

        // Build content (supports multimodal attached screenshot!)
        let content_payload = if let Some(ref img_p) = req.image_path {
            if let Ok(bytes) = std::fs::read(img_p) {
                use base64::Engine;
                let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
                let media_type = if img_p.to_lowercase().ends_with(".png") {
                    "image/png"
                } else {
                    "image/jpeg"
                };
                json!([
                    {
                        "type": "image",
                        "source": {
                            "type": "base64",
                            "media_type": media_type,
                            "data": b64,
                        }
                    },
                    {
                        "type": "text",
                        "text": full_prompt,
                    }
                ])
            } else {
                json!(full_prompt)
            }
        } else {
            json!(full_prompt)
        };

        let frame = json!({
            "type": "user",
            "message": {
                "role": "user",
                "content": content_payload,
            }
        })
        .to_string();

        let mut guard = self.warm_claude.lock().await;
        if let Some(ref mut warm) = *guard {
            if let Err(e) = warm.stdin.write_all(format!("{frame}\n").as_bytes()).await {
                let _ = warm.child.kill().await;
                *guard = None;
                return Err(format!("向 Claude CLI 写入失败（进程已断开，请重试）: {e}"));
            }
            let _ = warm.stdin.flush().await;
            Ok(())
        } else {
            Err("Claude CLI 会话未就绪".into())
        }
    }

    async fn run_codex_turn(
        self: &Arc<Self>,
        app: &AppHandle,
        req: &AiTurnRequest,
        full_prompt: &str,
        mcp_port: u16,
    ) -> Result<(), String> {
        let codex_bin = which_bin("codex").ok_or_else(|| {
            "本机未安装 `codex` CLI。可执行 `npm install -g @openai/codex`，或切换到「Claude Code / MuAgent (内置直连)」".to_string()
        })?;

        let active_prov = resolve_active_provider("codex");
        let prov_label = active_prov
            .as_ref()
            .map(|p| p.name.as_str())
            .unwrap_or("本机原生配置");

        Self::emit_event(
            app,
            &self.last_turn_events,
            json!({
                "kind": "status",
                "phase": "spawning",
                "detail": format!("正在启动 OpenAI Codex ({prov_label})..."),
            }),
        )
        .await;

        let effort = match req.effort.trim().to_lowercase().as_str() {
            "low" => "low",
            "medium" => "medium",
            "xhigh" | "max" => "xhigh",
            _ => "high",
        };
        let prev_tid = self.codex_thread_id.lock().await.clone();

        let mut cmd = tokio_command_with_env(&codex_bin);
        cmd.current_dir(resolve_skills_dir().unwrap_or_else(home_dir));

        if prev_tid.is_empty() {
            cmd.args([
                "exec",
                "--json",
                "--skip-git-repo-check",
                "--dangerously-bypass-approvals-and-sandbox",
            ]);
        } else {
            cmd.args([
                "exec",
                "resume",
                &prev_tid,
                "--json",
                "--skip-git-repo-check",
                "--dangerously-bypass-approvals-and-sandbox",
            ]);
        }

        cmd.args([
            "-c",
            &format!("mcp_servers.muscrcpy_mcp.url=\"http://127.0.0.1:{mcp_port}/mcp\""),
            "-c",
            &format!("model_reasoning_effort=\"{effort}\""),
        ]);

        // Use native models_cache.json when present so stale catalog paths in config.toml don't break model resolution
        let native_cache = home_dir().join(".codex/models_cache.json");
        if native_cache.is_file() {
            cmd.args([
                "-c",
                &format!("model_catalog_json=\"{}\"", native_cache.to_string_lossy()),
            ]);
        }

        let mut effective_model = req.model.trim().to_string();
        if let Some(ref prov) = active_prov {
            if !prov.base_url.trim().is_empty() {
                cmd.args([
                    "-c",
                    "model_provider=\"muscrcpy\"",
                    "-c",
                    "model_providers.muscrcpy.name=\"muscrcpy\"",
                    "-c",
                    &format!("model_providers.muscrcpy.base_url=\"{}\"", prov.base_url.trim()),
                    "-c",
                    "model_providers.muscrcpy.wire_api=\"responses\"",
                    "-c",
                    "model_providers.muscrcpy.requires_openai_auth=false",
                ]);
                if !prov.api_key.trim().is_empty() {
                    cmd.env("MUSCRCPY_CODEX_API_KEY", prov.api_key.trim());
                    cmd.args([
                        "-c",
                        "model_providers.muscrcpy.env_key=\"MUSCRCPY_CODEX_API_KEY\"",
                    ]);
                }
            }
            if (effective_model.is_empty() || effective_model == "default")
                && !prov.default_model.trim().is_empty()
            {
                effective_model = prov.default_model.trim().to_string();
            }
        }

        if !effective_model.is_empty() && effective_model != "default" {
            cmd.args(["-m", &effective_model]);
        }
        if let Some(ref img_p) = req.image_path {
            if std::path::Path::new(img_p).is_file() {
                cmd.args(["-i", img_p]);
            }
        }

        let prompt_with_hint = if prev_tid.is_empty() {
            format!(
                "[系统环境: 你运行在 MuScrcpy 真机逆向工作台中，已挂载 `muscrcpy_mcp` 工具集与移动端逆向 skills 目录，请使用中文 Markdown 回答]\n\n{full_prompt}"
            )
        } else {
            full_prompt.to_string()
        };
        cmd.arg(&prompt_with_hint);

        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("启动 Codex CLI 失败: {e}"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "无法读取 Codex CLI 输出".to_string())?;
        let stderr = child.stderr.take();
        *self.active_oneshot.lock().await = Some(child);

        let stderr_acc = Arc::new(Mutex::new(String::new()));
        if let Some(err_pipe) = stderr {
            let acc = Arc::clone(&stderr_acc);
            tokio::spawn(async move {
                let mut rdr = BufReader::new(err_pipe).lines();
                while let Ok(Some(ln)) = rdr.next_line().await {
                    let t = ln.trim();
                    if !t.is_empty() {
                        let mut g = acc.lock().await;
                        if !g.is_empty() {
                            g.push('\n');
                        }
                        g.push_str(t);
                    }
                }
            });
        }

        let mut lines = BufReader::new(stdout).lines();
        let mut last_reasoning_len = 0usize;
        let mut last_msg_len = 0usize;
        let mut emitted_fatal_error = false;

        while let Ok(Some(line)) = lines.next_line().await {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(ev) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            let ev_type = ev.get("type").and_then(|s| s.as_str()).unwrap_or("");
            match ev_type {
                "thread.started" => {
                    if let Some(tid) = ev.get("thread_id").and_then(|s| s.as_str()) {
                        *self.codex_thread_id.lock().await = tid.to_string();
                        Self::emit_event(
                            app,
                            &self.last_turn_events,
                            json!({
                                "kind": "session_init",
                                "cli": "codex",
                                "session_id": tid,
                                "model": if effective_model.is_empty() { "default" } else { &effective_model },
                            }),
                        )
                        .await;
                    }
                }
                "turn.started" => {
                    Self::emit_event(
                        app,
                        &self.last_turn_events,
                        json!({
                            "kind": "status",
                            "phase": "requesting",
                            "detail": "正在请求 Codex 模型响应...",
                        }),
                    )
                    .await;
                }
                "item.started" | "item.updated" | "item.completed" => {
                    if let Some(item) = ev.get("item") {
                        let itype = item.get("type").and_then(|s| s.as_str()).unwrap_or("");
                        match itype {
                            "reasoning" => {
                                if let Some(txt) = item.get("text").and_then(|s| s.as_str()) {
                                    if txt.len() > last_reasoning_len {
                                        let delta = &txt[last_reasoning_len..];
                                        last_reasoning_len = txt.len();
                                        Self::emit_event(
                                            app,
                                            &self.last_turn_events,
                                            json!({ "kind": "thinking_delta", "text": delta }),
                                        )
                                        .await;
                                    }
                                    if ev_type == "item.completed" {
                                        last_reasoning_len = 0;
                                    }
                                }
                            }
                            "agent_message" => {
                                if let Some(txt) = item.get("text").and_then(|s| s.as_str()) {
                                    if ev_type == "item.started" {
                                        Self::emit_event(
                                            app,
                                            &self.last_turn_events,
                                            json!({ "kind": "text_block_start" }),
                                        )
                                        .await;
                                    }
                                    if txt.len() > last_msg_len {
                                        let delta = &txt[last_msg_len..];
                                        last_msg_len = txt.len();
                                        Self::emit_event(
                                            app,
                                            &self.last_turn_events,
                                            json!({ "kind": "text_delta", "text": delta }),
                                        )
                                        .await;
                                    }
                                    if ev_type == "item.completed" {
                                        last_msg_len = 0;
                                    }
                                }
                            }
                            "command_execution" | "mcp_tool_call" => {
                                let tool_id =
                                    item.get("id").and_then(|s| s.as_str()).unwrap_or("codex-tool");
                                let name = item
                                    .get("tool")
                                    .or_else(|| item.get("command"))
                                    .and_then(|s| s.as_str())
                                    .unwrap_or(itype);
                                if ev_type == "item.started" {
                                    Self::emit_event(
                                        app,
                                        &self.last_turn_events,
                                        json!({
                                            "kind": "tool_call",
                                            "tool_id": tool_id,
                                            "tool_name": name,
                                            "input": item.get("arguments").or_else(|| item.get("command")),
                                        }),
                                    )
                                    .await;
                                } else if ev_type == "item.completed" {
                                    let out_txt = item
                                        .get("aggregated_output")
                                        .or_else(|| item.get("result"))
                                        .map(|v| summarize_tool_result_content(Some(v)))
                                        .unwrap_or_default();
                                    Self::emit_event(
                                        app,
                                        &self.last_turn_events,
                                        json!({
                                            "kind": "tool_result",
                                            "tool_id": tool_id,
                                            "is_error": false,
                                            "preview": out_txt,
                                        }),
                                    )
                                    .await;
                                }
                            }
                            _ => {}
                        }
                    }
                }
                "error" => {
                    let msg = ev.get("message").and_then(|s| s.as_str()).unwrap_or("");
                    if msg.starts_with("Reconnecting...") {
                        Self::emit_event(
                            app,
                            &self.last_turn_events,
                            json!({
                                "kind": "status",
                                "phase": "reconnecting",
                                "detail": "正在重试连接 Codex 供应商端点...",
                            }),
                        )
                        .await;
                    }
                }
                "turn.failed" => {
                    emitted_fatal_error = true;
                    let msg = ev
                        .pointer("/error/message")
                        .or_else(|| ev.get("message"))
                        .and_then(|s| s.as_str())
                        .unwrap_or("Codex 请求失败");
                    let friendly = if msg.contains("Connection refused") && msg.contains("127.0.0.1:") {
                        "本机 `~/.codex/config.toml` 当前配置的本地转发端口未响应。\n\n请点击右上角 **「⚙️ 供应商」** 为 Codex 添加/启用直连供应商（或使用「MuAgent 内置直连」/「Claude Code」）。".to_string()
                    } else {
                        msg.to_string()
                    };
                    Self::emit_event(
                        app,
                        &self.last_turn_events,
                        json!({ "kind": "error", "message": friendly }),
                    )
                    .await;
                }
                _ => {}
            }
        }

        let mut exit_ok = true;
        if let Some(mut child) = self.active_oneshot.lock().await.take() {
            if let Ok(st) = child.wait().await {
                exit_ok = st.success();
            }
        }
        if !exit_ok && !emitted_fatal_error {
            let err_s = stderr_acc.lock().await.clone();
            if !err_s.is_empty() {
                Self::emit_event(
                    app,
                    &self.last_turn_events,
                    json!({ "kind": "error", "message": err_s }),
                )
                .await;
            }
        }

        *self.busy.lock().await = false;
        Self::emit_event(
            app,
            &self.last_turn_events,
            json!({
                "kind": "turn_done",
                "is_error": !exit_ok || emitted_fatal_error,
            }),
        )
        .await;
        Ok(())
    }

    /// Pure-Rust Built-in Streaming ReAct Agent (`MuAgent`):
    /// Speaks OpenAI `/v1/chat/completions` OR Anthropic `/v1/messages` directly from Rust with zero CLI dependency,
    /// autonomously calling all 15 `muscrcpy-mcp` tools in a multi-turn ReAct loop!
    async fn run_muagent_turn(
        self: &Arc<Self>,
        app: &AppHandle,
        req: &AiTurnRequest,
        full_prompt: &str,
        mcp_port: u16,
    ) -> Result<(), String> {
        let hub_cfg = load_hub_config();
        let prov = resolve_active_provider("muagent")
            .or_else(|| {
                // Fallback to native ~/.claude/settings.json if user hasn't added a separate MuAgent provider yet!
                let raw = std::fs::read_to_string(home_dir().join(".claude/settings.json")).ok()?;
                let v: Value = serde_json::from_str(&raw).ok()?;
                let base_url = v
                    .pointer("/env/ANTHROPIC_BASE_URL")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let api_key = v
                    .pointer("/env/ANTHROPIC_AUTH_TOKEN")
                    .or_else(|| v.pointer("/env/ANTHROPIC_API_KEY"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let default_model = v
                    .pointer("/env/ANTHROPIC_MODEL")
                    .and_then(|s| s.as_str())
                    .unwrap_or("claude-opus-4-8")
                    .trim()
                    .to_string();
                if base_url.is_empty() || api_key.is_empty() {
                    return None;
                }
                Some(AiProviderProfile {
                    id: "fallback-native-claude".into(),
                    engine: "muagent".into(),
                    name: "本机 Claude 接口直连".into(),
                    kind: "custom".into(),
                    base_url,
                    api_key,
                    default_model,
                    opus_model: String::new(),
                    sonnet_model: String::new(),
                    haiku_model: String::new(),
                    models: Vec::new(),
                    protocol: "anthropic".into(),
                    notes: String::new(),
                })
            })
            .ok_or_else(|| {
                "请先点击右上角「⚙️ 供应商」为 MuAgent 添加一个 API 供应商（支持任意 OpenAI / Anthropic / DeepSeek / Ollama 接口）".to_string()
            })?;

        let model = if !req.model.trim().is_empty() && req.model.trim() != "default" {
            req.model.trim().to_string()
        } else if !prov.default_model.trim().is_empty() {
            prov.default_model.trim().to_string()
        } else {
            "deepseek-chat".to_string()
        };

        let is_anthropic = prov.protocol == "anthropic" || prov.base_url.contains("/anthropic");
        let t0 = Instant::now();

        Self::emit_event(
            app,
            &self.last_turn_events,
            json!({
                "kind": "session_init",
                "cli": "muagent",
                "model": model,
                "mcp_servers": [{ "name": "muscrcpy-mcp", "status": "connected" }],
            }),
        )
        .await;

        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|e| e.to_string())?;

        // Fetch 15 MCP tool definitions from embedded Rust MCP server
        let tools_rpc = client
            .post(format!("http://127.0.0.1:{mcp_port}/mcp"))
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}))
            .send()
            .await
            .map_err(|e| e.to_string())?
            .json::<Value>()
            .await
            .unwrap_or_else(|_| json!({}));
        let mcp_tools = tools_rpc
            .pointer("/result/tools")
            .and_then(|t| t.as_array())
            .cloned()
            .unwrap_or_default();

        let mut sys_prompt = format!(
            "你是 MuScrcpy 内置原生逆向 AI Agent（Rust Direct Engine）。\
            你直接连接着用户的 iOS / Android 真机与 MuProxy HTTPS/HTTP2/WS/SOCKS5 抓包引擎。\
            需要查看设备、截屏、触控、读取/对比/重放抓包流量或 Frida 脱壳时，请直接调用 `muscrcpy_*` 工具。\
            请用中文 Markdown 清晰输出分析结论、字段对比表与可执行的 1:1 校验脚本。"
        );
        if !hub_cfg.custom_system_prompt.trim().is_empty() {
            sys_prompt.push_str("\n\n");
            sys_prompt.push_str(hub_cfg.custom_system_prompt.trim());
        }

        if is_anthropic {
            self.muagent_anthropic_loop(
                app,
                &prov,
                &model,
                &sys_prompt,
                req,
                full_prompt,
                &mcp_tools,
                mcp_port,
            )
            .await?;
        } else {
            self.muagent_openai_loop(
                app,
                &prov,
                &model,
                &sys_prompt,
                req,
                full_prompt,
                &mcp_tools,
                mcp_port,
            )
            .await?;
        }

        *self.busy.lock().await = false;
        Self::emit_event(
            app,
            &self.last_turn_events,
            json!({
                "kind": "turn_done",
                "duration_ms": t0.elapsed().as_millis() as u64,
                "is_error": false,
            }),
        )
        .await;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn muagent_openai_loop(
        &self,
        app: &AppHandle,
        prov: &AiProviderProfile,
        model: &str,
        sys_prompt: &str,
        req: &AiTurnRequest,
        full_prompt: &str,
        mcp_tools: &[Value],
        mcp_port: u16,
    ) -> Result<(), String> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|e| e.to_string())?;
        let local_http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(45))
            .build()
            .map_err(|e| e.to_string())?;

        let base = prov.base_url.trim().trim_end_matches('/');
        let endpoint = if base.ends_with("/chat/completions") {
            base.to_string()
        } else if base.ends_with("/v1") {
            format!("{base}/chat/completions")
        } else {
            format!("{base}/v1/chat/completions")
        };

        let oai_tools: Vec<Value> = mcp_tools
            .iter()
            .map(|t| {
                json!({
                    "type": "function",
                    "function": {
                        "name": t.get("name"),
                        "description": t.get("description"),
                        "parameters": t.get("inputSchema").cloned().unwrap_or_else(|| json!({"type":"object","properties":{}})),
                    }
                })
            })
            .collect();

        let mut conv_msgs = vec![json!({ "role": "system", "content": sys_prompt })];
        if let Some(ref hist) = req.history_messages {
            for m in hist.iter().take(20) {
                let role = m.get("role").and_then(|s| s.as_str()).unwrap_or("");
                let content = m.get("content").and_then(|s| s.as_str()).unwrap_or("");
                if (role == "user" || role == "assistant") && !content.trim().is_empty() {
                    conv_msgs.push(json!({ "role": role, "content": content }));
                }
            }
        }
        conv_msgs.push(json!({ "role": "user", "content": full_prompt }));

        for _step in 0..10 {
            if *self.abort_flag.lock().await {
                break;
            }
            let mut body = json!({
                "model": model,
                "messages": conv_msgs,
                "stream": true,
            });
            if !oai_tools.is_empty() {
                body["tools"] = json!(oai_tools);
            }

            let mut rb = http.post(&endpoint).json(&body);
            if !prov.api_key.trim().is_empty() {
                rb = rb.header("Authorization", format!("Bearer {}", prov.api_key.trim()));
            }
            let mut resp = rb
                .send()
                .await
                .map_err(|e| format!("请求 {endpoint} 失败: {e}"))?;
            if !resp.status().is_success() {
                let st = resp.status();
                let err_body = resp.text().await.unwrap_or_default();
                return Err(format!("供应商返回 HTTP {st}: {err_body}"));
            }

            let mut sse_buf = String::new();
            let mut text_acc = String::new();
            let mut started_text = false;
            // index -> (id, name, args_str)
            let mut tool_calls_acc: Vec<(String, String, String)> = Vec::new();

            while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
                if *self.abort_flag.lock().await {
                    return Ok(());
                }
                sse_buf.push_str(&String::from_utf8_lossy(&chunk));
                while let Some(nl) = sse_buf.find('\n') {
                    let line = sse_buf[..nl].trim().to_string();
                    sse_buf = sse_buf[nl + 1..].to_string();
                    let Some(data) = line.strip_prefix("data:") else {
                        continue;
                    };
                    let payload = data.trim();
                    if payload == "[DONE]" || payload.is_empty() {
                        continue;
                    }
                    let Ok(v) = serde_json::from_str::<Value>(payload) else {
                        continue;
                    };
                    let Some(delta) = v.pointer("/choices/0/delta") else {
                        continue;
                    };
                    if let Some(rc) = delta
                        .get("reasoning_content")
                        .or_else(|| delta.get("reasoning"))
                        .and_then(|s| s.as_str())
                    {
                        if !rc.is_empty() {
                            Self::emit_event(
                                app,
                                &self.last_turn_events,
                                json!({ "kind": "thinking_delta", "text": rc }),
                            )
                            .await;
                        }
                    }
                    if let Some(tx) = delta.get("content").and_then(|s| s.as_str()) {
                        if !tx.is_empty() {
                            if !started_text {
                                started_text = true;
                                Self::emit_event(
                                    app,
                                    &self.last_turn_events,
                                    json!({ "kind": "text_block_start" }),
                                )
                                .await;
                            }
                            text_acc.push_str(tx);
                            Self::emit_event(
                                app,
                                &self.last_turn_events,
                                json!({ "kind": "text_delta", "text": tx }),
                            )
                            .await;
                        }
                    }
                    if let Some(tcs) = delta.get("tool_calls").and_then(|a| a.as_array()) {
                        for tc in tcs {
                            let idx = tc.get("index").and_then(|n| n.as_u64()).unwrap_or(0) as usize;
                            while tool_calls_acc.len() <= idx {
                                tool_calls_acc.push((String::new(), String::new(), String::new()));
                            }
                            if let Some(id) = tc.get("id").and_then(|s| s.as_str()) {
                                if !id.is_empty() {
                                    tool_calls_acc[idx].0 = id.to_string();
                                }
                            }
                            if let Some(nm) = tc.pointer("/function/name").and_then(|s| s.as_str()) {
                                if !nm.is_empty() {
                                    tool_calls_acc[idx].1.push_str(nm);
                                }
                            }
                            if let Some(ag) =
                                tc.pointer("/function/arguments").and_then(|s| s.as_str())
                            {
                                tool_calls_acc[idx].2.push_str(ag);
                            }
                        }
                    }
                }
            }

            let valid_tcs: Vec<(String, String, String)> = tool_calls_acc
                .into_iter()
                .enumerate()
                .filter(|(_, (_, nm, _))| !nm.is_empty())
                .map(|(i, (id, nm, ag))| {
                    (
                        if id.is_empty() { format!("call_{i}") } else { id },
                        nm,
                        ag,
                    )
                })
                .collect();

            if valid_tcs.is_empty() {
                break;
            }

            let oai_tc_objs: Vec<Value> = valid_tcs
                .iter()
                .map(|(id, nm, ag)| {
                    json!({
                        "id": id,
                        "type": "function",
                        "function": { "name": nm, "arguments": ag }
                    })
                })
                .collect();
            conv_msgs.push(json!({
                "role": "assistant",
                "content": if text_acc.is_empty() { Value::Null } else { json!(text_acc) },
                "tool_calls": oai_tc_objs,
            }));

            for (tid, tname, raw_args) in valid_tcs {
                let parsed_args: Value =
                    serde_json::from_str(&raw_args).unwrap_or_else(|_| json!({}));
                Self::emit_event(
                    app,
                    &self.last_turn_events,
                    json!({
                        "kind": "tool_call",
                        "tool_id": tid,
                        "tool_name": tname,
                        "input": parsed_args,
                    }),
                )
                .await;

                let rpc_res = local_http
                    .post(format!("http://127.0.0.1:{mcp_port}/mcp"))
                    .json(&json!({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": { "name": tname, "arguments": parsed_args }
                    }))
                    .send()
                    .await;

                let (tool_out, is_err) = match rpc_res {
                    Ok(r) => {
                        let v: Value = r.json().await.unwrap_or_else(|_| json!({}));
                        let err = v
                            .pointer("/result/isError")
                            .and_then(|b| b.as_bool())
                            .unwrap_or(false);
                        let txt = v
                            .pointer("/result/content/0/text")
                            .and_then(|s| s.as_str())
                            .unwrap_or("{}")
                            .to_string();
                        (txt, err)
                    }
                    Err(e) => (format!("{{\"ok\":false,\"error\":{:?}}}", e.to_string()), true),
                };

                let preview = if tool_out.chars().count() > 380 {
                    format!("{} ...", tool_out.chars().take(380).collect::<String>())
                } else {
                    tool_out.clone()
                };
                Self::emit_event(
                    app,
                    &self.last_turn_events,
                    json!({
                        "kind": "tool_result",
                        "tool_id": tid,
                        "is_error": is_err,
                        "preview": preview,
                    }),
                )
                .await;

                conv_msgs.push(json!({
                    "role": "tool",
                    "tool_call_id": tid,
                    "content": tool_out,
                }));
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn muagent_anthropic_loop(
        &self,
        app: &AppHandle,
        prov: &AiProviderProfile,
        model: &str,
        sys_prompt: &str,
        req: &AiTurnRequest,
        full_prompt: &str,
        mcp_tools: &[Value],
        mcp_port: u16,
    ) -> Result<(), String> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|e| e.to_string())?;
        let local_http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(45))
            .build()
            .map_err(|e| e.to_string())?;

        let base = prov.base_url.trim().trim_end_matches('/');
        let endpoint = if base.ends_with("/messages") {
            base.to_string()
        } else if base.ends_with("/v1") {
            format!("{base}/messages")
        } else {
            format!("{base}/v1/messages")
        };

        let anth_tools: Vec<Value> = mcp_tools
            .iter()
            .map(|t| {
                json!({
                    "name": t.get("name"),
                    "description": t.get("description"),
                    "input_schema": t.get("inputSchema").cloned().unwrap_or_else(|| json!({"type":"object","properties":{}})),
                })
            })
            .collect();

        let mut conv_msgs: Vec<Value> = Vec::new();
        if let Some(ref hist) = req.history_messages {
            for m in hist.iter().take(20) {
                let role = m.get("role").and_then(|s| s.as_str()).unwrap_or("");
                let content = m.get("content").and_then(|s| s.as_str()).unwrap_or("");
                if (role == "user" || role == "assistant") && !content.trim().is_empty() {
                    conv_msgs.push(json!({ "role": role, "content": content }));
                }
            }
        }
        conv_msgs.push(json!({ "role": "user", "content": full_prompt }));

        for _step in 0..10 {
            if *self.abort_flag.lock().await {
                break;
            }
            let body = json!({
                "model": model,
                "max_tokens": 8192,
                "system": sys_prompt,
                "messages": conv_msgs,
                "tools": anth_tools,
                "stream": true,
            });

            let mut rb = http
                .post(&endpoint)
                .header("anthropic-version", "2023-06-01")
                .json(&body);
            if !prov.api_key.trim().is_empty() {
                rb = rb
                    .header("x-api-key", prov.api_key.trim())
                    .header("Authorization", format!("Bearer {}", prov.api_key.trim()));
            }
            let mut resp = rb
                .send()
                .await
                .map_err(|e| format!("请求 {endpoint} 失败: {e}"))?;
            if !resp.status().is_success() {
                let st = resp.status();
                let err_body = resp.text().await.unwrap_or_default();
                return Err(format!("供应商返回 HTTP {st}: {err_body}"));
            }

            let mut sse_buf = String::new();
            let mut text_acc = String::new();
            let mut cur_tool_id = String::new();
            let mut cur_tool_name = String::new();
            let mut cur_tool_json = String::new();
            let mut pending_tools: Vec<(String, String, Value)> = Vec::new();

            while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
                if *self.abort_flag.lock().await {
                    return Ok(());
                }
                sse_buf.push_str(&String::from_utf8_lossy(&chunk));
                while let Some(nl) = sse_buf.find('\n') {
                    let line = sse_buf[..nl].trim().to_string();
                    sse_buf = sse_buf[nl + 1..].to_string();
                    let Some(data) = line.strip_prefix("data:") else {
                        continue;
                    };
                    let Ok(v) = serde_json::from_str::<Value>(data.trim()) else {
                        continue;
                    };
                    match v.get("type").and_then(|s| s.as_str()).unwrap_or("") {
                        "content_block_start" => {
                            if let Some(cb) = v.get("content_block") {
                                let cbt = cb.get("type").and_then(|s| s.as_str()).unwrap_or("");
                                if cbt == "text" {
                                    Self::emit_event(
                                        app,
                                        &self.last_turn_events,
                                        json!({ "kind": "text_block_start" }),
                                    )
                                    .await;
                                } else if cbt == "tool_use" {
                                    cur_tool_id = cb
                                        .get("id")
                                        .and_then(|s| s.as_str())
                                        .unwrap_or("tool")
                                        .to_string();
                                    cur_tool_name = cb
                                        .get("name")
                                        .and_then(|s| s.as_str())
                                        .unwrap_or("")
                                        .to_string();
                                    cur_tool_json.clear();
                                    Self::emit_event(
                                        app,
                                        &self.last_turn_events,
                                        json!({
                                            "kind": "tool_start",
                                            "tool_id": cur_tool_id,
                                            "tool_name": cur_tool_name,
                                        }),
                                    )
                                    .await;
                                }
                            }
                        }
                        "content_block_delta" => {
                            if let Some(delta) = v.get("delta") {
                                match delta.get("type").and_then(|s| s.as_str()).unwrap_or("") {
                                    "thinking_delta" => {
                                        if let Some(th) =
                                            delta.get("thinking").and_then(|s| s.as_str())
                                        {
                                            Self::emit_event(
                                                app,
                                                &self.last_turn_events,
                                                json!({ "kind": "thinking_delta", "text": th }),
                                            )
                                            .await;
                                        }
                                    }
                                    "text_delta" => {
                                        if let Some(tx) = delta.get("text").and_then(|s| s.as_str())
                                        {
                                            text_acc.push_str(tx);
                                            Self::emit_event(
                                                app,
                                                &self.last_turn_events,
                                                json!({ "kind": "text_delta", "text": tx }),
                                            )
                                            .await;
                                        }
                                    }
                                    "input_json_delta" => {
                                        if let Some(pj) =
                                            delta.get("partial_json").and_then(|s| s.as_str())
                                        {
                                            cur_tool_json.push_str(pj);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        "content_block_stop" => {
                            if !cur_tool_name.is_empty() {
                                let input_val: Value = serde_json::from_str(&cur_tool_json)
                                    .unwrap_or_else(|_| json!({}));
                                pending_tools.push((
                                    cur_tool_id.clone(),
                                    cur_tool_name.clone(),
                                    input_val,
                                ));
                                cur_tool_name.clear();
                                cur_tool_json.clear();
                            }
                        }
                        _ => {}
                    }
                }
            }

            if pending_tools.is_empty() {
                break;
            }

            let mut asst_content: Vec<Value> = Vec::new();
            if !text_acc.is_empty() {
                asst_content.push(json!({ "type": "text", "text": text_acc }));
            }
            for (tid, tname, inp) in &pending_tools {
                asst_content.push(json!({
                    "type": "tool_use",
                    "id": tid,
                    "name": tname,
                    "input": inp,
                }));
            }
            conv_msgs.push(json!({ "role": "assistant", "content": asst_content }));

            let mut user_results: Vec<Value> = Vec::new();
            for (tid, tname, inp) in pending_tools {
                Self::emit_event(
                    app,
                    &self.last_turn_events,
                    json!({
                        "kind": "tool_call",
                        "tool_id": tid,
                        "tool_name": tname,
                        "input": inp,
                    }),
                )
                .await;

                let rpc_res = local_http
                    .post(format!("http://127.0.0.1:{mcp_port}/mcp"))
                    .json(&json!({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": { "name": tname, "arguments": inp }
                    }))
                    .send()
                    .await;

                let (tool_out, is_err) = match rpc_res {
                    Ok(r) => {
                        let v: Value = r.json().await.unwrap_or_else(|_| json!({}));
                        let err = v
                            .pointer("/result/isError")
                            .and_then(|b| b.as_bool())
                            .unwrap_or(false);
                        let txt = v
                            .pointer("/result/content/0/text")
                            .and_then(|s| s.as_str())
                            .unwrap_or("{}")
                            .to_string();
                        (txt, err)
                    }
                    Err(e) => (format!("{{\"ok\":false,\"error\":{:?}}}", e.to_string()), true),
                };

                let preview = if tool_out.chars().count() > 380 {
                    format!("{} ...", tool_out.chars().take(380).collect::<String>())
                } else {
                    tool_out.clone()
                };
                Self::emit_event(
                    app,
                    &self.last_turn_events,
                    json!({
                        "kind": "tool_result",
                        "tool_id": tid,
                        "is_error": is_err,
                        "preview": preview,
                    }),
                )
                .await;

                user_results.push(json!({
                    "type": "tool_result",
                    "tool_use_id": tid,
                    "is_error": is_err,
                    "content": tool_out,
                }));
            }
            conv_msgs.push(json!({ "role": "user", "content": user_results }));
        }
        Ok(())
    }

    async fn run_generic_cli_turn(
        self: &Arc<Self>,
        app: &AppHandle,
        bin_name: &str,
        req: &AiTurnRequest,
        full_prompt: &str,
        mcp_port: u16,
    ) -> Result<(), String> {
        let bin = which_bin(bin_name).ok_or_else(|| {
            format!("本机未安装 `{bin_name}` CLI，请先安装，或切换到「Claude Code / MuAgent (内置直连)」")
        })?;

        let mut cmd = tokio_command_with_env(&bin);
        cmd.current_dir(resolve_skills_dir().unwrap_or_else(home_dir));
        let enriched = format!(
            "[MuScrcpy MCP 服务地址: http://127.0.0.1:{mcp_port}/mcp]\n{full_prompt}"
        );

        if bin_name == "gemini" {
            let m = req.model.trim();
            if !m.is_empty() && m != "default" {
                cmd.args(["-m", m]);
            }
            cmd.args(["-p", &enriched]);
        } else {
            cmd.args(["run", &enriched]);
        }

        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| e.to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "无法读取 CLI 输出".to_string())?;
        *self.active_oneshot.lock().await = Some(child);

        let mut reader = BufReader::new(stdout).lines();
        while let Ok(Some(ln)) = reader.next_line().await {
            Self::emit_event(
                app,
                &self.last_turn_events,
                json!({
                    "kind": "text_delta",
                    "text": format!("{ln}\n"),
                }),
            )
            .await;
        }

        if let Some(mut c) = self.active_oneshot.lock().await.take() {
            let _ = c.wait().await;
        }
        *self.busy.lock().await = false;
        Self::emit_event(app, &self.last_turn_events, json!({ "kind": "turn_done" })).await;
        Ok(())
    }

    pub async fn shutdown(&self) {
        let _ = self.stop_turn(None).await;
    }
}

fn compose_user_prompt(req: &AiTurnRequest) -> String {
    let mut parts = Vec::new();
    if !req.target_device.trim().is_empty() {
        parts.push(format!("[当前选中目标设备: {}]", req.target_device.trim()));
    }
    if let Some(ref pkt) = req.context_packet {
        if !pkt.trim().is_empty() {
            parts.push(format!("[附加抓包报文上下文]\n{}", pkt.trim()));
        }
    }
    parts.push(req.prompt.trim().to_string());
    parts.join("\n\n")
}

fn summarize_tool_result_content(val: Option<&Value>) -> String {
    let Some(v) = val else {
        return String::new();
    };
    let raw = if let Some(s) = v.as_str() {
        s.to_string()
    } else if let Some(arr) = v.as_array() {
        arr.iter()
            .filter_map(|item| {
                item.get("text")
                    .and_then(|s| s.as_str())
                    .map(|s| s.to_string())
            })
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        v.to_string()
    };
    let trimmed = raw.trim();
    if trimmed.chars().count() <= 420 {
        trimmed.to_string()
    } else {
        let head: String = trimmed.chars().take(420).collect();
        format!("{head} ...")
    }
}
