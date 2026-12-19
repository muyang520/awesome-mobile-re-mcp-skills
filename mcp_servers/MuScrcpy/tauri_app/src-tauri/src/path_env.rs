use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfficialCliInfo {
    pub id: String,
    pub name: String,
    pub installed: bool,
    pub binary_path: String,
    pub version: String,
    pub configured_model: String,
    pub configured_effort: String,
    pub models: Vec<CliModelOption>,
    pub supports_effort: bool,
    pub supports_mcp_flag: bool,
    pub install_hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliModelOption {
    pub id: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FridaPythonEnv {
    pub python: String,
    pub version: String,
    pub major: u32,
}

pub fn home_dir() -> PathBuf {
    dirs::home_dir().unwrap_or_else(|| PathBuf::from("."))
}

pub fn enriched_path() -> &'static str {
    static CACHED_PATH: OnceLock<String> = OnceLock::new();
    CACHED_PATH.get_or_init(|| {
        let home = home_dir();
        let mut dirs_vec: Vec<PathBuf> = Vec::new();

        // Resource bin dir first
        if let Some(res) = resolve_resource_root() {
            let b = res.join("bin");
            if b.is_dir() {
                dirs_vec.push(b);
            }
        }

        // User local & package manager bins
        dirs_vec.push(home.join(".local/bin"));
        dirs_vec.push(PathBuf::from("/opt/homebrew/bin"));
        dirs_vec.push(PathBuf::from("/opt/homebrew/sbin"));
        dirs_vec.push(PathBuf::from("/usr/local/bin"));
        dirs_vec.push(PathBuf::from("/usr/local/sbin"));
        dirs_vec.push(home.join(".cargo/bin"));
        dirs_vec.push(home.join(".bun/bin"));
        dirs_vec.push(home.join("Library/Android/sdk/platform-tools"));
        dirs_vec.push(home.join("Android/Sdk/platform-tools"));
        dirs_vec.push(home.join(".pyenv/shims"));

        // Expand ~/.pyenv/versions/*/bin (sorted reverse so newest/configured are found)
        let pyenv_vers = home.join(".pyenv/versions");
        if let Ok(entries) = fs::read_dir(&pyenv_vers) {
            let mut sub: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path().join("bin"))
                .filter(|p| p.is_dir())
                .collect();
            sub.sort();
            sub.reverse();
            dirs_vec.extend(sub);
        }

        // Expand ~/.nvm/versions/node/*/bin
        let nvm_vers = home.join(".nvm/versions/node");
        if let Ok(entries) = fs::read_dir(&nvm_vers) {
            let mut sub: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path().join("bin"))
                .filter(|p| p.is_dir())
                .collect();
            sub.sort();
            sub.reverse();
            dirs_vec.extend(sub);
        }

        // Append existing PATH entries
        let sep = if cfg!(windows) { ';' } else { ':' };
        if let Ok(existing) = env::var("PATH") {
            for part in existing.split(sep) {
                if !part.trim().is_empty() {
                    dirs_vec.push(PathBuf::from(part));
                }
            }
        }
        for sys in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
            dirs_vec.push(PathBuf::from(sys));
        }

        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for d in dirs_vec {
            let s = d.to_string_lossy().to_string();
            if !s.is_empty() && seen.insert(s.clone()) {
                out.push(s);
            }
        }
        out.join(&sep.to_string())
    })
}

pub fn which_bin(name: &str) -> Option<PathBuf> {
    let sep = if cfg!(windows) { ';' } else { ':' };
    let candidates: Vec<String> = if cfg!(windows) && !name.ends_with(".exe") {
        vec![format!("{name}.exe"), format!("{name}.cmd"), name.to_string()]
    } else {
        vec![name.to_string()]
    };

    for dir in enriched_path().split(sep) {
        if dir.is_empty() {
            continue;
        }
        let base = Path::new(dir);
        for cand in &candidates {
            let full = base.join(cand);
            if full.is_file() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Ok(meta) = fs::metadata(&full) {
                        if meta.permissions().mode() & 0o111 != 0 {
                            return Some(full);
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    return Some(full);
                }
            }
        }
    }
    None
}

pub fn apply_hidden_window_std(_cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        _cmd.creation_flags(CREATE_NO_WINDOW);
    }
}

pub fn command_with_env<S: AsRef<OsStr>>(program: S) -> Command {
    let mut cmd = Command::new(program);
    cmd.env("PATH", enriched_path());
    apply_hidden_window_std(&mut cmd);
    cmd
}

pub fn tokio_command_with_env<S: AsRef<OsStr>>(program: S) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(program);
    cmd.env("PATH", enriched_path());
    cmd.env("NO_PROXY", "127.0.0.1,localhost");
    cmd.env("no_proxy", "127.0.0.1,localhost");
    cmd.env_remove("CLAUDECODE");
    cmd.env_remove("CLAUDE_CODE_ENTRYPOINT");
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

pub fn resolve_resource_root() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            // macOS .app/Contents/MacOS/muscrcpy -> ../Resources/resources
            if let Some(contents) = exe_dir.parent() {
                candidates.push(contents.join("Resources").join("resources"));
                candidates.push(contents.join("Resources"));
            }
            candidates.push(exe_dir.join("resources"));
        }
    }
    // Dev mode workspace fallbacks
    let manifest_res = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources");
    candidates.push(manifest_res);

    for c in candidates {
        if c.join("bin").is_dir() || c.join("skills").is_dir() {
            return Some(c);
        }
    }
    None
}

pub fn resolve_repo_muscrcpy_dir() -> Option<PathBuf> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.to_path_buf());
    if let Some(dir) = p {
        if dir.is_dir() {
            return Some(dir);
        }
    }
    None
}

pub fn resolve_ios_scrcpy_bin() -> Option<PathBuf> {
    let bin_name = if cfg!(windows) { "ios-scrcpy.exe" } else { "ios-scrcpy" };
    if let Some(res) = resolve_resource_root() {
        let p = res.join("bin").join(bin_name);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(repo) = resolve_repo_muscrcpy_dir() {
        for rel in [
            "build/pyinstaller_work/mac_native_stage/ios-scrcpy",
            "ios_scrcpy_native/build/ios-scrcpy",
            "bundled_bin/ios-scrcpy",
        ] {
            let p = repo.join(rel);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    which_bin("ios-scrcpy")
}

pub fn resolve_muproxy_bin() -> Option<PathBuf> {
    let bin_name = if cfg!(windows) { "muproxy-core.exe" } else { "muproxy-core" };
    if let Some(res) = resolve_resource_root() {
        let p = res.join("bin").join(bin_name);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(repo) = resolve_repo_muscrcpy_dir() {
        for rel in [
            "muproxy_core/build/muproxy-core",
            "bundled_bin/muproxy-core",
        ] {
            let p = repo.join(rel);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    which_bin("muproxy-core")
}

pub fn resolve_frida_dump_script() -> Option<PathBuf> {
    if let Some(res) = resolve_resource_root() {
        let p = res.join("scripts").join("frida_dump_ipa.py");
        if p.is_file() {
            return Some(p);
        }
        let p2 = res.join("skills/ios-macho-re/scripts/frida_dump_ipa.py");
        if p2.is_file() {
            return Some(p2);
        }
    }
    if let Some(repo) = resolve_repo_muscrcpy_dir() {
        if let Some(root) = repo.parent().and_then(|p| p.parent()) {
            let p = root.join("skills/ios-macho-re/scripts/frida_dump_ipa.py");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

pub fn resolve_skills_dir() -> Option<PathBuf> {
    // Prefer live workspace skills/ when present in dev, otherwise bundled resources/skills
    if let Some(repo) = resolve_repo_muscrcpy_dir() {
        if let Some(root) = repo.parent().and_then(|p| p.parent()) {
            let p = root.join("skills");
            if p.is_dir() {
                return Some(p);
            }
        }
    }
    if let Some(res) = resolve_resource_root() {
        let p = res.join("skills");
        if p.is_dir() {
            return Some(p);
        }
    }
    None
}

fn is_real_lan_ipv4(ip: &str) -> bool {
    if ip.is_empty()
        || ip.starts_with("127.")
        || ip == "0.0.0.0"
        || ip.starts_with("169.254.")
        || ip.starts_with("198.18.")
        || ip.starts_with("198.19.")
        || ip.starts_with("100.64.")
    {
        return false;
    }
    true
}

pub fn get_lan_ip() -> String {
    // 1. On macOS, check physical Wi-Fi / Ethernet interfaces first (bypasses Clash/Surge utun Fake-IP 198.18.0.1!)
    #[cfg(target_os = "macos")]
    {
        for iface in ["en0", "en1", "en2", "en3", "en4"] {
            if let Ok(out) = command_with_env("/usr/sbin/ipconfig")
                .args(["getifaddr", iface])
                .output()
            {
                if out.status.success() {
                    let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if is_real_lan_ipv4(&ip) {
                        return ip;
                    }
                }
            }
        }
    }

    // 2. Probe private RFC1918 LAN targets before public DNS so TUN routes don't hijack source IP
    for target in ["192.168.0.1:80", "192.168.1.1:80", "10.0.0.1:80", "223.5.5.5:80", "8.8.8.8:80"] {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(target).is_ok() {
                if let Ok(local) = sock.local_addr() {
                    let ip = local.ip().to_string();
                    if is_real_lan_ipv4(&ip) {
                        return ip;
                    }
                }
            }
        }
    }
    "127.0.0.1".to_string()
}

pub fn discover_frida_pythons() -> Vec<FridaPythonEnv> {
    static CACHED_FRIDA: OnceLock<Vec<FridaPythonEnv>> = OnceLock::new();
    CACHED_FRIDA
        .get_or_init(|| {
            let home = home_dir();
            let mut candidates: Vec<PathBuf> = Vec::new();
            if let Ok(ov) = env::var("IOS_RE_FRIDA_PYTHON") {
                if !ov.trim().is_empty() {
                    candidates.push(PathBuf::from(ov.trim()));
                }
            }
            let pyenv_vers = home.join(".pyenv/versions");
            if let Ok(entries) = fs::read_dir(&pyenv_vers) {
                for entry in entries.flatten() {
                    let p = entry.path().join("bin/python3");
                    if p.is_file() {
                        candidates.push(p);
                    }
                }
            }
            if let Some(p) = which_bin("python3") {
                candidates.push(p);
            }

            let mut seen = std::collections::HashSet::new();
            let mut envs = Vec::new();
            for py in candidates {
                let canon = fs::canonicalize(&py).unwrap_or_else(|_| py.clone());
                let key = canon.to_string_lossy().to_string();
                if !seen.insert(key) {
                    continue;
                }
                if let Ok(out) = command_with_env(&py)
                    .args(["-c", "import frida; print(frida.__version__)"])
                    .output()
                {
                    if out.status.success() {
                        let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
                        let major = ver
                            .split('.')
                            .next()
                            .and_then(|s| s.parse::<u32>().ok())
                            .unwrap_or(0);
                        if major > 0 {
                            envs.push(FridaPythonEnv {
                                python: py.to_string_lossy().to_string(),
                                version: ver,
                                major,
                            });
                        }
                    }
                }
            }
            // Prefer Frida 16 first (wider iOS jailbreak server compatibility), then Frida 17+
            envs.sort_by_key(|e| if e.major == 16 { 0 } else { 1 });
            envs
        })
        .clone()
}

/// Read ONLY non-sensitive model/effort display fields from `~/.claude/settings.json`.
/// Never reads or exposes auth tokens or keys.
fn read_claude_configured_defaults() -> (String, String, Vec<String>) {
    let p = home_dir().join(".claude/settings.json");
    let mut extra_models: Vec<String> = Vec::new();
    if let Ok(raw) = fs::read_to_string(p) {
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            let mut primary_model = String::new();
            // In Claude Code CLI, env.ANTHROPIC_MODEL overrides top-level "model"
            if let Some(env_obj) = v.get("env").and_then(|e| e.as_object()) {
                for k in [
                    "ANTHROPIC_MODEL",
                    "ANTHROPIC_DEFAULT_OPUS_MODEL",
                    "ANTHROPIC_DEFAULT_SONNET_MODEL",
                    "ANTHROPIC_DEFAULT_HAIKU_MODEL",
                ] {
                    if let Some(mv) = env_obj.get(k).and_then(|x| x.as_str()) {
                        let clean = mv.trim().to_string();
                        if !clean.is_empty() {
                            if primary_model.is_empty() {
                                primary_model = clean.clone();
                            }
                            if !extra_models.contains(&clean) {
                                extra_models.push(clean);
                            }
                        }
                    }
                }
            }
            if let Some(top_m) = v.get("model").and_then(|m| m.as_str()) {
                let clean = top_m.trim().to_string();
                if !clean.is_empty() {
                    if primary_model.is_empty() {
                        primary_model = clean.clone();
                    }
                    if !extra_models.contains(&clean) {
                        extra_models.push(clean);
                    }
                }
            }
            // Default to balanced "medium" for snappy 3s first-token streaming unless user picks high/xhigh
            return (primary_model, "medium".to_string(), extra_models);
        }
    }
    (String::new(), "medium".to_string(), extra_models)
}

/// Read ONLY non-sensitive model/effort display fields from `~/.codex/config.toml` & native `models_cache.json`.
/// Never touches `~/.codex/auth.json` or any external switcher catalog.
fn read_codex_configured_defaults() -> (String, String, Vec<(String, String)>) {
    let p = home_dir().join(".codex/config.toml");
    let mut model = String::new();
    let mut effort = "medium".to_string();
    let mut native_models: Vec<(String, String)> = Vec::new();
    if let Ok(raw) = fs::read_to_string(p) {
        for line in raw.lines() {
            let t = line.trim();
            if t.starts_with('[') {
                if !model.is_empty() {
                    break;
                }
                continue;
            }
            if let Some((k, v)) = t.split_once('=') {
                let key = k.trim();
                let val = v.trim().trim_matches('"').trim_matches('\'');
                if key == "model" && model.is_empty() && !val.starts_with("cn:") {
                    model = val.to_string();
                } else if key == "model_reasoning_effort" && !val.is_empty() {
                    effort = val.to_string();
                }
            }
        }
    }
    let cache_p = home_dir().join(".codex/models_cache.json");
    if let Ok(raw) = fs::read_to_string(cache_p) {
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            if let Some(arr) = v.get("models").and_then(|m| m.as_array()) {
                for item in arr {
                    let slug = item
                        .get("slug")
                        .or_else(|| item.get("id"))
                        .and_then(|s| s.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    let disp = item
                        .get("display_name")
                        .and_then(|s| s.as_str())
                        .unwrap_or(&slug)
                        .trim()
                        .to_string();
                    if !slug.is_empty() {
                        let label = if disp == slug || disp.is_empty() {
                            slug.clone()
                        } else {
                            format!("{slug} ({disp})")
                        };
                        native_models.push((slug, label));
                    }
                }
            }
        }
    }
    (model, effort, native_models)
}

fn probe_cli_version(bin: &Path) -> String {
    if let Ok(out) = command_with_env(bin).arg("--version").output() {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() {
            return s.lines().next().unwrap_or("").trim().to_string();
        }
    }
    "installed".to_string()
}

pub fn discover_official_clis() -> Vec<OfficialCliInfo> {
    let mut list = Vec::new();

    // 1. Claude Code CLI (`claude`)
    let claude_bin = which_bin("claude");
    let (claude_cfg_model, claude_cfg_effort, claude_extra_models) =
        read_claude_configured_defaults();
    let claude_default_label = if claude_cfg_model.is_empty() {
        "默认 (跟随本机 Claude CLI)".to_string()
    } else {
        format!("默认 ({claude_cfg_model})")
    };
    let mut claude_models = vec![CliModelOption {
        id: "default".to_string(),
        label: claude_default_label,
    }];
    let mut seen_cm = std::collections::HashSet::new();
    for em in claude_extra_models {
        if seen_cm.insert(em.clone()) {
            claude_models.push(CliModelOption {
                id: em.clone(),
                label: if em == claude_cfg_model {
                    format!("{em} (当前配置)")
                } else {
                    em
                },
            });
        }
    }
    for (id, label) in [
        ("claude-opus-4-8", "Claude Opus 4.8"),
        ("claude-sonnet-4-6", "Claude Sonnet 4.6 (极速均衡)"),
        ("opus", "opus (别名)"),
        ("sonnet", "sonnet (别名)"),
        ("haiku", "haiku (轻量)"),
    ] {
        if seen_cm.insert(id.to_string()) {
            claude_models.push(CliModelOption {
                id: id.to_string(),
                label: label.to_string(),
            });
        }
    }
    list.push(OfficialCliInfo {
        id: "claude".to_string(),
        name: "Claude Code".to_string(),
        installed: claude_bin.is_some(),
        binary_path: claude_bin
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default(),
        version: claude_bin
            .as_ref()
            .map(|p| probe_cli_version(p))
            .unwrap_or_default(),
        configured_model: claude_cfg_model,
        configured_effort: claude_cfg_effort,
        models: claude_models,
        supports_effort: true,
        supports_mcp_flag: true,
        install_hint: "npm install -g @anthropic-ai/claude-code".to_string(),
    });

    // 2. OpenAI Codex CLI (`codex`)
    let codex_bin = which_bin("codex");
    let (codex_cfg_model, codex_cfg_effort, codex_cat_models) = read_codex_configured_defaults();
    let codex_default_label = if codex_cfg_model.is_empty() {
        "默认 (跟随本机 Codex CLI)".to_string()
    } else {
        format!("默认 ({codex_cfg_model})")
    };
    let mut codex_models = vec![CliModelOption {
        id: "default".to_string(),
        label: codex_default_label,
    }];
    let mut seen_cx = std::collections::HashSet::new();
    if !codex_cfg_model.is_empty() && seen_cx.insert(codex_cfg_model.clone()) {
        codex_models.push(CliModelOption {
            id: codex_cfg_model.clone(),
            label: format!("{codex_cfg_model} (当前配置)"),
        });
    }
    for (slug, disp) in codex_cat_models {
        if seen_cx.insert(slug.clone()) {
            codex_models.push(CliModelOption {
                id: slug,
                label: disp,
            });
        }
    }
    for (id, label) in [
        ("gpt-5.4", "GPT-5.4 (旗舰推理)"),
        ("gpt-5.3-codex", "GPT-5.3-Codex (代码/逆向专精)"),
        ("o3", "OpenAI o3"),
        ("o4-mini", "OpenAI o4-mini"),
    ] {
        if seen_cx.insert(id.to_string()) {
            codex_models.push(CliModelOption {
                id: id.to_string(),
                label: label.to_string(),
            });
        }
    }
    list.push(OfficialCliInfo {
        id: "codex".to_string(),
        name: "OpenAI Codex".to_string(),
        installed: codex_bin.is_some(),
        binary_path: codex_bin
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default(),
        version: codex_bin
            .as_ref()
            .map(|p| probe_cli_version(p))
            .unwrap_or_default(),
        configured_model: codex_cfg_model,
        configured_effort: codex_cfg_effort,
        models: codex_models,
        supports_effort: true,
        supports_mcp_flag: true,
        install_hint: "npm install -g @openai/codex".to_string(),
    });

    // 3. Gemini CLI (`gemini`)
    let gemini_bin = which_bin("gemini");
    list.push(OfficialCliInfo {
        id: "gemini".to_string(),
        name: "Gemini CLI".to_string(),
        installed: gemini_bin.is_some(),
        binary_path: gemini_bin
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default(),
        version: gemini_bin
            .as_ref()
            .map(|p| probe_cli_version(p))
            .unwrap_or_default(),
        configured_model: String::new(),
        configured_effort: "high".to_string(),
        models: vec![
            CliModelOption {
                id: "default".to_string(),
                label: "默认 (跟随 Gemini CLI)".to_string(),
            },
            CliModelOption {
                id: "gemini-2.5-pro".to_string(),
                label: "Gemini 2.5 Pro".to_string(),
            },
            CliModelOption {
                id: "gemini-2.5-flash".to_string(),
                label: "Gemini 2.5 Flash".to_string(),
            },
        ],
        supports_effort: false,
        supports_mcp_flag: false,
        install_hint: "npm install -g @google/gemini-cli".to_string(),
    });

    // 4. Built-in MuAgent (Pure Rust Direct Agent — works with any OpenAI / Anthropic / DeepSeek / Ollama API, zero CLI required!)
    list.push(OfficialCliInfo {
        id: "muagent".to_string(),
        name: "MuAgent (内置直连)".to_string(),
        installed: true,
        binary_path: "builtin://rust-muagent".to_string(),
        version: "v2.0 Rust Direct".to_string(),
        configured_model: String::new(),
        configured_effort: "medium".to_string(),
        models: vec![
            CliModelOption {
                id: "default".to_string(),
                label: "默认 (跟随所选直连供应商)".to_string(),
            },
            CliModelOption {
                id: "claude-opus-4-8".to_string(),
                label: "claude-opus-4-8".to_string(),
            },
            CliModelOption {
                id: "claude-sonnet-4-6".to_string(),
                label: "claude-sonnet-4-6".to_string(),
            },
            CliModelOption {
                id: "deepseek-chat".to_string(),
                label: "deepseek-chat".to_string(),
            },
            CliModelOption {
                id: "deepseek-reasoner".to_string(),
                label: "deepseek-reasoner".to_string(),
            },
            CliModelOption {
                id: "gpt-4.1".to_string(),
                label: "gpt-4.1".to_string(),
            },
        ],
        supports_effort: true,
        supports_mcp_flag: true,
        install_hint: "内置零依赖引擎，在「供应商中心」配置任意 API 即可使用".to_string(),
    });

    // 5. OpenCode CLI (`opencode`)
    let opencode_bin = which_bin("opencode");
    list.push(OfficialCliInfo {
        id: "opencode".to_string(),
        name: "OpenCode".to_string(),
        installed: opencode_bin.is_some(),
        binary_path: opencode_bin
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default(),
        version: opencode_bin
            .as_ref()
            .map(|p| probe_cli_version(p))
            .unwrap_or_default(),
        configured_model: String::new(),
        configured_effort: "high".to_string(),
        models: vec![CliModelOption {
            id: "default".to_string(),
            label: "默认 (跟随 OpenCode 配置)".to_string(),
        }],
        supports_effort: false,
        supports_mcp_flag: false,
        install_hint: "npm install -g opencode-ai".to_string(),
    });

    list
}

pub fn check_environment(mcp_port: u16) -> Value {
    let usbmux_ok = if cfg!(windows) {
        std::net::TcpStream::connect_timeout(
            &"127.0.0.1:27015".parse().unwrap(),
            std::time::Duration::from_millis(500),
        )
        .is_ok()
    } else {
        Path::new("/var/run/usbmuxd").exists()
    };

    let ios_scrcpy = resolve_ios_scrcpy_bin();
    let muproxy = resolve_muproxy_bin();
    let skills = resolve_skills_dir();
    let frida_envs = discover_frida_pythons();
    let clis = discover_official_clis();

    let dbi = crate::db::db().stats();
    let mut items = vec![
        json!({
            "name": "Rust + Tauri v2 原生宿主内核",
            "ok": true,
            "detail": format!("{} / {}", env::consts::OS, env::consts::ARCH),
        }),
        json!({
            "name": "SQLite 持久化配置与会话数据库",
            "ok": true,
            "detail": format!(
                "{} (设备 {} · 供应商 {} · 会话 {} · 配置 {})",
                dbi.get("path").and_then(|s| s.as_str()).unwrap_or(""),
                dbi.get("devices_count").and_then(|n| n.as_i64()).unwrap_or(0),
                dbi.get("providers_count").and_then(|n| n.as_i64()).unwrap_or(0),
                dbi.get("conversations_count").and_then(|n| n.as_i64()).unwrap_or(0),
                dbi.get("settings_count").and_then(|n| n.as_i64()).unwrap_or(0),
            ),
        }),
        json!({
            "name": "内置 MCP 逆向工具总线 (muscrcpy-mcp)",
            "ok": true,
            "detail": format!("http://127.0.0.1:{mcp_port}/mcp (15 项真机+抓包工具)"),
        }),
        json!({
            "name": "iOS 60FPS 原生投屏引擎 (ios-scrcpy C/SDL2)",
            "ok": ios_scrcpy.is_some(),
            "detail": ios_scrcpy.map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| "未找到".into()),
        }),
        json!({
            "name": "自研 HTTPS/WS/SOCKS5/H3 抓包内核 (MuProxy Go)",
            "ok": muproxy.is_some(),
            "detail": muproxy.map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| "未找到".into()),
        }),
        json!({
            "name": "Apple usbmuxd 零依赖 USB 通道",
            "ok": usbmux_ok,
            "detail": if usbmux_ok { "/var/run/usbmuxd 就绪" } else { "未检测到 usbmuxd" },
        }),
        json!({
            "name": "Android ADB 调试桥",
            "ok": which_bin("adb").is_some(),
            "detail": which_bin("adb").map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| "未安装 (brew install android-platform-tools)".into()),
        }),
        json!({
            "name": "Android scrcpy 投屏客户端",
            "ok": which_bin("scrcpy").is_some(),
            "detail": which_bin("scrcpy").map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| "未安装 (brew install scrcpy)".into()),
        }),
        json!({
            "name": "FFmpeg 无损 MP4 录屏混流器",
            "ok": which_bin("ffmpeg").is_some(),
            "detail": which_bin("ffmpeg").map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| "可选 (brew install ffmpeg)".into()),
        }),
        json!({
            "name": "Frida 动态插桩与一键砸壳环境",
            "ok": !frida_envs.is_empty(),
            "detail": if frida_envs.is_empty() {
                "未检测到 Python frida 模块".to_string()
            } else {
                frida_envs.iter().map(|e| format!("Frida {} ({})", e.version, e.python)).collect::<Vec<_>>().join(" | ")
            },
        }),
        json!({
            "name": "9 套移动端逆向 Agent Skills 知识库",
            "ok": skills.is_some(),
            "detail": skills.map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| "未找到".into()),
        }),
    ];

    for cli in &clis {
        items.push(json!({
            "name": format!("官方 AI CLI · {}", cli.name),
            "ok": cli.installed,
            "detail": if cli.installed {
                format!("{} ({})", cli.version, cli.binary_path)
            } else {
                format!("未安装 · {}", cli.install_hint)
            },
        }));
    }

    json!({
        "ok": true,
        "lan_ip": get_lan_ip(),
        "mcp_url": format!("http://127.0.0.1:{mcp_port}/mcp"),
        "items": items,
        "clis": clis,
    })
}
