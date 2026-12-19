#!/usr/bin/env python3
"""MuScrcpy AI Reverse Engineering Agent Core (100% Python 3 stdlib).

Multi-model, evidence-driven mobile reverse-engineering Agent engine powering
MuScrcpy's collapsible right-side AI Workbench:
- Providers (zero extra pip deps):
    * OpenAI-compatible APIs (OpenAI, DeepSeek, SiliconFlow, OneAPI, Ollama, custom relays)
    * Anthropic Claude Messages API
    * Google Gemini generateContent API
    * Local CLI Agent bridge (`claude` / `codex`)
- Closed-loop Authorized RE Tools:
    1. `device_observe`      - Live iOS (`mu_ios_agent`) / Android (`adb`) screenshot + frontmost app
    2. `device_act`          - Tap, long-press, swipe, type, hardware press, launch/terminate app
    3. `traffic_start`       - Scoped bounded `mitmdump` capture with LAN proxy hint
    4. `traffic_inspect`     - Compact filtered summary of captured HTTP/HTTPS traffic
    5. `traffic_diff`        - Diff two requests to pinpoint dynamic signature/token fields
    6. `load_skill`          - On-demand loader for all 9 anti-hallucination Mobile RE Skills
    7. `frida_probe`         - Bounded Frida 16/17 preset or custom script probe (iOS & Android)
    8. `run_python_verify`   - Mandatory 1:1 expected-vs-actual Python verification gate
    9. `ask_human_checkpoint`- Human-in-the-loop pause for login/CAPTCHA/manual steps
   10. `record_evidence`     - Structured evidence ledger + 1-click Markdown report export
"""

import base64
from concurrent.futures import ThreadPoolExecutor
import datetime
import json
import os
import platform
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

SCRIPT_DIR = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import drivers  # noqa: E402
import fleet  # noqa: E402

AI_CONFIG_PATH = os.path.expanduser("~/.muscrcpy_ai.json")
SESSIONS_ROOT = os.path.expanduser("~/.muscrcpy_sessions")

PROVIDER_CATEGORIES = [
    ("official", "国际官方"),
    ("cn_official", "国产官方"),
    ("aggregator", "聚合 / 中转网关"),
    ("local_cli", "本地 / 本机 CLI"),
]

PROTOCOL_OPTIONS = [
    ("openai_compat", "OpenAI 兼容 (/chat/completions & /responses)"),
    ("anthropic", "Anthropic Messages (/v1/messages)"),
    ("gemini", "Google Gemini (generateContent)"),
    ("cli_claude", "本机 Claude Code CLI (免 Key)"),
    ("cli_codex", "本机 Codex CLI (免 Key)"),
    ("cli_opencode", "本机 OpenCode CLI (免 Key)"),
]

REASONING_EFFORT_OPTIONS = [
    ("off", "关闭", "不开启扩展思考，极速直答"),
    ("low", "低", "轻量思考 · 快速定位与日常问答"),
    ("medium", "中", "均衡思考 · 常规抓包与代码分析"),
    ("high", "高", "深度思考 · 协议差分与签名追踪（推荐）"),
    ("xhigh", "超高", "极限推理 · 复杂加密 / OLLVM / VMP 还原"),
]

_EFFORT_ALIASES = {
    "": "high",
    "none": "off",
    "off": "off",
    "disable": "off",
    "disabled": "off",
    "0": "off",
    "minimal": "low",
    "low": "low",
    "medium": "medium",
    "med": "medium",
    "high": "high",
    "xhigh": "xhigh",
    "max": "xhigh",
    "ultra": "xhigh",
}

_ANTHROPIC_THINKING_BUDGETS = {
    "low": 2048,
    "medium": 8192,
    "high": 16000,
    "xhigh": 31999,
}

_GEMINI_THINKING_BUDGETS = {
    "low": 2048,
    "medium": 8192,
    "high": 16384,
    "xhigh": 24576,
}

CURATED_FAMILY_MODELS = {
    "anthropic": [
        "claude-opus-4-8",
        "claude-sonnet-4-6",
        "claude-opus-4-6",
        "claude-sonnet-4-20250514",
        "claude-haiku-4-5-20251001",
    ],
    "openai_compat": [
        "gpt-5.4",
        "gpt-5.3-codex",
        "gpt-5.1-codex",
        "o3",
        "o4-mini",
        "gpt-4o",
    ],
    "deepseek": [
        "deepseek-reasoner",
        "deepseek-chat",
    ],
    "gemini": [
        "gemini-2.5-pro",
        "gemini-2.5-flash",
    ],
    "cli_claude": [
        "opus",
        "sonnet",
        "haiku",
        "claude-opus-4-8",
        "claude-sonnet-4-6",
    ],
    "cli_codex": [
        "gpt-5.4",
        "gpt-5.3-codex",
        "o3",
        "o4-mini",
    ],
    "cli_opencode": [
        "anthropic/claude-sonnet-4-6",
        "openai/gpt-5.4",
    ],
}


def normalize_reasoning_effort(val, default="high"):
    if val is None:
        return default
    s = str(val).strip().lower()
    return _EFFORT_ALIASES.get(s, default)


def get_reasoning_effort_label(effort):
    eff = normalize_reasoning_effort(effort)
    for k, zh, _desc in REASONING_EFFORT_OPTIONS:
        if k == eff:
            return zh
    return "高"

PROVIDER_PRESETS = [
    # ---- 国际官方 ----
    {
        "id": "openai",
        "name": "OpenAI 官方",
        "label": "OpenAI 官方",
        "category": "official",
        "provider": "openai_compat",
        "base_url": "https://api.openai.com/v1",
        "model": "gpt-4o",
        "vision": True,
        "website_url": "https://platform.openai.com",
        "api_key_url": "https://platform.openai.com/api-keys",
        "models_url": "",
        "endpoint_candidates": ["https://api.openai.com/v1"],
        "hint": "OpenAI 官方接口，支持多模态视觉看屏、Function Calling 与高精度逆向分析。",
    },
    {
        "id": "anthropic",
        "name": "Anthropic Claude 官方",
        "label": "Anthropic Claude 官方",
        "category": "official",
        "provider": "anthropic",
        "base_url": "https://api.anthropic.com",
        "model": "claude-sonnet-4-20250514",
        "vision": True,
        "website_url": "https://console.anthropic.com",
        "api_key_url": "https://console.anthropic.com/settings/keys",
        "models_url": "",
        "endpoint_candidates": ["https://api.anthropic.com"],
        "hint": "原生 Claude Messages API，支持多模态看屏、Frida 17 脚本与复杂 Mach-O/协议分析。",
    },
    {
        "id": "gemini",
        "name": "Google Gemini 官方",
        "label": "Google Gemini 官方",
        "category": "official",
        "provider": "gemini",
        "base_url": "https://generativelanguage.googleapis.com",
        "model": "gemini-2.5-pro",
        "vision": True,
        "website_url": "https://aistudio.google.com",
        "api_key_url": "https://aistudio.google.com/apikey",
        "models_url": "",
        "endpoint_candidates": ["https://generativelanguage.googleapis.com"],
        "hint": "原生 Gemini generateContent API，超长上下文 + 原生视觉看屏，支持一键拉取全部模型。",
    },
    # ---- 国产官方 ----
    {
        "id": "deepseek",
        "name": "DeepSeek 官方",
        "label": "DeepSeek 官方",
        "category": "cn_official",
        "provider": "openai_compat",
        "base_url": "https://api.deepseek.com/v1",
        "model": "deepseek-chat",
        "vision": False,
        "website_url": "https://platform.deepseek.com",
        "api_key_url": "https://platform.deepseek.com/api_keys",
        "models_url": "",
        "endpoint_candidates": ["https://api.deepseek.com/v1"],
        "hint": "高性价比代码与协议逆向模型；纯文本模式会自动以文字摘要描述真机画面。",
    },
    {
        "id": "zhipu",
        "name": "智谱 GLM 官方",
        "label": "智谱 GLM 官方",
        "category": "cn_official",
        "provider": "openai_compat",
        "base_url": "https://open.bigmodel.cn/api/paas/v4",
        "model": "glm-4.5",
        "vision": True,
        "website_url": "https://open.bigmodel.cn",
        "api_key_url": "https://open.bigmodel.cn/usercenter/apikeys",
        "models_url": "",
        "endpoint_candidates": ["https://open.bigmodel.cn/api/paas/v4"],
        "hint": "智谱开放平台 OpenAI 兼容接口（GLM-4.5 / GLM-4V 视觉系列），国内直连低延迟。",
    },
    {
        "id": "kimi",
        "name": "月之暗面 Kimi",
        "label": "月之暗面 Kimi (Moonshot)",
        "category": "cn_official",
        "provider": "openai_compat",
        "base_url": "https://api.moonshot.cn/v1",
        "model": "kimi-k2-0711-preview",
        "vision": False,
        "website_url": "https://platform.moonshot.cn",
        "api_key_url": "https://platform.moonshot.cn/console/api-keys",
        "models_url": "",
        "endpoint_candidates": ["https://api.moonshot.cn/v1", "https://api.moonshot.ai/v1"],
        "hint": "Moonshot Kimi 开放平台，超长上下文与强工具调用，适合多轮抓包取证。",
    },
    {
        "id": "qwen",
        "name": "通义千问 DashScope",
        "label": "阿里云通义千问 (DashScope)",
        "category": "cn_official",
        "provider": "openai_compat",
        "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "model": "qwen-plus",
        "vision": True,
        "website_url": "https://bailian.console.aliyun.com",
        "api_key_url": "https://bailian.console.aliyun.com/?apiKey=1",
        "models_url": "",
        "endpoint_candidates": ["https://dashscope.aliyuncs.com/compatible-mode/v1"],
        "hint": "阿里云百炼 OpenAI 兼容模式，支持 Qwen-Max / Qwen-VL-Max / Qwen-Coder。",
    },
    {
        "id": "doubao",
        "name": "火山方舟 / 豆包",
        "label": "字节火山方舟 (豆包 Ark)",
        "category": "cn_official",
        "provider": "openai_compat",
        "base_url": "https://ark.cn-beijing.volces.com/api/v3",
        "model": "doubao-1-5-pro-32k",
        "vision": True,
        "website_url": "https://console.volcengine.com/ark",
        "api_key_url": "https://console.volcengine.com/ark/region:ark+cn-beijing/apiKey",
        "models_url": "",
        "endpoint_candidates": ["https://ark.cn-beijing.volces.com/api/v3"],
        "hint": "火山方舟推理接入点，模型名可填官方 Model ID 或你的 Endpoint ID (`ep-...`)。",
    },
    {
        "id": "minimax",
        "name": "MiniMax 官方",
        "label": "MiniMax 官方",
        "category": "cn_official",
        "provider": "openai_compat",
        "base_url": "https://api.minimax.chat/v1",
        "model": "MiniMax-M1",
        "vision": False,
        "website_url": "https://platform.minimaxi.com",
        "api_key_url": "https://platform.minimaxi.com/user-center/basic-information/interface-key",
        "models_url": "",
        "endpoint_candidates": ["https://api.minimax.chat/v1", "https://api.minimaxi.com/v1"],
        "hint": "MiniMax 开放平台 OpenAI 兼容接口。",
    },
    # ---- 聚合 / 中转网关 ----
    {
        "id": "siliconflow",
        "name": "硅基流动 SiliconFlow",
        "label": "硅基流动 (SiliconFlow)",
        "category": "aggregator",
        "provider": "openai_compat",
        "base_url": "https://api.siliconflow.cn/v1",
        "model": "deepseek-ai/DeepSeek-V3",
        "vision": False,
        "website_url": "https://cloud.siliconflow.cn",
        "api_key_url": "https://cloud.siliconflow.cn/account/ak",
        "models_url": "",
        "endpoint_candidates": ["https://api.siliconflow.cn/v1"],
        "hint": "国内高稳定开源模型聚合站，点「获取模型」可一键拉取 DeepSeek / Qwen / VL 全系列。",
    },
    {
        "id": "openrouter",
        "name": "OpenRouter 聚合",
        "label": "OpenRouter 全球聚合",
        "category": "aggregator",
        "provider": "openai_compat",
        "base_url": "https://openrouter.ai/api/v1",
        "model": "anthropic/claude-sonnet-4",
        "vision": True,
        "website_url": "https://openrouter.ai",
        "api_key_url": "https://openrouter.ai/keys",
        "models_url": "",
        "endpoint_candidates": ["https://openrouter.ai/api/v1"],
        "hint": "一个 Key 调全球 Claude / GPT / Gemini / DeepSeek，支持一键获取模型与看屏。",
    },
    {
        "id": "newapi",
        "name": "NewAPI / OneAPI 中转",
        "label": "NewAPI / OneAPI 自定义中转网关",
        "category": "aggregator",
        "provider": "openai_compat",
        "base_url": "https://your-relay.example.com/v1",
        "model": "gpt-4o",
        "vision": True,
        "website_url": "https://www.newapi.pro",
        "api_key_url": "",
        "models_url": "",
        "endpoint_candidates": [],
        "hint": "适配任意 NewAPI / OneAPI / 自建中转站；可在下方自由切换 OpenAI / Anthropic / Gemini 协议并一键拉取模型列表。",
    },
    # ---- 本地 / 本机 CLI ----
    {
        "id": "ollama",
        "name": "本地 Ollama (免 Key)",
        "label": "本地 Ollama (完全离线免 Key)",
        "category": "local_cli",
        "provider": "openai_compat",
        "base_url": "http://127.0.0.1:11434/v1",
        "model": "qwen2.5:14b",
        "vision": False,
        "website_url": "https://ollama.com",
        "api_key_url": "",
        "models_url": "",
        "endpoint_candidates": ["http://127.0.0.1:11434/v1"],
        "hint": "完全本地离线运行，无需 API Key；点「获取模型」可自动列出本地已拉取的 Ollama 模型。",
    },
    {
        "id": "cli_claude",
        "name": "本机 Claude Code CLI",
        "label": "本机 Claude Code CLI (免 Key 桥接)",
        "category": "local_cli",
        "provider": "cli_claude",
        "base_url": "",
        "model": "",
        "vision": False,
        "website_url": "https://docs.anthropic.com/en/docs/claude-code",
        "api_key_url": "",
        "models_url": "",
        "endpoint_candidates": [],
        "hint": "直接驱动本机已登录的 `claude` CLI，无需单独填写 API Key。",
    },
    {
        "id": "cli_codex",
        "name": "本机 Codex CLI",
        "label": "本机 Codex CLI (免 Key 桥接)",
        "category": "local_cli",
        "provider": "cli_codex",
        "base_url": "",
        "model": "",
        "vision": False,
        "website_url": "https://github.com/openai/codex",
        "api_key_url": "",
        "models_url": "",
        "endpoint_candidates": [],
        "hint": "直接驱动本机已登录的 `codex` CLI，支持选择模型与推理思考强度 (Low/Medium/High/XHigh)。",
    },
    {
        "id": "cli_opencode",
        "name": "本机 OpenCode CLI",
        "label": "本机 OpenCode CLI (免 Key 桥接)",
        "category": "local_cli",
        "provider": "cli_opencode",
        "base_url": "",
        "model": "",
        "vision": False,
        "website_url": "https://opencode.ai",
        "api_key_url": "",
        "models_url": "",
        "endpoint_candidates": [],
        "hint": "直接驱动本机开源 `opencode` CLI，支持 `--model` 与 `--variant` 思考强度切换。",
    },
]

DEFAULT_AI_CONFIG = {
    "id": "prov_openai_default",
    "name": "OpenAI / 兼容中转",
    "preset": "openai",
    "category": "official",
    "provider": "openai_compat",
    "base_url": "https://api.openai.com/v1",
    "api_key": "",
    "model": "gpt-4o",
    "reasoning_effort": "high",
    "available_models": [],
    "vision": True,
    "max_steps": 40,
    "temperature": 0.2,
    "timeout": 120,
    "custom_headers": {},
    "website_url": "https://platform.openai.com",
    "api_key_url": "https://platform.openai.com/api-keys",
    "models_url": "",
    "endpoint_candidates": [],
}


def find_preset(preset_id):
    for pr in PROVIDER_PRESETS:
        if pr["id"] == preset_id:
            return pr
    return PROVIDER_PRESETS[0]


def normalize_provider_profile(raw, fallback_id=None):
    prof = dict(DEFAULT_AI_CONFIG)
    if isinstance(raw, dict):
        preset_id = raw.get("preset") or raw.get("preset_id") or ""
        if preset_id:
            pr = find_preset(preset_id)
            for k in ("name", "category", "provider", "base_url", "model", "vision", "website_url", "api_key_url", "models_url"):
                if k in pr:
                    prof[k] = pr[k]
            prof["preset"] = pr["id"]
            prof["endpoint_candidates"] = list(pr.get("endpoint_candidates") or [])
        prof.update(raw)
    if not prof.get("id"):
        prof["id"] = fallback_id or f"prov_{prof.get('preset') or 'custom'}_{secrets.token_hex(3)}"
    if not prof.get("name"):
        prof["name"] = find_preset(prof.get("preset") or "openai")["name"]
    prof["reasoning_effort"] = normalize_reasoning_effort(prof.get("reasoning_effort"), default="high")
    if not isinstance(prof.get("available_models"), list):
        prof["available_models"] = []
    else:
        prof["available_models"] = [str(m).strip() for m in prof["available_models"] if str(m).strip()]
    if not isinstance(prof.get("custom_headers"), dict):
        prof["custom_headers"] = {}
    if not isinstance(prof.get("endpoint_candidates"), list):
        prof["endpoint_candidates"] = []
    return prof


def create_provider_from_preset(preset_id, custom_name=None):
    pr = find_preset(preset_id)
    prof = normalize_provider_profile(
        {
            "id": f"prov_{pr['id']}_{secrets.token_hex(3)}",
            "name": (custom_name or "").strip() or pr["name"],
            "preset": pr["id"],
            "category": pr.get("category", "aggregator"),
            "provider": pr["provider"],
            "base_url": pr["base_url"],
            "api_key": "",
            "model": pr["model"],
            "vision": bool(pr.get("vision", True)),
            "website_url": pr.get("website_url", ""),
            "api_key_url": pr.get("api_key_url", ""),
            "models_url": pr.get("models_url", ""),
            "endpoint_candidates": list(pr.get("endpoint_candidates") or []),
            "custom_headers": {},
        }
    )
    return prof


def _default_ai_store():
    p_ds = normalize_provider_profile({"id": "prov_deepseek_starter", "preset": "deepseek"})
    p_oai = normalize_provider_profile({"id": "prov_openai_starter", "preset": "openai", "name": "OpenAI / 兼容中转"})
    p_oll = normalize_provider_profile({"id": "prov_ollama_starter", "preset": "ollama"})
    return {
        "version": 2,
        "active_id": p_ds["id"],
        "providers": [p_ds, p_oai, p_oll],
    }


def _extra_cli_search_dirs():
    """Return common user CLI directories (NVM, ~/.local/bin, Homebrew, Cargo) stripped from GUI .app PATH."""
    home = os.path.expanduser("~")
    dirs = [
        os.path.join(home, ".local", "bin"),
        "/opt/homebrew/bin",
        "/usr/local/bin",
        os.path.join(home, ".cargo", "bin"),
        os.path.join(home, ".bun", "bin"),
    ]
    nvm_vers = os.path.join(home, ".nvm", "versions", "node")
    if os.path.isdir(nvm_vers):
        for v in sorted(os.listdir(nvm_vers), reverse=True):
            b = os.path.join(nvm_vers, v, "bin")
            if os.path.isdir(b):
                dirs.append(b)
    return dirs


def find_cli_executable(exe_name):
    """Locate `claude` or `codex` even inside a packaged macOS `.app` bundle with minimal PATH."""
    found = shutil.which(exe_name)
    if found:
        return found
    exts = (".cmd", ".exe", ".bat", "") if platform.system() == "Windows" else ("",)
    for d in _extra_cli_search_dirs():
        for ext in exts:
            cand = os.path.join(d, exe_name + ext)
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
    return None


def build_cli_subprocess_env():
    """Return an environment dict with user NVM/Homebrew/local bin directories appended to PATH."""
    env = os.environ.copy()
    cur_parts = [p for p in (env.get("PATH") or "").split(os.pathsep) if p]
    for d in _extra_cli_search_dirs():
        if os.path.isdir(d) and d not in cur_parts:
            cur_parts.insert(0, d)
    env["PATH"] = os.pathsep.join(cur_parts)
    return env


def _parse_codex_toml_minimal(toml_text):
    """Lightweight zero-dep parser for Codex `config.toml` (model, model_provider, base_url, wire_api, bearer)."""
    res = {"model": "", "model_provider": "", "providers": {}}
    if not toml_text:
        return res
    cur_sec = ""
    for raw_ln in str(toml_text).splitlines():
        ln = raw_ln.strip()
        if not ln or ln.startswith("#"):
            continue
        if ln.startswith("[") and ln.endswith("]"):
            cur_sec = ln[1:-1].strip()
            continue
        if "=" not in ln:
            continue
        k, v = ln.split("=", 1)
        k = k.strip()
        v = v.strip()
        if "#" in v and not (v.startswith('"') or v.startswith("'")):
            v = v.split("#", 1)[0].strip()
        v = v.strip('"').strip("'")
        if not cur_sec:
            if k in ("model", "model_provider", "wire_api", "base_url", "model_reasoning_effort"):
                res[k] = v
        elif cur_sec.startswith("model_providers."):
            pname = cur_sec.split(".", 1)[1].strip().strip('"').strip("'")
            pdict = res["providers"].setdefault(pname, {})
            pdict[k] = v
    return res


def _extract_codex_reasoning_effort(config_toml_str, default="high"):
    parsed = _parse_codex_toml_minimal(config_toml_str)
    raw_eff = parsed.get("model_reasoning_effort") or ""
    return normalize_reasoning_effort(raw_eff, default=default) if raw_eff else default


def _read_ccswitch_codex_catalog_models(home=None):
    h = home or os.path.expanduser("~")
    cat_p = os.path.join(h, ".codex", "cc-switch-model-catalog.json")
    out = []
    if not os.path.isfile(cat_p):
        return out
    try:
        with open(cat_p, "r", encoding="utf-8", errors="replace") as fh:
            obj = json.load(fh)
        for m in (obj.get("models") or []):
            if isinstance(m, dict):
                mid = str(m.get("slug") or m.get("id") or m.get("display_name") or "").strip()
                if mid and mid not in out:
                    out.append(mid)
    except Exception:
        pass
    return out


def get_candidate_models_for_profile(prof):
    """Return ordered, deduplicated selectable models for a profile (fetched + CC-Switch + curated family)."""
    out = []

    def _push(m):
        s = str(m or "").strip()
        if s and s not in out:
            out.append(s)

    _push(prof.get("model"))
    for m in (prof.get("available_models") or []):
        _push(m)
    prov = (prof.get("provider") or "openai_compat").strip()
    base = (prof.get("base_url") or "").lower()
    preset = (prof.get("preset") or "").lower()
    if prov in ("openai_compat", "cli_codex"):
        for cm in _read_ccswitch_codex_catalog_models():
            _push(cm)
    if "deepseek" in base or preset == "deepseek":
        fam = CURATED_FAMILY_MODELS["deepseek"]
    else:
        fam = CURATED_FAMILY_MODELS.get(prov, CURATED_FAMILY_MODELS["openai_compat"])
    for fm in fam:
        _push(fm)
    return out


def _extract_codex_profile_fields(config_toml_str, auth_obj):
    """Extract (base_url, api_key, model, wire_api, requires_auth) from Codex config.toml + auth.json."""
    parsed = _parse_codex_toml_minimal(config_toml_str)
    model = parsed.get("model") or "gpt-5.4"
    mp_name = parsed.get("model_provider") or ""
    pinfo = parsed["providers"].get(mp_name) or (
        next(iter(parsed["providers"].values())) if parsed["providers"] else {}
    )
    base_url = (pinfo.get("base_url") or parsed.get("base_url") or "https://api.openai.com/v1").strip()
    wire_api = (pinfo.get("wire_api") or parsed.get("wire_api") or "").strip().lower()
    req_auth = str(pinfo.get("requires_openai_auth", "true")).lower() not in ("false", "0", "no")
    bearer = (pinfo.get("experimental_bearer_token") or "").strip()
    api_key = ""
    if isinstance(auth_obj, str) and auth_obj.strip():
        try:
            auth_obj = json.loads(auth_obj)
        except Exception:
            auth_obj = {}
    if isinstance(auth_obj, dict):
        k = auth_obj.get("OPENAI_API_KEY")
        if isinstance(k, str) and k.strip():
            api_key = k.strip()
    if not api_key and bearer:
        api_key = bearer
    return base_url, api_key, model, wire_api, req_auth


def _is_local_port_open(host, port, timeout=0.25):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((host, int(port))) == 0
    except Exception:
        return False
    finally:
        s.close()


def discover_external_ai_providers():
    """Auto-discover already-configured providers from CC-Switch (`~/.cc-switch/cc-switch.db`),
    Claude Code (`~/.claude/settings.json`), Codex (`~/.codex/`), Gemini (`~/.gemini/`), and local CLIs.

    Zero manual setup required if the user already uses CC-Switch, Claude Code, or Codex!
    """
    discovered = []
    seen_fingerprints = set()
    home = os.path.expanduser("~")

    def _add_prof(prof_dict):
        p = normalize_provider_profile(prof_dict)
        fp = (
            p.get("provider", ""),
            (p.get("base_url") or "").rstrip("/").lower(),
            (p.get("model") or "").strip(),
            (p.get("api_key") or "")[:12],
        )
        if p.get("provider") not in ("cli_claude", "cli_codex") and fp in seen_fingerprints:
            return
        seen_fingerprints.add(fp)
        discovered.append(p)

    # 1. Live Claude Code active config (`~/.claude/settings.json`, managed by CC-Switch or user)
    cl_settings = os.path.join(home, ".claude", "settings.json")
    if os.path.isfile(cl_settings):
        try:
            with open(cl_settings, "r", encoding="utf-8") as fh:
                cobj = json.load(fh)
            env = cobj.get("env") if isinstance(cobj, dict) and isinstance(cobj.get("env"), dict) else {}
            ckey = (env.get("ANTHROPIC_AUTH_TOKEN") or env.get("ANTHROPIC_API_KEY") or "").strip()
            cbase = (env.get("ANTHROPIC_BASE_URL") or "https://api.anthropic.com").strip()
            cmod = (
                env.get("ANTHROPIC_MODEL")
                or env.get("ANTHROPIC_DEFAULT_SONNET_MODEL")
                or env.get("ANTHROPIC_DEFAULT_OPUS_MODEL")
                or cobj.get("model")
                or "claude-sonnet-4-20250514"
            ).strip()
            if cmod in ("haiku", "sonnet", "opus") and env.get(f"ANTHROPIC_DEFAULT_{cmod.upper()}_MODEL"):
                cmod = env[f"ANTHROPIC_DEFAULT_{cmod.upper()}_MODEL"].strip()
            if ckey:
                cl_models = []
                for mk in ("ANTHROPIC_MODEL", "ANTHROPIC_CUSTOM_MODEL_OPTION", "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL"):
                    mv = str(env.get(mk) or "").strip()
                    if mv and mv not in ("haiku", "sonnet", "opus") and mv not in cl_models:
                        cl_models.append(mv)
                _add_prof(
                    {
                        "id": "auto_ccswitch_claude_live",
                        "name": "Claude 当前生效 (CC-Switch)",
                        "preset": "anthropic",
                        "category": "official",
                        "provider": "anthropic",
                        "base_url": cbase,
                        "api_key": ckey,
                        "model": cmod,
                        "available_models": cl_models,
                        "reasoning_effort": "high",
                        "vision": True,
                        "auto_source": "cc-switch-live",
                        "is_live_current": True,
                    }
                )
        except Exception:
            pass

    # Check whether CC-Switch local takeover proxy is actually active per app_type
    cc_db = os.path.join(home, ".cc-switch", "cc-switch.db")
    takeover_active = {}
    if os.path.isfile(cc_db):
        try:
            conn_chk = sqlite3.connect(f"file:{cc_db}?mode=ro", uri=True, timeout=1.0)
            try:
                for at, act in conn_chk.execute("SELECT app_type, live_takeover_active FROM proxy_config").fetchall():
                    takeover_active[str(at or "").lower()] = bool(act)
            finally:
                conn_chk.close()
        except Exception:
            pass

    # 2. Live Codex / GPT active config (`~/.codex/config.toml` + `~/.codex/auth.json`)
    cx_toml_p = os.path.join(home, ".codex", "config.toml")
    cx_auth_p = os.path.join(home, ".codex", "auth.json")
    if os.path.isfile(cx_toml_p) or os.path.isfile(cx_auth_p):
        try:
            t_str = ""
            if os.path.isfile(cx_toml_p):
                with open(cx_toml_p, "r", encoding="utf-8", errors="replace") as f_toml:
                    t_str = f_toml.read()
            a_obj = {}
            if os.path.isfile(cx_auth_p):
                with open(cx_auth_p, "r", encoding="utf-8") as f_auth:
                    a_obj = json.load(f_auth)
            b_url, a_key, mod, w_api, req_auth = _extract_codex_profile_fields(t_str, a_obj)
            cx_eff = _extract_codex_reasoning_effort(t_str, default="high")
            is_local_router = ("127.0.0.1:15721" in b_url or "localhost:15721" in b_url)
            local_ok = True
            if is_local_router:
                # Only use 127.0.0.1:15721 if CC-Switch live_takeover_active=1 for codex; otherwise cc-switch.db is_current=1 is authoritative!
                local_ok = bool(takeover_active.get("codex")) and _is_local_port_open("127.0.0.1", 15721)
            elif "127.0.0.1" in b_url or "localhost" in b_url:
                parsed_u = urllib.parse.urlsplit(b_url)
                if parsed_u.port:
                    local_ok = _is_local_port_open(parsed_u.hostname or "127.0.0.1", parsed_u.port)
            if (a_key or (not req_auth and "127.0.0.1" in b_url)) and local_ok:
                _add_prof(
                    {
                        "id": "auto_ccswitch_codex_live",
                        "name": "GPT / Codex 当前生效 (CC-Switch)",
                        "preset": "openai",
                        "category": "official",
                        "provider": "openai_compat",
                        "base_url": b_url,
                        "api_key": a_key,
                        "model": mod,
                        "reasoning_effort": cx_eff,
                        "available_models": _read_ccswitch_codex_catalog_models(home),
                        "wire_api": w_api or "responses",
                        "vision": True,
                        "auto_source": "cc-switch-live",
                        "is_live_current": True,
                    }
                )
        except Exception:
            pass

    # 3. Saved Profiles inside CC-Switch SQLite SSOT (`~/.cc-switch/cc-switch.db`)
    if os.path.isfile(cc_db):
        try:
            conn = sqlite3.connect(f"file:{cc_db}?mode=ro", uri=True, timeout=1.5)
            try:
                rows = conn.execute(
                    "SELECT id, app_type, name, is_current, website_url, settings_config "
                    "FROM providers ORDER BY is_current DESC, sort_index ASC"
                ).fetchall()
            finally:
                conn.close()

            for pid, app_type, pname, is_cur, web_url, scfg_raw in rows:
                try:
                    scfg = json.loads(scfg_raw) if scfg_raw else {}
                except Exception:
                    continue
                if not isinstance(scfg, dict):
                    continue
                atype = (app_type or "").strip().lower()
                clean_name = (pname or pid or "CC-Switch").strip()
                cur_tag = " · 当前" if is_cur else ""

                if atype == "claude":
                    env = scfg.get("env") if isinstance(scfg.get("env"), dict) else {}
                    ckey = (env.get("ANTHROPIC_AUTH_TOKEN") or env.get("ANTHROPIC_API_KEY") or "").strip()
                    if not ckey:
                        continue
                    cbase = (env.get("ANTHROPIC_BASE_URL") or "https://api.anthropic.com").strip()
                    cmod = (
                        env.get("ANTHROPIC_MODEL")
                        or env.get("ANTHROPIC_CUSTOM_MODEL_OPTION")
                        or env.get("ANTHROPIC_DEFAULT_SONNET_MODEL")
                        or env.get("ANTHROPIC_DEFAULT_OPUS_MODEL")
                        or scfg.get("model")
                        or "claude-sonnet-4-20250514"
                    ).strip()
                    if cmod in ("haiku", "sonnet", "opus") and env.get(f"ANTHROPIC_DEFAULT_{cmod.upper()}_MODEL"):
                        cmod = env[f"ANTHROPIC_DEFAULT_{cmod.upper()}_MODEL"].strip()
                    cl_mods = []
                    for mk in ("ANTHROPIC_MODEL", "ANTHROPIC_CUSTOM_MODEL_OPTION", "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL"):
                        mv = str(env.get(mk) or "").strip()
                        if mv and mv not in ("haiku", "sonnet", "opus") and mv not in cl_mods:
                            cl_mods.append(mv)
                    _add_prof(
                        {
                            "id": f"ccswitch_claude_{pid}",
                            "name": f"[CC-Switch Claude{cur_tag}] {clean_name}",
                            "preset": "anthropic",
                            "category": "aggregator",
                            "provider": "anthropic",
                            "base_url": cbase,
                            "api_key": ckey,
                            "model": cmod,
                            "available_models": cl_mods,
                            "vision": True,
                            "website_url": web_url or "",
                            "auto_source": "cc-switch",
                            "is_live_current": bool(is_cur),
                        }
                    )
                elif atype == "codex":
                    raw_cx_toml = scfg.get("config") or ""
                    b_url, a_key, mod, w_api, _ = _extract_codex_profile_fields(raw_cx_toml, scfg.get("auth"))
                    if not a_key:
                        continue
                    _add_prof(
                        {
                            "id": f"ccswitch_codex_{pid}",
                            "name": f"[CC-Switch GPT{cur_tag}] {clean_name}",
                            "preset": "openai",
                            "category": "aggregator",
                            "provider": "openai_compat",
                            "base_url": b_url,
                            "api_key": a_key,
                            "model": mod,
                            "reasoning_effort": _extract_codex_reasoning_effort(raw_cx_toml, default="high"),
                            "wire_api": w_api or "responses",
                            "vision": True,
                            "website_url": web_url or "",
                            "auto_source": "cc-switch",
                            "is_live_current": bool(is_cur),
                        }
                    )
                elif atype == "gemini":
                    env = scfg.get("env") if isinstance(scfg.get("env"), dict) else {}
                    gkey = (env.get("GEMINI_API_KEY") or "").strip()
                    if not gkey:
                        continue
                    gbase = (env.get("GOOGLE_GEMINI_BASE_URL") or "https://generativelanguage.googleapis.com").strip()
                    for suf in ("/v1beta", "/v1"):
                        if gbase.endswith(suf):
                            gbase = gbase[: -len(suf)]
                    gmod = (env.get("GEMINI_MODEL") or "gemini-2.5-pro").strip()
                    _add_prof(
                        {
                            "id": f"ccswitch_gemini_{pid}",
                            "name": f"[CC-Switch Gemini{cur_tag}] {clean_name}",
                            "preset": "gemini",
                            "category": "aggregator",
                            "provider": "gemini",
                            "base_url": gbase,
                            "api_key": gkey,
                            "model": gmod,
                            "vision": True,
                            "website_url": web_url or "",
                            "auto_source": "cc-switch",
                            "is_live_current": bool(is_cur),
                        }
                    )
                elif atype in ("openclaw", "opencode"):
                    opts = scfg.get("options") if isinstance(scfg.get("options"), dict) else scfg
                    okey = (opts.get("apiKey") or scfg.get("apiKey") or "").strip()
                    obase = (opts.get("baseURL") or opts.get("baseUrl") or scfg.get("baseUrl") or "").strip()
                    if not obase or (not okey and "127.0.0.1" not in obase and "localhost" not in obase):
                        continue
                    omod = ""
                    raw_models = scfg.get("models")
                    if isinstance(raw_models, list) and raw_models:
                        first_m = raw_models[0]
                        omod = (first_m.get("id") or first_m.get("name") if isinstance(first_m, dict) else str(first_m)) or ""
                    elif isinstance(raw_models, dict) and raw_models:
                        omod = next(iter(raw_models.keys()))
                    _add_prof(
                        {
                            "id": f"ccswitch_{atype}_{pid}",
                            "name": f"[CC-Switch] {clean_name}",
                            "preset": "openai",
                            "category": "aggregator",
                            "provider": "openai_compat",
                            "base_url": obase,
                            "api_key": okey,
                            "model": omod or "gpt-4o",
                            "vision": True,
                            "website_url": web_url or "",
                            "auto_source": "cc-switch",
                        }
                    )
        except Exception:
            pass

    # 4. Local CLI Bridges (`claude`, `codex`, `opencode` already authenticated on this machine)
    if find_cli_executable("claude"):
        _add_prof(
            {
                "id": "auto_cli_claude",
                "name": "本机 Claude Code CLI (直接免配)",
                "preset": "cli_claude",
                "category": "local_cli",
                "provider": "cli_claude",
                "model": "opus",
                "reasoning_effort": "high",
                "vision": False,
                "auto_source": "local-cli",
            }
        )
    if find_cli_executable("codex"):
        _add_prof(
            {
                "id": "auto_cli_codex",
                "name": "本机 Codex / GPT CLI (直接免配)",
                "preset": "cli_codex",
                "category": "local_cli",
                "provider": "cli_codex",
                "model": "",
                "reasoning_effort": "high",
                "vision": False,
                "auto_source": "local-cli",
            }
        )
    if find_cli_executable("opencode"):
        _add_prof(
            {
                "id": "auto_cli_opencode",
                "name": "本机 OpenCode CLI (直接免配)",
                "preset": "cli_opencode",
                "category": "local_cli",
                "provider": "cli_opencode",
                "model": "",
                "reasoning_effort": "high",
                "vision": False,
                "auto_source": "local-cli",
            }
        )
    return discovered


def _profile_is_ready(prof):
    """Return True if a profile has usable credentials or is a local CLI / localhost endpoint."""
    prov = (prof.get("provider") or "openai_compat").strip()
    if prov in ("cli_claude", "cli_codex", "cli_opencode"):
        exe = {"cli_claude": "claude", "cli_codex": "codex", "cli_opencode": "opencode"}[prov]
        return bool(find_cli_executable(exe))
    if (prof.get("api_key") or "").strip() or prof.get("custom_headers"):
        return True
    base = (prof.get("base_url") or "").lower()
    if prov == "openai_compat" and ("127.0.0.1" in base or "localhost" in base):
        # Don't auto-pick unstarted localhost Ollama unless its port is actually open
        parsed = urllib.parse.urlsplit(base)
        if parsed.port:
            return _is_local_port_open(parsed.hostname or "127.0.0.1", parsed.port)
        return True
    return False


def _merge_discovered_into_store(store):
    """Merge live CC-Switch / Claude / Codex providers into the default user store without losing custom profiles."""
    ext = discover_external_ai_providers()
    if not ext:
        return store
    existing_by_id = {p["id"]: p for p in store["providers"]}
    merged = []
    seen_ids = set()
    # Put live/CC-Switch discovered profiles first (updating their fresh tokens/endpoints automatically)
    for ep in ext:
        old = existing_by_id.get(ep["id"])
        if old:
            # Preserve user-tuned effort, model override, fetched model list, and vision
            ep["max_steps"] = old.get("max_steps", ep.get("max_steps", 40))
            if old.get("reasoning_effort"):
                ep["reasoning_effort"] = normalize_reasoning_effort(old["reasoning_effort"])
            if old.get("_user_selected_model") and old.get("model"):
                ep["model"] = old["model"]
                ep["_user_selected_model"] = True
            old_mods = old.get("available_models") or []
            if old_mods:
                cur_mods = list(ep.get("available_models") or [])
                for m in old_mods:
                    if m and m not in cur_mods:
                        cur_mods.append(m)
                ep["available_models"] = cur_mods
        merged.append(ep)
        seen_ids.add(ep["id"])
    for p in store["providers"]:
        if p["id"] in seen_ids:
            continue
        # Drop stale auto_* profiles whose source was removed, keep all user profiles
        if str(p.get("auto_source") or "") and p["id"].startswith(("auto_", "ccswitch_")):
            continue
        merged.append(p)

    aid = store.get("active_id")
    active_prof = next((x for x in merged if x["id"] == aid), None)
    # If current active profile is unconfigured (e.g. blank starter key), auto-select the ready CC-Switch profile!
    if active_prof is None or not _profile_is_ready(active_prof):
        ready_ext = next((x for x in ext if _profile_is_ready(x)), None)
        if ready_ext is not None:
            aid = ready_ext["id"]
        elif merged:
            aid = merged[0]["id"]
    return {"version": 2, "active_id": aid, "providers": merged}


def load_ai_store(path=None):
    """Load CC-Switch style multi-provider profile store (auto-syncing CC-Switch / Claude / Codex when path is default)."""
    p = path or AI_CONFIG_PATH
    store = None
    try:
        if os.path.isfile(p):
            with open(p, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
            if isinstance(raw, dict):
                if isinstance(raw.get("providers"), list) and raw["providers"]:
                    provs = [normalize_provider_profile(item) for item in raw["providers"] if isinstance(item, dict)]
                    if provs:
                        aid = raw.get("active_id")
                        if not any(x["id"] == aid for x in provs):
                            aid = provs[0]["id"]
                        store = {"version": 2, "active_id": aid, "providers": provs}
                else:
                    migrated = normalize_provider_profile(raw, fallback_id="prov_migrated")
                    store = {"version": 2, "active_id": migrated["id"], "providers": [migrated]}
    except Exception:
        store = None
    if store is None:
        store = _default_ai_store()
    if path is None:
        store = _merge_discovered_into_store(store)
    return store


def save_ai_store(store, path=None):
    p = path or AI_CONFIG_PATH
    provs = [normalize_provider_profile(item) for item in (store.get("providers") or []) if isinstance(item, dict)]
    if not provs:
        provs = _default_ai_store()["providers"]
    aid = store.get("active_id")
    if not any(x["id"] == aid for x in provs):
        aid = provs[0]["id"]
    payload = {"version": 2, "active_id": aid, "providers": provs}
    parent = os.path.dirname(os.path.abspath(p))
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = f"{p}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, p)
    if platform.system() != "Windows":
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
    return payload


def upsert_provider(profile, make_active=False, path=None):
    store = load_ai_store(path=path)
    prof = normalize_provider_profile(profile)
    replaced = False
    for idx, item in enumerate(store["providers"]):
        if item["id"] == prof["id"]:
            store["providers"][idx] = prof
            replaced = True
            break
    if not replaced:
        store["providers"].append(prof)
    if make_active or not store.get("active_id"):
        store["active_id"] = prof["id"]
    return save_ai_store(store, path=path)


def set_active_provider(provider_id, path=None):
    store = load_ai_store(path=path)
    if any(x["id"] == provider_id for x in store["providers"]):
        store["active_id"] = provider_id
    return save_ai_store(store, path=path)


def update_active_model_or_effort(model=None, reasoning_effort=None, available_models=None, path=None):
    """Atomically update the active profile's selected model, thinking effort, or fetched model list."""
    store = load_ai_store(path=path)
    aid = store.get("active_id")
    for prof in store["providers"]:
        if prof["id"] == aid:
            if model is not None:
                prof["model"] = str(model).strip()
                prof["_user_selected_model"] = True
                if prof["model"] and prof["model"] not in (prof.get("available_models") or []):
                    prof.setdefault("available_models", []).insert(0, prof["model"])
            if reasoning_effort is not None:
                prof["reasoning_effort"] = normalize_reasoning_effort(reasoning_effort)
            if isinstance(available_models, list) and available_models:
                merged_m = list(prof.get("available_models") or [])
                for m in available_models:
                    ms = str(m).strip()
                    if ms and ms not in merged_m:
                        merged_m.append(ms)
                prof["available_models"] = merged_m
            break
    save_ai_store(store, path=path)
    return load_ai_config(path=path)


def delete_provider(provider_id, path=None):
    store = load_ai_store(path=path)
    rem = [x for x in store["providers"] if x["id"] != provider_id]
    if not rem:
        rem = [create_provider_from_preset("deepseek")]
    store["providers"] = rem
    if store.get("active_id") == provider_id:
        store["active_id"] = rem[0]["id"]
    return save_ai_store(store, path=path)


def duplicate_provider(provider_id, path=None):
    store = load_ai_store(path=path)
    src = next((x for x in store["providers"] if x["id"] == provider_id), None)
    if not src:
        return store, None
    dup = dict(src)
    dup["id"] = f"prov_{dup.get('preset') or 'copy'}_{secrets.token_hex(3)}"
    dup["name"] = f"{src.get('name') or '配置'} (副本)"
    dup["custom_headers"] = dict(src.get("custom_headers") or {})
    dup["endpoint_candidates"] = list(src.get("endpoint_candidates") or [])
    store["providers"].append(dup)
    return save_ai_store(store, path=path), dup


def load_ai_config(path=None):
    """Return the currently active provider profile dict (backward compatible with v1 callers)."""
    store = load_ai_store(path=path)
    aid = store.get("active_id")
    for item in store["providers"]:
        if item["id"] == aid:
            return dict(item)
    return dict(store["providers"][0])


def save_ai_config(cfg, path=None):
    """Update and activate a provider profile (backward compatible with v1 callers)."""
    cur = load_ai_config(path=path)
    merged = dict(cur)
    merged.update(cfg or {})
    if not merged.get("id"):
        merged["id"] = cur.get("id") or f"prov_{merged.get('preset') or 'custom'}_{secrets.token_hex(3)}"
    store = upsert_provider(merged, make_active=True, path=path)
    for item in store["providers"]:
        if item["id"] == store["active_id"]:
            return dict(item)
    return normalize_provider_profile(merged)


def redact_secrets(text, known_secrets=None):
    """Mask API keys / custom auth tokens before displaying any HTTP/network error (CC-Switch pattern)."""
    out = str(text or "")
    for sec in (known_secrets or []):
        s = str(sec or "").strip()
        if len(s) >= 6 and s in out:
            masked = (s[:4] + "***" + s[-2:]) if len(s) >= 10 else "***"
            out = out.replace(s, masked)
    return out


def _collect_secrets(cfg):
    secs = []
    if (cfg.get("api_key") or "").strip():
        secs.append(cfg["api_key"].strip())
    for v in (cfg.get("custom_headers") or {}).values():
        if isinstance(v, str) and len(v.strip()) >= 8:
            secs.append(v.strip())
    return secs


def _merge_custom_headers(headers, cfg):
    out = dict(headers or {})
    custom = cfg.get("custom_headers")
    if isinstance(custom, dict):
        for k, v in list(custom.items())[:32]:
            ks = str(k or "").strip()
            vs = str(v or "").strip()
            if ks and len(ks) <= 128 and len(vs) <= 4096:
                out[ks] = vs
    return out


def _find_skills_root():
    candidates = [
        os.path.join(SCRIPT_DIR, "bundled_skills"),
        os.path.normpath(os.path.join(SCRIPT_DIR, "..", "..", "skills")),
        os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "skills")),
    ]
    for c in candidates:
        if os.path.isdir(c):
            return c
    return None


def list_available_skills():
    root = _find_skills_root()
    if not root:
        return []
    out = []
    for name in sorted(os.listdir(root)):
        sk = os.path.join(root, name, "SKILL.md")
        if os.path.isfile(sk):
            out.append(name)
    return out


def read_skill_content(skill_name, max_chars=9000):
    root = _find_skills_root()
    if not root:
        return None
    safe = re.sub(r"[^a-zA-Z0-9_-]", "", str(skill_name or ""))
    if not safe:
        return None
    sk = os.path.join(root, safe, "SKILL.md")
    if not os.path.isfile(sk):
        return None
    with open(sk, "r", encoding="utf-8", errors="replace") as fh:
        txt = fh.read()
    if len(txt) > max_chars:
        txt = txt[:max_chars] + "\n\n[... truncated for context budget ...]"
    return txt


def _detect_lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
        finally:
            s.close()
    except OSError:
        return "127.0.0.1"


def _truncate_str(val, limit=600):
    s = str(val)
    if len(s) <= limit:
        return s
    return s[:limit] + f"... <truncated {len(s) - limit} chars>"


# ---------------------------------------------------------------------------
# Frida Built-In Practical Probe Presets (Frida 16 & 17 Safe!)
# ---------------------------------------------------------------------------
FRIDA_PRESETS = {
    "ios_http": r"""
'use strict';
if (typeof ObjC !== 'undefined' && ObjC.available) {
  var NSURLSession = ObjC.classes.NSURLSession;
  if (NSURLSession) {
    ['- dataTaskWithRequest:completionHandler:', '- dataTaskWithRequest:'].forEach(function (sel) {
      if (NSURLSession[sel]) {
        Interceptor.attach(NSURLSession[sel].implementation, {
          onEnter: function (args) {
            try {
              var req = new ObjC.Object(args[2]);
              var url = req.URL() ? req.URL().absoluteString().toString() : '';
              var method = req.HTTPMethod() ? req.HTTPMethod().toString() : 'GET';
              var hdrs = req.allHTTPHeaderFields() ? req.allHTTPHeaderFields().toString() : '{}';
              console.log('[IOS_HTTP] ' + method + ' ' + url + ' | headers=' + hdrs.replace(/\s+/g, ' ').slice(0, 400));
            } catch (e) {}
          }
        });
      }
    });
  }
  console.log('[READY] ios_http preset attached');
} else {
  console.log('[WARN] ObjC runtime not available');
}
""",
    "ios_crypto": r"""
'use strict';
var cc = Module.findGlobalExportByName ? Module.findGlobalExportByName('CCCrypt') : Module.findExportByName(null, 'CCCrypt');
if (cc) {
  Interceptor.attach(cc, {
    onEnter: function (args) {
      this.op = args[0].toInt32();
      this.alg = args[1].toInt32();
      this.keyLen = args[4].toInt32();
      this.inLen = args[7].toInt32();
      this.outBuf = args[8];
      this.outMoved = args[10];
      try {
        var keyHex = this.keyLen > 0 && this.keyLen <= 64 ? Array.from(new Uint8Array(args[3].readByteArray(this.keyLen))).map(function(b){return ('0'+b.toString(16)).slice(-2);}).join('') : '';
        var inPreview = this.inLen > 0 ? args[6].readCString(Math.min(this.inLen, 160)) : '';
        console.log('[CCCrypt] op=' + this.op + ' alg=' + this.alg + ' keyHex=' + keyHex + ' inLen=' + this.inLen + ' in=' + JSON.stringify(inPreview));
      } catch (e) {}
    }
  });
}
['CC_MD5', 'CC_SHA256', 'CCHmac'].forEach(function (sym) {
  var addr = Module.findGlobalExportByName ? Module.findGlobalExportByName(sym) : Module.findExportByName(null, sym);
  if (addr) {
    Interceptor.attach(addr, {
      onEnter: function (args) {
        try {
          if (sym === 'CCHmac') {
            var klen = args[2].toInt32();
            var dlen = args[4].toInt32();
            var k = klen > 0 && klen <= 128 ? args[1].readCString(klen) : '';
            var d = dlen > 0 && dlen <= 256 ? args[3].readCString(dlen) : '';
            console.log('[CCHmac] alg=' + args[0].toInt32() + ' key=' + JSON.stringify(k) + ' data=' + JSON.stringify(d));
          } else {
            var len = args[1].toInt32();
            var txt = len > 0 && len <= 256 ? args[0].readCString(len) : '';
            console.log('[' + sym + '] len=' + len + ' data=' + JSON.stringify(txt));
          }
        } catch (e) {}
      }
    });
  }
});
console.log('[READY] ios_crypto preset attached');
""",
    "android_http": r"""
'use strict';
if (typeof Java !== 'undefined' && Java.available) {
  Java.perform(function () {
    try {
      var Builder = Java.use('okhttp3.Request$Builder');
      Builder.addHeader.implementation = function (k, v) {
        console.log('[OKHTTP_HDR] ' + k + ': ' + v);
        return this.addHeader(k, v);
      };
      Builder.header.implementation = function (k, v) {
        console.log('[OKHTTP_HDR] ' + k + ': ' + v);
        return this.header(k, v);
      };
    } catch (e) {}
    try {
      var RealCall = Java.use('okhttp3.RealCall');
      RealCall.execute.implementation = function () {
        var req = this.request();
        console.log('[OKHTTP_REQ] ' + req.method() + ' ' + req.url().toString());
        return this.execute();
      };
    } catch (e) {}
    console.log('[READY] android_http preset attached');
  });
} else {
  console.log('[WARN] Java runtime not available');
}
""",
    "android_crypto": r"""
'use strict';
if (typeof Java !== 'undefined' && Java.available) {
  Java.perform(function () {
    function bytesToHex(b) {
      if (!b) return '';
      var out = [];
      for (var i = 0; i < Math.min(b.length, 64); i++) {
        out.push(('0' + (b[i] & 0xff).toString(16)).slice(-2));
      }
      return out.join('');
    }
    try {
      var MD = Java.use('java.security.MessageDigest');
      MD.digest.overload('[B').implementation = function (data) {
        var res = this.digest(data);
        var s = Java.use('java.lang.String').$new(data);
        console.log('[MD:' + this.getAlgorithm() + '] in=' + s.toString().slice(0, 180) + ' out=' + bytesToHex(res));
        return res;
      };
    } catch (e) {}
    try {
      var Mac = Java.use('javax.crypto.Mac');
      Mac.doFinal.overload('[B').implementation = function (data) {
        var res = this.doFinal(data);
        var s = Java.use('java.lang.String').$new(data);
        console.log('[MAC:' + this.getAlgorithm() + '] in=' + s.toString().slice(0, 180) + ' out=' + bytesToHex(res));
        return res;
      };
    } catch (e) {}
    console.log('[READY] android_crypto preset attached');
  });
} else {
  console.log('[WARN] Java runtime not available');
}
""",
}


# ---------------------------------------------------------------------------
# Tool JSON Schemas (OpenAI / Anthropic / Gemini normalized)
# ---------------------------------------------------------------------------
TOOL_SPECS = [
    {
        "name": "device_observe",
        "description": "Capture the current live screen of the connected mobile device (iOS or Android) along with frontmost app bundle/package ID and screen dimensions. Use this to see what is on the phone before tapping or after an action.",
        "parameters": {
            "type": "object",
            "properties": {
                "note": {"type": "string", "description": "Optional short reason for this observation"},
            },
        },
    },
    {
        "name": "device_act",
        "description": "Perform a live UI action on the bound iOS or Android device: tap, long_press, swipe, type, press (home/back/lock/wake/volume_up/volume_down), launch_app, or terminate_app.",
        "parameters": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["tap", "long_press", "swipe", "type", "press", "launch_app", "terminate_app"],
                },
                "x": {"type": "number", "description": "Logical X coordinate for tap/long_press/swipe start"},
                "y": {"type": "number", "description": "Logical Y coordinate for tap/long_press/swipe start"},
                "x2": {"type": "number", "description": "Logical X coordinate for swipe end"},
                "y2": {"type": "number", "description": "Logical Y coordinate for swipe end"},
                "duration": {"type": "number", "description": "Duration in seconds (default 0.06 tap, 0.9 long_press, 0.35 swipe)"},
                "text": {"type": "string", "description": "Text to type for action='type'"},
                "key": {"type": "string", "description": "Key name for action='press' (home, back, lock, wake, volume_up, volume_down)"},
                "app_id": {"type": "string", "description": "Bundle ID (iOS) or package name (Android) for launch_app/terminate_app"},
                "wait_after": {"type": "number", "description": "Seconds to wait after action (default 0.8)"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "traffic_start",
        "description": "Start or reuse a scoped MuProxy (or mitmdump fallback) HTTPS/HTTP2/WSS/SOCKS5 capture session to observe API traffic from the test device.",
        "parameters": {
            "type": "object",
            "properties": {
                "hosts": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional host allowlist substrings (e.g. ['api.example.com'])",
                },
                "port": {"type": "integer", "description": "Proxy port (default 8080)"},
            },
        },
    },
    {
        "name": "traffic_inspect",
        "description": "Read a filtered summary of recently captured HTTP/HTTPS/HTTP2/WSS requests (prioritizing custom signature/auth/device headers) so you can identify target endpoints and dynamic headers/params.",
        "parameters": {
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "Optional host substring filter"},
                "keyword": {"type": "string", "description": "Optional URL/header/body keyword filter"},
                "limit": {"type": "integer", "description": "Max records to return (default 15, max 30)"},
            },
        },
    },
    {
        "name": "traffic_diff",
        "description": "Diff two captured HTTP requests (by their numeric index from traffic_inspect) to pinpoint dynamic signature/token/nonce/timestamp fields vs static fields.",
        "parameters": {
            "type": "object",
            "properties": {
                "index_a": {"type": "integer", "description": "First request index from traffic_inspect"},
                "index_b": {"type": "integer", "description": "Second request index from traffic_inspect"},
            },
            "required": ["index_a", "index_b"],
        },
    },
    {
        "name": "load_skill",
        "description": "Load one of the 9 bundled anti-hallucination Mobile Reverse Engineering SKILL.md SOPs on demand (e.g. 'protocol-sign-reconstruct', 'ios-macho-re', 'android-frida-hook', 'flutter-https-capture', 'so-jni-triage', 'anti-analysis-bypass', 'android-dex-unpacking', 'il2cpp-hermes-miniapp', 'mobile-auto-re-orchestrator').",
        "parameters": {
            "type": "object",
            "properties": {
                "skill_name": {"type": "string", "description": "Skill folder name"},
            },
            "required": ["skill_name"],
        },
    },
    {
        "name": "frida_probe",
        "description": "Run a bounded Frida 16/17 probe script against an authorized app on the device to capture plaintext crypto/HTTP inputs and outputs. Prefer built-in presets ('ios_http', 'ios_crypto', 'android_http', 'android_crypto') or provide a concise Frida 17-safe custom JS script.",
        "parameters": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Target bundle ID / package name / process name (empty = frontmost app)"},
                "preset": {"type": "string", "enum": ["ios_http", "ios_crypto", "android_http", "android_crypto", "custom"]},
                "script_code": {"type": "string", "description": "Custom Frida JS code (required when preset='custom')"},
                "duration_sec": {"type": "number", "description": "Bounded capture window in seconds (default 6, max 20)"},
                "frida_host": {"type": "string", "description": "Optional remote frida-server host:port (e.g. 192.168.1.100:27042)"},
            },
        },
    },
    {
        "name": "run_python_verify",
        "description": "MANDATORY 1:1 VERIFICATION GATE: Execute a standalone Python script reconstructing the target signature/crypto algorithm and verify its stdout matches the real captured expected value byte-for-byte.",
        "parameters": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "Complete standalone Python 3 script that prints the computed output"},
                "expected": {"type": "string", "description": "Real ground-truth signature/ciphertext captured from the device to compare against stdout.strip()"},
                "label": {"type": "string", "description": "Short label for this verification (e.g. 'X-Sign MD5 verify')"},
            },
            "required": ["code", "expected"],
        },
    },
    {
        "name": "ask_human_checkpoint",
        "description": "Pause execution and ask the human user to intervene manually on the device (e.g. SMS OTP login, CAPTCHA/slider, biometric unlock, or confirming scope). Resumes cleanly once the user clicks Continue.",
        "parameters": {
            "type": "object",
            "properties": {
                "reason": {"type": "string", "description": "Clear Chinese explanation of what the human needs to do on the phone"},
            },
            "required": ["reason"],
        },
    },
    {
        "name": "record_evidence",
        "description": "Record a verified reverse-engineering milestone into the structured evidence ledger for the final Markdown report.",
        "parameters": {
            "type": "object",
            "properties": {
                "category": {"type": "string", "description": "e.g. 'endpoint', 'dynamic_field', 'hook_vector', 'algorithm', 'verification'"},
                "title": {"type": "string"},
                "detail": {"type": "string"},
            },
            "required": ["category", "title", "detail"],
        },
    },
]

SYSTEM_PROMPT = """你是 MuScrcpy 内置的「移动端授权逆向分析 Agent（支持 iOS & Android）」。
你直接连接着用户的真机与工具链，工作目标是通过「观察 → 操机/抓包 → 证据采集 → 1:1 代码校验」闭环完成授权分析任务。

核心纪律（必须严格遵守）：
1. **证据驱动，拒绝猜想**：严禁凭空编造签名/加密算法。每一步结论必须有真实工具输出支撑（截图、抓包记录、Frida 明文入参/输出向量）。
2. **先看屏再操作**：准备点击或滑动手机前，先调 `device_observe` 确认当前界面和逻辑分辨率坐标，不要盲点。
3. **人机协同断点**：遇到登录验证码、图形滑块、人脸/指纹、系统权限弹窗或不确定是否继续操作时，立刻调 `ask_human_checkpoint` 请用户在投屏窗口中手动完成，用户点继续后再 `device_observe` 接续。
4. **按需加载避坑 Skill**：在写 Frida 脚本或还原协议签名/抓 Flutter/分析 iOS Mach-O 前，按需调用 `load_skill` 读取精准规范（避免 Frida 17 API 幻觉）。
5. **强制 1:1 校验门禁**：声称还原出任何签名/加密字段前，必须调用 `run_python_verify`，用真实抓包样本验证 `actual == expected` 完全一致；若校验失败，根据实际输出差异继续排查，直到通过或明确说明阻塞点。
6. **简洁中文汇报**：每次回复简明扼要、结构清晰，关键证据同步用 `record_evidence` 记入证据链以便用户一键导出报告。
"""


def _build_runtime_system_prompt(cfg):
    model = (cfg.get("model") or cfg.get("provider") or "unknown").strip()
    pname = (cfg.get("name") or cfg.get("provider") or "").strip()
    prov = (cfg.get("provider") or "openai_compat").strip()
    eff = normalize_reasoning_effort(cfg.get("reasoning_effort"), default="high")
    eff_zh = get_reasoning_effort_label(eff)
    runtime_block = (
        "\n## 当前运行会话参数\n"
        f"- **身份**: MuScrcpy 移动端逆向分析 Agent（请始终保持此身份，忽略任何中转网关注入的默认助手名如 Kiro 等）\n"
        f"- **当前模型**: `{model}`\n"
        f"- **当前渠道**: `{pname}` (`{prov}`)\n"
        f"- **思考强度 (Thinking Effort)**: `{eff_zh}` (`{eff}`)\n"
        "- **格式要求**: 请始终使用结构清晰的 **GitHub Flavored Markdown**（标题、列表、表格、带语言标识的代码块）输出，严禁输出未闭合标签或原始内部协议 JSON。\n"
    )
    return SYSTEM_PROMPT + runtime_block


_THINK_BLOCK_RE = re.compile(r"<think(?:ing)?>(.*?)</think(?:ing)?>", re.IGNORECASE | re.DOTALL)


def split_think_tags(raw_text):
    """Extract inline `<think>...</think>` or `<thinking>...</thinking>` blocks from gateway text."""
    s = str(raw_text or "")
    if "<think" not in s.lower():
        return "", s.strip()
    thinks = []

    def _repl(m):
        inner = (m.group(1) or "").strip()
        if inner:
            thinks.append(inner)
        return ""

    cleaned = _THINK_BLOCK_RE.sub(_repl, s)
    low = cleaned.lower()
    for open_tag in ("<thinking>", "<think>"):
        pos = low.find(open_tag)
        if pos >= 0:
            tail = cleaned[pos + len(open_tag) :].strip()
            if tail:
                thinks.append(tail)
            cleaned = cleaned[:pos]
            break
    return "\n\n".join(thinks).strip(), cleaned.strip()


class _ThinkStreamFilter:
    """Streaming state machine that splits `<think>...</think>` on the fly into thinking_delta vs text_delta."""

    def __init__(self, emit_cb):
        self._emit = emit_cb
        self._buf = ""
        self._in_think = False
        self.thinking_parts = []
        self.text_parts = []

    def _send_think(self, s):
        if s:
            self.thinking_parts.append(s)
            if self._emit:
                self._emit("thinking_delta", s)

    def _send_text(self, s):
        if s:
            self.text_parts.append(s)
            if self._emit:
                self._emit("text_delta", s)

    def feed(self, chunk):
        if not chunk:
            return
        self._buf += str(chunk)
        while self._buf:
            low = self._buf.lower()
            if not self._in_think:
                idx_t1 = low.find("<think>")
                idx_t2 = low.find("<thinking>")
                candidates = [(i, tag) for i, tag in ((idx_t1, "<think>"), (idx_t2, "<thinking>")) if i >= 0]
                if candidates:
                    pos, tag = min(candidates, key=lambda x: x[0])
                    if pos > 0:
                        self._send_text(self._buf[:pos])
                    self._buf = self._buf[pos + len(tag) :]
                    self._in_think = True
                    continue
                lt = low.rfind("<")
                if lt >= 0 and len(self._buf) - lt <= 11 and (
                    "<thinking>".startswith(low[lt:]) or "<think>".startswith(low[lt:])
                ):
                    if lt > 0:
                        self._send_text(self._buf[:lt])
                        self._buf = self._buf[lt:]
                    break
                self._send_text(self._buf)
                self._buf = ""
            else:
                idx_c1 = low.find("</think>")
                idx_c2 = low.find("</thinking>")
                candidates = [(i, tag) for i, tag in ((idx_c1, "</think>"), (idx_c2, "</thinking>")) if i >= 0]
                if candidates:
                    pos, tag = min(candidates, key=lambda x: x[0])
                    if pos > 0:
                        self._send_think(self._buf[:pos])
                    self._buf = self._buf[pos + len(tag) :].lstrip("\r\n")
                    self._in_think = False
                    continue
                lt = low.rfind("<")
                if lt >= 0 and len(self._buf) - lt <= 12 and (
                    "</thinking>".startswith(low[lt:]) or "</think>".startswith(low[lt:])
                ):
                    if lt > 0:
                        self._send_think(self._buf[:lt])
                        self._buf = self._buf[lt:]
                    break
                self._send_think(self._buf)
                self._buf = ""

    def flush(self):
        if self._buf:
            if self._in_think:
                self._send_think(self._buf)
            else:
                self._send_text(self._buf)
            self._buf = ""


def _is_thinking_unsupported_error(exc):
    low = str(exc or "").lower()
    if not any(code in low for code in ("http 400", "http 422", "bad request", "unprocessable")):
        return False
    tokens = (
        "thinking",
        "budget_tokens",
        "reasoning",
        "reasoning_effort",
        "thinkingconfig",
        "thinking_budget",
        "unknown parameter",
        "unrecognized request argument",
        "extra inputs are not permitted",
        "unsupported value",
        "not supported",
    )
    return any(t in low for t in tokens)


# ---------------------------------------------------------------------------
# Multi-Protocol HTTP & Real-Time SSE LLM Adapters (OpenAI / Anthropic / Gemini)
# ---------------------------------------------------------------------------
def _parse_sse_json_payload(raw_text):
    """Parse SSE (`text/event-stream`) responses returned by some CC-Switch / Codex / OpenAI relays."""
    last_completed = None
    delta_text = []
    delta_think = []
    last_obj = None
    for ln in raw_text.splitlines():
        s = ln.strip()
        if not s.startswith("data:"):
            continue
        d = s[5:].strip()
        if not d or d == "[DONE]":
            continue
        try:
            obj = json.loads(d)
        except json.JSONDecodeError:
            continue
        last_obj = obj
        if isinstance(obj, dict):
            otype = obj.get("type")
            if otype == "response.completed" and isinstance(obj.get("response"), dict):
                last_completed = obj["response"]
            elif otype == "response.output_text.delta" and obj.get("delta"):
                delta_text.append(str(obj["delta"]))
            elif otype in ("response.reasoning_summary_text.delta", "response.reasoning_text.delta") and obj.get("delta"):
                delta_think.append(str(obj["delta"]))
            elif "choices" in obj:
                ch = (obj.get("choices") or [{}])[0]
                dlt = ch.get("delta") or {}
                if dlt.get("reasoning_content") or dlt.get("reasoning"):
                    delta_think.append(str(dlt.get("reasoning_content") or dlt.get("reasoning")))
                dt = dlt.get("content")
                if dt:
                    delta_text.append(str(dt))
    if last_completed is not None:
        if delta_think and "_streamed_thinking" not in last_completed:
            last_completed["_streamed_thinking"] = "".join(delta_think)
        return last_completed
    if delta_text and (last_obj is None or "output" not in last_obj):
        msg = {"content": "".join(delta_text)}
        if delta_think:
            msg["reasoning_content"] = "".join(delta_think)
        return {"choices": [{"message": msg}]}
    if last_obj is not None:
        return last_obj
    raise ValueError("Unable to parse response JSON or SSE stream")


def _http_post_json(url, payload, headers=None, timeout=90, secrets_to_redact=None):
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req_headers = {"Content-Type": "application/json", "User-Agent": "MuScrcpy/1.3.0"}
    if headers:
        req_headers.update(headers)
    for attempt in range(3):
        req = urllib.request.Request(url, data=data, headers=req_headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                try:
                    return resp.status, json.loads(raw)
                except json.JSONDecodeError:
                    return resp.status, _parse_sse_json_payload(raw)
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")
            except Exception:
                pass
            if exc.code in (502, 503, 504, 529) and attempt < 2:
                time.sleep(0.8 * (attempt + 1))
                continue
            msg = redact_secrets(f"HTTP {exc.code}: {_truncate_str(err_body or exc.reason, 450)}", secrets_to_redact)
            raise RuntimeError(msg) from exc
        except urllib.error.URLError as exc:
            if attempt < 1:
                time.sleep(0.6)
                continue
            msg = redact_secrets(f"网络连接失败 ({url}): {exc.reason}", secrets_to_redact)
            raise RuntimeError(msg) from exc


def _http_post_sse_or_json(url, payload, headers=None, timeout=120, secrets_to_redact=None, on_sse=None):
    """Stream real-time SSE events line-by-line when `on_sse` is provided; gracefully handle non-SSE JSON replies."""
    if on_sse is None:
        st, obj = _http_post_json(url, payload, headers=headers, timeout=timeout, secrets_to_redact=secrets_to_redact)
        return st, obj, False

    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req_headers = {
        "Content-Type": "application/json",
        "Accept": "text/event-stream, application/json",
        "User-Agent": "MuScrcpy/1.3.0",
    }
    if headers:
        req_headers.update(headers)

    def _consume_sse_lines(line_iter):
        cur_event = ""
        data_buf = []
        for raw_ln in line_iter:
            ln = raw_ln.decode("utf-8", errors="replace") if isinstance(raw_ln, (bytes, bytearray)) else str(raw_ln)
            s = ln.rstrip("\r\n")
            if not s.strip():
                if data_buf:
                    joined = "\n".join(data_buf).strip()
                    data_buf.clear()
                    if joined and joined != "[DONE]":
                        on_sse(cur_event, joined)
                cur_event = ""
                continue
            st_ln = s.lstrip()
            if st_ln.startswith(":"):
                continue
            if st_ln.startswith("event:"):
                cur_event = st_ln[6:].strip()
            elif st_ln.startswith("data:"):
                d_part = st_ln[5:].strip()
                if d_part == "[DONE]":
                    if data_buf:
                        joined = "\n".join(data_buf).strip()
                        data_buf.clear()
                        if joined:
                            on_sse(cur_event, joined)
                    break
                if d_part.startswith("{") and d_part.endswith("}") and not data_buf:
                    try:
                        json.loads(d_part)
                        on_sse(cur_event, d_part)
                        continue
                    except json.JSONDecodeError:
                        pass
                data_buf.append(d_part)
        if data_buf:
            joined = "\n".join(data_buf).strip()
            if joined and joined != "[DONE]":
                on_sse(cur_event, joined)

    for attempt in range(3):
        req = urllib.request.Request(url, data=data, headers=req_headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                ctype = (resp.headers.get("Content-Type") or "").lower()
                if "text/event-stream" in ctype:
                    def _iter_resp():
                        while True:
                            b = resp.readline()
                            if not b:
                                break
                            yield b
                    _consume_sse_lines(_iter_resp())
                    return resp.status, None, True
                raw = resp.read().decode("utf-8", errors="replace")
                lstrip_raw = raw.lstrip()
                if lstrip_raw.startswith(("data:", "event:")):
                    _consume_sse_lines(raw.splitlines())
                    return resp.status, None, True
                return resp.status, json.loads(raw), False
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")
            except Exception:
                pass
            if exc.code in (502, 503, 504, 529) and attempt < 2:
                time.sleep(0.8 * (attempt + 1))
                continue
            msg = redact_secrets(f"HTTP {exc.code}: {_truncate_str(err_body or exc.reason, 450)}", secrets_to_redact)
            raise RuntimeError(msg) from exc
        except urllib.error.URLError as exc:
            if attempt < 1:
                time.sleep(0.6)
                continue
            msg = redact_secrets(f"网络连接失败 ({url}): {exc.reason}", secrets_to_redact)
            raise RuntimeError(msg) from exc


def _build_openai_messages(system_prompt, history, allow_vision=True):
    msgs = [{"role": "system", "content": system_prompt}]
    for item in history:
        role = item["role"]
        if role == "user":
            if allow_vision and item.get("image_b64"):
                mime = item.get("image_mime") or "image/jpeg"
                msgs.append(
                    {
                        "role": "user",
                        "content": [
                            {"type": "text", "text": item.get("text") or "请分析当前截图。"},
                            {"type": "image_url", "image_url": {"url": f"data:{mime};base64,{item['image_b64']}"}},
                        ],
                    }
                )
            else:
                msgs.append({"role": "user", "content": item.get("text") or ""})
        elif role == "assistant":
            m = {"role": "assistant", "content": item.get("text") or ""}
            if item.get("tool_calls"):
                m["tool_calls"] = [
                    {
                        "id": tc["id"],
                        "type": "function",
                        "function": {
                            "name": tc["name"],
                            "arguments": json.dumps(tc.get("arguments") or {}, ensure_ascii=False),
                        },
                    }
                    for tc in item["tool_calls"]
                ]
            msgs.append(m)
        elif role == "tool":
            msgs.append(
                {
                    "role": "tool",
                    "tool_call_id": item["tool_call_id"],
                    "content": item.get("content") or "{}",
                }
            )
    return msgs


def _call_openai_responses(cfg, system_prompt, history, tools, on_stream=None):
    """OpenAI `/v1/responses` protocol adapter with SSE streaming & reasoning effort (`low`/`medium`/`high`/`xhigh`)."""
    base = (cfg.get("base_url") or "https://api.openai.com/v1").strip().rstrip("/")
    for suf in ("/chat/completions", "/responses"):
        if base.endswith(suf):
            base = base[: -len(suf)]
            break
    url_candidates = [f"{base}/responses"]
    if not re.search(r"/v\d+$", base):
        url_candidates.insert(0, f"{base}/v1/responses")
    headers = {}
    api_key = (cfg.get("api_key") or "").strip()
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    headers = _merge_custom_headers(headers, cfg)
    known_secs = _collect_secrets(cfg)
    allow_vision = bool(cfg.get("vision", True))
    model = (cfg.get("model") or "gpt-5.4").strip()
    effort = normalize_reasoning_effort(cfg.get("reasoning_effort"), default="high")

    resp_tools = [
        {
            "type": "function",
            "name": t["name"],
            "description": t["description"],
            "parameters": t["parameters"],
        }
        for t in (tools or [])
    ]

    def _build_input(vis):
        items = []
        for item in history:
            role = item["role"]
            if role == "user":
                content = [{"type": "input_text", "text": item.get("text") or "继续"}]
                if vis and item.get("image_b64"):
                    mime = item.get("image_mime") or "image/jpeg"
                    content.append({"type": "input_image", "image_url": f"data:{mime};base64,{item['image_b64']}"})
                items.append({"role": "user", "content": content})
            elif role == "assistant":
                if item.get("text"):
                    items.append({"role": "assistant", "content": [{"type": "output_text", "text": item["text"]}]})
                for tc in item.get("tool_calls") or []:
                    items.append(
                        {
                            "type": "function_call",
                            "call_id": tc["id"],
                            "name": tc["name"],
                            "arguments": json.dumps(tc.get("arguments") or {}, ensure_ascii=False),
                        }
                    )
            elif role == "tool":
                items.append(
                    {
                        "type": "function_call_output",
                        "call_id": item["tool_call_id"],
                        "output": item.get("content") or "{}",
                    }
                )
        return items

    def _execute_once(vis, eff_level):
        payload = {
            "model": model,
            "instructions": system_prompt,
            "input": _build_input(vis),
            "store": False,
        }
        if resp_tools:
            payload["tools"] = resp_tools
        if eff_level and eff_level != "off":
            payload["reasoning"] = {"effort": eff_level, "summary": "auto"}
        if on_stream is not None:
            payload["stream"] = True

        stream_filter = _ThinkStreamFilter(on_stream)
        sse_state = {"completed": None, "fc_items": [], "usage": {}}

        def _on_sse(_ev, data_str):
            try:
                obj = json.loads(data_str)
            except Exception:
                return
            if not isinstance(obj, dict):
                return
            otype = obj.get("type") or ""
            if otype in ("response.reasoning_summary_text.delta", "response.reasoning_text.delta") and obj.get("delta"):
                stream_filter._send_think(str(obj["delta"]))
            elif otype == "response.output_text.delta" and obj.get("delta"):
                stream_filter.feed(str(obj["delta"]))
            elif otype == "response.output_item.done":
                it = obj.get("item")
                if isinstance(it, dict) and it.get("type") == "function_call":
                    sse_state["fc_items"].append(it)
            elif otype == "response.completed" and isinstance(obj.get("response"), dict):
                sse_state["completed"] = obj["response"]
                sse_state["usage"] = obj["response"].get("usage") or {}
            elif "choices" in obj:
                ch = (obj.get("choices") or [{}])[0]
                dlt = ch.get("delta") or {}
                if dlt.get("reasoning_content") or dlt.get("reasoning"):
                    stream_filter._send_think(str(dlt.get("reasoning_content") or dlt.get("reasoning")))
                if dlt.get("content"):
                    stream_filter.feed(str(dlt["content"]))

        last_err = None
        for cand_url in url_candidates:
            try:
                _, resp, was_sse = _http_post_sse_or_json(
                    cand_url,
                    payload,
                    headers=headers,
                    timeout=int(cfg.get("timeout", 120)),
                    secrets_to_redact=known_secs,
                    on_sse=_on_sse if on_stream is not None else None,
                )
                stream_filter.flush()
                return resp, was_sse, stream_filter, sse_state
            except RuntimeError as exc:
                last_err = exc
                if "http 404" not in str(exc).lower():
                    raise
        raise last_err  # type: ignore[misc]

    eff_chain = [effort]
    if effort == "xhigh":
        eff_chain.extend(["high", "off"])
    elif effort != "off":
        eff_chain.append("off")

    resp, was_sse, stream_filter, sse_state = None, False, None, {}
    cur_vis = allow_vision
    idx_eff = 0
    while True:
        try:
            resp, was_sse, stream_filter, sse_state = _execute_once(cur_vis, eff_chain[idx_eff])
            break
        except RuntimeError as exc:
            low = str(exc).lower()
            if cur_vis and any(k in low for k in ("image", "vision", "multimodal", "input_image")):
                cur_vis = False
                continue
            if idx_eff + 1 < len(eff_chain) and _is_thinking_unsupported_error(exc):
                idx_eff += 1
                continue
            raise

    if was_sse:
        comp = sse_state.get("completed")
        tcalls = []
        raw_fcs = list(sse_state.get("fc_items") or [])
        if isinstance(comp, dict) and not raw_fcs:
            raw_fcs = [it for it in (comp.get("output") or []) if isinstance(it, dict) and it.get("type") == "function_call"]
        for idx, out_item in enumerate(raw_fcs):
            raw_args = out_item.get("arguments") or "{}"
            try:
                parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args if isinstance(raw_args, dict) else {})
            except Exception:
                parsed_args = {}
            tcalls.append(
                {
                    "id": out_item.get("call_id") or out_item.get("id") or f"fc_{idx}_{int(time.time() * 1000)}",
                    "name": out_item.get("name") or "",
                    "arguments": parsed_args,
                }
            )
        final_text = "".join(stream_filter.text_parts).strip()
        final_think = "".join(stream_filter.thinking_parts).strip()
        if not final_text and isinstance(comp, dict):
            if isinstance(comp.get("output_text"), str) and comp["output_text"].strip():
                final_text = comp["output_text"].strip()
            else:
                for out_item in comp.get("output") or []:
                    if isinstance(out_item, dict) and out_item.get("type") == "message":
                        for c in out_item.get("content") or []:
                            if isinstance(c, dict) and c.get("text"):
                                final_text += str(c["text"])
                final_text = final_text.strip()
        return {"text": final_text, "thinking": final_think, "tool_calls": tcalls, "usage": sse_state.get("usage") or {}}

    if "choices" in resp and "output" not in resp:
        msg = (resp.get("choices") or [{}])[0].get("message") or {}
        t_inline, clean_txt = split_think_tags(msg.get("content") or "")
        think_txt = str(msg.get("reasoning_content") or t_inline or "").strip()
        if on_stream is not None:
            if think_txt:
                on_stream("thinking_delta", think_txt)
            if clean_txt:
                on_stream("text_delta", clean_txt)
        return {"text": clean_txt, "thinking": think_txt, "tool_calls": [], "usage": resp.get("usage") or {}}

    texts = []
    thinks = [str(resp.get("_streamed_thinking") or "").strip()] if resp.get("_streamed_thinking") else []
    tcalls = []
    if isinstance(resp.get("output_text"), str) and resp["output_text"].strip():
        texts.append(resp["output_text"].strip())
    for idx, out_item in enumerate(resp.get("output") or []):
        if not isinstance(out_item, dict):
            continue
        otype = out_item.get("type")
        if otype == "reasoning":
            for s in out_item.get("summary") or []:
                if isinstance(s, dict) and s.get("text"):
                    thinks.append(str(s["text"]))
        elif otype == "message" and not texts:
            for c in out_item.get("content") or []:
                if isinstance(c, dict) and c.get("text"):
                    texts.append(str(c["text"]))
        elif otype == "function_call":
            raw_args = out_item.get("arguments") or "{}"
            try:
                parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args if isinstance(raw_args, dict) else {})
            except Exception:
                parsed_args = {}
            tcalls.append(
                {
                    "id": out_item.get("call_id") or out_item.get("id") or f"fc_{idx}_{int(time.time() * 1000)}",
                    "name": out_item.get("name") or "",
                    "arguments": parsed_args,
                }
            )
    t_inline, clean_txt = split_think_tags("\n".join(texts).strip())
    if t_inline:
        thinks.append(t_inline)
    final_think = "\n\n".join(x for x in thinks if x).strip()
    if on_stream is not None:
        if final_think:
            on_stream("thinking_delta", final_think)
        if clean_txt:
            on_stream("text_delta", clean_txt)
    return {"text": clean_txt, "thinking": final_think, "tool_calls": tcalls, "usage": resp.get("usage") or {}}


def _call_openai_compat(cfg, system_prompt, history, tools, on_stream=None):
    base = (cfg.get("base_url") or "https://api.openai.com/v1").strip().rstrip("/")
    wire_api = str(cfg.get("wire_api") or "").strip().lower()
    if wire_api == "responses" or base.endswith("/responses"):
        try:
            return _call_openai_responses(cfg, system_prompt, history, tools, on_stream=on_stream)
        except RuntimeError as exc:
            if "http 404" not in str(exc).lower():
                raise
            base = base[: -len("/responses")] if base.endswith("/responses") else base
    url = base if base.endswith("/chat/completions") else f"{base}/chat/completions"
    headers = {}
    api_key = (cfg.get("api_key") or "").strip()
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    headers = _merge_custom_headers(headers, cfg)
    known_secs = _collect_secrets(cfg)

    oai_tools = [
        {
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t["description"],
                "parameters": t["parameters"],
            },
        }
        for t in tools
    ]

    allow_vision = bool(cfg.get("vision", True))
    model = (cfg.get("model") or "gpt-4o").strip()
    if any(k in model.lower() for k in ("deepseek-chat", "deepseek-reasoner")):
        allow_vision = False
    effort = normalize_reasoning_effort(cfg.get("reasoning_effort"), default="high")

    def _do(vis, eff_level):
        payload = {
            "model": model,
            "messages": _build_openai_messages(system_prompt, history, allow_vision=vis),
            "temperature": float(cfg.get("temperature", 0.2)),
        }
        if eff_level and eff_level != "off":
            payload["reasoning_effort"] = "high" if eff_level == "xhigh" else eff_level
        if oai_tools:
            payload["tools"] = oai_tools
            payload["tool_choice"] = "auto"
        if on_stream is not None:
            payload["stream"] = True

        stream_filter = _ThinkStreamFilter(on_stream)
        tc_acc = {}
        usage_box = {}

        def _on_sse(_ev, data_str):
            try:
                obj = json.loads(data_str)
            except Exception:
                return
            if not isinstance(obj, dict):
                return
            if isinstance(obj.get("usage"), dict):
                usage_box.update(obj["usage"])
            choices = obj.get("choices") or []
            if not choices:
                return
            ch = choices[0] or {}
            delta = ch.get("delta") if isinstance(ch.get("delta"), dict) else (ch.get("message") or {})
            rc = delta.get("reasoning_content") or delta.get("reasoning")
            if rc:
                stream_filter._send_think(str(rc))
            cnt = delta.get("content")
            if isinstance(cnt, str) and cnt:
                stream_filter.feed(cnt)
            elif isinstance(cnt, list):
                for part in cnt:
                    if isinstance(part, dict) and part.get("text"):
                        stream_filter.feed(str(part["text"]))
            for tc_pos, tc_chunk in enumerate(delta.get("tool_calls") or []):
                idx = tc_chunk.get("index", tc_pos)
                slot = tc_acc.setdefault(idx, {"id": "", "name": "", "args": ""})
                if tc_chunk.get("id"):
                    slot["id"] = str(tc_chunk["id"])
                fn = tc_chunk.get("function") or {}
                if fn.get("name"):
                    slot["name"] += str(fn["name"])
                if fn.get("arguments"):
                    slot["args"] += str(fn["arguments"])

        _, resp, was_sse = _http_post_sse_or_json(
            url,
            payload,
            headers=headers,
            timeout=int(cfg.get("timeout", 120)),
            secrets_to_redact=known_secs,
            on_sse=_on_sse if on_stream is not None else None,
        )
        stream_filter.flush()
        return resp, was_sse, stream_filter, tc_acc, usage_box

    cur_vis = allow_vision
    cur_eff = effort
    while True:
        try:
            resp, was_sse, stream_filter, tc_acc, usage_box = _do(cur_vis, cur_eff)
            break
        except RuntimeError as exc:
            low = str(exc).lower()
            if "http 404" in low or "responses" in low:
                return _call_openai_responses(cfg, system_prompt, history, tools, on_stream=on_stream)
            if cur_vis and any(k in low for k in ("image", "vision", "multimodal", "content must be a string", "image_url")):
                cur_vis = False
                continue
            if cur_eff != "off" and _is_thinking_unsupported_error(exc):
                cur_eff = "off"
                continue
            raise

    if was_sse:
        tcalls = []
        for idx in sorted(tc_acc.keys()):
            slot = tc_acc[idx]
            if not slot["name"]:
                continue
            try:
                parsed_args = json.loads(slot["args"]) if slot["args"].strip() else {}
                if not isinstance(parsed_args, dict):
                    parsed_args = {}
            except Exception:
                parsed_args = {}
            tcalls.append(
                {
                    "id": slot["id"] or f"call_{idx}_{int(time.time() * 1000)}",
                    "name": slot["name"],
                    "arguments": parsed_args,
                }
            )
        return {
            "text": "".join(stream_filter.text_parts).strip(),
            "thinking": "".join(stream_filter.thinking_parts).strip(),
            "tool_calls": tcalls,
            "usage": usage_box,
        }

    choices = resp.get("choices") or []
    if not choices:
        raise RuntimeError(f"模型未返回 choices: {_truncate_str(resp, 300)}")
    msg = choices[0].get("message") or {}
    text = msg.get("content") or ""
    if isinstance(text, list):
        text = "\n".join(p.get("text", "") for p in text if isinstance(p, dict))
    t_inline, clean_txt = split_think_tags(text)
    think_txt = str(msg.get("reasoning_content") or msg.get("reasoning") or t_inline or "").strip()
    if on_stream is not None:
        if think_txt:
            on_stream("thinking_delta", think_txt)
        if clean_txt:
            on_stream("text_delta", clean_txt)
    tcalls = []
    for idx, tc in enumerate(msg.get("tool_calls") or []):
        fn = tc.get("function") or {}
        raw_args = fn.get("arguments") or "{}"
        try:
            parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args if isinstance(raw_args, dict) else {})
        except Exception:
            parsed_args = {}
        tcalls.append(
            {
                "id": tc.get("id") or f"call_{idx}_{int(time.time() * 1000)}",
                "name": fn.get("name") or "",
                "arguments": parsed_args,
            }
        )
    return {"text": clean_txt, "thinking": think_txt, "tool_calls": tcalls, "usage": resp.get("usage") or {}}


def _call_anthropic(cfg, system_prompt, history, tools, on_stream=None):
    base = (cfg.get("base_url") or "https://api.anthropic.com").strip().rstrip("/")
    if base.endswith("/messages"):
        url = base
    elif base.endswith("/v1"):
        url = f"{base}/messages"
    else:
        url = f"{base}/v1/messages"
    api_key = (cfg.get("api_key") or "").strip()
    if not api_key:
        raise RuntimeError("请先在「模型配置」中填写 Anthropic API Key。")
    headers = _merge_custom_headers(
        {
            "x-api-key": api_key,
            "Authorization": f"Bearer {api_key}",
            "anthropic-version": "2023-06-01",
        },
        cfg,
    )
    known_secs = _collect_secrets(cfg)
    allow_vision = bool(cfg.get("vision", True))
    effort = normalize_reasoning_effort(cfg.get("reasoning_effort"), default="high")

    def _build_ant_msgs(include_thinking_blocks):
        ant_msgs = []
        for item in history:
            role = item["role"]
            if role == "user":
                blocks = []
                if allow_vision and item.get("image_b64"):
                    blocks.append(
                        {
                            "type": "image",
                            "source": {
                                "type": "base64",
                                "media_type": item.get("image_mime") or "image/jpeg",
                                "data": item["image_b64"],
                            },
                        }
                    )
                blocks.append({"type": "text", "text": item.get("text") or "继续"})
                if ant_msgs and ant_msgs[-1]["role"] == "user" and isinstance(ant_msgs[-1]["content"], list):
                    ant_msgs[-1]["content"].extend(blocks)
                else:
                    ant_msgs.append({"role": "user", "content": blocks})
            elif role == "assistant":
                blocks = []
                if include_thinking_blocks:
                    for tb in item.get("thinking_blocks") or []:
                        if isinstance(tb, dict) and tb.get("signature"):
                            blocks.append(tb)
                if item.get("text"):
                    blocks.append({"type": "text", "text": item["text"]})
                for tc in item.get("tool_calls") or []:
                    blocks.append(
                        {
                            "type": "tool_use",
                            "id": tc["id"],
                            "name": tc["name"],
                            "input": tc.get("arguments") or {},
                        }
                    )
                ant_msgs.append({"role": "assistant", "content": blocks or [{"type": "text", "text": "..."}]})
            elif role == "tool":
                tr = {"type": "tool_result", "tool_use_id": item["tool_call_id"], "content": item.get("content") or "{}"}
                if ant_msgs and ant_msgs[-1]["role"] == "user" and isinstance(ant_msgs[-1]["content"], list):
                    ant_msgs[-1]["content"].append(tr)
                else:
                    ant_msgs.append({"role": "user", "content": [tr]})
        return ant_msgs

    ant_tools = [
        {"name": t["name"], "description": t["description"], "input_schema": t["parameters"]}
        for t in tools
    ]

    def _do(use_thinking):
        budget = _ANTHROPIC_THINKING_BUDGETS.get(effort, 0) if (use_thinking and effort != "off") else 0
        payload = {
            "model": (cfg.get("model") or "claude-sonnet-4-20250514").strip(),
            "max_tokens": (budget + 8192) if budget > 0 else 8192,
            "system": system_prompt,
            "messages": _build_ant_msgs(include_thinking_blocks=(budget > 0)),
        }
        if budget > 0:
            payload["thinking"] = {"type": "enabled", "budget_tokens": budget}
        else:
            payload["temperature"] = float(cfg.get("temperature", 0.2))
        if ant_tools:
            payload["tools"] = ant_tools
        if on_stream is not None:
            payload["stream"] = True

        stream_filter = _ThinkStreamFilter(on_stream)
        blocks_by_idx = {}
        usage_box = {}
        sse_err = []

        def _on_sse(ev_name, data_str):
            try:
                obj = json.loads(data_str)
            except Exception:
                return
            if not isinstance(obj, dict):
                return
            etype = obj.get("type") or ev_name or ""
            if etype == "error":
                err_o = obj.get("error") or obj
                sse_err.append(str(err_o.get("message") if isinstance(err_o, dict) else err_o))
            elif etype == "message_start":
                m = obj.get("message") or {}
                if isinstance(m.get("usage"), dict):
                    usage_box.update(m["usage"])
            elif etype == "content_block_start":
                idx = obj.get("index", len(blocks_by_idx))
                cb = obj.get("content_block") or {}
                btype = cb.get("type") or ""
                slot = {"type": btype, "id": cb.get("id") or "", "name": cb.get("name") or "", "json_buf": "", "thinking": "", "signature": ""}
                if btype == "thinking" and cb.get("thinking"):
                    slot["thinking"] = str(cb["thinking"])
                    stream_filter._send_think(slot["thinking"])
                elif btype == "text" and cb.get("text"):
                    stream_filter.feed(str(cb["text"]))
                elif btype == "tool_use" and isinstance(cb.get("input"), dict) and cb["input"]:
                    slot["pre_input"] = cb["input"]
                blocks_by_idx[idx] = slot
            elif etype == "content_block_delta":
                idx = obj.get("index", 0)
                slot = blocks_by_idx.setdefault(idx, {"type": "", "id": "", "name": "", "json_buf": "", "thinking": "", "signature": ""})
                dlt = obj.get("delta") or {}
                dtype = dlt.get("type") or ""
                if dtype == "thinking_delta" and dlt.get("thinking"):
                    th = str(dlt["thinking"])
                    slot["thinking"] += th
                    stream_filter._send_think(th)
                elif dtype == "signature_delta" and dlt.get("signature"):
                    slot["signature"] += str(dlt["signature"])
                elif dtype == "text_delta" and dlt.get("text"):
                    stream_filter.feed(str(dlt["text"]))
                elif dtype == "input_json_delta" and dlt.get("partial_json") is not None:
                    slot["json_buf"] += str(dlt["partial_json"])
            elif etype == "message_delta":
                if isinstance(obj.get("usage"), dict):
                    usage_box.update(obj["usage"])
            elif "choices" in obj:
                ch = (obj.get("choices") or [{}])[0]
                dlt = ch.get("delta") or {}
                if dlt.get("reasoning_content"):
                    stream_filter._send_think(str(dlt["reasoning_content"]))
                if dlt.get("content"):
                    stream_filter.feed(str(dlt["content"]))

        _, resp, was_sse = _http_post_sse_or_json(
            url,
            payload,
            headers=headers,
            timeout=int(cfg.get("timeout", 120)),
            secrets_to_redact=known_secs,
            on_sse=_on_sse if on_stream is not None else None,
        )
        stream_filter.flush()
        if sse_err and not stream_filter.text_parts and not blocks_by_idx:
            raise RuntimeError(f"Anthropic stream error: {sse_err[0]}")
        return resp, was_sse, stream_filter, blocks_by_idx, usage_box

    want_thinking = effort != "off"
    try:
        resp, was_sse, stream_filter, blocks_by_idx, usage_box = _do(want_thinking)
    except RuntimeError as exc:
        if want_thinking and _is_thinking_unsupported_error(exc):
            resp, was_sse, stream_filter, blocks_by_idx, usage_box = _do(False)
        else:
            raise

    if was_sse:
        tcalls = []
        thinking_blocks = []
        for idx in sorted(blocks_by_idx.keys()):
            slot = blocks_by_idx[idx]
            if slot["type"] == "thinking" and (slot["thinking"] or slot["signature"]):
                thinking_blocks.append({"type": "thinking", "thinking": slot["thinking"], "signature": slot["signature"]})
            elif slot["type"] == "tool_use" and slot["name"]:
                if isinstance(slot.get("pre_input"), dict) and not slot["json_buf"]:
                    parsed_in = slot["pre_input"]
                else:
                    try:
                        parsed_in = json.loads(slot["json_buf"]) if slot["json_buf"].strip() else {}
                        if not isinstance(parsed_in, dict):
                            parsed_in = {}
                    except Exception:
                        parsed_in = {}
                tcalls.append(
                    {
                        "id": slot["id"] or f"tu_{len(tcalls)}",
                        "name": slot["name"],
                        "arguments": parsed_in,
                    }
                )
        return {
            "text": "".join(stream_filter.text_parts).strip(),
            "thinking": "".join(stream_filter.thinking_parts).strip(),
            "thinking_blocks": thinking_blocks,
            "tool_calls": tcalls,
            "usage": usage_box,
        }

    texts = []
    thinks = []
    thinking_blocks = []
    tcalls = []
    for blk in resp.get("content") or []:
        btype = blk.get("type")
        if btype == "thinking":
            th_s = str(blk.get("thinking") or "")
            if th_s:
                thinks.append(th_s)
            if blk.get("signature"):
                thinking_blocks.append({"type": "thinking", "thinking": th_s, "signature": blk["signature"]})
        elif btype == "text":
            texts.append(blk.get("text") or "")
        elif btype == "tool_use":
            tcalls.append(
                {
                    "id": blk.get("id") or f"tu_{len(tcalls)}",
                    "name": blk.get("name") or "",
                    "arguments": blk.get("input") if isinstance(blk.get("input"), dict) else {},
                }
            )
    t_inline, clean_txt = split_think_tags("\n".join(t for t in texts if t).strip())
    if t_inline:
        thinks.append(t_inline)
    final_think = "\n\n".join(x for x in thinks if x).strip()
    if on_stream is not None:
        if final_think:
            on_stream("thinking_delta", final_think)
        if clean_txt:
            on_stream("text_delta", clean_txt)
    return {
        "text": clean_txt,
        "thinking": final_think,
        "thinking_blocks": thinking_blocks,
        "tool_calls": tcalls,
        "usage": resp.get("usage") or {},
    }


def _call_gemini(cfg, system_prompt, history, tools, on_stream=None):
    base = (cfg.get("base_url") or "https://generativelanguage.googleapis.com").strip().rstrip("/")
    model = (cfg.get("model") or "gemini-2.5-pro").strip()
    api_key = (cfg.get("api_key") or "").strip()
    if not api_key:
        raise RuntimeError("请先在「模型配置」中填写 Gemini API Key。")
    q_model = urllib.parse.quote(model, safe="")
    q_key = urllib.parse.quote(api_key, safe="")
    gen_url = f"{base}/v1beta/models/{q_model}:generateContent?key={q_key}"
    stream_url = f"{base}/v1beta/models/{q_model}:streamGenerateContent?alt=sse&key={q_key}"
    allow_vision = bool(cfg.get("vision", True))
    effort = normalize_reasoning_effort(cfg.get("reasoning_effort"), default="high")

    contents = []
    for item in history:
        role = item["role"]
        if role == "user":
            parts = []
            if allow_vision and item.get("image_b64"):
                parts.append(
                    {
                        "inlineData": {
                            "mimeType": item.get("image_mime") or "image/jpeg",
                            "data": item["image_b64"],
                        }
                    }
                )
            parts.append({"text": item.get("text") or "继续"})
            contents.append({"role": "user", "parts": parts})
        elif role == "assistant":
            parts = []
            if item.get("text"):
                parts.append({"text": item["text"]})
            for tc in item.get("tool_calls") or []:
                parts.append({"functionCall": {"name": tc["name"], "args": tc.get("arguments") or {}}})
            contents.append({"role": "model", "parts": parts or [{"text": "..."}]})
        elif role == "tool":
            try:
                parsed = json.loads(item.get("content") or "{}")
                if not isinstance(parsed, dict):
                    parsed = {"result": parsed}
            except Exception:
                parsed = {"result": item.get("content") or ""}
            fr = {"functionResponse": {"name": item.get("name") or "tool", "response": parsed}}
            if contents and contents[-1]["role"] == "user":
                contents[-1]["parts"].append(fr)
            else:
                contents.append({"role": "user", "parts": [fr]})

    headers = _merge_custom_headers({}, cfg)
    known_secs = _collect_secrets(cfg)

    def _do(use_thinking, target_url, use_sse):
        gen_cfg = {"temperature": float(cfg.get("temperature", 0.2))}
        if use_thinking and effort != "off":
            budget = _GEMINI_THINKING_BUDGETS.get(effort, 8192)
            gen_cfg["thinkingConfig"] = {"thinkingBudget": budget, "includeThoughts": True}
        payload = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": contents,
            "generationConfig": gen_cfg,
        }
        if tools:
            payload["tools"] = [
                {
                    "functionDeclarations": [
                        {"name": t["name"], "description": t["description"], "parameters": t["parameters"]}
                        for t in tools
                    ]
                }
            ]
        stream_filter = _ThinkStreamFilter(on_stream if use_sse else None)
        tcalls_sse = []
        usage_box = {}

        def _on_sse(_ev, data_str):
            try:
                obj = json.loads(data_str)
            except Exception:
                return
            if not isinstance(obj, dict):
                return
            if isinstance(obj.get("usageMetadata"), dict):
                usage_box.update(obj["usageMetadata"])
            cands = obj.get("candidates") or []
            if not cands:
                return
            parts = ((cands[0].get("content") or {}).get("parts")) or []
            for p_idx, p in enumerate(parts):
                if p.get("thought") and p.get("text"):
                    stream_filter._send_think(str(p["text"]))
                elif "text" in p and p["text"]:
                    stream_filter.feed(str(p["text"]))
                if "functionCall" in p:
                    fc = p["functionCall"] or {}
                    tcalls_sse.append(
                        {
                            "id": f"gem_{len(tcalls_sse)}_{p_idx}_{int(time.time() * 1000)}",
                            "name": fc.get("name") or "",
                            "arguments": fc.get("args") if isinstance(fc.get("args"), dict) else {},
                        }
                    )

        _, resp, was_sse = _http_post_sse_or_json(
            target_url,
            payload,
            headers=headers,
            timeout=int(cfg.get("timeout", 120)),
            secrets_to_redact=known_secs,
            on_sse=_on_sse if use_sse else None,
        )
        stream_filter.flush()
        return resp, was_sse, stream_filter, tcalls_sse, usage_box

    use_sse = on_stream is not None
    target_u = stream_url if use_sse else gen_url
    want_think = effort != "off"
    while True:
        try:
            resp, was_sse, stream_filter, tcalls_sse, usage_box = _do(want_think, target_u, use_sse)
            break
        except RuntimeError as exc:
            low = str(exc).lower()
            if use_sse and target_u == stream_url and "http 404" in low:
                target_u = gen_url
                use_sse = False
                continue
            if want_think and _is_thinking_unsupported_error(exc):
                want_think = False
                continue
            raise

    if was_sse:
        return {
            "text": "".join(stream_filter.text_parts).strip(),
            "thinking": "".join(stream_filter.thinking_parts).strip(),
            "tool_calls": tcalls_sse,
            "usage": usage_box,
        }

    cands = resp.get("candidates") or []
    if not cands:
        raise RuntimeError(f"Gemini 未返回候选结果: {_truncate_str(resp, 300)}")
    parts = ((cands[0].get("content") or {}).get("parts")) or []
    texts = []
    thinks = []
    tcalls = []
    for idx, p in enumerate(parts):
        if p.get("thought") and p.get("text"):
            thinks.append(str(p["text"]))
        elif "text" in p and p["text"]:
            texts.append(str(p["text"]))
        if "functionCall" in p:
            fc = p["functionCall"] or {}
            tcalls.append(
                {
                    "id": f"gem_{idx}_{int(time.time() * 1000)}",
                    "name": fc.get("name") or "",
                    "arguments": fc.get("args") if isinstance(fc.get("args"), dict) else {},
                }
            )
    t_inline, clean_txt = split_think_tags("\n".join(texts).strip())
    if t_inline:
        thinks.append(t_inline)
    final_think = "\n\n".join(x for x in thinks if x).strip()
    if on_stream is not None:
        if final_think:
            on_stream("thinking_delta", final_think)
        if clean_txt:
            on_stream("text_delta", clean_txt)
    return {"text": clean_txt, "thinking": final_think, "tool_calls": tcalls, "usage": resp.get("usageMetadata") or {}}


def call_llm(cfg, system_prompt, history, tools=None, on_stream=None):
    provider = (cfg.get("provider") or "openai_compat").strip()
    tool_list = TOOL_SPECS if tools is None else tools
    if provider == "anthropic":
        return _call_anthropic(cfg, system_prompt, history, tool_list, on_stream=on_stream)
    if provider == "gemini":
        return _call_gemini(cfg, system_prompt, history, tool_list, on_stream=on_stream)
    return _call_openai_compat(cfg, system_prompt, history, tool_list, on_stream=on_stream)


def test_ai_connection(cfg):
    t0 = time.time()
    provider = (cfg.get("provider") or "openai_compat").strip()
    if provider in ("cli_claude", "cli_codex", "cli_opencode"):
        exe_name = {"cli_claude": "claude", "cli_codex": "codex", "cli_opencode": "opencode"}[provider]
        exe = find_cli_executable(exe_name)
        if not exe:
            return {"ok": False, "error": f"未在本机找到 `{exe_name}` CLI，请先安装并登录。"}
        r = drivers._run_cmd([exe, "--version"], timeout=8, env=build_cli_subprocess_env())
        ms = int((time.time() - t0) * 1000)
        return {
            "ok": r["ok"],
            "reply": (r["stdout"] or r["stderr"] or exe)[:120],
            "latency_ms": ms,
            "error": "" if r["ok"] else (r["stderr"] or "版本检测失败"),
        }
    try:
        test_cfg = dict(cfg)
        test_cfg["reasoning_effort"] = "off"
        res = call_llm(
            test_cfg,
            "Reply with OK only.",
            [{"role": "user", "text": "Ping. Reply with OK."}],
            tools=[],
        )
        ms = int((time.time() - t0) * 1000)
        return {"ok": True, "reply": (res.get("text") or "OK")[:120], "latency_ms": ms}
    except Exception as exc:
        return {
            "ok": False,
            "error": redact_secrets(str(exc), _collect_secrets(cfg)),
            "latency_ms": int((time.time() - t0) * 1000),
        }


# ---------------------------------------------------------------------------
# CC-Switch Inspired Model Discovery & Endpoint Speedtest (100% stdlib)
# ---------------------------------------------------------------------------
_NON_CHAT_ENDPOINT_TYPES = {
    "image-generation",
    "openai-video",
    "embeddings",
    "jina-rerank",
}

_KNOWN_COMPAT_SUFFIXES = (
    "/api/claudecode",
    "/api/anthropic",
    "/apps/anthropic",
    "/api/coding",
    "/claudecode",
    "/anthropic",
    "/step_plan",
    "/coding",
    "/claude",
)


def _build_models_url_candidates(base_url, provider, models_url_override=""):
    override = (models_url_override or "").strip()
    if override:
        return [override]
    base = (base_url or "").strip().rstrip("/")
    if not base:
        return []
    if provider == "gemini":
        clean = base
        for suf in ("/v1beta", "/v1"):
            if clean.endswith(suf):
                clean = clean[: -len(suf)]
                break
        return [f"{clean}/v1beta/models?pageSize=1000"]

    cands = []

    def _add(u):
        if u and u not in cands:
            cands.append(u)

    if provider == "anthropic":
        if base.endswith("/v1"):
            _add(f"{base}/models")
        else:
            _add(f"{base}/v1/models")
            _add(f"{base}/models")
    else:
        for suf in ("/chat/completions", "/responses"):
            if base.endswith(suf):
                base = base[: -len(suf)]
                break
        if re.search(r"/v\d+$", base):
            _add(f"{base}/models")
            _add(f"{base}/v1/models")
        else:
            _add(f"{base}/v1/models")
            _add(f"{base}/models")

    # Strip known third-party compat suffixes (CC-Switch model_fetch.rs pattern)
    low = base.lower()
    for suf in _KNOWN_COMPAT_SUFFIXES:
        if low.endswith(suf):
            stripped = base[: -len(suf)].rstrip("/")
            if stripped:
                _add(f"{stripped}/v1/models")
                _add(f"{stripped}/models")
            break
    return cands


def _parse_models_payload(payload, provider):
    if not isinstance(payload, dict):
        return []
    out = []
    if isinstance(payload.get("data"), list):
        for entry in payload["data"]:
            if not isinstance(entry, dict):
                continue
            mid = str(entry.get("id") or "").strip()
            if not mid:
                continue
            ep_types = entry.get("supported_endpoint_types")
            if isinstance(ep_types, list) and ep_types and isinstance(ep_types[0], str):
                if ep_types[0] in _NON_CHAT_ENDPOINT_TYPES:
                    continue
            out.append(mid)
    elif isinstance(payload.get("models"), list):
        is_gem = provider == "gemini"
        for entry in payload["models"]:
            if not isinstance(entry, dict):
                continue
            mid = str(entry.get("slug") or entry.get("id") or "").strip()
            if not mid:
                nm = str(entry.get("name") or "").strip()
                if nm.startswith("models/"):
                    mid = nm[len("models/") :]
                elif is_gem:
                    mid = nm
            if mid:
                out.append(mid)
    return sorted(set(out))


def fetch_models(cfg, timeout=15):
    """Fetch available chat model IDs dynamically (CC-Switch `model_fetch.rs` pattern)."""
    t0 = time.time()
    provider = (cfg.get("provider") or "openai_compat").strip()
    if provider in ("cli_claude", "cli_codex", "cli_opencode"):
        return {"ok": False, "models": [], "error": "本机 CLI 模式可直接在底部模型菜单切换或输入模型名，无需拉取接口。"}

    base_url = (cfg.get("base_url") or "").strip()
    api_key = (cfg.get("api_key") or "").strip()
    is_local = ("127.0.0.1" in base_url.lower() or "localhost" in base_url.lower())
    if not api_key and not is_local and not (cfg.get("custom_headers") or {}):
        return {"ok": False, "models": [], "error": "请先填写 API Key（或自定义鉴权请求头）后再获取模型列表。"}

    cands = _build_models_url_candidates(base_url, provider, cfg.get("models_url") or "")
    if not cands:
        return {"ok": False, "models": [], "error": "请先填写有效的接口地址 (Base URL)。"}

    headers = {"User-Agent": "MuScrcpy/1.3.0", "Accept": "application/json"}
    if api_key:
        if provider == "anthropic":
            headers["x-api-key"] = api_key
            headers["anthropic-version"] = "2023-06-01"
        elif provider == "gemini":
            headers["x-goog-api-key"] = api_key
        else:
            headers["Authorization"] = f"Bearer {api_key}"
    elif provider == "anthropic":
        headers["anthropic-version"] = "2023-06-01"
    headers = _merge_custom_headers(headers, cfg)
    known_secs = _collect_secrets(cfg)

    last_err = ""
    for url in cands:
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                data = json.loads(raw)
                models = _parse_models_payload(data, provider)
                return {
                    "ok": True,
                    "models": models,
                    "count": len(models),
                    "endpoint": url,
                    "latency_ms": int((time.time() - t0) * 1000),
                }
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")
            except Exception:
                pass
            last_err = redact_secrets(f"HTTP {exc.code}: {_truncate_str(err_body or exc.reason, 360)}", known_secs)
            if exc.code in (404, 405):
                continue
            return {"ok": False, "models": [], "error": last_err, "endpoint": url, "latency_ms": int((time.time() - t0) * 1000)}
        except Exception as exc:
            last_err = redact_secrets(str(exc), known_secs)
            return {"ok": False, "models": [], "error": last_err, "endpoint": url, "latency_ms": int((time.time() - t0) * 1000)}

    return {
        "ok": False,
        "models": [],
        "error": f"全部候选模型接口均未命中：{last_err or '无候选地址'}",
        "latency_ms": int((time.time() - t0) * 1000),
    }


def _probe_single_endpoint(url, timeout=6):
    u = str(url or "").strip()
    if not u:
        return {"url": u, "ok": False, "status": None, "latency_ms": None, "health": "failed", "error": "URL 不能为空"}
    parsed = urllib.parse.urlsplit(u)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return {"url": u, "ok": False, "status": None, "latency_ms": None, "health": "failed", "error": "URL 格式无效"}

    def _hit():
        req = urllib.request.Request(u, headers={"User-Agent": "MuScrcpy/1.3.0"}, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, ""
        except urllib.error.HTTPError as exc:
            # CC-Switch stream_check.rs rule: ANY HTTP status (200/4xx/5xx) proves gateway reachability!
            return exc.code, ""
        except Exception as exc:
            return None, str(exc)

    # Warmup hit to bypass cold DNS/TLS handshake spike (CC-Switch speedtest.rs)
    st0, err0 = _hit()
    if st0 is None:
        return {"url": u, "ok": False, "status": None, "latency_ms": None, "health": "failed", "error": _truncate_str(err0, 200)}

    t0 = time.time()
    st1, err1 = _hit()
    ms = int((time.time() - t0) * 1000)
    if st1 is None:
        return {"url": u, "ok": False, "status": None, "latency_ms": ms, "health": "failed", "error": _truncate_str(err1, 200)}
    health = "fast" if ms < 1200 else ("degraded" if ms < 4000 else "slow")
    return {"url": u, "ok": True, "status": st1, "latency_ms": ms, "health": health, "error": ""}


def speedtest_endpoints(urls, timeout=6):
    """Concurrently warmup & measure TTFB latency across one or more endpoints (CC-Switch pattern)."""
    clean = [str(u).strip() for u in (urls or []) if str(u).strip()]
    if not clean:
        return []
    with ThreadPoolExecutor(max_workers=min(6, len(clean))) as pool:
        return list(pool.map(lambda u: _probe_single_endpoint(u, timeout=timeout), clean))


# ---------------------------------------------------------------------------
# Tool Runtime & Evidence Ledger
# ---------------------------------------------------------------------------
class REToolbox:
    """Executes bounded real-device, traffic, Frida, Skill, and Python verification tools."""

    def __init__(self, fleet_mgr, get_device_fn, session_dir, emit_fn, mitm_mgr=None):
        self.fleet = fleet_mgr
        self.get_device = get_device_fn
        self.session_dir = session_dir
        self.emit = emit_fn
        self._owns_mitm = mitm_mgr is None
        self.mitm = mitm_mgr if mitm_mgr is not None else drivers.MitmCaptureManager()
        self.evidence = []
        self.screenshots = []
        self.verified_scripts = []
        self._shot_seq = 0
        self._cached_records = []
        self._human_event = threading.Event()
        self._human_reply = ""
        self._cancel_event = None

    def _ensure_session_dir(self):
        if not self.session_dir:
            self.session_dir = os.path.join(SESSIONS_ROOT, "mcp_live")
        os.makedirs(self.session_dir, exist_ok=True)
        return self.session_dir

    def set_cancel_event(self, ev):
        self._cancel_event = ev

    def resolve_human_checkpoint(self, note=""):
        self._human_reply = (note or "").strip() or "用户已完成手动操作，请继续。"
        self._human_event.set()

    def cleanup(self):
        if self._owns_mitm:
            try:
                self.mitm.stop()
            except Exception:
                pass

    def _require_device(self):
        dev = self.get_device()
        if not dev:
            return None, {"ok": False, "error": "当前未选中可用设备，请先在左侧连接并勾选 iOS 或 Android 设备。"}
        return dev, None

    def execute(self, name, args):
        args = args if isinstance(args, dict) else {}
        fn = getattr(self, f"_tool_{name}", None)
        if fn is None:
            return {"ok": False, "error": f"Unknown tool: {name}"}
        try:
            return fn(args)
        except Exception as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # 1. device_observe
    def _tool_device_observe(self, args):
        dev, err = self._require_device()
        if err:
            return err
        self._shot_seq += 1
        plat = dev.get("platform")
        shot_path = None
        mime = "image/jpeg"
        frontmost = ""
        screen = dev.get("screen") or {"width": 390, "height": 844}

        if plat == "ios":
            url = dev.get("agent_url") or dev.get("wifi_url") or ""
            tok = "" if url.startswith("http://127.0.0.1:") else (dev.get("token") or "")
            if not url:
                return {"ok": False, "error": "iOS 设备缺少 agent_url，请确认已安装 mu_ios_agent。"}
            fm = self.fleet.ios_api_get(dev, "/frontmost", timeout=3.0)
            ios_locked = False
            if isinstance(fm, dict) and fm.get("ok") is not False:
                frontmost = fm.get("frontmost_bundle_id") or fm.get("bundle_id") or ""
                ios_locked = bool(fm.get("screen_locked"))
                if isinstance(fm.get("screen"), dict):
                    screen = fm["screen"]
                    dev["screen"] = screen
            # Request compact JPEG first to keep multimodal vision payloads crisp & fast
            headers = {"X-Auth-Token": tok} if tok else {}
            img_bytes = None
            for qpath, mtype, ext in (
                ("/screenshot?format=jpeg&quality=0.72&scale=0.5", "image/jpeg", "jpg"),
                ("/screenshot", "image/png", "png"),
            ):
                try:
                    req = urllib.request.Request(f"{url.rstrip('/')}{qpath}", headers=headers)
                    with urllib.request.urlopen(req, timeout=6.0) as r:
                        raw = r.read()
                        if len(raw) > 200:
                            img_bytes = raw
                            mime = mtype
                            shot_path = os.path.join(self._ensure_session_dir(), f"shot_{self._shot_seq:03d}.{ext}")
                            with open(shot_path, "wb") as fh:
                                fh.write(raw)
                            break
                except Exception:
                    continue
            if not img_bytes:
                return {"ok": False, "error": "iOS 截屏失败（请检查 mu_ios_agent 连接状态）。", "frontmost": frontmost}
        else:
            serial = dev.get("serial") or dev.get("id")
            adb = shutil.which("adb")
            if not adb:
                return {"ok": False, "error": "未找到 adb，无法观察 Android 设备。"}
            # Frontmost activity
            r_fm = drivers._run_cmd([adb, "-s", serial, "shell", "dumpsys", "window"], timeout=4)
            if r_fm["ok"]:
                m = re.search(r"mCurrentFocus=Window\{[^\}]*\s([a-zA-Z0-9_.\$]+)/([^\s\}]+)", r_fm["stdout"])
                if m:
                    frontmost = f"{m.group(1)}/{m.group(2)}"
            r_sz = drivers._run_cmd([adb, "-s", serial, "shell", "wm", "size"], timeout=3)
            if r_sz["ok"]:
                ms = re.search(r"(\d+)x(\d+)", r_sz["stdout"])
                if ms:
                    screen = {"width": int(ms.group(1)), "height": int(ms.group(2))}
                    dev["screen"] = screen
            try:
                proc = subprocess.run(
                    [adb, "-s", serial, "exec-out", "screencap", "-p"],
                    capture_output=True,
                    timeout=8,
                    **drivers.win_subprocess_kwargs(hide_window=True),
                )
                if proc.returncode != 0 or len(proc.stdout) < 200:
                    return {"ok": False, "error": "Android adb screencap 失败。", "frontmost": frontmost}
                img_bytes = proc.stdout
                mime = "image/png"
                shot_path = os.path.join(self._ensure_session_dir(), f"shot_{self._shot_seq:03d}.png")
                with open(shot_path, "wb") as fh:
                    fh.write(img_bytes)
            except Exception as exc:
                return {"ok": False, "error": f"Android 截屏异常: {exc}", "frontmost": frontmost}

        # Cap base64 image size sent to vision APIs (<1.6 MB raw)
        b64 = base64.b64encode(img_bytes).decode("ascii") if len(img_bytes) <= 1_600_000 else ""
        self.screenshots.append(shot_path)
        self.emit(
            {
                "type": "screenshot",
                "path": shot_path,
                "frontmost": frontmost,
                "screen": screen,
                "note": args.get("note") or "",
            }
        )
        out_obs = {
            "ok": True,
            "platform": plat,
            "device_name": dev.get("alias") or dev.get("name") or dev.get("id"),
            "frontmost": frontmost,
            "screen": screen,
            "screenshot_path": shot_path,
            "_attach_image_b64": b64,
            "_attach_image_mime": mime,
        }
        if plat == "ios":
            out_obs["screen_locked"] = ios_locked
        return out_obs

    # 2. device_act
    def _tool_device_act(self, args):
        dev, err = self._require_device()
        if err:
            return err
        act = (args.get("action") or "").strip().lower()
        plat = dev.get("platform")
        wait_after = min(max(float(args.get("wait_after", 0.8) or 0.8), 0.0), 6.0)
        scr = dev.get("screen") or {}
        sw = float(scr.get("width") or (390 if plat == "ios" else 1080))
        sh = float(scr.get("height") or (844 if plat == "ios" else 2400))

        def _norm_x(val):
            v = float(val or 0)
            return v if (0.0 <= v <= 1.0) else max(0.0, min(1.0, v / max(sw, 1.0)))

        def _norm_y(val):
            v = float(val or 0)
            return v if (0.0 <= v <= 1.0) else max(0.0, min(1.0, v / max(sh, 1.0)))

        if act in ("launch_app", "terminate_app"):
            app_id = (args.get("app_id") or "").strip()
            if not app_id:
                return {"ok": False, "error": f"{act} 需要提供 app_id (bundle_id / package)"}
            if plat == "ios":
                ep = "/launch" if act == "launch_app" else "/terminate"
                res = self.fleet.ios_api_post(dev, ep, {"bundle_id": app_id}, timeout=6.0)
            else:
                adb = shutil.which("adb")
                if not adb:
                    return {"ok": False, "error": "未找到 adb"}
                serial = dev.get("serial") or dev.get("id")
                if act == "launch_app":
                    r = drivers._run_cmd([adb, "-s", serial, "shell", "monkey", "-p", app_id, "-c", "android.intent.category.LAUNCHER", "1"], timeout=8)
                else:
                    r = drivers._run_cmd([adb, "-s", serial, "shell", "am", "force-stop", app_id], timeout=6)
                res = {"ok": r["ok"], "stdout": r["stdout"][:200], "stderr": r["stderr"][:200]}
        elif act == "long_press":
            nx, ny = _norm_x(args.get("x", 0)), _norm_y(args.get("y", 0))
            dur = float(args.get("duration", 0.9) or 0.9)
            if plat == "ios":
                res = self.fleet.send_action_to_device(dev, {"action": "tap", "nx": nx, "ny": ny, "duration": dur})
            else:
                # Android `input swipe x y x y ms` performs a real long-press
                res = self.fleet.send_action_to_device(
                    dev, {"action": "swipe", "nx1": nx, "ny1": ny, "nx2": nx, "ny2": ny, "duration": dur}
                )
        elif act == "tap":
            res = self.fleet.send_action_to_device(
                dev,
                {
                    "action": "tap",
                    "nx": _norm_x(args.get("x", 0)),
                    "ny": _norm_y(args.get("y", 0)),
                    "duration": float(args.get("duration", 0.06) or 0.06),
                },
            )
        elif act == "swipe":
            res = self.fleet.send_action_to_device(
                dev,
                {
                    "action": "swipe",
                    "nx1": _norm_x(args.get("x", 0)),
                    "ny1": _norm_y(args.get("y", 0)),
                    "nx2": _norm_x(args.get("x2", 0)),
                    "ny2": _norm_y(args.get("y2", 0)),
                    "duration": float(args.get("duration", 0.35) or 0.35),
                },
            )
        elif act == "type":
            res = self.fleet.send_action_to_device(dev, {"action": "type", "text": str(args.get("text") or ""), "method": "auto"})
        elif act == "press":
            res = self.fleet.send_action_to_device(dev, {"action": "press", "key": str(args.get("key") or "home")})
        else:
            return {"ok": False, "error": f"不支持的 action: {act}"}

        if wait_after > 0:
            time.sleep(wait_after)
        return {"ok": bool(isinstance(res, dict) and res.get("ok", True)), "action": act, "detail": _truncate_str(res, 300)}

    # 3. traffic_start
    def _tool_traffic_start(self, args):
        hosts = args.get("hosts") or []
        if isinstance(hosts, str):
            hosts = [hosts]
        port = int(args.get("port") or 8080)
        sess_dir = self._ensure_session_dir()
        if self.mitm.is_running():
            st = self.mitm.status()
            if hosts:
                self.mitm.update_filter(include_hosts=hosts)
            cap_dir = st.get("capture_dir") or os.path.join(sess_dir, "capture")
            return {
                "ok": True,
                "running": True,
                "reused": True,
                "engine": st.get("engine") or "",
                "port": st.get("port") or port,
                "proxy_hint": f"{st.get('lan_ip') or _detect_lan_ip()}:{st.get('port') or port}",
                "capture_dir": cap_dir,
                "flows_path": os.path.join(cap_dir, "flows.jsonl"),
            }
        cap_dir = os.path.join(sess_dir, "capture")
        res = self.mitm.start(capture_dir=cap_dir, port=port, include_hosts=hosts, allow_fallback=True)
        lan_ip = res.get("lan_ip") or _detect_lan_ip()
        res["proxy_hint"] = f"{lan_ip}:{res.get('port') or port}"
        res["capture_dir"] = cap_dir
        res["flows_path"] = os.path.join(cap_dir, "flows.jsonl")
        return res

    @staticmethod
    def _read_flow_body(rec):
        if rec.get("request_body"):
            return str(rec.get("request_body") or "")
        raw_p = rec.get("raw_http_path") or ""
        if raw_p and os.path.isfile(raw_p):
            try:
                with open(raw_p, "rb") as fh:
                    data = fh.read(16384)
                sep = data.find(b"\r\n\r\n")
                if sep >= 0:
                    return data[sep + 4 :].decode("utf-8", errors="replace")
            except OSError:
                pass
        return ""

    @staticmethod
    def _flow_url(rec):
        if rec.get("url"):
            return str(rec["url"])
        host = str(rec.get("host") or "")
        fp = str(rec.get("full_path") or rec.get("path") or "/")
        return f"https://{host}{fp}" if host else fp

    @staticmethod
    def _read_flow_headers(rec):
        hdrs = rec.get("request_headers")
        if isinstance(hdrs, dict) and hdrs:
            return hdrs
        raw_p = rec.get("raw_http_path") or ""
        if raw_p and os.path.isfile(raw_p):
            try:
                _, parsed_h, _ = drivers.parse_raw_http_file(raw_p)
                if isinstance(parsed_h, dict) and parsed_h:
                    return parsed_h
            except Exception:
                pass
        return {}

    @staticmethod
    def _prioritize_headers(req_h, max_items=36, max_val=180):
        skip = {"accept", "accept-encoding", "accept-language", "connection", "content-length"}
        high_tokens = ("sign", "sig", "token", "auth", "argus", "ladon", "gorgon", "khronos", "nonce", "millis", "ts", "timestamp", "trace", "cookie")

        def _prio(kv):
            kl = str(kv[0] or "").lower()
            if any(t in kl for t in high_tokens):
                return (0, kl)
            if kl.startswith(("x-", "user-", "sec-")) and not kl.startswith("sec-ch-"):
                return (1, kl)
            return (2, kl)

        filtered = [(k, _truncate_str(v, max_val)) for k, v in (req_h or {}).items() if str(k).lower() not in skip]
        filtered.sort(key=_prio)
        return dict(filtered[:max_items])

    def _resolve_flows_jsonl_path(self):
        sess_dir = self._ensure_session_dir()
        candidates = []
        try:
            if self.mitm and self.mitm.is_running():
                st_dir = (self.mitm.status() or {}).get("capture_dir")
                if st_dir:
                    candidates.append(os.path.join(st_dir, "flows.jsonl"))
        except Exception:
            pass
        mitm_dir = getattr(self.mitm, "_capture_dir", None)
        if mitm_dir:
            candidates.append(os.path.join(mitm_dir, "flows.jsonl"))
        candidates.extend(
            [
                os.path.join(sess_dir, "capture", "flows.jsonl"),
                os.path.join(sess_dir, "flows.jsonl"),
                os.path.join(sess_dir, "traffic_capture.jsonl"),
            ]
        )
        for p in candidates:
            if p and os.path.isfile(p):
                return p
        # Fallback to latest active MuProxy capture directory on disk (e.g. GUI daemon capture)
        cap_root = getattr(drivers, "CAPTURES_ROOT", os.path.expanduser("~/.muscrcpy_captures"))
        if os.path.isdir(cap_root):
            cap_files = []
            try:
                for entry in os.scandir(cap_root):
                    if entry.is_dir():
                        fp = os.path.join(entry.path, "flows.jsonl")
                        if os.path.isfile(fp) and os.path.getsize(fp) > 0:
                            cap_files.append((os.path.getmtime(fp), fp))
            except OSError:
                pass
            if cap_files:
                cap_files.sort(reverse=True)
                return cap_files[0][1]
        return None

    # 4. traffic_inspect
    def _tool_traffic_inspect(self, args):
        path = self._resolve_flows_jsonl_path()
        if not path:
            return {"ok": False, "error": "尚无抓包记录，请先调用 traffic_start 并确认手机已配置代理后触发请求。"}
        host_f = (args.get("host") or "").strip().lower()
        kw_f = (args.get("keyword") or "").strip().lower()
        limit = min(max(int(args.get("limit") or 15), 1), 30)

        records = []
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    records.append(json.loads(line))
                except Exception:
                    continue
        self._cached_records = records

        matched = []
        for idx, rec in enumerate(records):
            url = self._flow_url(rec)
            host = str(rec.get("host") or urllib.parse.urlsplit(url).hostname or "")
            req_h = self._read_flow_headers(rec)
            body_txt = self._read_flow_body(rec)
            blob = (url + " " + json.dumps(req_h, ensure_ascii=False) + " " + body_txt).lower()
            if host_f and host_f not in host.lower():
                continue
            if kw_f and kw_f not in blob:
                continue
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query, keep_blank_values=True)
            interesting_h = self._prioritize_headers(req_h, max_items=36, max_val=180)
            matched.append(
                {
                    "index": idx,
                    "flow_id": rec.get("flow_id") or f"flow-{idx:06d}",
                    "method": rec.get("method") or "GET",
                    "url": _truncate_str(url, 220),
                    "status": rec.get("status_code") or rec.get("status"),
                    "proto": rec.get("proto") or "",
                    "header_count": len(req_h),
                    "query_params": {k: _truncate_str(v[0] if v else "", 90) for k, v in list(q.items())[:15]},
                    "headers": interesting_h,
                    "req_body_preview": _truncate_str(body_txt, 300),
                }
            )
        return {
            "ok": True,
            "flows_path": path,
            "total_captured": len(records),
            "matched_count": len(matched),
            "items": matched[-limit:],
        }

    # 5. traffic_diff
    def _tool_traffic_diff(self, args):
        if not self._cached_records:
            self._tool_traffic_inspect({"limit": 30})
        idx_a = int(args.get("index_a", -1))
        idx_b = int(args.get("index_b", -1))
        if not (0 <= idx_a < len(self._cached_records) and 0 <= idx_b < len(self._cached_records)):
            return {"ok": False, "error": f"无效请求索引 ({idx_a}, {idx_b})，当前共 {len(self._cached_records)} 条记录。"}
        a, b = self._cached_records[idx_a], self._cached_records[idx_b]

        def _extract_map(rec):
            out = {}
            for k, v in self._read_flow_headers(rec).items():
                out[f"header:{k}"] = str(v)
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(self._flow_url(rec)).query, keep_blank_values=True)
            for k, v in q.items():
                out[f"query:{k}"] = str(v[0] if v else "")
            body = self._read_flow_body(rec)
            if isinstance(body, str) and body.strip().startswith("{"):
                try:
                    jb = json.loads(body)
                    if isinstance(jb, dict):
                        for k, v in jb.items():
                            out[f"json:{k}"] = str(v)
                except Exception:
                    pass
            return out

        ma, mb = _extract_map(a), _extract_map(b)
        changing, static_keys, static_fields = [], [], []
        for k in sorted(set(ma) | set(mb)):
            va, vb = ma.get(k), mb.get(k)
            if va != vb:
                changing.append({"field": k, "a": _truncate_str(va, 160), "b": _truncate_str(vb, 160)})
            else:
                static_keys.append(k)
                static_fields.append({"field": k, "value": _truncate_str(va, 140)})
        return {
            "ok": True,
            "url_a": _truncate_str(self._flow_url(a), 180),
            "url_b": _truncate_str(self._flow_url(b), 180),
            "changing_fields": changing[:35],
            "static_fields": static_fields[:35],
            "static_field_count": len(static_keys),
        }

    # 6. load_skill
    def _tool_load_skill(self, args):
        name = (args.get("skill_name") or "").strip()
        txt = read_skill_content(name)
        if not txt:
            return {"ok": False, "error": f"未找到 Skill: {name}", "available_skills": list_available_skills()}
        return {"ok": True, "skill_name": name, "content": txt}

    # 7. frida_probe
    def _tool_frida_probe(self, args):
        dev, err = self._require_device()
        if err:
            return err
        preset = (args.get("preset") or "custom").strip()
        code = FRIDA_PRESETS.get(preset) if preset in FRIDA_PRESETS else (args.get("script_code") or "")
        if not code.strip():
            return {"ok": False, "error": "请指定 preset (ios_http/ios_crypto/android_http/android_crypto) 或提供 script_code。"}
        dur = min(max(float(args.get("duration_sec") or 6.0), 2.0), 20.0)
        target = (args.get("target") or "").strip()
        fhost = (args.get("frida_host") or "").strip()

        envs = drivers.list_frida_pythons()
        if not envs:
            return {"ok": False, "error": "本机未找到安装了 frida 的 Python 环境，请先安装 `pip install frida`。"}
        py = envs[0]["python"]
        js_path = os.path.join(self._ensure_session_dir(), f"probe_{int(time.time())}.js")
        with open(js_path, "w", encoding="utf-8") as fh:
            fh.write(code)

        runner = (
            "import frida, json, sys, time\n"
            "target, js_p, dur, udid, fhost, wifi_fb = sys.argv[1], sys.argv[2], float(sys.argv[3]), sys.argv[4], sys.argv[5], sys.argv[6]\n"
            "mgr = frida.get_device_manager()\n"
            "if fhost:\n"
            "    dev = mgr.add_remote_device(fhost)\n"
            "elif udid and not udid.startswith('wifi-'):\n"
            "    try:\n"
            "        dev = mgr.get_device(udid, timeout=5)\n"
            "    except Exception:\n"
            "        if wifi_fb:\n"
            "            dev = mgr.add_remote_device(wifi_fb)\n"
            "        else:\n"
            "            raise\n"
            "else:\n"
            "    dev = frida.get_usb_device(timeout=5)\n"
            "if not target:\n"
            "    fm = dev.get_frontmost_application()\n"
            "    if not fm:\n"
            "        raise RuntimeError('未检测到前台 App，请提供 target 或在手机上打开目标 App')\n"
            "    target = fm.pid\n"
            "else:\n"
            "    try:\n"
            "        target = int(target)\n"
            "    except ValueError:\n"
            "        for p in dev.enumerate_processes():\n"
            "            if p.name == target:\n"
            "                target = p.pid\n"
            "                break\n"
            "        else:\n"
            "            for a in dev.enumerate_applications():\n"
            "                if a.identifier == target and a.pid:\n"
            "                    target = a.pid\n"
            "                    break\n"
            "sess = dev.attach(target)\n"
            "logs = []\n"
            "with open(js_p, 'r', encoding='utf-8') as f: src = f.read()\n"
            "sc = sess.create_script(src)\n"
            "def _on_msg(m, _d):\n"
            "    logs.append(str(m.get('payload') if m.get('type')=='send' else m.get('description') or m))\n"
            "sc.on('message', _on_msg)\n"
            "sc.load()\n"
            "time.sleep(dur)\n"
            "sc.unload(); sess.detach()\n"
            "print(json.dumps({'ok': True, 'frida_version': frida.__version__, 'lines': logs[:80]}, ensure_ascii=False))\n"
        )
        udid = dev.get("udid") or dev.get("serial") or ""
        wifi_fb = f"{dev['wifi_ip']}:27042" if dev.get("wifi_ip") else ""
        if dev.get("platform") == "ios":
            # If paired over Wi-Fi ("wifi-*"), check live USB iPhone first before falling back to Wi-Fi :27042
            if (not udid or udid.startswith("wifi-")) and drivers.usbmux.is_usbmux_available():
                try:
                    usb_list = drivers.usbmux.list_usb_devices(timeout=1.0)
                    if usb_list:
                        udid = usb_list[0]["udid"]
                except Exception:
                    pass
            if not fhost and (not udid or udid.startswith("wifi-")) and wifi_fb:
                fhost = wifi_fb
        r = None
        chosen_env = envs[0]
        for idx, env_item in enumerate(envs[:2]):
            chosen_env = env_item
            r = drivers._run_cmd([env_item["python"], "-c", runner, target, js_path, str(dur), udid, fhost, wifi_fb], timeout=int(dur) + 18)
            if r["ok"]:
                break
            err_low = ((r["stderr"] or "") + " " + (r["stdout"] or "")).lower()
            if idx == 0 and len(envs) > 1 and any(k in err_low for k in ("protocol", "version", "incompatible", "closed", "unable to connect")):
                continue
            break
        if not r or not r["ok"]:
            return {"ok": False, "error": _truncate_str((r["stderr"] or r["stdout"]) if r else "frida_probe 失败", 500), "frida_env": chosen_env["label"]}
        out_lines = r["stdout"].splitlines()
        parsed_tail = None
        for ln in reversed(out_lines):
            if ln.strip().startswith("{"):
                try:
                    parsed_tail = json.loads(ln.strip())
                    break
                except Exception:
                    pass
        console_logs = [ln for ln in out_lines if not ln.strip().startswith('{"ok": true')][:80]
        return {
            "ok": True,
            "frida_env": chosen_env["label"],
            "preset": preset,
            "console_output": console_logs,
            "messages": (parsed_tail or {}).get("lines", []),
        }

    # 8. run_python_verify (Mandatory 1:1 Verification Gate)
    def _tool_run_python_verify(self, args):
        code = str(args.get("code") or "")
        expected = str(args.get("expected") or "").strip()
        label = str(args.get("label") or "算法 1:1 校验").strip()
        if not code.strip():
            return {"ok": False, "error": "验证脚本 code 不能为空"}
        py_exe = sys.executable if not getattr(sys, "frozen", False) else (shutil.which("python3") or shutil.which("python"))
        if not py_exe:
            return {"ok": False, "error": "本机未找到 python3 解释器以运行独立验证脚本。"}
        script_path = os.path.join(self._ensure_session_dir(), f"verify_{len(self.verified_scripts) + 1:02d}.py")
        with open(script_path, "w", encoding="utf-8") as fh:
            fh.write(code)
        r = drivers._run_cmd([py_exe, script_path], timeout=15)
        actual = (r["stdout"] or "").strip()
        matched = bool(r["ok"] and expected and actual == expected)
        res = {
            "ok": r["ok"],
            "matched": matched,
            "label": label,
            "expected": _truncate_str(expected, 220),
            "actual": _truncate_str(actual, 220),
            "stderr": _truncate_str(r["stderr"], 300),
            "script_path": script_path,
        }
        if matched:
            self.verified_scripts.append({"label": label, "path": script_path, "code": code, "expected": expected, "actual": actual})
            self.evidence.append({"category": "verification", "title": f"✅ {label} (1:1 校验通过)", "detail": f"expected == actual == {expected[:120]}"})
        self.emit({"type": "verify", **res, "code": code})
        return res

    # 9. ask_human_checkpoint
    def _tool_ask_human_checkpoint(self, args):
        reason = str(args.get("reason") or "请在手机上完成当前手动操作后点击继续。").strip()
        self._human_event.clear()
        self._human_reply = ""
        self.emit({"type": "human_checkpoint", "reason": reason})
        while not self._human_event.is_set():
            if self._cancel_event and self._cancel_event.is_set():
                return {"ok": False, "cancelled": True, "error": "用户已中止任务"}
            self._human_event.wait(0.25)
        return {"ok": True, "human_confirmed": True, "user_note": self._human_reply}

    # 10. record_evidence
    def _tool_record_evidence(self, args):
        entry = {
            "time": datetime.datetime.now().strftime("%H:%M:%S"),
            "category": str(args.get("category") or "note"),
            "title": str(args.get("title") or ""),
            "detail": str(args.get("detail") or ""),
        }
        self.evidence.append(entry)
        self.emit({"type": "evidence", **entry})
        return {"ok": True, "evidence_count": len(self.evidence)}

    def export_markdown_report(self, task_goal="", final_summary=""):
        lines = [
            "# MuScrcpy AI 移动端逆向分析报告",
            "",
            f"- **生成时间**：{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"- **任务目标**：{task_goal or '(未填写)'}",
            "",
            "## 1. 核心结论",
            final_summary or "（请查看下方证据链与校验记录）",
            "",
            "## 2. 证据链记录",
        ]
        if not self.evidence:
            lines.append("- （暂无记录）")
        else:
            for idx, ev in enumerate(self.evidence, 1):
                lines.append(f"{idx}. **[{ev.get('category', 'note')}] {ev.get('title', '')}** — {ev.get('detail', '')}")
        if self.verified_scripts:
            lines.append("")
            lines.append("## 3. 已通过 1:1 校验的独立还原脚本")
            for vs in self.verified_scripts:
                lines.append(f"### {vs['label']}")
                lines.append(f"- Ground-truth: `{vs['expected']}` == `{vs['actual']}`")
                lines.append("```python")
                lines.append(vs["code"].rstrip())
                lines.append("```")
        out_path = os.path.join(self._ensure_session_dir(), "report.md")
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        return out_path


# ---------------------------------------------------------------------------
# Stateful Agent Session Controller
# ---------------------------------------------------------------------------
class ReverseAgentSession:
    """Runs the Observe -> Plan -> Act -> Verify loop in a background thread."""

    def __init__(self, fleet_mgr, get_device_fn, on_event, mitm_mgr=None):
        self.fleet = fleet_mgr
        self.get_device = get_device_fn
        self.on_event = on_event
        self._mitm_mgr = mitm_mgr
        sid = datetime.datetime.now().strftime("sess_%Y%m%d_%H%M%S")
        self.session_dir = os.path.join(SESSIONS_ROOT, sid)
        self.toolbox = REToolbox(fleet_mgr, get_device_fn, self.session_dir, on_event, mitm_mgr=mitm_mgr)
        self.history = []
        self.last_goal = ""
        self.last_summary = ""
        self._cancel = threading.Event()
        self._running = False
        self._cli_proc = None

    @property
    def is_running(self):
        return self._running

    def stop(self):
        self._cancel.set()
        self.toolbox.resolve_human_checkpoint("已中止")
        if self._cli_proc and self._cli_proc.poll() is None:
            try:
                self._cli_proc.terminate()
            except Exception:
                pass

    def reset(self):
        self.stop()
        self.toolbox.cleanup()
        sid = datetime.datetime.now().strftime("sess_%Y%m%d_%H%M%S")
        self.session_dir = os.path.join(SESSIONS_ROOT, sid)
        self.toolbox = REToolbox(self.fleet, self.get_device, self.session_dir, self.on_event, mitm_mgr=self._mitm_mgr)
        self.history = []
        self.last_goal = ""
        self.last_summary = ""

    def confirm_human_checkpoint(self, note=""):
        self.toolbox.resolve_human_checkpoint(note)

    def send_user_message(self, text, cfg):
        if self._running:
            return False
        self._cancel.clear()
        self.toolbox.set_cancel_event(self._cancel)
        self._running = True
        if not self.last_goal:
            self.last_goal = text.strip()
        threading.Thread(
            target=self._run_worker,
            args=(text.strip(), dict(cfg or load_ai_config())),
            name="muscrcpy-ai-agent",
            daemon=True,
        ).start()
        return True

    def _device_context_header(self):
        dev = self.get_device()
        if not dev:
            dev_line = "[当前设备] 未连接或未选择设备"
        else:
            dev_line = (
                f"[当前绑定设备] platform={dev.get('platform')} | name={dev.get('alias') or dev.get('name')} | "
                f"model={dev.get('model')} | os={dev.get('os_version')} | transport={dev.get('transport')} | "
                f"online={dev.get('online')} | screen={dev.get('screen')} | frontmost={dev.get('frontmost')}"
            )
        flows_p = self.toolbox._resolve_flows_jsonl_path()
        if flows_p and os.path.isfile(flows_p):
            try:
                with open(flows_p, "rb") as fh:
                    n_flows = sum(1 for ln in fh if ln.strip())
            except OSError:
                n_flows = 0
            cap_line = f"[当前抓包会话] flows_path={flows_p} | captured_flows={n_flows} (可直接调用 traffic_inspect / traffic_diff 检索对比)"
            return f"{dev_line}\n{cap_line}"
        return dev_line

    @staticmethod
    def _is_transient_gateway_error(exc):
        low = str(exc or "").lower()
        tokens = ("http 502", "http 503", "http 504", "http 529", "overloaded", "bad gateway", "service unavailable", "网络连接失败", "timed out")
        return any(t in low for t in tokens)

    @staticmethod
    def _pick_failover_http_profile(cur_cfg, tried_ids):
        try:
            store = load_ai_store()
        except Exception:
            return None
        cur_base = str(cur_cfg.get("base_url") or "").strip().rstrip("/").lower()
        candidates = []
        for prof in store.get("providers") or []:
            pid = prof.get("id") or ""
            if pid in tried_ids:
                continue
            prov = (prof.get("provider") or "").strip()
            if prov in ("cli_claude", "cli_codex", "cli_opencode"):
                continue
            if not _profile_is_ready(prof):
                continue
            pbase = str(prof.get("base_url") or "").strip().rstrip("/").lower()
            # Prefer a distinct upstream gateway first when current gateway is returning 502/503
            diff_gateway = 0 if (pbase and pbase != cur_base) else 1
            live_prio = 0 if prof.get("is_live_current") else 1
            candidates.append((diff_gateway, live_prio, prof))
        if not candidates:
            return None
        candidates.sort(key=lambda x: (x[0], x[1]))
        return dict(candidates[0][2])

    def _run_cli_bridge(self, prompt_text, cfg):
        provider = (cfg.get("provider") or "cli_claude").strip()
        exe_name = {"cli_claude": "claude", "cli_codex": "codex", "cli_opencode": "opencode"}.get(provider, "claude")
        exe = find_cli_executable(exe_name)
        if not exe:
            self.on_event({"type": "error", "message": f"未在本机找到 `{exe_name}` CLI，请先安装或切换到 API 模式。"})
            return
        effort = normalize_reasoning_effort(cfg.get("reasoning_effort"), default="high")
        eff_label = get_reasoning_effort_label(effort)
        model = (cfg.get("model") or "").strip()
        full_prompt = (
            f"{self._device_context_header()}\n"
            f"[运行信息] CLI={exe_name} | model={model or 'default'} | thinking_effort={eff_label}({effort})\n\n"
            f"{prompt_text}"
        )

        if provider == "cli_claude":
            cmd = [exe, "-p", "--verbose", "--output-format", "stream-json", "--include-partial-messages"]
            if model:
                cmd.extend(["--model", model])
            if effort != "off":
                cmd.extend(["--effort", effort])
            if _is_local_port_open("127.0.0.1", 18099):
                mcp_json = json.dumps({"mcpServers": {"muscrcpy-mcp": {"type": "http", "url": "http://127.0.0.1:18099/mcp"}}})
                cmd.extend(["--mcp-config", mcp_json])
            cmd.append(full_prompt)
        elif provider == "cli_codex":
            cmd = [exe, "exec", "--json"]
            if model:
                cmd.extend(["-m", model])
            if effort != "off":
                cmd.extend(["-c", f'model_reasoning_effort="{effort}"'])
            cmd.append(full_prompt)
        else:
            cmd = [exe, "run", "--format", "json"]
            if model:
                cmd.extend(["-m", model])
            if effort != "off":
                cmd.extend(["--variant", "max" if effort == "xhigh" else effort])
            cmd.append(full_prompt)

        self.on_event({"type": "turn_start", "model": model or exe_name, "effort": effort, "effort_label": eff_label})
        self.on_event({"type": "status", "text": f"思考中 · {exe_name}"})
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=build_cli_subprocess_env(),
                **drivers.win_subprocess_kwargs(hide_window=True),
            )
            self._cli_proc = proc
            streamed_text = []
            streamed_think = []
            raw_fallback_lines = []
            cli_step = 0

            for line in iter(proc.stdout.readline, ""):
                if self._cancel.is_set():
                    proc.terminate()
                    break
                s = line.strip()
                if not s:
                    continue
                if not s.startswith("{"):
                    raw_fallback_lines.append(line.rstrip())
                    continue
                try:
                    ev = json.loads(s)
                except json.JSONDecodeError:
                    raw_fallback_lines.append(line.rstrip())
                    continue
                if not isinstance(ev, dict):
                    continue

                etype = ev.get("type") or ""
                if etype == "stream_event" and isinstance(ev.get("event"), dict):
                    inner = ev["event"]
                    itype = inner.get("type") or ""
                    if itype == "content_block_delta":
                        dlt = inner.get("delta") or {}
                        dtype = dlt.get("type") or ""
                        if dtype == "thinking_delta" and dlt.get("thinking"):
                            th = str(dlt["thinking"])
                            streamed_think.append(th)
                            self.on_event({"type": "thinking_delta", "delta": th})
                        elif dtype == "text_delta" and dlt.get("text"):
                            tx = str(dlt["text"])
                            streamed_text.append(tx)
                            self.on_event({"type": "status", "text": "流式生成中..."})
                            self.on_event({"type": "text_delta", "delta": tx})
                    elif itype == "content_block_start":
                        cb = inner.get("content_block") or {}
                        if cb.get("type") == "tool_use":
                            cli_step += 1
                            self.on_event({"type": "tool_start", "step": f"cli_{cli_step}", "name": cb.get("name") or "tool", "args": cb.get("input") or {}})
                elif etype == "result" and isinstance(ev.get("result"), str) and not streamed_text:
                    tx = ev["result"]
                    streamed_text.append(tx)
                    self.on_event({"type": "text_delta", "delta": tx})
                elif etype in ("item.started", "item.updated", "item.completed") and isinstance(ev.get("item"), dict):
                    it = ev["item"]
                    ikind = it.get("type") or ""
                    if ikind == "reasoning" and etype == "item.completed" and it.get("text"):
                        th = str(it["text"])
                        streamed_think.append(th)
                        self.on_event({"type": "thinking_delta", "delta": th})
                    elif ikind == "agent_message" and etype == "item.completed" and it.get("text"):
                        tx = str(it["text"])
                        streamed_text.append(tx)
                        self.on_event({"type": "text_delta", "delta": tx})
                    elif ikind in ("mcp_tool_call", "command_execution"):
                        tid = it.get("id") or f"cx_{cli_step}"
                        tname = it.get("tool") or it.get("command") or ikind
                        if etype == "item.started":
                            self.on_event({"type": "tool_start", "step": tid, "name": str(tname), "args": it.get("arguments") or {}})
                        elif etype == "item.completed":
                            self.on_event({"type": "tool_done", "step": tid, "name": str(tname), "result": {"ok": it.get("status") != "failed"}})
                elif etype == "text" and isinstance(ev.get("part"), dict) and ev["part"].get("text"):
                    tx = str(ev["part"]["text"])
                    streamed_text.append(tx)
                    self.on_event({"type": "text_delta", "delta": tx})

            proc.wait(timeout=5)
            final_out = "".join(streamed_text).strip() or "\n".join(raw_fallback_lines).strip()
            self.last_summary = final_out
            self.on_event(
                {
                    "type": "assistant",
                    "text": final_out or "(CLI 未返回文本输出)",
                    "thinking": "".join(streamed_think).strip(),
                    "streamed": bool(streamed_text or streamed_think),
                }
            )
            self.on_event({"type": "status", "text": "就绪"})
        except Exception as exc:
            self.on_event({"type": "error", "message": f"{exe_name} CLI 执行异常: {exc}"})
        finally:
            self._cli_proc = None

    def _run_worker(self, user_text, cfg):
        try:
            provider = (cfg.get("provider") or "openai_compat").strip()
            if provider in ("cli_claude", "cli_codex", "cli_opencode"):
                self._run_cli_bridge(user_text, cfg)
                return

            self.history.append({"role": "user", "text": f"{self._device_context_header()}\n\n{user_text}"})
            max_rounds = min(max(int(cfg.get("max_steps") or 40), 1), 60)
            active_cfg = dict(cfg)
            tried_ids = {str(active_cfg.get("id") or "")}

            for step in range(1, max_rounds + 1):
                if self._cancel.is_set():
                    self.on_event({"type": "status", "text": "已停止"})
                    return

                eff = normalize_reasoning_effort(active_cfg.get("reasoning_effort"), default="high")
                eff_label = get_reasoning_effort_label(eff)
                cur_model = (active_cfg.get("model") or active_cfg.get("provider") or "").strip()
                sys_prompt = _build_runtime_system_prompt(active_cfg)

                stream_state = {"started": False, "saw_delta": False}

                def _ensure_turn_started():
                    if not stream_state["started"]:
                        stream_state["started"] = True
                        self.on_event(
                            {
                                "type": "turn_start",
                                "step": step,
                                "model": cur_model,
                                "effort": eff,
                                "effort_label": eff_label,
                            }
                        )

                def _on_stream(kind, delta):
                    if self._cancel.is_set() or not delta:
                        return
                    _ensure_turn_started()
                    stream_state["saw_delta"] = True
                    if kind == "thinking_delta":
                        self.on_event({"type": "status", "text": f"思考中 ({eff_label})..."})
                        self.on_event({"type": "thinking_delta", "delta": delta})
                    elif kind == "text_delta":
                        self.on_event({"type": "status", "text": "流式输出中..."})
                        self.on_event({"type": "text_delta", "delta": delta})

                self.on_event({"type": "status", "text": f"思考中 ({eff_label})..." if eff != "off" else "正在请求模型..."})
                try:
                    reply = call_llm(active_cfg, sys_prompt, self.history, TOOL_SPECS, on_stream=_on_stream)
                except Exception as llm_exc:
                    if not stream_state["saw_delta"] and self._is_transient_gateway_error(llm_exc):
                        alt_cfg = self._pick_failover_http_profile(active_cfg, tried_ids)
                        if alt_cfg is not None:
                            alt_cfg["reasoning_effort"] = eff
                            tried_ids.add(str(alt_cfg.get("id") or ""))
                            alt_label = alt_cfg.get("name") or alt_cfg.get("model") or alt_cfg.get("id")
                            self.on_event(
                                {
                                    "type": "status",
                                    "text": f"主网关繁忙，已自动切换备用线路：{alt_label}",
                                }
                            )
                            active_cfg = alt_cfg
                            cur_model = (active_cfg.get("model") or active_cfg.get("provider") or "").strip()
                            sys_prompt = _build_runtime_system_prompt(active_cfg)
                            reply = call_llm(active_cfg, sys_prompt, self.history, TOOL_SPECS, on_stream=_on_stream)
                        else:
                            raise
                    else:
                        raise

                text = reply.get("text") or ""
                thinking = reply.get("thinking") or ""
                tcalls = reply.get("tool_calls") or []

                hist_entry = {"role": "assistant", "text": text, "tool_calls": tcalls}
                if reply.get("thinking_blocks"):
                    hist_entry["thinking_blocks"] = reply["thinking_blocks"]
                self.history.append(hist_entry)

                if text or thinking or stream_state["started"]:
                    if text:
                        self.last_summary = text
                    self.on_event(
                        {
                            "type": "assistant",
                            "text": text,
                            "thinking": thinking,
                            "model": cur_model,
                            "effort_label": eff_label,
                            "streamed": stream_state["saw_delta"],
                        }
                    )

                if not tcalls:
                    self.on_event({"type": "status", "text": "就绪"})
                    return

                pending_vision = None
                for tc_idx, tc in enumerate(tcalls):
                    if self._cancel.is_set():
                        self.on_event({"type": "status", "text": "已停止"})
                        return
                    tname = tc["name"]
                    targs = tc.get("arguments") or {}
                    call_uid = tc.get("id") or f"{step}_{tc_idx}"
                    self.on_event({"type": "status", "text": f"正在调用 {tname}..."})
                    self.on_event({"type": "tool_start", "step": call_uid, "name": tname, "args": targs})
                    result = self.toolbox.execute(tname, targs)
                    img_b64 = result.pop("_attach_image_b64", "")
                    img_mime = result.pop("_attach_image_mime", "image/jpeg")
                    if img_b64:
                        pending_vision = (img_b64, img_mime, result.get("frontmost") or "")
                    self.on_event({"type": "tool_done", "step": call_uid, "name": tname, "result": result})
                    self.history.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc["id"],
                            "name": tname,
                            "content": json.dumps(result, ensure_ascii=False),
                        }
                    )

                if pending_vision and active_cfg.get("vision", True):
                    self.history.append(
                        {
                            "role": "user",
                            "text": f"[真机最新画面] 当前前台: {pending_vision[2] or '未知'}，请结合截图决定下一步。",
                            "image_b64": pending_vision[0],
                            "image_mime": pending_vision[1],
                        }
                    )

            self.on_event({"type": "status", "text": "本轮工具调用已达上限，可继续发送指令接续。"})
        except Exception as exc:
            self.on_event({"type": "error", "message": str(exc)})
        finally:
            self._running = False
            self.on_event({"type": "finished"})
