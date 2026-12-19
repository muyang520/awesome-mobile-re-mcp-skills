import React, { useEffect, useState } from "react";
import {
  X,
  Plus,
  Plug,
  Zap,
  Edit3,
  Trash2,
  Download,
  Eye,
  EyeOff,
  CheckCircle2,
  AlertTriangle,
  Server,
  BookOpen,
  Sliders,
  Sparkles,
  Loader2,
} from "lucide-react";
import { api } from "../lib/tauri";
import type {
  AiHubOverview,
  AiProviderCardView,
  CustomMcpEntry,
} from "../types";

interface AiHubModalProps {
  initialEngine?: string;
  onClose: () => void;
  onChanged: (nextEngine?: string) => Promise<void>;
  onLaunchSkillPrompt: (prompt: string) => void;
  onNotify: (msg: string, isErr?: boolean) => void;
}

type LeftSection =
  | "claude"
  | "codex"
  | "muagent"
  | "gemini"
  | "mcps"
  | "skills"
  | "prompt";

const ENGINE_META: Record<
  string,
  { title: string; subtitle: string; badge: string }
> = {
  claude: {
    title: "Claude Code 供应商管理",
    subtitle: "直接读取 ~/.claude/settings.json 原生配置，或一键切换任意 Anthropic 兼容中转站 / DeepSeek / GLM / Kimi",
    badge: "Anthropic 协议",
  },
  codex: {
    title: "OpenAI Codex 供应商管理",
    subtitle: "直接读取 ~/.codex/config.toml 原生配置，或一键切换任意 OpenAI Responses (/v1/responses) 直连供应商",
    badge: "Responses 协议",
  },
  muagent: {
    title: "MuAgent 内置原生直连引擎",
    subtitle: "Rust 纯原生流式 ReAct Agent（无需安装任何外部 CLI），支持任意 OpenAI /v1/chat/completions、DeepSeek、Ollama 及 Anthropic 接口",
    badge: "免装 CLI · 全协议",
  },
  gemini: {
    title: "Gemini CLI 供应商管理",
    subtitle: "直接读取 ~/.gemini/settings.json 原生配置与模型",
    badge: "Google Gemini",
  },
};

export const AiHubModal: React.FC<AiHubModalProps> = ({
  initialEngine = "claude",
  onClose,
  onChanged,
  onLaunchSkillPrompt,
  onNotify,
}) => {
  const [section, setSection] = useState<LeftSection>(
    (["claude", "codex", "muagent", "gemini"].includes(initialEngine)
      ? initialEngine
      : "claude") as LeftSection
  );
  const [hub, setHub] = useState<AiHubOverview | null>(null);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Record<string, any>>({});

  // Provider Add/Edit Form
  const [editing, setEditing] = useState<any | null>(null);
  const [showKey, setShowKey] = useState(false);
  const [formTesting, setFormTesting] = useState(false);
  const [formDiscoveredModels, setFormDiscoveredModels] = useState<string[]>(
    []
  );

  // Prompt & Custom MCP state
  const [sysPrompt, setSysPrompt] = useState("");
  const [autoApprove, setAutoApprove] = useState(true);
  const [customMcps, setCustomMcps] = useState<CustomMcpEntry[]>([]);
  const [newMcpName, setNewMcpName] = useState("");
  const [newMcpTransport, setNewMcpTransport] = useState<"http" | "stdio">(
    "http"
  );
  const [newMcpTarget, setNewMcpTarget] = useState("");

  const reload = async () => {
    const data: AiHubOverview = await api.aiHubOverview();
    setHub(data);
    setSysPrompt(data.custom_system_prompt || "");
    setAutoApprove(data.auto_approve_tools !== false);
    const userMcps: CustomMcpEntry[] = (data.mcps || [])
      .filter((m: any) => !m.builtin && !m.native)
      .map((m: any) => ({
        id: m.id,
        name: m.name,
        enabled: m.enabled !== false,
        transport: m.transport === "stdio" ? "stdio" : "http",
        url: m.url || "",
        command: m.command || "",
        args: m.args || [],
      }));
    setCustomMcps(userMcps);
  };

  useEffect(() => {
    reload().catch(() => {});
  }, []);

  const isEngineTab = ["claude", "codex", "muagent", "gemini"].includes(
    section
  );
  const activeProvId = hub?.active_providers?.[section] || `native-${section}`;

  const openAddProvider = () => {
    const defaultProto =
      section === "claude"
        ? "anthropic"
        : section === "codex"
        ? "openai_responses"
        : "openai_chat";
    setFormDiscoveredModels([]);
    setShowKey(false);
    setEditing({
      id: "",
      engine: section,
      name: "",
      kind: "custom",
      protocol: defaultProto,
      base_url:
        section === "claude"
          ? "https://api.anthropic.com"
          : section === "codex"
          ? "https://api.openai.com/v1"
          : "https://api.deepseek.com/v1",
      api_key: "",
      default_model:
        section === "claude"
          ? "claude-opus-4-8"
          : section === "codex"
          ? "gpt-5.4"
          : "deepseek-chat",
      opus_model: "",
      sonnet_model: "",
      haiku_model: "",
      models: [],
      notes: "",
    });
  };

  const applyPreset = (preset: any) => {
    setEditing((prev: any) => ({
      ...(prev || {}),
      id: prev?.id || "",
      engine: section,
      name: preset.name,
      kind: "custom",
      protocol:
        section === "claude"
          ? "anthropic"
          : section === "codex"
          ? "openai_responses"
          : preset.protocol || "openai_chat",
      base_url: preset.base_url,
      default_model: preset.default_model || "",
      opus_model: preset.opus_model || "",
      sonnet_model: preset.sonnet_model || "",
      haiku_model: preset.haiku_model || "",
      models: preset.models || [],
    }));
  };

  const handleActivate = async (engine: string, providerId: string) => {
    try {
      await api.aiHubActivateProvider(engine, providerId);
      await reload();
      await onChanged(engine);
      onNotify("已切换生效供应商");
    } catch (e: any) {
      onNotify(String(e), true);
    }
  };

  const handleTestCard = async (
    pid: string,
    baseUrl: string,
    apiKey = ""
  ) => {
    setTestingId(pid);
    try {
      const res = await api.aiHubTestProvider(pid, baseUrl, apiKey);
      setTestResults((prev) => ({ ...prev, [pid]: res }));
      await reload();
      await onChanged();
    } catch (e: any) {
      setTestResults((prev) => ({
        ...prev,
        [pid]: { ok: false, message: String(e) },
      }));
    } finally {
      setTestingId(null);
    }
  };

  const handleTestDraftForm = async () => {
    if (!editing) return;
    setFormTesting(true);
    try {
      const res = await api.aiHubTestProvider(
        editing.id || undefined,
        editing.base_url,
        editing.api_key
      );
      if (Array.isArray(res.models) && res.models.length > 0) {
        setFormDiscoveredModels(res.models);
        setEditing((prev: any) => ({
          ...prev,
          models: Array.from(new Set([...(prev.models || []), ...res.models])),
          default_model: prev.default_model || res.models[0],
        }));
      }
      onNotify(res.message, !res.ok);
    } catch (e: any) {
      onNotify(String(e), true);
    } finally {
      setFormTesting(false);
    }
  };

  const handleSaveProvider = async (activateNow: boolean) => {
    if (!editing || !editing.name.trim()) {
      onNotify("请填写供应商名称", true);
      return;
    }
    try {
      const models = Array.from(
        new Set(
          [
            editing.default_model,
            editing.opus_model,
            editing.sonnet_model,
            editing.haiku_model,
            ...(editing.models || []),
            ...formDiscoveredModels,
          ]
            .map((s) => String(s || "").trim())
            .filter(Boolean)
        )
      );
      await api.aiHubUpsertProvider({ ...editing, models }, activateNow);
      setEditing(null);
      await reload();
      await onChanged(activateNow ? section : undefined);
      onNotify(activateNow ? "已保存并启用该供应商" : "供应商配置已保存");
    } catch (e: any) {
      onNotify(String(e), true);
    }
  };

  const renderNativeCard = () => {
    if (section === "muagent") return null;
    const nat =
      section === "claude"
        ? hub?.native?.claude
        : section === "codex"
        ? hub?.native?.codex
        : hub?.native?.gemini;
    if (!nat) return null;
    const isActive = activeProvId === nat.id;
    const tr = testResults[nat.id];

    return (
      <div
        className={`p-4 rounded-2xl border transition-all ${
          isActive
            ? "border-emerald-500/70 bg-emerald-500/6 dark:bg-emerald-500/10 shadow-xs"
            : "border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141720]"
        }`}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="space-y-1 min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-[14px] font-semibold text-slate-900 dark:text-slate-100">
                {nat.name}
              </span>
              <span className="px-2 py-0.5 rounded-md text-[11px] font-medium bg-blue-500/12 text-blue-600 dark:text-blue-400">
                本机原生读取
              </span>
              {isActive && (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium bg-emerald-500/15 text-emerald-600 dark:text-emerald-300">
                  ● 当前启用
                </span>
              )}
            </div>
            <div className="text-[12px] font-mono-code text-slate-500 dark:text-slate-400 truncate selectable-text">
              {nat.base_url}
              {nat.default_model ? ` · 模型: ${nat.default_model}` : ""}
            </div>
            {!nat.reachable && nat.health_note && (
              <div className="mt-1.5 p-2 rounded-lg bg-amber-500/12 border border-amber-500/25 text-[11.5px] text-amber-700 dark:text-amber-300 flex items-center gap-1.5">
                <AlertTriangle size={14} className="shrink-0" />
                <span>{nat.health_note}</span>
              </div>
            )}
            {tr && (
              <div
                className={`text-[11.5px] font-mono-code ${
                  tr.ok
                    ? "text-emerald-600 dark:text-emerald-400"
                    : "text-rose-500"
                }`}
              >
                {tr.message}
              </div>
            )}
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            {section === "claude" && (
              <button
                onClick={() => handleTestCard(nat.id, "")}
                disabled={testingId === nat.id}
                title="测速并探测可用模型"
                className="flex items-center gap-1 px-2.5 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-[12px] text-slate-700 dark:text-slate-200 cursor-pointer"
              >
                {testingId === nat.id ? (
                  <Loader2 size={13} className="animate-spin" />
                ) : (
                  <Zap size={13} className="text-amber-500" />
                )}
                测速
              </button>
            )}
            <button
              onClick={() => handleActivate(section, nat.id)}
              disabled={isActive}
              className={`flex items-center gap-1 px-3 py-1.5 rounded-xl text-[12px] font-medium cursor-pointer ${
                isActive
                  ? "bg-emerald-600 text-white opacity-90 cursor-default"
                  : "bg-blue-600 hover:bg-blue-500 text-white"
              }`}
            >
              <Plug size={13} />
              {isActive ? "已启用" : "启用"}
            </button>
          </div>
        </div>
      </div>
    );
  };

  const engineProviders: AiProviderCardView[] = (hub?.providers || []).filter(
    (p) => p.engine === section
  );

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 backdrop-blur-xs p-4"
      onClick={onClose}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-4xl h-[82vh] flex rounded-2xl bg-white dark:bg-[#14171f] border border-slate-200 dark:border-slate-800 shadow-2xl overflow-hidden"
      >
        {/* Left CC-Switch-style Navigation Rail */}
        <aside className="w-52 shrink-0 border-r border-slate-200/80 dark:border-slate-800 bg-slate-50/90 dark:bg-[#101218] p-3 flex flex-col justify-between select-none">
          <div className="space-y-4">
            <div className="px-2 pt-1 flex items-center gap-2">
              <div className="w-7 h-7 rounded-lg bg-gradient-to-br from-indigo-500 to-blue-600 text-white flex items-center justify-center font-bold text-[13px]">
                M
              </div>
              <div>
                <div className="text-[13.5px] font-bold text-slate-900 dark:text-slate-100 leading-tight">
                  AI 供应商中心
                </div>
                <div className="text-[10.5px] text-slate-400">
                  原生读取 + 独立多源切换
                </div>
              </div>
            </div>

            <div className="space-y-1">
              <div className="px-2 text-[10.5px] font-semibold uppercase tracking-wider text-slate-400">
                AI 引擎与供应商
              </div>
              {(
                [
                  ["claude", "Claude Code"],
                  ["codex", "OpenAI Codex"],
                  ["muagent", "MuAgent 内置直连"],
                  ["gemini", "Gemini CLI"],
                ] as const
              ).map(([id, label]) => {
                const active = section === id;
                const isCurEngine = hub?.active_engine === id;
                return (
                  <button
                    key={id}
                    onClick={() => {
                      setSection(id);
                      setEditing(null);
                    }}
                    className={`w-full flex items-center justify-between px-3 py-2 rounded-xl text-[12.5px] font-medium transition-colors cursor-pointer ${
                      active
                        ? "bg-blue-500/14 text-blue-600 dark:text-blue-400"
                        : "text-slate-600 dark:text-slate-300 hover:bg-slate-200/60 dark:hover:bg-slate-800/70"
                    }`}
                  >
                    <span>{label}</span>
                    {isCurEngine && (
                      <span
                        title="当前默认对话引擎"
                        className="w-2 h-2 rounded-full bg-emerald-500"
                      />
                    )}
                  </button>
                );
              })}
            </div>

            <div className="space-y-1 pt-2 border-t border-slate-200/70 dark:border-slate-800">
              <div className="px-2 text-[10.5px] font-semibold uppercase tracking-wider text-slate-400">
                Agent 能力装配
              </div>
              {[
                { id: "mcps" as const, icon: <Server size={14} />, label: "MCP 服务管理" },
                { id: "skills" as const, icon: <BookOpen size={14} />, label: "9 套逆向 Skills" },
                { id: "prompt" as const, icon: <Sliders size={14} />, label: "提示词与权限" },
              ].map((item) => (
                <button
                  key={item.id}
                  onClick={() => {
                    setSection(item.id);
                    setEditing(null);
                  }}
                  className={`w-full flex items-center gap-2 px-3 py-2 rounded-xl text-[12.5px] font-medium transition-colors cursor-pointer ${
                    section === item.id
                      ? "bg-indigo-500/14 text-indigo-600 dark:text-indigo-300"
                      : "text-slate-600 dark:text-slate-300 hover:bg-slate-200/60 dark:hover:bg-slate-800/70"
                  }`}
                >
                  {item.icon}
                  <span>{item.label}</span>
                </button>
              ))}
            </div>
          </div>

          <div className="px-2 text-[11px] text-slate-400 leading-relaxed">
            密钥以 <code className="font-mono-code">0600</code> 权限安全保存在本地{" "}
            <code className="font-mono-code">~/.muscrcpy</code>，绝不上传或依赖第三方切换器。
          </div>
        </aside>

        {/* Right Main Content */}
        <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
          {/* Header */}
          <header className="px-6 py-4 border-b border-slate-200/80 dark:border-slate-800 flex items-center justify-between gap-3 shrink-0">
            <div className="min-w-0">
              {isEngineTab ? (
                <>
                  <div className="flex items-center gap-2">
                    <h2 className="text-[16px] font-bold text-slate-900 dark:text-slate-100">
                      {ENGINE_META[section]?.title}
                    </h2>
                    <span className="px-2 py-0.5 rounded-md text-[11px] font-mono-code bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300">
                      {ENGINE_META[section]?.badge}
                    </span>
                  </div>
                  <p className="text-[12px] text-slate-500 dark:text-slate-400 mt-0.5 truncate">
                    {ENGINE_META[section]?.subtitle}
                  </p>
                </>
              ) : (
                <h2 className="text-[16px] font-bold text-slate-900 dark:text-slate-100">
                  {section === "mcps"
                    ? "MCP 逆向工具总线管理"
                    : section === "skills"
                    ? "内置 9 套移动端逆向工程 Agent Skills"
                    : "逆向 Agent 全局系统提示词与执行策略"}
                </h2>
              )}
            </div>

            <div className="flex items-center gap-2 shrink-0">
              {isEngineTab && !editing && (
                <button
                  onClick={openAddProvider}
                  className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-orange-500 hover:bg-orange-400 text-white text-[12.5px] font-semibold shadow-xs cursor-pointer"
                >
                  <Plus size={15} /> 添加供应商
                </button>
              )}
              <button
                onClick={onClose}
                data-tip="关闭 AI 供应商中心 (Esc)"
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              >
                <X size={18} />
              </button>
            </div>
          </header>

          {/* Body */}
          <div className="flex-1 overflow-y-auto p-6 space-y-4">
            {/* 1. Engine Provider Cards OR Add/Edit Form */}
            {isEngineTab && !editing && (
              <>
                {renderNativeCard()}

                {engineProviders.map((prov) => {
                  const isActive = activeProvId === prov.id;
                  const tr = testResults[prov.id];
                  return (
                    <div
                      key={prov.id}
                      className={`p-4 rounded-2xl border transition-all ${
                        isActive
                          ? "border-emerald-500/70 bg-emerald-500/6 dark:bg-emerald-500/10 shadow-xs"
                          : "border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141720]"
                      }`}
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div className="space-y-1 min-w-0">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="text-[14px] font-semibold text-slate-900 dark:text-slate-100">
                              {prov.name}
                            </span>
                            <span className="px-2 py-0.5 rounded-md text-[10.5px] font-mono-code bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300">
                              {prov.protocol || "direct"}
                            </span>
                            {isActive && (
                              <span className="px-2 py-0.5 rounded-full text-[11px] font-medium bg-emerald-500/15 text-emerald-600 dark:text-emerald-300">
                                ● 当前启用
                              </span>
                            )}
                          </div>
                          <div className="text-[12px] font-mono-code text-slate-500 dark:text-slate-400 truncate selectable-text">
                            {prov.base_url} · 主模型:{" "}
                            <b>{prov.default_model || "默认"}</b>
                            {prov.api_key_masked
                              ? ` · Key: ${prov.api_key_masked}`
                              : ""}
                          </div>
                          {tr && (
                            <div
                              className={`text-[11.5px] font-mono-code ${
                                tr.ok
                                  ? "text-emerald-600 dark:text-emerald-400"
                                  : "text-rose-500"
                              }`}
                            >
                              {tr.message}
                            </div>
                          )}
                        </div>

                        <div className="flex items-center gap-1.5 shrink-0">
                          <button
                            onClick={() =>
                              handleTestCard(prov.id, prov.base_url)
                            }
                            disabled={testingId === prov.id}
                            title="测试延迟并自动拉取 /v1/models 模型列表"
                            className="flex items-center gap-1 px-2.5 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-[12px] text-slate-700 dark:text-slate-200 cursor-pointer"
                          >
                            {testingId === prov.id ? (
                              <Loader2 size={13} className="animate-spin" />
                            ) : (
                              <Zap size={13} className="text-amber-500" />
                            )}
                            测速
                          </button>

                          {(section === "claude" || section === "codex") && (
                            <button
                              onClick={async () => {
                                try {
                                  const r = await api.aiHubSyncToNative(
                                    prov.id
                                  );
                                  await reload();
                                  onNotify(r.message);
                                } catch (e: any) {
                                  onNotify(String(e), true);
                                }
                              }}
                              title="同步写入本机 CLI 全局配置文件（自动备份原文件）"
                              className="p-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-600 dark:text-slate-300 cursor-pointer"
                            >
                              <Download size={14} />
                            </button>
                          )}

                          <button
                            onClick={() => {
                              setFormDiscoveredModels(prov.models || []);
                              setEditing({
                                ...prov,
                                api_key: "",
                              });
                            }}
                            title="编辑供应商"
                            className="p-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-600 dark:text-slate-300 cursor-pointer"
                          >
                            <Edit3 size={14} />
                          </button>

                          <button
                            onClick={async () => {
                              await api.aiHubDeleteProvider(prov.id);
                              await reload();
                              await onChanged();
                              onNotify("已删除该供应商");
                            }}
                            title="删除供应商"
                            className="p-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 hover:text-rose-500 text-slate-500 cursor-pointer"
                          >
                            <Trash2 size={14} />
                          </button>

                          <button
                            onClick={() => handleActivate(section, prov.id)}
                            disabled={isActive}
                            className={`flex items-center gap-1 px-3 py-1.5 rounded-xl text-[12px] font-medium cursor-pointer ${
                              isActive
                                ? "bg-emerald-600 text-white opacity-90 cursor-default"
                                : "bg-blue-600 hover:bg-blue-500 text-white"
                            }`}
                          >
                            <Plug size={13} />
                            {isActive ? "已启用" : "启用"}
                          </button>
                        </div>
                      </div>
                    </div>
                  );
                })}

                {engineProviders.length === 0 && (
                  <div className="p-6 rounded-2xl border border-dashed border-slate-300 dark:border-slate-700 text-center space-y-2">
                    <div className="text-[13.5px] font-medium text-slate-700 dark:text-slate-200">
                      {section === "muagent"
                        ? "添加一个 API 供应商即可启用免 CLI 原生直连 Agent（未添加时自动复用本机 Claude 接口配置）"
                        : "当前仅使用本机原生配置，你也可以添加多个自定义供应商 / 中转站随时一键切换"}
                    </div>
                    <button
                      onClick={openAddProvider}
                      className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-[12.5px] font-medium cursor-pointer"
                    >
                      <Plus size={14} /> 添加第一个自定义供应商
                    </button>
                  </div>
                )}
              </>
            )}

            {/* Add / Edit Provider Form */}
            {isEngineTab && editing && (
              <div className="p-5 rounded-2xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#10131b] space-y-4">
                <div className="flex items-center justify-between">
                  <div className="text-[14px] font-bold text-slate-900 dark:text-slate-100">
                    {editing.id ? "编辑供应商配置" : "添加新供应商"}
                  </div>
                  <button
                    onClick={() => setEditing(null)}
                    className="text-[12px] text-slate-500 hover:underline cursor-pointer"
                  >
                    返回列表
                  </button>
                </div>

                {/* Preset Templates */}
                <div className="space-y-1.5">
                  <div className="text-[11.5px] font-medium text-slate-500">
                    一键填入常用模板:
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {(hub?.presets || []).map((pr: any) => (
                      <button
                        key={pr.id}
                        onClick={() => applyPreset(pr)}
                        className="px-2.5 py-1 rounded-lg text-[11.5px] bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 hover:border-blue-500 text-slate-700 dark:text-slate-200 cursor-pointer"
                      >
                        {pr.name}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[12.5px]">
                  <div className="space-y-1">
                    <label className="text-slate-500">供应商名称 *</label>
                    <input
                      value={editing.name}
                      onChange={(e) =>
                        setEditing({ ...editing, name: e.target.value })
                      }
                      placeholder="例如: DeepSeek 官方 / NewAPI 中转"
                      className="w-full px-3 py-2 rounded-xl bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                    />
                  </div>

                  {section === "muagent" && (
                    <div className="space-y-1">
                      <label className="text-slate-500">接口协议格式</label>
                      <select
                        value={editing.protocol || "openai_chat"}
                        onChange={(e) =>
                          setEditing({ ...editing, protocol: e.target.value })
                        }
                        className="w-full px-3 py-2 rounded-xl bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                      >
                        <option value="openai_chat">
                          OpenAI Chat (/v1/chat/completions · 兼容 DeepSeek/Ollama/NewAPI)
                        </option>
                        <option value="anthropic">
                          Anthropic Messages (/v1/messages · 兼容 Claude 中转)
                        </option>
                      </select>
                    </div>
                  )}

                  <div className="space-y-1 md:col-span-2">
                    <label className="text-slate-500">API 地址 (Base URL) *</label>
                    <div className="flex gap-2">
                      <input
                        value={editing.base_url}
                        onChange={(e) =>
                          setEditing({ ...editing, base_url: e.target.value })
                        }
                        placeholder="https://api.deepseek.com/v1 或 https://api.dzt.cool"
                        className="flex-1 px-3 py-2 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                      />
                      <button
                        onClick={handleTestDraftForm}
                        disabled={formTesting}
                        className="flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-amber-500/14 hover:bg-amber-500/24 text-amber-700 dark:text-amber-300 font-medium shrink-0 cursor-pointer"
                      >
                        {formTesting ? (
                          <Loader2 size={14} className="animate-spin" />
                        ) : (
                          <Zap size={14} />
                        )}
                        测试并拉取模型
                      </button>
                    </div>
                  </div>

                  <div className="space-y-1 md:col-span-2">
                    <label className="text-slate-500">
                      API Key / Token{" "}
                      {editing.id ? "(留空则保持原已保存密钥不变)" : "*"}
                    </label>
                    <div className="relative flex items-center">
                      <input
                        type={showKey ? "text" : "password"}
                        value={editing.api_key}
                        onChange={(e) =>
                          setEditing({ ...editing, api_key: e.target.value })
                        }
                        placeholder="sk-..."
                        className="w-full pl-3 pr-10 py-2 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                      />
                      <button
                        type="button"
                        onClick={() => setShowKey(!showKey)}
                        data-tip={showKey ? "隐藏 API 密钥" : "显示 API 密钥明文"}
                        className="absolute right-3 text-slate-400 hover:text-slate-700 cursor-pointer"
                      >
                        {showKey ? <EyeOff size={15} /> : <Eye size={15} />}
                      </button>
                    </div>
                  </div>

                  <div className="space-y-1">
                    <label className="text-slate-500">默认主模型</label>
                    <input
                      list="discovered-models-datalist"
                      value={editing.default_model}
                      onChange={(e) =>
                        setEditing({ ...editing, default_model: e.target.value })
                      }
                      placeholder="如 claude-opus-4-8 / gpt-5.4 / deepseek-chat"
                      className="w-full px-3 py-2 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                    />
                    <datalist id="discovered-models-datalist">
                      {formDiscoveredModels.map((m) => (
                        <option key={m} value={m} />
                      ))}
                    </datalist>
                  </div>

                  {section === "claude" && (
                    <div className="space-y-1">
                      <label className="text-slate-500">
                        Sonnet / 快速模型槽位 (可选)
                      </label>
                      <input
                        list="discovered-models-datalist"
                        value={editing.sonnet_model || ""}
                        onChange={(e) =>
                          setEditing({
                            ...editing,
                            sonnet_model: e.target.value,
                          })
                        }
                        placeholder="如 claude-sonnet-4-6"
                        className="w-full px-3 py-2 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                      />
                    </div>
                  )}
                </div>

                {formDiscoveredModels.length > 0 && (
                  <div className="space-y-1">
                    <div className="text-[11px] text-emerald-600 dark:text-emerald-400">
                      已从接口拉取到 {formDiscoveredModels.length} 个模型，点击可设为主模型：
                    </div>
                    <div className="flex flex-wrap gap-1 max-h-24 overflow-y-auto">
                      {formDiscoveredModels.map((m) => (
                        <button
                          key={m}
                          onClick={() =>
                            setEditing({ ...editing, default_model: m })
                          }
                          className={`px-2 py-0.5 rounded text-[11px] font-mono-code cursor-pointer ${
                            editing.default_model === m
                              ? "bg-blue-600 text-white"
                              : "bg-slate-200/80 dark:bg-slate-800 text-slate-700 dark:text-slate-300"
                          }`}
                        >
                          {m}
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                <div className="pt-2 flex items-center justify-end gap-2">
                  <button
                    onClick={() => setEditing(null)}
                    className="px-4 py-2 rounded-xl bg-slate-200/80 dark:bg-slate-800 text-[12.5px] font-medium cursor-pointer"
                  >
                    取消
                  </button>
                  <button
                    onClick={() => handleSaveProvider(false)}
                    className="px-4 py-2 rounded-xl bg-slate-700 hover:bg-slate-600 text-white text-[12.5px] font-medium cursor-pointer"
                  >
                    仅保存
                  </button>
                  <button
                    onClick={() => handleSaveProvider(true)}
                    className="px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-[12.5px] font-semibold cursor-pointer"
                  >
                    保存并立即启用
                  </button>
                </div>
              </div>
            )}

            {/* 2. MCP Servers Section */}
            {section === "mcps" && (
              <div className="space-y-4">
                <div className="space-y-2">
                  {(hub?.mcps || []).map((m: any) => (
                    <div
                      key={m.id}
                      className="p-3.5 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/60 flex items-center justify-between gap-3"
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <CheckCircle2
                            size={15}
                            className="text-emerald-500 shrink-0"
                          />
                          <span className="text-[13.5px] font-semibold text-slate-900 dark:text-slate-100">
                            {m.name}
                          </span>
                          <span className="px-2 py-0.5 rounded text-[10.5px] font-mono-code bg-blue-500/12 text-blue-600 dark:text-blue-400">
                            {m.builtin
                              ? "内置核心"
                              : m.native
                              ? "本机原生配置"
                              : m.transport}
                          </span>
                        </div>
                        <div className="text-[11.5px] font-mono-code text-slate-500 truncate mt-0.5 selectable-text">
                          {m.detail}
                        </div>
                      </div>
                      {!m.builtin && !m.native && (
                        <button
                          onClick={async () => {
                            const next = customMcps.filter((x) => x.id !== m.id);
                            await api.aiHubSavePreferences(
                              sysPrompt,
                              autoApprove,
                              next
                            );
                            await reload();
                            onNotify("已移除自定义 MCP");
                          }}
                          className="text-rose-500 text-[12px] hover:underline cursor-pointer"
                        >
                          移除
                        </button>
                      )}
                    </div>
                  ))}
                </div>

                <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 space-y-2.5 text-[12.5px]">
                  <div className="font-semibold text-slate-800 dark:text-slate-200">
                    挂载额外外部逆向 MCP 服务 (如 jadx-mcp / ghidra-mcp)
                  </div>
                  <div className="flex gap-2">
                    <input
                      value={newMcpName}
                      onChange={(e) => setNewMcpName(e.target.value)}
                      placeholder="服务名称 (如 jadx-mcp)"
                      className="w-40 px-3 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 font-mono-code"
                    />
                    <select
                      value={newMcpTransport}
                      onChange={(e) =>
                        setNewMcpTransport(e.target.value as "http" | "stdio")
                      }
                      className="px-2.5 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                    >
                      <option value="http">HTTP URL</option>
                      <option value="stdio">Stdio 命令</option>
                    </select>
                    <input
                      value={newMcpTarget}
                      onChange={(e) => setNewMcpTarget(e.target.value)}
                      placeholder={
                        newMcpTransport === "http"
                          ? "http://127.0.0.1:8650/mcp"
                          : "/usr/local/bin/jadx-mcp-server"
                      }
                      className="flex-1 px-3 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 font-mono-code"
                    />
                    <button
                      onClick={async () => {
                        if (!newMcpName.trim() || !newMcpTarget.trim()) return;
                        const entry: CustomMcpEntry = {
                          id: `mcp-${Date.now()}`,
                          name: newMcpName.trim(),
                          enabled: true,
                          transport: newMcpTransport,
                          url:
                            newMcpTransport === "http"
                              ? newMcpTarget.trim()
                              : "",
                          command:
                            newMcpTransport === "stdio"
                              ? newMcpTarget.trim()
                              : "",
                          args: [],
                        };
                        const next = [...customMcps, entry];
                        await api.aiHubSavePreferences(
                          sysPrompt,
                          autoApprove,
                          next
                        );
                        setNewMcpName("");
                        setNewMcpTarget("");
                        await reload();
                        onNotify("已添加并挂载 MCP 服务");
                      }}
                      className="px-3.5 py-1.5 rounded-lg bg-blue-600 text-white font-medium cursor-pointer"
                    >
                      添加
                    </button>
                  </div>
                </div>
              </div>
            )}

            {/* 3. 9 Built-in Mobile RE Skills */}
            {section === "skills" && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {(hub?.skills || []).map((sk) => (
                  <div
                    key={sk.id}
                    className="p-3.5 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/60 flex flex-col justify-between gap-2.5"
                  >
                    <div>
                      <div className="font-mono-code font-bold text-[13px] text-indigo-600 dark:text-indigo-300">
                        {sk.id}
                      </div>
                      <p className="text-[12px] text-slate-600 dark:text-slate-400 mt-1 line-clamp-3">
                        {sk.description}
                      </p>
                    </div>
                    <button
                      onClick={() => {
                        onClose();
                        onLaunchSkillPrompt(
                          `请阅读并严格按照逆向技能 \`${sk.id}\` 的流程与规范，结合当前连接的真机与抓包流量协助我开展分析。`
                        );
                      }}
                      className="self-start flex items-center gap-1 px-2.5 py-1 rounded-lg bg-indigo-500/12 hover:bg-indigo-500/22 text-indigo-600 dark:text-indigo-300 text-[11.5px] font-medium cursor-pointer"
                    >
                      <Sparkles size={12} /> 使用该 Skill 启动逆向
                    </button>
                  </div>
                ))}
              </div>
            )}

            {/* 4. Global Reverse-Engineering Prompt & Permissions */}
            {section === "prompt" && (
              <div className="space-y-4 text-[13px]">
                <label className="flex items-center justify-between p-3.5 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/60 cursor-pointer">
                  <div>
                    <div className="font-semibold text-slate-900 dark:text-slate-100">
                      自动批准真机操控与抓包 MCP 工具调用
                    </div>
                    <div className="text-[12px] text-slate-500">
                      开启后 AI Agent 可连续自主完成「截屏 → 点击 → 抓包 → A/B Diff → 重放验证」全套闭环，无需每步手动确认
                    </div>
                  </div>
                  <input
                    type="checkbox"
                    checked={autoApprove}
                    onChange={(e) => setAutoApprove(e.target.checked)}
                    className="w-4 h-4 accent-blue-600"
                  />
                </label>

                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-slate-800 dark:text-slate-200">
                      自定义全局逆向人设 / 附加 System Prompt
                    </span>
                    <div className="flex gap-1.5 text-[11.5px]">
                      <button
                        onClick={() =>
                          setSysPrompt(
                            "分析协议签名时，必须先用 Markdown 表格区分静态设备指纹字段与动态变化字段，并在最后提供可直接运行的 Python requests 1:1 复现脚本。"
                          )
                        }
                        className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 cursor-pointer"
                      >
                        协议还原专家模板
                      </button>
                      <button
                        onClick={() =>
                          setSysPrompt(
                            "请用沐阳老师实战口语化教学风格讲解每一步逆向推理过程，黑盒零剧透，先从抓包现象推导再定位 Native SO / Mach-O 算法。"
                          )
                        }
                        className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 cursor-pointer"
                      >
                        沐阳教学风格模板
                      </button>
                    </div>
                  </div>
                  <textarea
                    rows={6}
                    value={sysPrompt}
                    onChange={(e) => setSysPrompt(e.target.value)}
                    placeholder="在此填写自定义逆向偏好（例如：默认输出 Python 3.11 代码、自动调用 ida-pro-mcp 分析伪代码等）..."
                    className="w-full p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-[12.5px]"
                  />
                </div>

                <button
                  onClick={async () => {
                    await api.aiHubSavePreferences(
                      sysPrompt,
                      autoApprove,
                      customMcps
                    );
                    await onChanged();
                    onNotify("Agent 提示词与权限策略已保存");
                  }}
                  className="px-5 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white font-semibold text-[13px] cursor-pointer"
                >
                  保存策略配置
                </button>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
