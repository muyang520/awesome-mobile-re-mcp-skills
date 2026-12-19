import React, { useEffect, useMemo, useRef, useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import {
  Sparkles,
  ArrowUp,
  Square,
  ChevronDown,
  ChevronRight,
  Brain,
  Wrench,
  CheckCircle2,
  Loader2,
  AlertCircle,
  X,
  Copy,
  Check,
  Terminal,
  RotateCcw,
  Camera,
  Plug,
  Pin,
  Edit3,
  Trash2,
  Search,
  MessageSquare,
} from "lucide-react";
import type {
  AiHubOverview,
  AiTimelineBlock,
  AiToolStep,
  AttachedPacketContext,
  ChatMessage,
  ConversationSummary,
  FleetDevice,
  OfficialCliInfo,
} from "../types";

export interface AiPanelProps {
  clis: OfficialCliInfo[];
  aiHub: AiHubOverview | null;
  selectedCli: string;
  setSelectedCli: (id: string) => void;
  selectedModel: string;
  setSelectedModel: (m: string) => void;
  selectedEffort: string;
  setSelectedEffort: (e: string) => void;
  targetDevice: string;
  setTargetDevice: (d: string) => void;
  devices: FleetDevice[];
  messages: ChatMessage[];
  busy: boolean;
  attachedPacket: AttachedPacketContext | null;
  onClearAttachedPacket: () => void;
  attachedImage: { path: string; label: string } | null;
  onCaptureDeviceImage: () => Promise<void>;
  onClearAttachedImage: () => void;
  onSendPrompt: (text: string) => Promise<void>;
  onStop: () => Promise<void>;
  onNewChat?: () => Promise<void>;
  onOpenHub: (engine?: string) => void;
  // History props
  historyOpen: boolean;
  setHistoryOpen: (v: boolean) => void;
  conversations: ConversationSummary[];
  activeConversationId: string;
  includeAllNativeHistory: boolean;
  onToggleIncludeAllNative: (v: boolean) => void;
  onSelectConversation: (id: string) => Promise<void>;
  onDeleteConversation: (id: string) => Promise<void>;
  onRenameConversation: (id: string, title?: string, pinned?: boolean) => Promise<void>;
  onClearConversations: () => Promise<void>;
  compact?: boolean;
}

const EFFORT_LEVELS = [
  { id: "low", label: "思考: 低" },
  { id: "medium", label: "思考: 中" },
  { id: "high", label: "思考: 高" },
  { id: "xhigh", label: "思考: 超高" },
];

const SLASH_COMMANDS = [
  {
    cmd: "/traffic",
    desc: "分析最新抓包的请求头、动态 sign 签名并生成 1:1 校验",
    prompt:
      "请调用 `muscrcpy_traffic_list` 和 `muscrcpy_traffic_detail` 查看最新抓到的接口报文，区分静态指纹头与动态签名字段，并输出对比表格与 1:1 校验脚本。",
  },
  {
    cmd: "/devices",
    desc: "检查当前所有在线 iOS / Android 真机与 MuProxy 抓包状态",
    prompt:
      "请调用 `muscrcpy_devices_list` 与 `muscrcpy_proxy_status` 检查当前在线真机及抓包引擎状态，并简要汇报。",
  },
  {
    cmd: "/diff",
    desc: "自动对比最近两条同接口流量的 A/B 动态参数差异",
    prompt:
      "请从 `muscrcpy_traffic_list` 中挑选最近两条相同接口路径的报文，调用 `muscrcpy_traffic_diff` 对比请求头与参数差异，锁定动态加密字段。",
  },
  {
    cmd: "/dump",
    desc: "对越狱 iOS 当前前台 App 执行 Frida 一键脱壳分析",
    prompt:
      "请检查当前连接的 iOS 设备前台应用，必要时调用 `muscrcpy_frida_dump_ipa` 脱壳并指导定位核心签名函数。",
  },
  {
    cmd: "/providers",
    desc: "打开内置 AI 供应商与 Agent 配置中心",
    prompt: "__PROVIDERS__",
  },
  {
    cmd: "/history",
    desc: "打开历史对话列表（可无缝续聊或删除）",
    prompt: "__HISTORY__",
  },
  {
    cmd: "/clear",
    desc: "开启全新 AI 逆向会话",
    prompt: "__CLEAR__",
  },
];

const QUICK_PROMPTS = [
  {
    title: "分析最新抓包的动态请求头与 sign 签名",
    prompt: SLASH_COMMANDS[0].prompt,
  },
  {
    title: "查看当前连接真机与 MuProxy 抓包状态",
    prompt: SLASH_COMMANDS[1].prompt,
  },
  {
    title: "对比两条同接口报文的 A/B 动态参数差异",
    prompt: SLASH_COMMANDS[2].prompt,
  },
  {
    title: "iOS 前台 App 一键 Frida 脱壳与算法定位",
    prompt: SLASH_COMMANDS[3].prompt,
  },
];

function formatRelativeTime(ms: number): string {
  if (!ms) return "";
  const diffSec = Math.max(0, Math.floor((Date.now() - ms) / 1000));
  if (diffSec < 60) return "刚刚";
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)} 分钟前`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} 小时前`;
  const d = new Date(ms);
  return `${String(d.getMonth() + 1).padStart(2, "0")}-${String(
    d.getDate()
  ).padStart(2, "0")} ${String(d.getHours()).padStart(2, "0")}:${String(
    d.getMinutes()
  ).padStart(2, "0")}`;
}

const CodeBlockView: React.FC<{
  className?: string;
  children: React.ReactNode;
}> = ({ className, children }) => {
  const [copied, setCopied] = useState(false);
  const raw = String(children).replace(/\n$/, "");
  const isBlock = Boolean(className) || raw.includes("\n");

  if (!isBlock) {
    return (
      <code className="px-1.5 py-0.5 rounded-md bg-slate-200/75 dark:bg-slate-800 font-mono-code text-[12px] text-indigo-700 dark:text-indigo-300 break-all">
        {children}
      </code>
    );
  }

  const lang = (className || "").replace("language-", "") || "code";
  return (
    <div className="my-2.5 rounded-xl overflow-hidden border border-slate-200/90 dark:border-slate-800 bg-slate-950 text-slate-100 max-w-full">
      <div className="px-3 py-1.5 bg-slate-900 border-b border-slate-800 flex items-center justify-between text-[11px] text-slate-400 font-mono-code">
        <span>{lang}</span>
        <button
          onClick={() => {
            navigator.clipboard.writeText(raw);
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
          }}
          className="flex items-center gap-1 hover:text-white cursor-pointer"
        >
          {copied ? (
            <Check size={12} className="text-emerald-400" />
          ) : (
            <Copy size={12} />
          )}
          {copied ? "已复制" : "复制"}
        </button>
      </div>
      <pre className="p-3 overflow-x-auto text-[12px] font-mono-code leading-relaxed">
        <code>{raw}</code>
      </pre>
    </div>
  );
};

const ThinkingBlockCard: React.FC<{
  text: string;
  active: boolean;
  tokens?: number;
}> = ({ text, active, tokens }) => {
  const [open, setOpen] = useState(active);

  useEffect(() => {
    if (active) setOpen(true);
    else setOpen(false);
  }, [active]);

  return (
    <div className="my-1 rounded-xl border border-indigo-500/20 bg-indigo-500/5 dark:bg-indigo-500/8 overflow-hidden">
      <button
        onClick={() => setOpen(!open)}
        className="w-full px-3 py-1.5 flex items-center justify-between text-[11.5px] text-indigo-600 dark:text-indigo-300 cursor-pointer"
      >
        <span className="flex items-center gap-1.5 font-medium">
          <Brain size={13} className={active ? "animate-pulse" : ""} />
          <span>
            {active ? "思考中..." : "已思考"}
            {tokens ? ` (${tokens} tokens)` : ""}
          </span>
        </span>
        {open ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
      </button>
      {open && text && (
        <div className="px-3 pb-2.5 pt-1 text-[11.5px] text-slate-600 dark:text-slate-300/90 whitespace-pre-wrap break-words leading-relaxed border-t border-indigo-500/10 max-h-52 overflow-y-auto selectable-text font-sans">
          {text}
        </div>
      )}
    </div>
  );
};

const ToolPill: React.FC<{ tool: AiToolStep }> = ({ tool }) => {
  const [open, setOpen] = useState(false);
  const shortName = tool.name.replace(/^mcp__muscrcpy[-_]mcp__/, "");

  const argSummary = (() => {
    if (!tool.input || typeof tool.input !== "object") return "";
    const entries = Object.entries(tool.input as Record<string, unknown>);
    if (entries.length === 0) return "";
    return entries
      .slice(0, 2)
      .map(
        ([k, v]) =>
          `${k}=${typeof v === "string" ? v.slice(0, 24) : JSON.stringify(v)}`
      )
      .join(", ");
  })();

  return (
    <div className="my-1 rounded-xl border border-slate-200/85 dark:border-slate-800/90 bg-white/85 dark:bg-slate-900/70 overflow-hidden text-[12px] shadow-2xs">
      <button
        onClick={() => setOpen(!open)}
        className="w-full px-2.5 py-1.5 flex items-center justify-between gap-2 hover:bg-slate-100/80 dark:hover:bg-slate-800/60 cursor-pointer text-left"
      >
        <div className="flex items-center gap-2 min-w-0">
          {!tool.done ? (
            <Loader2 size={13} className="text-blue-500 animate-spin shrink-0" />
          ) : tool.isError ? (
            <AlertCircle size={13} className="text-rose-500 shrink-0" />
          ) : (
            <CheckCircle2 size={13} className="text-emerald-500 shrink-0" />
          )}
          <Wrench size={12} className="text-slate-400 shrink-0" />
          <span className="font-mono-code font-medium text-slate-800 dark:text-slate-200 shrink-0">
            {shortName}
          </span>
          {argSummary && (
            <span className="font-mono-code text-[11px] text-slate-400 truncate">
              ({argSummary})
            </span>
          )}
        </div>
        {open ? (
          <ChevronDown size={13} className="text-slate-400 shrink-0" />
        ) : (
          <ChevronRight size={13} className="text-slate-400 shrink-0" />
        )}
      </button>

      {open && (
        <div className="px-3 py-2 border-t border-slate-200/70 dark:border-slate-800 space-y-1.5 font-mono-code text-[11px] bg-slate-50/70 dark:bg-slate-950/60 selectable-text">
          {tool.input !== undefined && (
            <div>
              <div className="text-slate-400 mb-0.5">输入参数:</div>
              <pre className="whitespace-pre-wrap break-all text-slate-700 dark:text-slate-300">
                {typeof tool.input === "string"
                  ? tool.input
                  : JSON.stringify(tool.input, null, 2)}
              </pre>
            </div>
          )}
          {tool.resultPreview && (
            <div>
              <div className="text-slate-400 mb-0.5">输出摘要:</div>
              <pre className="whitespace-pre-wrap break-all text-slate-600 dark:text-slate-400">
                {tool.resultPreview}
              </pre>
            </div>
          )}
        </div>
      )}
    </div>
  );
};

const AssistantTurnView: React.FC<{
  msg: ChatMessage;
  onRetry?: () => void;
}> = ({ msg, onRetry }) => {
  const [elapsedSec, setElapsedSec] = useState(0);
  const [copiedAll, setCopiedAll] = useState(false);

  useEffect(() => {
    if (!msg.streaming) return;
    const t0 = msg.startedAt || Date.now();
    const timer = setInterval(() => {
      setElapsedSec((Date.now() - t0) / 1000);
    }, 150);
    return () => clearInterval(timer);
  }, [msg.streaming, msg.startedAt]);

  const blocks: AiTimelineBlock[] = msg.blocks || [];
  const lastBlock = blocks[blocks.length - 1];

  const copyFullReply = () => {
    if (!msg.content) return;
    navigator.clipboard.writeText(msg.content);
    setCopiedAll(true);
    setTimeout(() => setCopiedAll(false), 1500);
  };

  const cliDisplayName =
    msg.cli === "codex"
      ? "Codex"
      : msg.cli === "muagent"
      ? "MuAgent"
      : msg.cli === "gemini"
      ? "Gemini"
      : msg.cli === "opencode"
      ? "OpenCode"
      : "Claude";

  return (
    <div className="group space-y-2 py-1 min-w-0">
      <div className="flex items-center justify-between gap-2 text-[11.5px] text-slate-400">
        <div className="flex items-center gap-1.5 flex-wrap min-w-0">
          <span className="inline-flex items-center gap-1 font-semibold text-slate-800 dark:text-slate-200">
            <Sparkles size={12.5} className="text-indigo-500" />
            {cliDisplayName}
          </span>
          {msg.model && msg.model !== "default" && (
            <span className="font-mono-code text-[10.5px] px-1.5 py-0.5 rounded bg-slate-200/70 dark:bg-slate-800 text-slate-600 dark:text-slate-300 truncate max-w-[160px]">
              {msg.model}
            </span>
          )}
          {msg.mcpConnected && msg.mcpConnected.length > 0 && (
            <span className="font-mono-code text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 truncate">
              MCP: {msg.mcpConnected.join(", ")}
            </span>
          )}
          <span className="font-mono-code text-[10.5px]">
            {msg.durationMs
              ? `${(msg.durationMs / 1000).toFixed(1)}s`
              : msg.streaming
              ? `${elapsedSec.toFixed(1)}s`
              : ""}
          </span>
        </div>

        {!msg.streaming && (
          <div className="opacity-0 group-hover:opacity-100 transition-opacity flex items-center gap-1.5 shrink-0">
            {msg.content && (
              <button
                onClick={copyFullReply}
                className="flex items-center gap-1 px-1.5 py-0.5 rounded hover:bg-slate-200/70 dark:hover:bg-slate-800 text-[11px] cursor-pointer"
              >
                {copiedAll ? (
                  <Check size={11} className="text-emerald-500" />
                ) : (
                  <Copy size={11} />
                )}
                {copiedAll ? "已复制" : "复制"}
              </button>
            )}
            {onRetry && (
              <button
                onClick={onRetry}
                className="flex items-center gap-1 px-1.5 py-0.5 rounded hover:bg-slate-200/70 dark:hover:bg-slate-800 text-[11px] cursor-pointer"
              >
                <RotateCcw size={11} /> 重试
              </button>
            )}
          </div>
        )}
      </div>

      <div className="space-y-1.5 min-w-0">
        {blocks.map((blk, idx) => {
          const isLast = idx === blocks.length - 1;
          if (blk.kind === "thinking") {
            return (
              <ThinkingBlockCard
                key={blk.id}
                text={blk.text}
                active={Boolean(msg.streaming && isLast)}
                tokens={isLast ? msg.thinkingTokens : undefined}
              />
            );
          }
          if (blk.kind === "tool") {
            return <ToolPill key={blk.id} tool={blk.tool} />;
          }
          return (
            <div
              key={blk.id}
              className="ai-markdown text-slate-800 dark:text-slate-100 min-w-0"
            >
              <ReactMarkdown
                remarkPlugins={[remarkGfm]}
                components={{
                  code({ className, children }) {
                    return (
                      <CodeBlockView className={className}>
                        {children}
                      </CodeBlockView>
                    );
                  },
                }}
              >
                {blk.text}
              </ReactMarkdown>
            </div>
          );
        })}

        {/* Fallback when historical message only has content string without blocks */}
        {blocks.length === 0 && msg.content && !msg.isError && (
          <div className="ai-markdown text-slate-800 dark:text-slate-100 min-w-0">
            <ReactMarkdown
              remarkPlugins={[remarkGfm]}
              components={{
                code({ className, children }) {
                  return (
                    <CodeBlockView className={className}>
                      {children}
                    </CodeBlockView>
                  );
                },
              }}
            >
              {msg.content}
            </ReactMarkdown>
          </div>
        )}
      </div>

      {msg.isError && msg.content && blocks.length === 0 && (
        <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-600 dark:text-rose-300 text-[12.5px] whitespace-pre-wrap break-words selectable-text">
          {msg.content}
        </div>
      )}

      {msg.streaming && (
        <div className="flex items-center gap-2 text-[12px] text-slate-500 dark:text-slate-400 py-1">
          <Loader2
            size={13.5}
            className="animate-spin text-indigo-500 shrink-0"
          />
          <span className="truncate">
            {lastBlock?.kind === "text"
              ? "正在流式输出..."
              : msg.thinkingTokens
              ? `深度思考中 (${msg.thinkingTokens} tokens · ${elapsedSec.toFixed(1)}s)...`
              : msg.liveStatus ||
                `正在等待模型响应 (${elapsedSec.toFixed(1)}s)...`}
          </span>
        </div>
      )}
    </div>
  );
};

export const AiPanel: React.FC<AiPanelProps> = ({
  clis,
  aiHub,
  selectedCli,
  setSelectedCli,
  selectedModel,
  setSelectedModel,
  selectedEffort,
  setSelectedEffort,
  targetDevice,
  setTargetDevice,
  devices,
  messages,
  busy,
  attachedPacket,
  onClearAttachedPacket,
  attachedImage,
  onCaptureDeviceImage,
  onClearAttachedImage,
  onSendPrompt,
  onStop,
  onNewChat,
  onOpenHub,
  historyOpen,
  setHistoryOpen,
  conversations,
  activeConversationId,
  includeAllNativeHistory,
  onToggleIncludeAllNative,
  onSelectConversation,
  onDeleteConversation,
  onRenameConversation,
  onClearConversations,
  compact = false,
}) => {
  const [input, setInput] = useState("");
  const [customModelMode, setCustomModelMode] = useState(false);
  const [lastSentPrompt, setLastSentPrompt] = useState("");
  const [historyFilter, setHistoryFilter] = useState("");
  const [renamingConvId, setRenamingConvId] = useState<string | null>(null);
  const [renamingTitle, setRenamingTitle] = useState("");
  const scrollRef = useRef<HTMLDivElement | null>(null);

  const activeCliInfo =
    clis.find((c) => c.id === selectedCli) || clis[0] || null;

  // Determine currently active Provider & available models for selectedCli!
  const { activeProviderName, mergedModels, nativeHealthWarning } =
    useMemo(() => {
      const actProvId =
        aiHub?.active_providers?.[selectedCli] || `native-${selectedCli}`;
      const customProv = (aiHub?.providers || []).find(
        (p) => p.id === actProvId && p.engine === selectedCli
      );

      if (customProv) {
        const ms = [
          {
            id: "default",
            label: `默认 (${customProv.default_model || "主模型"})`,
          },
          ...(customProv.models || []).map((m) => ({ id: m, label: m })),
        ];
        return {
          activeProviderName: customProv.name,
          mergedModels: ms,
          nativeHealthWarning: "",
        };
      }

      const nat =
        selectedCli === "claude"
          ? aiHub?.native?.claude
          : selectedCli === "codex"
          ? aiHub?.native?.codex
          : selectedCli === "gemini"
          ? aiHub?.native?.gemini
          : null;

      const baseModels = activeCliInfo?.models || [
        { id: "default", label: "默认模型" },
      ];
      return {
        activeProviderName:
          selectedCli === "muagent" ? "内置直连" : "本机原生配置",
        mergedModels: baseModels,
        nativeHealthWarning:
          nat && !nat.reachable && nat.health_note ? nat.health_note : "",
      };
    }, [aiHub, selectedCli, activeCliInfo]);

  useEffect(() => {
    if (scrollRef.current && !historyOpen) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages, historyOpen]);

  const filteredConvs = useMemo(() => {
    const q = historyFilter.trim().toLowerCase();
    if (!q) return conversations;
    return conversations.filter(
      (c) =>
        c.title.toLowerCase().includes(q) ||
        c.preview.toLowerCase().includes(q) ||
        c.cli.toLowerCase().includes(q)
    );
  }, [conversations, historyFilter]);

  const showSlashMenu =
    input.startsWith("/") && !input.includes(" ") && input.length <= 14;
  const matchingSlash = showSlashMenu
    ? SLASH_COMMANDS.filter((s) =>
        s.cmd.startsWith(input.trim().toLowerCase())
      )
    : [];

  const runSlashCommand = async (cmdObj: (typeof SLASH_COMMANDS)[number]) => {
    setInput("");
    if (cmdObj.prompt === "__CLEAR__") {
      if (onNewChat) await onNewChat();
      return;
    }
    if (cmdObj.prompt === "__PROVIDERS__") {
      onOpenHub(selectedCli);
      return;
    }
    if (cmdObj.prompt === "__HISTORY__") {
      setHistoryOpen(true);
      return;
    }
    setLastSentPrompt(cmdObj.prompt);
    await onSendPrompt(cmdObj.prompt);
  };

  const handleSubmit = async () => {
    const text = input.trim();
    if (!text || busy) return;
    const exactSlash = SLASH_COMMANDS.find((s) => s.cmd === text.toLowerCase());
    if (exactSlash) {
      await runSlashCommand(exactSlash);
      return;
    }
    setInput("");
    setLastSentPrompt(text);
    await onSendPrompt(text);
  };

  return (
    <div className="relative h-full flex flex-col overflow-hidden bg-slate-50/75 dark:bg-[#13151c]">
      {/* Slide-over Conversation History Drawer (Seamless Resume & Physical Delete!) */}
      {historyOpen && (
        <div className="absolute inset-0 z-30 flex flex-col bg-white dark:bg-[#141720] overflow-hidden">
          <div className="px-3.5 py-2.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2 shrink-0">
            <div className="flex items-center gap-2">
              <MessageSquare size={15} className="text-indigo-500" />
              <span className="text-[13.5px] font-semibold text-slate-900 dark:text-slate-100">
                历史逆向会话 ({conversations.length})
              </span>
            </div>
            <div className="flex items-center gap-1.5">
              {conversations.length > 0 && (
                <button
                  onClick={onClearConversations}
                  title="物理删除所有未置顶历史会话"
                  className="px-2 py-1 rounded-lg text-[11.5px] text-rose-500 hover:bg-rose-500/10 cursor-pointer"
                >
                  清空未置顶
                </button>
              )}
              <button
                onClick={() => setHistoryOpen(false)}
                data-tip="关闭历史会话列表"
                className="p-1 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
              >
                <X size={16} />
              </button>
            </div>
          </div>

          <div className="px-3 py-2 border-b border-slate-200/70 dark:border-slate-800/80 space-y-2 shrink-0">
            <div className="relative flex items-center">
              <Search
                size={13}
                className="absolute left-2.5 text-slate-400 pointer-events-none"
              />
              <input
                value={historyFilter}
                onChange={(e) => setHistoryFilter(e.target.value)}
                placeholder="搜索历史逆向记录 / App 名称..."
                className="w-full pl-8 pr-3 py-1.5 rounded-xl text-[12px] bg-slate-100 dark:bg-slate-900 border border-transparent focus:border-blue-500 focus:outline-none"
              />
            </div>
            <label className="flex items-center justify-between text-[11.5px] text-slate-500 dark:text-slate-400 cursor-pointer px-0.5">
              <span>同时显示本机其他工作目录的 Claude 原生会话</span>
              <input
                type="checkbox"
                checked={includeAllNativeHistory}
                onChange={(e) => onToggleIncludeAllNative(e.target.checked)}
                className="accent-blue-600"
              />
            </label>
          </div>

          <div className="flex-1 overflow-y-auto p-2.5 space-y-1.5">
            {filteredConvs.length === 0 ? (
              <div className="py-16 text-center text-[12.5px] text-slate-400">
                暂无历史会话记录
              </div>
            ) : (
              filteredConvs.map((c) => {
                const isCurrent = c.id === activeConversationId;
                return (
                  <div
                    key={c.id}
                    onClick={() => {
                      if (renamingConvId !== c.id) {
                        onSelectConversation(c.id);
                      }
                    }}
                    className={`group p-3 rounded-xl border transition-all cursor-pointer ${
                      isCurrent
                        ? "border-blue-500/70 bg-blue-500/8 dark:bg-blue-500/14"
                        : "border-slate-200/80 dark:border-slate-800/90 bg-slate-50/60 dark:bg-slate-900/50 hover:border-blue-400/60"
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0 flex-1">
                        {renamingConvId === c.id ? (
                          <div
                            className="flex items-center gap-1"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <input
                              autoFocus
                              value={renamingTitle}
                              onChange={(e) => setRenamingTitle(e.target.value)}
                              onKeyDown={(e) => {
                                if (e.key === "Enter") {
                                  onRenameConversation(c.id, renamingTitle);
                                  setRenamingConvId(null);
                                }
                              }}
                              className="flex-1 px-2 py-0.5 rounded bg-white dark:bg-slate-950 border border-blue-500 text-[12.5px]"
                            />
                            <button
                              onClick={() => {
                                onRenameConversation(c.id, renamingTitle);
                                setRenamingConvId(null);
                              }}
                              data-tip="保存新会话标题"
                              className="p-1 text-emerald-500 cursor-pointer"
                            >
                              <Check size={13} />
                            </button>
                          </div>
                        ) : (
                          <div className="flex items-center gap-1.5">
                            {c.pinned && (
                              <Pin
                                size={12}
                                className="text-amber-500 shrink-0 fill-amber-500"
                              />
                            )}
                            <span className="text-[13px] font-semibold text-slate-900 dark:text-slate-100 truncate">
                              {c.title}
                            </span>
                          </div>
                        )}

                        <div className="flex items-center gap-1.5 mt-1 text-[10.5px] text-slate-400 flex-wrap">
                          <span className="px-1.5 py-0.5 rounded bg-indigo-500/12 text-indigo-600 dark:text-indigo-300 font-medium uppercase">
                            {c.cli}
                          </span>
                          {c.source.startsWith("native") && (
                            <span className="px-1.5 py-0.5 rounded bg-slate-200/80 dark:bg-slate-800 text-slate-600 dark:text-slate-300">
                              本机原生
                            </span>
                          )}
                          <span>{c.message_count} 条消息</span>
                          <span>· {formatRelativeTime(c.updated_at)}</span>
                        </div>

                        {c.preview && (
                          <div className="text-[11.5px] text-slate-500 dark:text-slate-400 truncate mt-1">
                            {c.preview}
                          </div>
                        )}
                      </div>

                      <div
                        className="flex items-center gap-0.5 shrink-0"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <button
                          onClick={() =>
                            onRenameConversation(c.id, undefined, !c.pinned)
                          }
                          title={c.pinned ? "取消置顶" : "置顶会话"}
                          className={`p-1.5 rounded-lg hover:bg-slate-200/70 dark:hover:bg-slate-800 cursor-pointer ${
                            c.pinned ? "text-amber-500" : "text-slate-400"
                          }`}
                        >
                          <Pin size={12.5} />
                        </button>
                        <button
                          onClick={() => {
                            setRenamingConvId(c.id);
                            setRenamingTitle(c.title);
                          }}
                          title="重命名标题"
                          className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-200/70 dark:hover:bg-slate-800 cursor-pointer"
                        >
                          <Edit3 size={12.5} />
                        </button>
                        <button
                          onClick={() => onDeleteConversation(c.id)}
                          title="物理删除该历史会话"
                          className="p-1.5 rounded-lg text-slate-400 hover:text-rose-500 hover:bg-rose-500/10 cursor-pointer"
                        >
                          <Trash2 size={12.5} />
                        </button>
                      </div>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}

      {/* Health / Install Warnings */}
      {activeCliInfo && !activeCliInfo.installed && (
        <div className="mx-3 mt-2 p-2.5 rounded-xl bg-amber-500/12 border border-amber-500/25 text-[11.5px] text-amber-700 dark:text-amber-300 flex items-center justify-between gap-2">
          <span>
            尚未安装 <b>{activeCliInfo.name}</b>，可切换至{" "}
            <b>MuAgent (内置直连)</b> 或安装 CLI
          </span>
          <button
            onClick={() => setSelectedCli("muagent")}
            className="px-2 py-0.5 rounded bg-amber-600 text-white text-[11px] shrink-0 cursor-pointer"
          >
            切到内置直连
          </button>
        </div>
      )}

      {nativeHealthWarning && (
        <div className="mx-3 mt-2 p-2.5 rounded-xl bg-amber-500/12 border border-amber-500/25 text-[11.5px] text-amber-700 dark:text-amber-300 flex items-center justify-between gap-2">
          <span className="min-w-0 break-words">{nativeHealthWarning}</span>
          <button
            onClick={() => onOpenHub(selectedCli)}
            className="px-2.5 py-1 rounded-lg bg-blue-600 text-white text-[11px] font-medium shrink-0 cursor-pointer"
          >
            配置供应商
          </button>
        </div>
      )}

      {/* Conversation Timeline (strict overflow-x-hidden so horizontal scrollbar NEVER appears!) */}
      <div
        ref={scrollRef}
        className="flex-1 overflow-y-auto overflow-x-hidden px-3.5 py-3 space-y-4 min-h-0"
      >
        {messages.length === 0 ? (
          <div className="h-full flex flex-col justify-center space-y-3 py-2">
            {!compact && (
              <div className="space-y-1.5">
                <div className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-indigo-500/10 text-indigo-600 dark:text-indigo-300 text-[11px] font-medium">
                  <Terminal size={12} />
                  原生配置直读 · 独立多供应商切换 · 历史对话无缝续聊
                </div>
                <h2 className="text-[15px] font-semibold text-slate-900 dark:text-slate-100">
                  输入逆向任务，或点右上角「历史」接上之前的对话
                </h2>
              </div>
            )}

            {/* Recent History Quick Resume Card if history exists! */}
            {conversations.length > 0 && !compact && (
              <div className="space-y-1">
                <div className="flex items-center justify-between text-[10.5px] font-semibold uppercase tracking-wider text-slate-400">
                  <span>最近逆向对话 (点击直接续聊)</span>
                  <button
                    onClick={() => setHistoryOpen(true)}
                    className="text-blue-500 hover:underline cursor-pointer normal-case"
                  >
                    查看全部 ({conversations.length})
                  </button>
                </div>
                {conversations.slice(0, 2).map((c) => (
                  <button
                    key={c.id}
                    onClick={() => onSelectConversation(c.id)}
                    className="w-full text-left p-2.5 rounded-xl bg-white dark:bg-[#191c25] hover:border-blue-500/60 border border-slate-200/80 dark:border-slate-800 flex items-center justify-between gap-2 cursor-pointer transition-colors"
                  >
                    <div className="min-w-0">
                      <div className="text-[12.5px] font-medium text-slate-800 dark:text-slate-200 truncate">
                        {c.title}
                      </div>
                      <div className="text-[11px] text-slate-400 truncate">
                        {c.cli.toUpperCase()} · {c.message_count} 条消息 ·{" "}
                        {formatRelativeTime(c.updated_at)}
                      </div>
                    </div>
                    <span className="text-[11px] text-blue-600 dark:text-blue-400 shrink-0 font-medium">
                      接上去 →
                    </span>
                  </button>
                ))}
              </div>
            )}

            <div className="space-y-1.5">
              <div className="text-[10.5px] font-semibold uppercase tracking-wider text-slate-400">
                常用逆向指令
              </div>
              {(compact ? QUICK_PROMPTS.slice(0, 2) : QUICK_PROMPTS).map(
                (q, idx) => (
                  <button
                    key={idx}
                    onClick={() => {
                      setLastSentPrompt(q.prompt);
                      onSendPrompt(q.prompt);
                    }}
                    className="w-full text-left p-2.5 rounded-xl bg-white dark:bg-[#191c25] hover:bg-blue-50/70 dark:hover:bg-slate-800/80 border border-slate-200/80 dark:border-slate-800 text-[12px] font-medium text-slate-700 dark:text-slate-200 transition-colors cursor-pointer shadow-2xs"
                  >
                    {q.title}
                  </button>
                )
              )}
            </div>
          </div>
        ) : (
          messages.map((msg, idx) =>
            msg.role === "user" ? (
              <div key={msg.id} className="flex flex-col items-end space-y-1">
                {msg.attachedPacketTitle && (
                  <span className="px-2 py-0.5 rounded-md bg-indigo-500/12 text-indigo-600 dark:text-indigo-300 text-[11px] font-mono-code max-w-full truncate">
                    📎 {msg.attachedPacketTitle}
                  </span>
                )}
                <div className="max-w-[92%] px-3.5 py-2 rounded-2xl rounded-tr-sm bg-blue-600 text-white text-[12.5px] leading-relaxed whitespace-pre-wrap break-words selectable-text shadow-2xs">
                  {msg.content}
                </div>
              </div>
            ) : (
              <AssistantTurnView
                key={msg.id}
                msg={msg}
                onRetry={
                  !busy && idx === messages.length - 1 && lastSentPrompt
                    ? () => onSendPrompt(lastSentPrompt)
                    : undefined
                }
              />
            )
          )
        )}
      </div>

      {/* Composer Card */}
      <div className="relative p-2.5 border-t border-slate-200/80 dark:border-slate-800 bg-white/85 dark:bg-[#151821]/90 backdrop-blur-md shrink-0">
        {matchingSlash.length > 0 && (
          <div className="absolute left-3 right-3 bottom-full mb-1.5 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#1a1e29] shadow-xl overflow-hidden z-30">
            {matchingSlash.map((sc) => (
              <button
                key={sc.cmd}
                onClick={() => runSlashCommand(sc)}
                className="w-full px-3 py-2 flex items-center justify-between text-left hover:bg-blue-50 dark:hover:bg-slate-800 text-[12px] cursor-pointer"
              >
                <span className="font-mono-code font-semibold text-indigo-600 dark:text-indigo-300">
                  {sc.cmd}
                </span>
                <span className="text-slate-500 dark:text-slate-400 truncate pl-3">
                  {sc.desc}
                </span>
              </button>
            ))}
          </div>
        )}

        <div className="rounded-2xl border border-slate-300/80 dark:border-slate-700/90 bg-white dark:bg-[#0f1117] focus-within:border-blue-500 dark:focus-within:border-blue-500 shadow-xs transition-colors">
          {/* Attached Packet / Screenshot Chips */}
          {(attachedPacket || attachedImage) && (
            <div className="px-3 pt-2 flex flex-wrap items-center gap-1.5">
              {attachedPacket && (
                <div className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-lg bg-indigo-500/12 text-indigo-600 dark:text-indigo-300 text-[11px] font-mono-code max-w-full truncate">
                  <span>📎 报文: {attachedPacket.title}</span>
                  <button
                    onClick={onClearAttachedPacket}
                    data-tip="移除已附加的抓包报文"
                    className="hover:text-rose-500 cursor-pointer"
                  >
                    <X size={12} />
                  </button>
                </div>
              )}
              {attachedImage && (
                <div className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-lg bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 text-[11px] font-mono-code max-w-full truncate">
                  <span>🖼️ 截图: {attachedImage.label}</span>
                  <button
                    onClick={onClearAttachedImage}
                    data-tip="移除已附加的真机截图"
                    className="hover:text-rose-500 cursor-pointer"
                  >
                    <X size={12} />
                  </button>
                </div>
              )}
            </div>
          )}

          <textarea
            rows={compact ? 2 : 3}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              if (
                e.key === "Enter" &&
                !e.shiftKey &&
                !e.nativeEvent.isComposing &&
                e.keyCode !== 229
              ) {
                e.preventDefault();
                handleSubmit();
              } else if (e.key === "ArrowUp" && !input && lastSentPrompt) {
                e.preventDefault();
                setInput(lastSentPrompt);
              }
            }}
            placeholder="提问、操控真机或分析抓包（输入 / 呼出快捷命令，Enter 发送）..."
            className="w-full px-3 pt-2 pb-1 bg-transparent resize-none text-[12.5px] text-slate-800 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none selectable-text"
          />

          <div className="px-2 pb-2 pt-1 flex flex-wrap items-center justify-between gap-1.5">
            <div className="flex flex-wrap items-center gap-1 text-[11px]">
              {/* 1. Engine Selector */}
              <select
                value={selectedCli}
                onChange={(e) => {
                  setSelectedCli(e.target.value);
                  setSelectedModel("default");
                  setCustomModelMode(false);
                }}
                title="切换 AI 引擎"
                className="px-2 py-1 rounded-lg bg-slate-100 dark:bg-slate-800/90 text-slate-800 dark:text-slate-200 font-medium focus:outline-none cursor-pointer"
              >
                {clis.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.installed ? "● " : "○ "}
                    {c.name}
                  </option>
                ))}
              </select>

              {/* 2. Active Provider Pill (1-click opens Provider Center!) */}
              <button
                type="button"
                onClick={() => onOpenHub(selectedCli)}
                title="点击切换或添加该引擎的 API 供应商"
                className="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-700 dark:text-emerald-300 font-medium max-w-[118px] truncate cursor-pointer"
              >
                <Plug size={11} className="shrink-0" />
                <span className="truncate">{activeProviderName}</span>
              </button>

              {/* 3. Model Selector */}
              {customModelMode ? (
                <div className="flex items-center gap-1">
                  <input
                    autoFocus
                    value={selectedModel === "default" ? "" : selectedModel}
                    onChange={(e) =>
                      setSelectedModel(e.target.value || "default")
                    }
                    placeholder="输入模型 ID..."
                    className="w-28 px-2 py-0.5 rounded-lg bg-slate-100 dark:bg-slate-800 border border-blue-500 font-mono-code text-[11px]"
                  />
                  <button
                    onClick={() => {
                      setCustomModelMode(false);
                      setSelectedModel("default");
                    }}
                    data-tip="切回模型下拉选择"
                    className="text-slate-400 hover:text-slate-600 cursor-pointer"
                  >
                    <X size={12} />
                  </button>
                </div>
              ) : (
                <select
                  value={selectedModel}
                  onChange={(e) => {
                    if (e.target.value === "__custom__") {
                      setCustomModelMode(true);
                      setSelectedModel("");
                    } else {
                      setSelectedModel(e.target.value);
                    }
                  }}
                  title="选择模型"
                  className="max-w-[140px] px-2 py-1 rounded-lg bg-slate-100 dark:bg-slate-800/90 text-slate-700 dark:text-slate-200 truncate focus:outline-none cursor-pointer"
                >
                  {mergedModels.map((m) => (
                    <option key={m.id} value={m.id}>
                      {m.label}
                    </option>
                  ))}
                  <option value="__custom__">自定义模型...</option>
                </select>
              )}

              {/* 4. Thinking Effort */}
              {activeCliInfo?.supports_effort !== false && (
                <select
                  value={selectedEffort}
                  onChange={(e) => setSelectedEffort(e.target.value)}
                  title="思考强度"
                  className="px-2 py-1 rounded-lg bg-indigo-500/10 text-indigo-700 dark:text-indigo-300 font-medium focus:outline-none cursor-pointer"
                >
                  {EFFORT_LEVELS.map((lv) => (
                    <option key={lv.id} value={lv.id}>
                      {lv.label}
                    </option>
                  ))}
                </select>
              )}

              {/* 5. Target Phone + 1-Click Live Screenshot Attachment */}
              <select
                value={targetDevice}
                onChange={(e) => setTargetDevice(e.target.value)}
                title="指定目标真机"
                className="max-w-[96px] px-1.5 py-1 rounded-lg bg-slate-100 dark:bg-slate-800/90 text-slate-600 dark:text-slate-300 truncate focus:outline-none cursor-pointer"
              >
                <option value="">自动真机</option>
                {devices.map((d) => (
                  <option
                    key={d.id}
                    value={`${d.alias} (${d.platform} ${d.id})`}
                  >
                    {d.online ? "🟢" : "⚪"} {d.alias}
                  </option>
                ))}
              </select>

              <button
                type="button"
                onClick={onCaptureDeviceImage}
                data-tip="截取真机屏幕：一键抓取当前手机画面发给 AI 分析"
                className="p-1.5 rounded-lg bg-slate-100 dark:bg-slate-800/90 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-600 dark:text-slate-300 cursor-pointer"
              >
                <Camera size={13} />
              </button>
            </div>

            {busy ? (
              <button
                onClick={onStop}
                data-tip="立即停止当前轮 AI 推理"
                className="flex items-center gap-1 px-2.5 py-1 rounded-xl bg-rose-600 hover:bg-rose-500 text-white text-[11.5px] font-medium cursor-pointer"
              >
                <Square size={11} /> 停止
              </button>
            ) : (
              <button
                onClick={handleSubmit}
                disabled={!input.trim()}
                data-tip="发送给 AI 逆向台 (Enter)"
                className="w-7 h-7 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-35 text-white flex items-center justify-center cursor-pointer transition-colors"
              >
                <ArrowUp size={15} />
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
