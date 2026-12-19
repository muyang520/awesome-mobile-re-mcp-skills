import React, { useCallback, useEffect, useRef, useState } from "react";
import { api, events } from "./lib/tauri";
import {
  Sidebar,
  type MainTab,
  type RightPanelMode,
  type ThemeMode,
} from "./components/Sidebar";
import { DevicesView } from "./components/DevicesView";
import { TrafficView } from "./components/TrafficView";
import { RightDock } from "./components/RightDock";
import { AiHubModal } from "./components/AiHubModal";
import { GlobalTooltip } from "./components/GlobalTooltip";
import {
  LiveBreakpointModal,
  ProxyConfigModal,
  type ProxyConfigTab,
} from "./components/ProxyConfigModal";
import {
  AboutModal,
  CacheCleanerModal,
  CertQrModal,
  EnvCheckModal,
  ShortcutsModal,
} from "./components/Modals";
import type {
  AiHubOverview,
  AiTimelineBlock,
  AttachedPacketContext,
  ChatMessage,
  ConversationSummary,
  FleetDevice,
  OfficialCliInfo,
  PendingBreakpointItem,
  ProxyStatus,
  TrafficFlow,
} from "./types";

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<MainTab>("devices");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [rightMode, setRightMode] = useState<RightPanelMode>("ai");
  const [rightWidth, setRightWidth] = useState(475);
  const [rightSplitPct, setRightSplitPct] = useState(44);
  const [themeMode, setThemeMode] = useState<ThemeMode>("system");
  const [appSettings, setAppSettings] = useState<Record<string, any>>({});

  const saveSettings = useCallback((updates: Record<string, any>) => {
    setAppSettings((prev) => ({ ...prev, ...updates }));
    api.appSaveSettings(updates).catch(() => {});
  }, []);

  // Core live states
  const [devices, setDevices] = useState<FleetDevice[]>([]);
  const [proxyStatus, setProxyStatus] = useState<ProxyStatus | null>(null);
  const [flows, setFlows] = useState<TrafficFlow[]>([]);
  const [trafficClearSeq, setTrafficClearSeq] = useState(0);
  const [mcpUrl, setMcpUrl] = useState("http://127.0.0.1:18099/mcp");

  // Right Toolbox incoming payload from TrafficView
  const [toolboxInput, setToolboxInput] = useState<{
    text: string;
    seq: number;
  } | null>(null);

  // AI Hub & Conversation History states
  const [clis, setClis] = useState<OfficialCliInfo[]>([]);
  const [aiHub, setAiHub] = useState<AiHubOverview | null>(null);
  const [hubModalEngine, setHubModalEngine] = useState<string | null>(null);

  const [selectedCli, setSelectedCli] = useState("claude");
  const [selectedModel, setSelectedModel] = useState("default");
  const [selectedEffort, setSelectedEffort] = useState("medium");
  const [targetDevice, setTargetDevice] = useState("");

  // Active Conversation + History List
  const [conversations, setConversations] = useState<ConversationSummary[]>([]);
  const [includeAllNativeHistory, setIncludeAllNativeHistory] = useState(false);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [activeConvId, setActiveConvId] = useState(
    () => `conv-${Date.now()}`
  );
  const [activeConvTitle, setActiveConvTitle] = useState("新逆向对话");
  const [activeConvPinned, setActiveConvPinned] = useState(false);
  const [activeConvCreatedAt, setActiveConvCreatedAt] = useState(() =>
    Date.now()
  );
  const [activeCliSessionId, setActiveCliSessionId] = useState("");

  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [aiBusy, setAiBusy] = useState(false);
  const [attachedPacket, setAttachedPacket] =
    useState<AttachedPacketContext | null>(null);
  const [attachedImage, setAttachedImage] = useState<{
    path: string;
    label: string;
  } | null>(null);

  // Refs for persisting active conversation cleanly when turn finishes
  const convMetaRef = useRef({
    id: activeConvId,
    title: activeConvTitle,
    pinned: activeConvPinned,
    createdAt: activeConvCreatedAt,
    cli: selectedCli,
    model: selectedModel,
    effort: selectedEffort,
    cliSessionId: activeCliSessionId,
    targetDevice,
  });
  useEffect(() => {
    convMetaRef.current = {
      id: activeConvId,
      title: activeConvTitle,
      pinned: activeConvPinned,
      createdAt: activeConvCreatedAt,
      cli: selectedCli,
      model: selectedModel,
      effort: selectedEffort,
      cliSessionId: activeCliSessionId,
      targetDevice,
    };
  }, [
    activeConvId,
    activeConvTitle,
    activeConvPinned,
    activeConvCreatedAt,
    selectedCli,
    selectedModel,
    selectedEffort,
    activeCliSessionId,
    targetDevice,
  ]);

  // Modals & Toast
  const [activeModal, setActiveModal] = useState<
    null | "cert" | "cache" | "env" | "shortcuts" | "about"
  >(null);
  const [proxyConfigModal, setProxyConfigModal] = useState<{
    tab: ProxyConfigTab;
    host?: string;
    path?: string;
    url?: string;
  } | null>(null);
  const [pendingBreakpoints, setPendingBreakpoints] = useState<
    PendingBreakpointItem[]
  >([]);
  const [toast, setToast] = useState<{ text: string; isErr?: boolean } | null>(
    null
  );

  const notify = useCallback((text: string, isErr = false) => {
    setToast({ text, isErr });
    setTimeout(() => {
      setToast((cur) => (cur?.text === text ? null : cur));
    }, 3600);
  }, []);

  const updateMainTab = useCallback(
    (tab: MainTab) => {
      setActiveTab(tab);
      saveSettings({ active_main_tab: tab });
    },
    [saveSettings]
  );

  const updateSidebarCollapsed = useCallback(
    (val: boolean | ((prev: boolean) => boolean)) => {
      setSidebarCollapsed((prev) => {
        const next = typeof val === "function" ? val(prev) : val;
        saveSettings({ sidebar_collapsed: next });
        return next;
      });
    },
    [saveSettings]
  );

  const updateRightMode = useCallback(
    (val: RightPanelMode | ((prev: RightPanelMode) => RightPanelMode)) => {
      setRightMode((prev) => {
        const next = typeof val === "function" ? val(prev) : val;
        saveSettings({ right_dock_mode: next });
        return next;
      });
    },
    [saveSettings]
  );

  const toggleRightTool = useCallback(
    (tool: "ai" | "toolbox" | "split") => {
      updateRightMode((cur) => (cur === tool ? "closed" : tool));
    },
    [updateRightMode]
  );

  useEffect(() => {
    const root = document.documentElement;
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const apply = () => {
      const isDark =
        themeMode === "dark" || (themeMode === "system" && mq.matches);
      root.classList.toggle("dark", isDark);
    };
    apply();
    mq.addEventListener("change", apply);
    return () => mq.removeEventListener("change", apply);
  }, [themeMode]);

  const cycleTheme = () => {
    setThemeMode((prev) => {
      const next: ThemeMode =
        prev === "system" ? "light" : prev === "light" ? "dark" : "system";
      saveSettings({ theme_mode: next });
      return next;
    });
  };

  const refreshDevices = useCallback(async () => {
    try {
      const list = await api.discoverDevices();
      setDevices(list);
    } catch {}
  }, []);

  const refreshProxy = useCallback(async () => {
    try {
      const st = await api.proxyStatus();
      setProxyStatus(st);
    } catch {}
  }, []);

  const refreshHubAndHistory = useCallback(
    async (incNative?: boolean) => {
      try {
        const useInc =
          incNative !== undefined ? incNative : includeAllNativeHistory;
        const [hubData, convList, cliRes] = await Promise.all([
          api.aiHubOverview(),
          api.aiConversationsList(useInc),
          api.aiRefreshClis(),
        ]);
        setAiHub(hubData);
        setConversations(convList);
        if (cliRes?.clis) setClis(cliRes.clis);
      } catch {}
    },
    [includeAllNativeHistory]
  );

  const persistSnapshot = useCallback(
    async (msgs: ChatMessage[], overrideSessionId?: string) => {
      if (!msgs || msgs.length === 0) return;
      const meta = convMetaRef.current;
      const sid = overrideSessionId ?? meta.cliSessionId;
      const provId =
        aiHub?.active_providers?.[meta.cli] || `native-${meta.cli}`;
      try {
        const saved = await api.aiConversationSave({
          id: meta.id.startsWith("native-") ? `conv-${Date.now()}` : meta.id,
          title: meta.title,
          pinned: meta.pinned,
          created_at: meta.createdAt,
          updated_at: Date.now(),
          cli: meta.cli,
          provider_id: provId,
          model: meta.model,
          effort: meta.effort,
          cli_session_id: sid,
          target_device: meta.targetDevice,
          source: "muscrcpy",
          messages: msgs,
        });
        if (saved?.id && saved.id !== meta.id) {
          setActiveConvId(saved.id);
        }
        if (saved?.title) {
          setActiveConvTitle(saved.title);
        }
        const list = await api.aiConversationsList(includeAllNativeHistory);
        setConversations(list);
      } catch {}
    },
    [aiHub, includeAllNativeHistory]
  );

  useEffect(() => {
    (async () => {
      try {
        const boot = await api.getBootstrap();
        const cfg: Record<string, any> = boot.settings || {};
        setAppSettings(cfg);
        if (
          cfg.theme_mode === "system" ||
          cfg.theme_mode === "light" ||
          cfg.theme_mode === "dark"
        ) {
          setThemeMode(cfg.theme_mode);
        }
        if (typeof cfg.sidebar_collapsed === "boolean") {
          setSidebarCollapsed(cfg.sidebar_collapsed);
        }
        if (cfg.active_main_tab === "devices" || cfg.active_main_tab === "traffic") {
          setActiveTab(cfg.active_main_tab);
        }
        if (
          cfg.right_dock_mode === "closed" ||
          cfg.right_dock_mode === "ai" ||
          cfg.right_dock_mode === "toolbox" ||
          cfg.right_dock_mode === "split"
        ) {
          setRightMode(cfg.right_dock_mode);
        }
        if (typeof cfg.right_dock_width === "number" && cfg.right_dock_width >= 380) {
          setRightWidth(cfg.right_dock_width);
        }
        if (typeof cfg.right_dock_split_pct === "number") {
          setRightSplitPct(cfg.right_dock_split_pct);
        }
        if (typeof cfg.ai_selected_model === "string" && cfg.ai_selected_model) {
          setSelectedModel(cfg.ai_selected_model);
        }
        if (typeof cfg.ai_selected_effort === "string" && cfg.ai_selected_effort) {
          setSelectedEffort(cfg.ai_selected_effort);
        }
        if (typeof cfg.ai_target_device === "string") {
          setTargetDevice(cfg.ai_target_device);
        }
        if (typeof cfg.ai_include_all_native_history === "boolean") {
          setIncludeAllNativeHistory(cfg.ai_include_all_native_history);
        }

        if (boot.mcp_url) setMcpUrl(boot.mcp_url);
        if (boot.devices) setDevices(boot.devices);
        if (boot.proxy) setProxyStatus(boot.proxy);
        if (boot.ai_hub) {
          setAiHub(boot.ai_hub);
          if (boot.ai_hub.active_engine) {
            setSelectedCli(boot.ai_hub.active_engine);
          }
        }
        if (typeof cfg.ai_active_engine === "string" && cfg.ai_active_engine) {
          setSelectedCli(cfg.ai_active_engine);
        }
        if (boot.conversations) setConversations(boot.conversations);
        const cliList: OfficialCliInfo[] = boot.ai?.clis || [];
        setClis(cliList);
        if (!boot.ai_hub?.active_engine && !cfg.ai_active_engine) {
          const firstInstalled = cliList.find((c) => c.installed);
          if (firstInstalled) {
            setSelectedCli(firstInstalled.id);
          }
        }
        const initialFlows = await api.trafficList(600);
        setFlows(initialFlows);
      } catch {}
    })();

    const timer = setInterval(() => {
      refreshProxy();
    }, 2500);
    return () => clearInterval(timer);
  }, [refreshProxy]);

  // Subscribe to real-time Rust MuProxy packet stream & AI chronological stream events
  useEffect(() => {
    let disposed = false;

    const unlistenTrafficProm = events.onTrafficFlows((batch) => {
      if (disposed) return;
      setFlows((prev) => {
        const next = [...prev, ...batch];
        return next.length > 3000 ? next.slice(next.length - 3000) : next;
      });
    });

    const unlistenBpProm = events.onTrafficBreakpoints((pending) => {
      if (disposed) return;
      setPendingBreakpoints(pending);
    });

    const unlistenInjectProm = events.onAiInjectUserTurn((payload) => {
      if (disposed || !payload) return;
      setRightMode((cur) => (cur === "closed" ? "ai" : cur));
      const now = Date.now();
      const userMsg: ChatMessage = {
        id: `u-${now}`,
        role: "user",
        content: payload.prompt || "",
      };
      const asstMsg: ChatMessage = {
        id: `a-${now + 1}`,
        role: "assistant",
        content: "",
        blocks: [],
        cli: payload.cli || "claude",
        model: payload.model || "default",
        effort: payload.effort || "low",
        startedAt: now,
        liveStatus: "正在唤醒引擎...",
        streaming: true,
      };
      setMessages((prev) => [...prev, userMsg, asstMsg]);
      setAiBusy(true);
    });

    const unlistenAiProm = events.onAiEvent((ev) => {
      if (disposed || !ev || !ev.kind) return;

      if (ev.kind === "session_init" && ev.session_id) {
        setActiveCliSessionId(String(ev.session_id));
      }
      if (ev.kind === "turn_done" && ev.session_id) {
        setActiveCliSessionId(String(ev.session_id));
      }

      setMessages((prev) => {
        if (prev.length === 0) return prev;
        const copy = [...prev];
        const lastIdx = copy.length - 1;
        const last = copy[lastIdx];
        if (!last || last.role !== "assistant") return prev;

        const blocks: AiTimelineBlock[] = [...(last.blocks || [])];
        const nextMsg: ChatMessage = { ...last, blocks };

        switch (ev.kind) {
          case "status": {
            nextMsg.liveStatus = ev.detail || ev.phase || nextMsg.liveStatus;
            break;
          }
          case "session_init": {
            if (ev.model) nextMsg.model = ev.model;
            if (Array.isArray(ev.mcp_servers)) {
              nextMsg.mcpConnected = ev.mcp_servers
                .filter((s: any) => s?.status === "connected")
                .map((s: any) => String(s.name));
            }
            nextMsg.liveStatus = "MCP 已挂载，正在生成响应...";
            break;
          }
          case "thinking_tokens": {
            nextMsg.thinkingTokens = Number(ev.tokens || 0);
            break;
          }
          case "thinking_block_start": {
            if (blocks[blocks.length - 1]?.kind !== "thinking") {
              blocks.push({
                kind: "thinking",
                id: `th-${Date.now()}-${blocks.length}`,
                text: "",
              });
            }
            break;
          }
          case "thinking_delta": {
            const delta = String(ev.text || "");
            if (!delta) break;
            const tail = blocks[blocks.length - 1];
            if (tail && tail.kind === "thinking") {
              blocks[blocks.length - 1] = { ...tail, text: tail.text + delta };
            } else {
              blocks.push({
                kind: "thinking",
                id: `th-${Date.now()}-${blocks.length}`,
                text: delta,
              });
            }
            break;
          }
          case "text_block_start": {
            const tail = blocks[blocks.length - 1];
            if (!tail || tail.kind !== "text") {
              blocks.push({
                kind: "text",
                id: `tx-${Date.now()}-${blocks.length}`,
                text: "",
              });
            }
            break;
          }
          case "text_delta": {
            const delta = String(ev.text || "");
            if (!delta) break;
            nextMsg.content = (nextMsg.content || "") + delta;
            const tail = blocks[blocks.length - 1];
            if (tail && tail.kind === "text") {
              blocks[blocks.length - 1] = { ...tail, text: tail.text + delta };
            } else {
              blocks.push({
                kind: "text",
                id: `tx-${Date.now()}-${blocks.length}`,
                text: delta,
              });
            }
            break;
          }
          case "tool_start":
          case "tool_call": {
            const tid = String(ev.tool_id || `tool-${Date.now()}`);
            const tname = String(ev.tool_name || "tool");
            nextMsg.liveStatus = `正在调用 ${tname.replace(
              /^mcp__muscrcpy[-_]mcp__/,
              ""
            )}...`;
            const existingIdx = blocks.findIndex(
              (b) => b.kind === "tool" && b.tool.id === tid
            );
            if (existingIdx >= 0) {
              const cur = blocks[existingIdx] as Extract<
                AiTimelineBlock,
                { kind: "tool" }
              >;
              blocks[existingIdx] = {
                ...cur,
                tool: {
                  ...cur.tool,
                  name: tname,
                  input: ev.input ?? cur.tool.input,
                },
              };
            } else {
              blocks.push({
                kind: "tool",
                id: `tl-${tid}`,
                tool: {
                  id: tid,
                  name: tname,
                  input: ev.input,
                  done: false,
                },
              });
            }
            break;
          }
          case "tool_result": {
            const tid = ev.tool_id ? String(ev.tool_id) : "";
            nextMsg.liveStatus = "工具执行完毕，继续推理中...";
            for (let i = blocks.length - 1; i >= 0; i--) {
              const b = blocks[i];
              if (b.kind === "tool" && (!tid || b.tool.id === tid)) {
                blocks[i] = {
                  ...b,
                  tool: {
                    ...b.tool,
                    done: true,
                    isError: Boolean(ev.is_error),
                    resultPreview: ev.preview || b.tool.resultPreview,
                  },
                };
                if (tid) break;
              }
            }
            break;
          }
          case "error": {
            const errTxt = `**[执行提示]** ${ev.message || "未知错误"}`;
            nextMsg.isError = true;
            nextMsg.content = nextMsg.content
              ? `${nextMsg.content}\n\n${errTxt}`
              : errTxt;
            blocks.push({
              kind: "text",
              id: `err-${Date.now()}`,
              text: errTxt,
            });
            break;
          }
          case "turn_done": {
            nextMsg.streaming = false;
            nextMsg.durationMs =
              ev.duration_ms ??
              (nextMsg.startedAt ? Date.now() - nextMsg.startedAt : undefined);
            for (let i = 0; i < blocks.length; i++) {
              const b = blocks[i];
              if (b.kind === "tool" && !b.tool.done) {
                blocks[i] = { ...b, tool: { ...b.tool, done: true } };
              }
            }
            if (blocks.length === 0 && ev.stopped) {
              const stopNote = "_(已手动停止当前轮推理)_";
              nextMsg.content = stopNote;
              blocks.push({
                kind: "text",
                id: `stop-${Date.now()}`,
                text: stopNote,
              });
            }
            copy[lastIdx] = nextMsg;
            // Auto-save conversation snapshot to persistent history!
            setTimeout(() => {
              persistSnapshot(
                copy,
                ev.session_id ? String(ev.session_id) : undefined
              );
            }, 50);
            return copy;
          }
        }

        copy[lastIdx] = nextMsg;
        return copy;
      });

      if (ev.kind === "turn_done") {
        setAiBusy(false);
      }
    });

    return () => {
      disposed = true;
      unlistenTrafficProm.then((fn) => fn());
      unlistenBpProm.then((fn) => fn());
      unlistenInjectProm.then((fn) => fn());
      unlistenAiProm.then((fn) => fn());
    };
  }, [persistSnapshot]);

  const clearAllTrafficByShortcut = useCallback(async () => {
    try {
      const r = await api.trafficClear(true);
      setFlows([]);
      setTrafficClearSeq((s) => s + 1);
      notify(
        `已清空抓包区域记录并销毁 ${r.removed_files} 个磁盘日志 (快捷键 Z)`
      );
    } catch (err: any) {
      notify(String(err), true);
    }
  }, [notify]);

  // Global macOS / Windows shortcuts (including `Z` to clear TrafficView packets!)
  useEffect(() => {
    const isTextEditable = (target: EventTarget | null): boolean => {
      const el =
        target instanceof HTMLElement
          ? target
          : document.activeElement instanceof HTMLElement
          ? document.activeElement
          : null;
      if (!el) return false;
      if (el.isContentEditable) return true;
      const tag = el.tagName;
      if (tag === "TEXTAREA" || tag === "SELECT") return true;
      if (tag === "INPUT") {
        const type = ((el as HTMLInputElement).type || "text").toLowerCase();
        return !["checkbox", "radio", "button", "range", "submit"].includes(
          type
        );
      }
      return Boolean(el.closest("[contenteditable='true']"));
    };

    const onKey = (e: KeyboardEvent) => {
      if (e.isComposing || e.keyCode === 229) return;

      if (e.key === "Escape") {
        if (proxyConfigModal) {
          e.preventDefault();
          setProxyConfigModal(null);
          return;
        }
        if (hubModalEngine) {
          e.preventDefault();
          setHubModalEngine(null);
          return;
        }
        if (activeModal) {
          e.preventDefault();
          setActiveModal(null);
          return;
        }
        if (historyOpen) {
          e.preventDefault();
          setHistoryOpen(false);
          return;
        }
      }

      const k = e.key.toLowerCase();
      const meta = e.metaKey || e.ctrlKey;

      // Press `Z` (or `⌘+Z`/`Ctrl+Z` when NOT focused in a text input) in TrafficView -> clear packet records!
      if (
        k === "z" &&
        !e.altKey &&
        !e.shiftKey &&
        activeTab === "traffic" &&
        !activeModal &&
        !proxyConfigModal &&
        pendingBreakpoints.length === 0 &&
        !hubModalEngine &&
        !isTextEditable(e.target)
      ) {
        e.preventDefault();
        clearAllTrafficByShortcut();
        return;
      }

      if (!meta) return;
      if (k === "b") {
        e.preventDefault();
        updateSidebarCollapsed((v) => !v);
      } else if (k === "j") {
        e.preventDefault();
        toggleRightTool("ai");
      } else if (k === "e" || k === "3") {
        e.preventDefault();
        toggleRightTool("toolbox");
      } else if (k === "1") {
        e.preventDefault();
        updateMainTab("devices");
      } else if (k === "2") {
        e.preventDefault();
        updateMainTab("traffic");
      } else if (k === "r") {
        e.preventDefault();
        refreshDevices();
        notify("已刷新设备列表");
      } else if (k === "t") {
        e.preventDefault();
        api
          .tileMirrors([])
          .then((r) => {
            notify(`已一键平铺 ${r.count} 台设备`);
            refreshDevices();
          })
          .catch((err) => notify(String(err), true));
      } else if (k === "k") {
        e.preventDefault();
        updateMainTab("traffic");
        setTimeout(() => {
          document.getElementById("traffic-search-input")?.focus();
        }, 50);
      } else if (k === "/") {
        e.preventDefault();
        setActiveModal((m) => (m === "shortcuts" ? null : "shortcuts"));
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [
    activeTab,
    activeModal,
    proxyConfigModal,
    pendingBreakpoints.length,
    hubModalEngine,
    historyOpen,
    clearAllTrafficByShortcut,
    refreshDevices,
    notify,
    toggleRightTool,
    updateMainTab,
    updateSidebarCollapsed,
  ]);

  const ensureAiVisible = () => {
    updateRightMode((cur) => (cur === "split" ? "split" : "ai"));
  };

  const ensureToolboxVisible = () => {
    updateRightMode((cur) => (cur === "split" ? "split" : "toolbox"));
  };

  const startFreshConversation = async () => {
    await api.aiResetSession();
    const freshId = `conv-${Date.now()}`;
    setActiveConvId(freshId);
    setActiveConvTitle("新逆向对话");
    setActiveConvPinned(false);
    setActiveConvCreatedAt(Date.now());
    setActiveCliSessionId("");
    setMessages([]);
    setAiBusy(false);
    setHistoryOpen(false);
    notify("已开启全新 AI 逆向会话");
  };

  const loadHistoricalConversation = async (convId: string) => {
    try {
      if (aiBusy) {
        await api.aiStopTurn();
        setAiBusy(false);
      }
      const rec = await api.aiConversationLoad(convId);
      setActiveConvId(rec.id);
      setActiveConvTitle(rec.title || "历史会话");
      setActiveConvPinned(Boolean(rec.pinned));
      setActiveConvCreatedAt(rec.created_at || Date.now());
      setActiveCliSessionId(rec.cli_session_id || "");
      if (rec.cli) setSelectedCli(rec.cli);
      if (rec.model) setSelectedModel(rec.model);
      if (rec.effort) setSelectedEffort(rec.effort);
      setMessages(rec.messages || []);
      setHistoryOpen(false);
      notify(`已载入「${rec.title}」，直接输入即可无缝接上继续对话`);
    } catch (e: any) {
      notify(String(e), true);
    }
  };

  const deleteHistoricalConversation = async (convId: string) => {
    try {
      await api.aiConversationDelete(convId);
      if (convId === activeConvId) {
        await startFreshConversation();
      }
      const list = await api.aiConversationsList(includeAllNativeHistory);
      setConversations(list);
      notify("已物理删除该历史会话文件");
    } catch (e: any) {
      notify(String(e), true);
    }
  };

  const renameOrPinConversation = async (
    convId: string,
    title?: string,
    pinned?: boolean
  ) => {
    try {
      const updated = await api.aiConversationRename(convId, title, pinned);
      if (convId === activeConvId || updated.id === activeConvId) {
        if (title !== undefined) setActiveConvTitle(updated.title);
        if (pinned !== undefined) setActiveConvPinned(updated.pinned);
      }
      const list = await api.aiConversationsList(includeAllNativeHistory);
      setConversations(list);
    } catch (e: any) {
      notify(String(e), true);
    }
  };

  const clearAllUnpinnedHistory = async () => {
    try {
      const res = await api.aiConversationsClear(includeAllNativeHistory);
      const list = await api.aiConversationsList(includeAllNativeHistory);
      setConversations(list);
      if (!activeConvPinned) {
        await startFreshConversation();
      }
      notify(`已彻底清空 ${res.deleted_count} 条历史会话`);
    } catch (e: any) {
      notify(String(e), true);
    }
  };

  const captureDeviceImageForComposer = async () => {
    try {
      const onlineDev = devices.find((d) => d.online);
      const res = await api.screenObserve(onlineDev?.id, false);
      if (res.ok && res.screenshot_path) {
        setAttachedImage({
          path: res.screenshot_path,
          label: `${res.alias || res.platform}`,
        });
        notify(`已截取 ${res.alias || "真机"} 屏幕并附加到输入框`);
      } else {
        notify("未能获取到真机截图，请确认手机在线", true);
      }
    } catch (e: any) {
      notify(String(e), true);
    }
  };

  const exportCurrentMarkdown = async () => {
    if (messages.length === 0) return;
    const lines = [
      `# ${activeConvTitle}`,
      `> 导出自 MuScrcpy v2.0 AI 逆向工作台 · 引擎: ${selectedCli} · 时间: ${new Date().toLocaleString()}`,
      "",
    ];
    for (const m of messages) {
      if (m.role === "user") {
        lines.push(`## 🧑 提问\n\n${m.content}\n`);
      } else {
        lines.push(`## 🤖 AI 逆向分析 (${m.model || selectedCli})\n\n${m.content}\n`);
      }
    }
    try {
      const res = await api.aiExportMarkdown(activeConvTitle, lines.join("\n"));
      notify(`逆向分析报告已导出至桌面: ${res.path}`);
    } catch (e: any) {
      notify(String(e), true);
    }
  };

  const sendAiPrompt = async (
    promptText: string,
    overridePacket?: AttachedPacketContext | null
  ) => {
    const pkt = overridePacket !== undefined ? overridePacket : attachedPacket;
    const img = attachedImage;
    ensureAiVisible();
    setHistoryOpen(false);

    const now = Date.now();
    const userMsg: ChatMessage = {
      id: `u-${now}`,
      role: "user",
      content: promptText,
      attachedPacketTitle:
        pkt?.title || (img ? `真机截图 (${img.label})` : undefined),
    };
    const asstMsg: ChatMessage = {
      id: `a-${now + 1}`,
      role: "assistant",
      content: "",
      blocks: [],
      cli: selectedCli,
      model: selectedModel,
      effort: selectedEffort,
      startedAt: now,
      liveStatus: "正在连接 AI 引擎...",
      streaming: true,
    };

    const prevHistoryForStateless = messages.map((m) => ({
      role: m.role,
      content: m.content,
    }));
    const nextMsgs = [...messages, userMsg, asstMsg];

    setMessages(nextMsgs);
    setAttachedPacket(null);
    setAttachedImage(null);
    setAiBusy(true);

    // Save initial user prompt immediately so conversation appears in history right away
    persistSnapshot([...messages, userMsg]);

    try {
      await api.aiSendTurn({
        cli: selectedCli,
        prompt: promptText,
        model: selectedModel,
        effort: selectedEffort,
        target_device: targetDevice,
        context_packet: pkt?.summaryPrompt,
        image_path: img?.path,
        resume_session_id: activeCliSessionId || undefined,
        history_messages: prevHistoryForStateless,
      });
    } catch (err: any) {
      setAiBusy(false);
      setMessages((prev) => {
        const copy = [...prev];
        const last = copy[copy.length - 1];
        if (last && last.role === "assistant") {
          const errStr = String(err);
          copy[copy.length - 1] = {
            ...last,
            streaming: false,
            isError: true,
            content: errStr,
            blocks: [{ kind: "text", id: `err-${Date.now()}`, text: errStr }],
          };
        }
        return copy;
      });
    }
  };

  const handleAttachPacketToAi = (
    ctx: AttachedPacketContext,
    autoPrompt?: string
  ) => {
    ensureAiVisible();
    if (autoPrompt) {
      sendAiPrompt(autoPrompt, ctx);
    } else {
      setAttachedPacket(ctx);
      notify(`已将报文 ${ctx.flowId} 附加至右侧 AI 逆向台`);
    }
  };

  const handleSendToToolbox = (payload: string, label?: string) => {
    if (!payload.trim()) {
      notify(
        "该报文暂无可提取载荷，也可鼠标划选任意字段后再点「送编码箱」",
        true
      );
      return;
    }
    ensureToolboxVisible();
    setToolboxInput({ text: payload, seq: Date.now() });
    notify(`已提取${label ? ` (${label})` : ""}送入右侧编码签名箱并自动解析`);
  };

  const onlineCount = devices.filter((d) => d.online).length;
  const mirroringCount = devices.filter((d) => d.mirroring).length;

  return (
    <div className="h-screen w-screen flex overflow-hidden bg-white dark:bg-[#0f1115] text-slate-900 dark:text-slate-100">
      <Sidebar
        activeTab={activeTab}
        setActiveTab={updateMainTab}
        collapsed={sidebarCollapsed}
        setCollapsed={updateSidebarCollapsed}
        rightMode={rightMode}
        onToggleRightTool={toggleRightTool}
        onlineCount={onlineCount}
        mirroringCount={mirroringCount}
        flowCount={flows.length}
        proxyStatus={proxyStatus}
        mcpUrl={mcpUrl}
        themeMode={themeMode}
        cycleTheme={cycleTheme}
        onOpenModal={(m) => {
          if (m === "aihub") setHubModalEngine(selectedCli);
          else setActiveModal(m);
        }}
      />

      <main className="flex-1 min-w-0 h-full overflow-hidden relative">
        <div
          className={`h-full w-full ${
            activeTab === "devices" ? "block" : "hidden"
          }`}
        >
          <DevicesView
            devices={devices}
            onRefresh={refreshDevices}
            onNotify={notify}
            onSendToAi={(p) => sendAiPrompt(p)}
            savedSettings={appSettings}
            onSaveSettings={saveSettings}
          />
        </div>

        <div
          className={`h-full w-full ${
            activeTab === "traffic" ? "block" : "hidden"
          }`}
        >
          <TrafficView
            flows={flows}
            proxyStatus={proxyStatus}
            onRefreshProxy={refreshProxy}
            onFlowsCleared={() => setFlows([])}
            onFlowsDeleted={(ids) =>
              setFlows((prev) =>
                prev.filter((f) => !ids.includes(f.flow_id || f.id || ""))
              )
            }
            onOpenCertQr={() => setActiveModal("cert")}
            onOpenProxyConfig={(tab = "general", prefill) =>
              setProxyConfigModal({
                tab,
                host: prefill?.host,
                path: prefill?.path,
                url: prefill?.url,
              })
            }
            onAttachPacketToAi={handleAttachPacketToAi}
            onSendToToolbox={handleSendToToolbox}
            onNotify={notify}
            isActiveView={activeTab === "traffic"}
            clearSelectionSeq={trafficClearSeq}
            savedSettings={appSettings}
            onSaveSettings={saveSettings}
          />
        </div>
      </main>

      <div className={rightMode === "closed" ? "hidden" : "h-full flex"}>
        <RightDock
          mode={rightMode === "closed" ? "ai" : rightMode}
          setMode={updateRightMode}
          width={rightWidth}
          onResizeWidth={setRightWidth}
          onResizeWidthCommit={(w) => saveSettings({ right_dock_width: w })}
          initialSplitTopPct={rightSplitPct}
          onSplitTopPctCommit={(pct) => {
            setRightSplitPct(pct);
            saveSettings({ right_dock_split_pct: pct });
          }}
          clis={clis}
          aiHub={aiHub}
          selectedCli={selectedCli}
          setSelectedCli={(nextCli) => {
            setSelectedCli(nextCli);
            setActiveCliSessionId("");
            saveSettings({
              ai_active_engine: nextCli,
              ai_selected_model: "default",
            });
          }}
          selectedModel={selectedModel}
          setSelectedModel={(m) => {
            setSelectedModel(m);
            saveSettings({ ai_selected_model: m });
          }}
          selectedEffort={selectedEffort}
          setSelectedEffort={(eff) => {
            setSelectedEffort(eff);
            saveSettings({ ai_selected_effort: eff });
          }}
          targetDevice={targetDevice}
          setTargetDevice={(dev) => {
            setTargetDevice(dev);
            saveSettings({ ai_target_device: dev });
          }}
          devices={devices}
          messages={messages}
          busy={aiBusy}
          attachedPacket={attachedPacket}
          onClearAttachedPacket={() => setAttachedPacket(null)}
          attachedImage={attachedImage}
          onCaptureDeviceImage={captureDeviceImageForComposer}
          onClearAttachedImage={() => setAttachedImage(null)}
          onSendPrompt={(t) => sendAiPrompt(t)}
          onStop={async () => {
            await api.aiStopTurn();
            setAiBusy(false);
          }}
          onNewChat={startFreshConversation}
          onExportMarkdown={exportCurrentMarkdown}
          onOpenHub={(eng) => setHubModalEngine(eng || selectedCli)}
          historyOpen={historyOpen}
          setHistoryOpen={(v) => {
            setHistoryOpen(v);
            if (v) refreshHubAndHistory();
          }}
          conversations={conversations}
          activeConversationId={activeConvId}
          includeAllNativeHistory={includeAllNativeHistory}
          onToggleIncludeAllNative={async (v) => {
            setIncludeAllNativeHistory(v);
            saveSettings({ ai_include_all_native_history: v });
            await refreshHubAndHistory(v);
          }}
          onSelectConversation={loadHistoricalConversation}
          onDeleteConversation={deleteHistoricalConversation}
          onRenameConversation={renameOrPinConversation}
          onClearConversations={clearAllUnpinnedHistory}
          toolboxExternalInput={toolboxInput}
          onToolboxSendToAi={(prompt) => {
            updateRightMode((cur) => (cur === "toolbox" ? "split" : cur));
            sendAiPrompt(prompt);
          }}
        />
      </div>

      {/* Built-in AI Provider, MCP, Skills & Prompt Center Modal */}
      {hubModalEngine && (
        <AiHubModal
          initialEngine={hubModalEngine}
          onClose={() => setHubModalEngine(null)}
          onChanged={async (nextEng) => {
            await refreshHubAndHistory();
            if (nextEng) {
              setSelectedCli(nextEng);
              setSelectedModel("default");
            }
          }}
          onLaunchSkillPrompt={(p) => sendAiPrompt(p)}
          onNotify={notify}
        />
      )}

      {activeModal === "cert" && (
        <CertQrModal
          proxyStatus={proxyStatus}
          onClose={() => setActiveModal(null)}
          onInstallAndroidCa={async () => {
            try {
              const r = await api.androidInstallCa();
              notify(r.message);
            } catch (e: any) {
              notify(String(e), true);
            }
          }}
        />
      )}

      {proxyConfigModal && (
        <ProxyConfigModal
          initialTab={proxyConfigModal.tab}
          prefillHost={proxyConfigModal.host}
          prefillPath={proxyConfigModal.path}
          prefillUrl={proxyConfigModal.url}
          proxyStatus={proxyStatus}
          onClose={() => setProxyConfigModal(null)}
          onSaved={refreshProxy}
          onNotify={notify}
        />
      )}

      {pendingBreakpoints.length > 0 && (
        <LiveBreakpointModal
          pendingList={pendingBreakpoints}
          onResolved={() => {
            api
              .proxyListPendingBreakpoints()
              .then(setPendingBreakpoints)
              .catch(() => setPendingBreakpoints([]));
            refreshProxy();
          }}
          onNotify={notify}
        />
      )}

      {activeModal === "cache" && (
        <CacheCleanerModal
          onClose={() => setActiveModal(null)}
          onCleaned={() => {
            setFlows([]);
            refreshProxy();
          }}
        />
      )}

      {activeModal === "env" && (
        <EnvCheckModal onClose={() => setActiveModal(null)} />
      )}

      {activeModal === "shortcuts" && (
        <ShortcutsModal onClose={() => setActiveModal(null)} />
      )}

      {activeModal === "about" && (
        <AboutModal onClose={() => setActiveModal(null)} />
      )}

      {toast && (
        <div
          className={`fixed bottom-5 left-1/2 -translate-x-1/2 z-50 px-4 py-2 rounded-full shadow-lg text-[12.5px] font-medium backdrop-blur-md border transition-all ${
            toast.isErr
              ? "bg-rose-600/95 text-white border-rose-500"
              : "bg-slate-900/90 dark:bg-slate-100/95 text-white dark:text-slate-900 border-white/10"
          }`}
        >
          {toast.text}
        </div>
      )}

      <GlobalTooltip />
    </div>
  );
};

export default App;
