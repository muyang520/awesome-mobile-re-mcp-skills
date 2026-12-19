import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import {
  Play,
  Square,
  Search,
  QrCode,
  Trash2,
  Sparkles,
  Wrench,
  Send,
  SplitSquareHorizontal,
  SplitSquareVertical,
  FolderTree,
  GitCompare,
  SlidersHorizontal,
  Shield,
  RotateCcw,
  Copy,
  Check,
  Lock,
  LockOpen,
  Gauge,
  Download,
  Star,
  Ban,
  PauseCircle,
  ArrowLeftRight,
  Monitor,
} from "lucide-react";
import { api } from "../lib/tauri";
import type { ProxyConfigTab } from "./ProxyConfigModal";
import type {
  AttachedPacketContext,
  FlowDetail,
  ProxyStatus,
  TrafficFlow,
} from "../types";

interface TrafficViewProps {
  flows: TrafficFlow[];
  proxyStatus: ProxyStatus | null;
  onRefreshProxy: () => Promise<void>;
  onFlowsCleared: () => void;
  onFlowsDeleted: (ids: string[]) => void;
  onOpenCertQr: () => void;
  onOpenProxyConfig: (
    tab?: ProxyConfigTab,
    prefill?: { host?: string; path?: string; url?: string }
  ) => void;
  onAttachPacketToAi: (ctx: AttachedPacketContext, autoPrompt?: string) => void;
  onSendToToolbox: (payload: string, label?: string) => void;
  onNotify: (msg: string, isErr?: boolean) => void;
  isActiveView?: boolean;
  clearSelectionSeq?: number;
  savedSettings?: Record<string, any>;
  onSaveSettings?: (updates: Record<string, any>) => void;
}

type InspectorTab =
  | "req_headers"
  | "req_body"
  | "resp_headers"
  | "resp_body"
  | "ws_frames"
  | "composer"
  | "curl";

export const TrafficView: React.FC<TrafficViewProps> = ({
  flows,
  proxyStatus,
  onRefreshProxy,
  onFlowsCleared,
  onFlowsDeleted,
  onOpenCertQr,
  onOpenProxyConfig,
  onAttachPacketToAi,
  onSendToToolbox,
  onNotify,
  isActiveView = true,
  clearSelectionSeq = 0,
  savedSettings,
  onSaveSettings,
}) => {
  const [portInput, setPortInput] = useState(
    String(proxyStatus?.port || 8080)
  );
  const [keyword, setKeyword] = useState("");
  const [methodFilter, setMethodFilter] = useState("ALL");
  const [selectedHost, setSelectedHost] = useState<string>("");
  const [showDomainTree, setShowDomainTree] = useState(false);
  const [splitVertical, setSplitVertical] = useState(false);
  const [autoScroll, setAutoScroll] = useState(true);
  const [favOnly, setFavOnly] = useState(false);
  const [favIds, setFavIds] = useState<string[]>([]);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportH, setViewportH] = useState(800);
  const tableScrollRef = useRef<HTMLDivElement | null>(null);

  // Hydrate persisted SQLite settings when loaded
  useEffect(() => {
    if (!savedSettings) return;
    if (typeof savedSettings.traffic_auto_scroll === "boolean") {
      setAutoScroll(savedSettings.traffic_auto_scroll);
    }
    if (typeof savedSettings.traffic_show_domain_tree === "boolean") {
      setShowDomainTree(savedSettings.traffic_show_domain_tree);
    }
    if (typeof savedSettings.traffic_split_vertical === "boolean") {
      setSplitVertical(savedSettings.traffic_split_vertical);
    }
    if (typeof savedSettings.traffic_method_filter === "string") {
      setMethodFilter(savedSettings.traffic_method_filter);
    }
    if (savedSettings.proxy_port) {
      setPortInput(String(savedSettings.proxy_port));
    }
    if (Array.isArray(savedSettings.traffic_favorite_ids)) {
      setFavIds(savedSettings.traffic_favorite_ids.map(String));
    }
  }, [savedSettings]);

  const toggleFavorite = (fid: string, e?: React.MouseEvent) => {
    e?.stopPropagation();
    setFavIds((prev) => {
      const next = prev.includes(fid)
        ? prev.filter((x) => x !== fid)
        : [...prev, fid];
      onSaveSettings?.({ traffic_favorite_ids: next });
      return next;
    });
  };

  const [selectedFlowId, setSelectedFlowId] = useState<string>("");
  const [detail, setDetail] = useState<FlowDetail | null>(null);
  const [activeTab, setActiveTab] = useState<InspectorTab>("req_headers");
  const [diffBaseId, setDiffBaseId] = useState<string>("");
  const [copiedCurl, setCopiedCurl] = useState(false);

  useEffect(() => {
    if (clearSelectionSeq > 0) {
      setSelectedFlowId("");
      setDetail(null);
    }
  }, [clearSelectionSeq]);

  // Composer state
  const [compMethod, setCompMethod] = useState("GET");
  const [compUrl, setCompUrl] = useState("");
  const [compHeaders, setCompHeaders] = useState("");
  const [compBody, setCompBody] = useState("");
  const [compResult, setCompResult] = useState("");
  const [replaying, setReplaying] = useState(false);

  // Group domains for ProxyPin-style left domain tree
  const domainCounts = useMemo(() => {
    const map = new Map<string, number>();
    for (const f of flows) {
      const h = f.host || "unknown";
      map.set(h, (map.get(h) || 0) + 1);
    }
    return Array.from(map.entries()).sort((a, b) => b[1] - a[1]);
  }, [flows]);

  const filteredFlows = useMemo(() => {
    const kw = keyword.trim().toLowerCase();
    return flows.filter((f) => {
      const fid = f.flow_id || f.id || "";
      if (favOnly && !favIds.includes(fid)) return false;
      if (selectedHost && f.host !== selectedHost) return false;
      if (methodFilter !== "ALL" && (f.method || "").toUpperCase() !== methodFilter)
        return false;
      if (kw) {
        const hay = `${f.method} ${f.host} ${f.full_path || f.url} ${
          f.status_code || ""
        } ${f.content_type || ""}`.toLowerCase();
        if (!hay.includes(kw)) return false;
      }
      return true;
    });
  }, [flows, favOnly, favIds, selectedHost, methodFilter, keyword]);

  const lastFlowKey =
    filteredFlows.length > 0
      ? filteredFlows[filteredFlows.length - 1]?.flow_id ||
        filteredFlows[filteredFlows.length - 1]?.id ||
        String(filteredFlows.length)
      : "";

  const ROW_HEIGHT = 31;
  const OVERSCAN = 24;

  // Auto-scroll packet list to bottom synchronously before WebKit paint whenever new packets arrive
  useLayoutEffect(() => {
    if (!autoScroll || !isActiveView) return;
    const el = tableScrollRef.current;
    if (!el) return;
    const ch = el.clientHeight || 800;
    const targetTop = Math.max(0, filteredFlows.length * ROW_HEIGHT - ch);
    el.scrollTop = el.scrollHeight || targetTop;
    setViewportH(ch);
    setScrollTop(el.scrollTop || targetTop);
  }, [filteredFlows.length, lastFlowKey, autoScroll, isActiveView]);

  const { virtualStartIdx, virtualEndIdx, topPadPx, bottomPadPx } = useMemo(() => {
    const total = filteredFlows.length;
    if (total <= 120) {
      return {
        virtualStartIdx: 0,
        virtualEndIdx: total,
        topPadPx: 0,
        bottomPadPx: 0,
      };
    }
    const start = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN);
    const count = Math.ceil((viewportH || 800) / ROW_HEIGHT) + OVERSCAN * 2;
    const end = Math.min(total, start + count);
    return {
      virtualStartIdx: start,
      virtualEndIdx: end,
      topPadPx: start * ROW_HEIGHT,
      bottomPadPx: Math.max(0, (total - end) * ROW_HEIGHT),
    };
  }, [filteredFlows.length, scrollTop, viewportH]);

  useEffect(() => {
    if (!selectedFlowId) {
      setDetail(null);
      return;
    }
    api
      .trafficDetail(selectedFlowId)
      .then((d) => {
        setDetail(d);
        setCompMethod(d.flow.method || "GET");
        setCompUrl(d.flow.url || "");
        setCompHeaders(
          Object.entries(d.request_headers || {})
            .map(([k, v]) => `${k}: ${v}`)
            .join("\n")
        );
        setCompBody(d.request_body_raw || "");
        setCompResult("");
        if ((d.flow.method || "").toUpperCase() === "WS" && d.ws_frames?.length) {
          setActiveTab("ws_frames");
        }
      })
      .catch(() => {});
  }, [selectedFlowId]);

  const toggleProxy = async () => {
    try {
      if (proxyStatus?.running) {
        await api.proxyStop();
        onNotify("MuProxy 抓包引擎已停止");
      } else {
        const p = Number(portInput) || 8080;
        const st = await api.proxyStart(p);
        onSaveSettings?.({ proxy_port: p });
        onNotify(`MuProxy 已启动 (${st.proxy_addr} · HTTP/HTTPS/WS/SOCKS5)`);
      }
      await onRefreshProxy();
    } catch (e: any) {
      onNotify(String(e), true);
    }
  };

  const handleDeleteOne = async (fid: string, e?: React.MouseEvent) => {
    e?.stopPropagation();
    try {
      const r = await api.trafficDelete([fid]);
      onFlowsDeleted([fid]);
      if (selectedFlowId === fid) {
        setSelectedFlowId("");
        setDetail(null);
      }
      onNotify(`已物理删除该条报文文件 (${r.freed_bytes} B 已粉碎)`);
    } catch (err: any) {
      onNotify(String(err), true);
    }
  };

  const handleClearAll = async () => {
    try {
      const r = await api.trafficClear(true);
      onFlowsCleared();
      setSelectedFlowId("");
      setDetail(null);
      onNotify(`已清空抓包列表并物理删除 ${r.removed_files} 个磁盘日志文件（零残留）`);
    } catch (err: any) {
      onNotify(String(err), true);
    }
  };

  const sendFlowToAi = async (flow: TrafficFlow, customTask?: string) => {
    const fid = flow.flow_id || flow.id || "";
    try {
      const d = detail?.flow?.flow_id === fid ? detail : await api.trafficDetail(fid);
      const hdrText = Object.entries(d.request_headers || {})
        .map(([k, v]) => `${k}: ${v}`)
        .join("\n");
      const summary = [
        `Flow ID: ${fid}`,
        `${d.flow.method} ${d.flow.url} (HTTP ${d.flow.status_code || "-"})`,
        `--- Request Headers ---`,
        hdrText,
        d.request_body
          ? `--- Request Body ---\n${d.request_body.slice(0, 3000)}`
          : "",
      ]
        .filter(Boolean)
        .join("\n");

      onAttachPacketToAi(
        {
          flowId: fid,
          title: `${d.flow.method} ${d.flow.host}${(d.flow.full_path || "").slice(0, 36)}`,
          summaryPrompt: summary,
        },
        customTask
      );
    } catch (err: any) {
      onNotify(String(err), true);
    }
  };

  const sendFlowToToolbox = async (flow: TrafficFlow) => {
    const fid = flow.flow_id || flow.id || "";
    try {
      const selectedTxt = window.getSelection()?.toString().trim();
      if (selectedTxt) {
        onSendToToolbox(selectedTxt, "划选字段");
        return;
      }
      const d = detail?.flow?.flow_id === fid ? detail : await api.trafficDetail(fid);
      let candidate = "";
      if (detail?.flow?.flow_id === fid) {
        if (activeTab === "req_body" && (d.request_body_raw || d.request_body)) {
          candidate = d.request_body_raw || d.request_body;
        } else if (activeTab === "resp_body" && d.response_body) {
          candidate = d.response_body;
        } else if (activeTab === "req_headers") {
          candidate = Object.entries(d.request_headers || {})
            .map(([k, v]) => `${k}: ${v}`)
            .join("\n");
        } else if (activeTab === "resp_headers") {
          candidate = Object.entries(d.response_headers || {})
            .map(([k, v]) => `${k}: ${v}`)
            .join("\n");
        }
      }
      if (!candidate) {
        const q = (d.flow.url || "").includes("?")
          ? d.flow.url.split("?").slice(1).join("?")
          : "";
        candidate =
          d.request_body_raw || q || d.response_body || d.flow.url || "";
      }
      onSendToToolbox(candidate, `${d.flow.method} ${d.flow.host}`);
    } catch (err: any) {
      onNotify(String(err), true);
    }
  };

  const runDiffWithBase = async (targetFlow: TrafficFlow) => {
    const targetId = targetFlow.flow_id || targetFlow.id || "";
    if (!diffBaseId || diffBaseId === targetId) return;
    try {
      const diff = await api.trafficDiff(diffBaseId, targetId);
      onAttachPacketToAi(
        {
          flowId: `${diffBaseId} vs ${targetId}`,
          title: `A/B 差异对比 (${diffBaseId} vs ${targetId})`,
          summaryPrompt: JSON.stringify(diff, null, 2),
        },
        `请根据这两条同接口抓包的 A/B 差异结果（flow_a=${diffBaseId}, flow_b=${targetId}），帮我区分出哪些是动态签名/时间戳/随机数参数，哪些是固定设备指纹字段，并定位签名生成逻辑。`
      );
    } catch (err: any) {
      onNotify(String(err), true);
    }
  };

  const handleReplay = async () => {
    setReplaying(true);
    try {
      const hdrMap: Record<string, string> = {};
      for (const ln of compHeaders.split("\n")) {
        const idx = ln.indexOf(":");
        if (idx > 0) {
          hdrMap[ln.slice(0, idx).trim()] = ln.slice(idx + 1).trim();
        }
      }
      const res = await api.trafficReplay(compMethod, compUrl, hdrMap, compBody);
      setCompResult(
        `HTTP ${res.flow?.status_code} · ${res.flow?.duration_ms} ms\n\n${
          res.response_body || JSON.stringify(res, null, 2)
        }`
      );
    } catch (e: any) {
      setCompResult(`[重发失败] ${String(e)}`);
    } finally {
      setReplaying(false);
    }
  };

  const methodBadge = (m = "GET") => {
    const up = m.toUpperCase();
    const cls =
      up === "POST"
        ? "bg-emerald-500/14 text-emerald-600 dark:text-emerald-400"
        : up === "WS"
        ? "bg-purple-500/14 text-purple-600 dark:text-purple-300"
        : up === "PUT" || up === "DELETE"
        ? "bg-amber-500/14 text-amber-600 dark:text-amber-300"
        : "bg-blue-500/14 text-blue-600 dark:text-blue-400";
    return (
      <span className={`px-1.5 py-0.5 rounded-md text-[10.5px] font-bold font-mono-code ${cls}`}>
        {up}
      </span>
    );
  };

  const statusBadge = (code?: number) => {
    if (!code) return <span className="text-slate-400">-</span>;
    const cls =
      code === 101
        ? "text-purple-500"
        : code < 300
        ? "text-emerald-600 dark:text-emerald-400"
        : code < 400
        ? "text-amber-500"
        : "text-rose-500";
    return <span className={`font-mono-code font-semibold ${cls}`}>{code}</span>;
  };

  return (
    <div className="h-full flex flex-col bg-white dark:bg-[#0f1115] overflow-hidden">
      {/* Top ProxyPin-style Toolbar */}
      <header className="px-4 py-2.5 border-b border-slate-200/80 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2 shrink-0">
        <div className="flex items-center gap-2 flex-wrap">
          <button
            onClick={toggleProxy}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-[12.5px] font-medium cursor-pointer transition-colors ${
              proxyStatus?.running
                ? "bg-emerald-600 hover:bg-emerald-500 text-white"
                : "bg-blue-600 hover:bg-blue-500 text-white"
            }`}
          >
            {proxyStatus?.running ? <Square size={12.5} /> : <Play size={12.5} />}
            {proxyStatus?.running
              ? `抓包中 ${proxyStatus.proxy_addr}`
              : "启动 MuProxy"}
          </button>

          {!proxyStatus?.running && (
            <input
              value={portInput}
              onChange={(e) => setPortInput(e.target.value)}
              className="w-16 px-2 py-1 rounded-lg text-[12px] font-mono-code bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700"
              title="代理监听端口 (HTTP/HTTPS/WS/SOCKS5 同端口复用)"
            />
          )}

          {/* Search box */}
          <div className="relative flex items-center">
            <Search
              size={13.5}
              className="absolute left-2.5 text-slate-400 pointer-events-none"
            />
            <input
              id="traffic-search-input"
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              placeholder="过滤域名 / 路径 / 状态码 (⌘K)..."
              className="w-56 pl-8 pr-2.5 py-1.5 rounded-lg text-[12px] bg-slate-100 dark:bg-slate-800/90 border border-transparent focus:border-blue-500 focus:bg-white dark:focus:bg-slate-900 focus:outline-none"
            />
          </div>

          <div className="flex items-center rounded-lg bg-slate-100 dark:bg-slate-800 p-0.5 text-[11.5px]">
            {["ALL", "POST", "GET", "WS"].map((m) => (
              <button
                key={m}
                onClick={() => {
                  setMethodFilter(m);
                  onSaveSettings?.({ traffic_method_filter: m });
                }}
                className={`px-2 py-1 rounded-md font-medium cursor-pointer ${
                  methodFilter === m
                    ? "bg-white dark:bg-slate-700 text-slate-900 dark:text-white shadow-2xs"
                    : "text-slate-500 dark:text-slate-400"
                }`}
              >
                {m === "ALL" ? "全部" : m}
              </button>
            ))}
            <button
              onClick={() => setFavOnly(!favOnly)}
              data-tip="只看已星标收藏的重点抓包接口"
              className={`flex items-center gap-0.5 px-2 py-1 rounded-md font-medium cursor-pointer ${
                favOnly
                  ? "bg-amber-500/20 text-amber-600 dark:text-amber-300"
                  : "text-slate-500 dark:text-slate-400"
              }`}
            >
              <Star size={11} className={favOnly ? "fill-amber-500" : ""} />
              <span>收藏</span>
            </button>
          </div>
        </div>

        {/* Right Utility Buttons (ProxyPin-style quick status pills + Config Center) */}
        <div className="flex items-center gap-1.5 flex-wrap">
          <label
            data-tip="默认勾选：新抓到的包出现在最底部，滚动条自动向下跟随刷新"
            className={`flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-[12px] font-medium cursor-pointer select-none transition-colors ${
              autoScroll
                ? "bg-blue-500/12 text-blue-700 dark:text-blue-300 border border-blue-500/25"
                : "bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 border border-transparent"
            }`}
          >
            <input
              type="checkbox"
              checked={autoScroll}
              onChange={(e) => {
                const next = e.target.checked;
                setAutoScroll(next);
                onSaveSettings?.({ traffic_auto_scroll: next });
                if (next && tableScrollRef.current) {
                  tableScrollRef.current.scrollTop =
                    tableScrollRef.current.scrollHeight;
                }
              }}
              className="w-3.5 h-3.5 accent-blue-600 cursor-pointer"
            />
            <span>自动滚底</span>
          </label>

          <button
            onClick={() => {
              const next = !showDomainTree;
              setShowDomainTree(next);
              onSaveSettings?.({ traffic_show_domain_tree: next });
              onNotify(next ? "域名目录树：已展开左侧按域名分组" : "域名目录树：已收起");
            }}
            data-tip={
              showDomainTree
                ? "域名目录树：点击隐藏左侧域名分组"
                : "域名目录树：点击显示按域名分组过滤"
            }
            className={`p-1.5 rounded-lg cursor-pointer ${
              showDomainTree
                ? "bg-blue-500/12 text-blue-600 dark:text-blue-400"
                : "bg-slate-100 dark:bg-slate-800 text-slate-500"
            }`}
          >
            <FolderTree size={15} />
          </button>

          <button
            onClick={() => {
              const next = !splitVertical;
              setSplitVertical(next);
              onSaveSettings?.({ traffic_split_vertical: next });
              onNotify(
                next
                  ? "报文详情分栏：已切换为「左右分栏」"
                  : "报文详情分栏：已切换为「上下分栏」"
              );
            }}
            data-tip={
              splitVertical
                ? "分栏切换：当前左右分栏，点击切为上下分栏"
                : "分栏切换：当前上下分栏，点击切为左右分栏"
            }
            className="p-1.5 rounded-lg bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 cursor-pointer"
          >
            {splitVertical ? (
              <SplitSquareHorizontal size={15} />
            ) : (
              <SplitSquareVertical size={15} />
            )}
          </button>

          {/* ProxyPin-style HTTPS / SSL Toggle + Certificate Pill */}
          <button
            onClick={() => onOpenProxyConfig("general")}
            data-tip="HTTPS 解密与根证书管理（电脑 / iOS 扫码 / Android 系统级信任）"
            className={`flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-[12px] font-medium cursor-pointer ${
              proxyStatus?.https_decrypt !== false
                ? "bg-emerald-500/12 text-emerald-700 dark:text-emerald-300"
                : "bg-rose-500/12 text-rose-600 dark:text-rose-300"
            }`}
          >
            {proxyStatus?.https_decrypt !== false ? (
              <Lock size={13} />
            ) : (
              <LockOpen size={13} />
            )}
            <span>HTTPS</span>
          </button>

          {/* Local Mac/Win System Proxy 1-Click Toggle */}
          <button
            onClick={async () => {
              try {
                const next = !proxyStatus?.system_proxy;
                const r = await api.proxySetSystemProxy(next);
                await onRefreshProxy();
                onNotify(r.message);
              } catch (e: any) {
                onNotify(String(e), true);
              }
            }}
            data-tip={
              proxyStatus?.system_proxy
                ? "本机系统代理：当前已开启（同时抓本机电脑流量），点击关闭"
                : "本机系统代理：点击一键开启抓本机电脑浏览器/桌面客户端流量"
            }
            className={`p-1.5 rounded-lg cursor-pointer ${
              proxyStatus?.system_proxy
                ? "bg-blue-600 text-white"
                : "bg-slate-100 dark:bg-slate-800 text-slate-500"
            }`}
          >
            <Monitor size={15} />
          </button>

          {/* Weak Network Quick Indicator */}
          <button
            onClick={() => onOpenProxyConfig("weaknet")}
            data-tip="弱网模拟：配置延迟、限速、丢包率或离线测试"
            className={`p-1.5 rounded-lg cursor-pointer ${
              proxyStatus?.weak_net_active
                ? "bg-amber-500/20 text-amber-600 dark:text-amber-300 animate-pulse"
                : "bg-slate-100 dark:bg-slate-800 text-slate-500"
            }`}
          >
            <Gauge size={15} />
          </button>

          <button
            onClick={async () => {
              try {
                const p = await api.androidSetProxy(undefined, true);
                const c = await api.androidInstallCa(undefined);
                onNotify(`${p.message} | ${c.message}`);
              } catch (e: any) {
                onNotify(String(e), true);
              }
            }}
            data-tip="一键为在线 Android 真机绑定代理并注入系统级受信任根证书"
            className="flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-emerald-500/12 hover:bg-emerald-500/20 text-[12px] text-emerald-700 dark:text-emerald-300 font-medium cursor-pointer"
          >
            <Shield size={13.5} /> 安卓绑代理+证书
          </button>

          <button
            onClick={async () => {
              try {
                const r = await api.androidClearAppCache(undefined, undefined, false, true);
                onNotify(r.message);
              } catch (e: any) {
                onNotify(String(e), true);
              }
            }}
            data-tip="清前台 App 网络/QUIC 缓存并重开以捕获首屏初始化接口"
            className="flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-amber-500/12 hover:bg-amber-500/20 text-[12px] text-amber-700 dark:text-amber-300 font-medium cursor-pointer"
          >
            <RotateCcw size={13.5} /> 清缓存重抓
          </button>

          {/* Main ProxyPin Configuration Center Button */}
          <button
            onClick={() => onOpenProxyConfig("rewrite")}
            data-tip="打开抓包配置中心：域名过滤 / 请求屏蔽 / 重写 / Map本地远程 / 断点改包 / Hosts / 弱网 / 二级代理"
            className="flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-indigo-500/12 hover:bg-indigo-500/22 text-[12px] text-indigo-700 dark:text-indigo-300 font-semibold cursor-pointer"
          >
            <SlidersHorizontal size={13.5} />
            <span>抓包配置</span>
            {((proxyStatus?.rewrite_count || 0) +
              (proxyStatus?.breakpoint_count || 0) +
              (proxyStatus?.block_count || 0) +
              (proxyStatus?.host_count || 0)) > 0 && (
              <span className="px-1.5 py-0.2 rounded-full bg-indigo-600 text-white text-[10px] font-mono-code">
                {(proxyStatus?.rewrite_count || 0) +
                  (proxyStatus?.breakpoint_count || 0) +
                  (proxyStatus?.block_count || 0) +
                  (proxyStatus?.host_count || 0)}
              </span>
            )}
          </button>

          <button
            onClick={async () => {
              try {
                const r = await api.trafficExportHar();
                onNotify(r.message);
              } catch (e: any) {
                onNotify(String(e), true);
              }
            }}
            data-tip="导出标准 .har 抓包归档文件至桌面"
            className="p-1.5 rounded-lg bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-600 dark:text-slate-300 cursor-pointer"
          >
            <Download size={14.5} />
          </button>

          <button
            onClick={handleClearAll}
            data-tip="清空全部抓包记录并物理销毁磁盘日志 (快捷键: Z)"
            className="flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-rose-500/12 hover:bg-rose-500/22 text-[12px] text-rose-600 dark:text-rose-400 font-medium cursor-pointer"
          >
            <Trash2 size={13.5} /> 清空
          </button>
        </div>
      </header>

      {/* Body: [Domain Tree] + [Packet Table <-> Detail Inspector] */}
      <div className="flex-1 flex min-h-0 overflow-hidden">
        {/* Domain Tree */}
        {showDomainTree && (
          <div className="w-48 shrink-0 border-r border-slate-200/80 dark:border-slate-800 bg-slate-50/50 dark:bg-[#12141a] overflow-y-auto p-2 space-y-0.5 text-[12px]">
            <button
              onClick={() => setSelectedHost("")}
              className={`w-full flex items-center justify-between px-2.5 py-1.5 rounded-lg cursor-pointer ${
                selectedHost === ""
                  ? "bg-blue-500/14 text-blue-600 dark:text-blue-400 font-medium"
                  : "text-slate-600 dark:text-slate-300 hover:bg-slate-200/50 dark:hover:bg-slate-800/60"
              }`}
            >
              <span>全部域名</span>
              <span className="font-mono-code text-[11px]">{flows.length}</span>
            </button>
            {domainCounts.map(([host, cnt]) => (
              <button
                key={host}
                onClick={() => setSelectedHost(host === selectedHost ? "" : host)}
                className={`w-full flex items-center justify-between px-2.5 py-1.5 rounded-lg cursor-pointer ${
                  selectedHost === host
                    ? "bg-blue-500/14 text-blue-600 dark:text-blue-400 font-medium"
                    : "text-slate-600 dark:text-slate-400 hover:bg-slate-200/50 dark:hover:bg-slate-800/60"
                }`}
              >
                <span className="truncate pr-1.5 font-mono-code text-[11.5px]">{host}</span>
                <span className="font-mono-code text-[10.5px] opacity-70">{cnt}</span>
              </button>
            ))}
          </div>
        )}

        {/* Split Packet List + Packet Detail */}
        <div
          className={`flex-1 flex ${
            splitVertical ? "flex-row" : "flex-col"
          } min-w-0 min-h-0 overflow-hidden`}
        >
          {/* Packet List (Div Grid + Virtual Windowing: Zero WebKit border-collapse 5120px tile black-seam artifact!) */}
          <div
            className={`${
              detail
                ? splitVertical
                  ? "w-[52%] border-r"
                  : "h-[48%] border-b"
                : "w-full h-full"
            } border-slate-200/80 dark:border-slate-800 flex flex-col min-w-0 min-h-0 overflow-hidden bg-white dark:bg-[#0f1115]`}
          >
            {/* Dedicated Fixed Column Header (outside scroll container -> zero sticky+backdrop-blur compositing seam) */}
            <div className="shrink-0 grid grid-cols-[48px_60px_52px_166px_minmax(130px,1fr)_62px_118px] items-center bg-slate-100 dark:bg-[#161922] border-b border-slate-200/85 dark:border-slate-800 text-slate-500 dark:text-slate-400 text-[11px] font-medium select-none">
              <div className="py-2 px-2 text-right">#</div>
              <div className="py-2 px-2">方法</div>
              <div className="py-2 px-2">状态</div>
              <div className="py-2 px-2">域名</div>
              <div className="py-2 px-2">路径 / 接口</div>
              <div className="py-2 px-2 text-right">耗时</div>
              <div className="py-2 px-2.5 text-right">逆向操作</div>
            </div>

            {/* Opaque Virtualized Scroll Viewport */}
            <div
              ref={tableScrollRef}
              onScroll={(e) => {
                const el = e.currentTarget;
                setScrollTop(el.scrollTop);
                if (el.clientHeight > 0 && el.clientHeight !== viewportH) {
                  setViewportH(el.clientHeight);
                }
              }}
              className="flex-1 overflow-y-auto overflow-x-hidden min-w-0 bg-white dark:bg-[#0f1115] font-mono-code text-[12px]"
            >
              {filteredFlows.length === 0 ? (
                <div className="py-16 px-4 text-center text-slate-400 font-sans text-[13px]">
                  暂无匹配流量 · 手机设置代理至{" "}
                  <b className="font-mono-code">{proxyStatus?.proxy_addr}</b>{" "}
                  或点击右上角「安卓绑代理+证书」即可实时解密 HTTPS / HTTP2 / WebSocket
                </div>
              ) : (
                <div
                  style={{
                    paddingTop: topPadPx > 0 ? `${topPadPx}px` : undefined,
                    paddingBottom: bottomPadPx > 0 ? `${bottomPadPx}px` : undefined,
                  }}
                  className="bg-white dark:bg-[#0f1115]"
                >
                  {filteredFlows
                    .slice(virtualStartIdx, virtualEndIdx)
                    .map((f, relIdx) => {
                      const idx = virtualStartIdx + relIdx;
                      const fid = f.flow_id || f.id || "";
                      const active = fid === selectedFlowId;
                      const isBase = fid === diffBaseId;
                      const isFav = favIds.includes(fid);
                      return (
                        <div
                          key={fid || idx}
                          style={{ height: `${ROW_HEIGHT}px` }}
                          onClick={() => setSelectedFlowId(fid)}
                          className={`grid grid-cols-[48px_60px_52px_166px_minmax(130px,1fr)_62px_118px] items-center box-border border-b border-slate-100 dark:border-slate-800/70 cursor-pointer transition-colors ${
                            active
                              ? "bg-blue-50 dark:bg-[#16233a]"
                              : isBase
                              ? "bg-amber-50 dark:bg-[#2a2112]"
                              : f.blocked
                              ? "bg-rose-50/70 dark:bg-[#261419]"
                              : "bg-white dark:bg-[#0f1115] hover:bg-slate-50 dark:hover:bg-[#161922]"
                          }`}
                        >
                          <div className="px-2 text-right text-[11px] text-slate-400 truncate">
                            {idx + 1}
                          </div>
                          <div className="px-2 truncate">{methodBadge(f.method)}</div>
                          <div className="px-2 truncate">{statusBadge(f.status_code)}</div>
                          <div className="px-2 truncate text-slate-700 dark:text-slate-300">
                            {f.host}
                          </div>
                          <div className="px-2 truncate text-slate-600 dark:text-slate-400 min-w-0">
                            <div className="flex items-center gap-1.5 truncate">
                              {f.blocked && (
                                <span className="px-1 py-0.2 rounded bg-rose-500/15 text-rose-600 dark:text-rose-300 text-[9.5px] font-sans shrink-0">
                                  已屏蔽
                                </span>
                              )}
                              {f.rewritten && (
                                <span className="px-1 py-0.2 rounded bg-emerald-500/15 text-emerald-600 dark:text-emerald-300 text-[9.5px] font-sans shrink-0">
                                  已重写
                                </span>
                              )}
                              {f.breakpoint_hit && (
                                <span className="px-1 py-0.2 rounded bg-amber-500/20 text-amber-700 dark:text-amber-300 text-[9.5px] font-sans shrink-0">
                                  断点
                                </span>
                              )}
                              {f.via_socks5 && (
                                <span className="px-1 py-0.2 rounded bg-purple-500/15 text-purple-600 dark:text-purple-300 text-[9.5px] font-sans shrink-0">
                                  SOCKS5
                                </span>
                              )}
                              <span className="truncate">{f.full_path || f.path || f.url}</span>
                            </div>
                          </div>
                          <div className="px-2 text-right text-[11px] text-slate-400 truncate">
                            {f.duration_ms != null ? `${f.duration_ms}ms` : "-"}
                          </div>
                          <div
                            className="px-2.5 text-right"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <div className="inline-flex items-center gap-0.5">
                              <button
                                data-tip={isFav ? "取消星标收藏" : "星标收藏此重点接口"}
                                onClick={(e) => toggleFavorite(fid, e)}
                                className={`p-1 rounded-md cursor-pointer ${
                                  isFav
                                    ? "text-amber-500"
                                    : "text-slate-300 dark:text-slate-600 hover:text-amber-400"
                                }`}
                              >
                                <Star size={12.5} className={isFav ? "fill-amber-500" : ""} />
                              </button>
                              <button
                                data-tip="送编码签名箱：提取字段进行 Base64/Hex/Protobuf 解码或哈希"
                                onClick={() => sendFlowToToolbox(f)}
                                className="p-1 rounded-md text-emerald-600 dark:text-emerald-400 hover:bg-emerald-500/15 cursor-pointer"
                              >
                                <Wrench size={12.5} />
                              </button>

                              <button
                                data-tip="送 AI 逆向台：分析请求头指纹与动态 sign 签名"
                                onClick={() =>
                                  sendFlowToAi(
                                    f,
                                    "请分析这条抓包报文中的动态签名/加密字段与静态设备指纹请求头，并给出还原思路或 1:1 验证脚本。"
                                  )
                                }
                                className="p-1 rounded-md text-indigo-500 hover:bg-indigo-500/15 cursor-pointer"
                              >
                                <Sparkles size={13} />
                              </button>

                              {diffBaseId && diffBaseId !== fid ? (
                                <button
                                  data-tip={`A/B 差异对比：与基准 ${diffBaseId} 对比动态参数`}
                                  onClick={() => runDiffWithBase(f)}
                                  className="px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-600 dark:text-amber-300 text-[10px] font-sans cursor-pointer"
                                >
                                  对比A
                                </button>
                              ) : (
                                <button
                                  data-tip={
                                    isBase
                                      ? "A/B 差异对比：点击取消基准 A"
                                      : "A/B 差异对比：设为对比基准 A"
                                  }
                                  onClick={() => setDiffBaseId(isBase ? "" : fid)}
                                  className={`p-1 rounded-md cursor-pointer ${
                                    isBase
                                      ? "text-amber-500 bg-amber-500/15"
                                      : "text-slate-400 hover:text-amber-500"
                                  }`}
                                >
                                  <GitCompare size={13} />
                                </button>
                              )}

                              <button
                                data-tip="删除此条抓包并销毁对应磁盘文件"
                                onClick={(e) => handleDeleteOne(fid, e)}
                                className="p-1 rounded-md text-slate-400 hover:text-rose-500 cursor-pointer"
                              >
                                <Trash2 size={13} />
                              </button>
                            </div>
                          </div>
                        </div>
                      );
                    })}
                </div>
              )}
            </div>
          </div>

          {/* Right/Bottom Packet Inspector */}
          {detail && (
            <div className="flex-1 flex flex-col min-w-0 min-h-0 bg-slate-50/40 dark:bg-[#12141b] overflow-hidden">
              {/* Inspector Tabs */}
              <div className="px-3 py-2 border-b border-slate-200/80 dark:border-slate-800 flex items-center justify-between gap-2 flex-wrap shrink-0">
                <div className="flex items-center gap-1 flex-wrap text-[12px]">
                  {[
                    { id: "req_headers", label: "请求头" },
                    { id: "req_body", label: "请求体" },
                    { id: "resp_headers", label: "响应头" },
                    { id: "resp_body", label: "响应体" },
                    {
                      id: "ws_frames",
                      label: `WS单帧 (${detail.ws_frames?.length || 0})`,
                    },
                    { id: "composer", label: "重发校验" },
                    { id: "curl", label: "cURL" },
                  ].map((t) => (
                    <button
                      key={t.id}
                      onClick={() => setActiveTab(t.id as InspectorTab)}
                      className={`px-2.5 py-1 rounded-lg font-medium cursor-pointer ${
                        activeTab === t.id
                          ? "bg-blue-600 text-white"
                          : "text-slate-600 dark:text-slate-300 hover:bg-slate-200/70 dark:hover:bg-slate-800"
                      }`}
                    >
                      {t.label}
                    </button>
                  ))}
                </div>

                <div className="flex items-center gap-1 flex-wrap">
                  <button
                    onClick={() =>
                      onOpenProxyConfig("block", {
                        host: detail.flow.host,
                        path: detail.flow.path || detail.flow.full_path,
                      })
                    }
                    data-tip="以当前接口快速创建「请求屏蔽」规则"
                    className="p-1.5 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 text-rose-600 dark:text-rose-300 cursor-pointer"
                  >
                    <Ban size={13} />
                  </button>
                  <button
                    onClick={() =>
                      onOpenProxyConfig("map", {
                        host: detail.flow.host,
                        path: detail.flow.path || detail.flow.full_path,
                        url: detail.flow.url,
                      })
                    }
                    data-tip="以当前接口快速创建「Map Local 本地 Mock / Map Remote 远程转发」"
                    className="p-1.5 rounded-lg bg-blue-500/10 hover:bg-blue-500/20 text-blue-600 dark:text-blue-300 cursor-pointer"
                  >
                    <ArrowLeftRight size={13} />
                  </button>
                  <button
                    onClick={() =>
                      onOpenProxyConfig("breakpoint", {
                        host: detail.flow.host,
                        path: detail.flow.path || detail.flow.full_path,
                      })
                    }
                    data-tip="以当前接口快速创建「实时断点拦截改包」规则"
                    className="p-1.5 rounded-lg bg-amber-500/12 hover:bg-amber-500/22 text-amber-700 dark:text-amber-300 cursor-pointer"
                  >
                    <PauseCircle size={13} />
                  </button>
                  <button
                    onClick={() => sendFlowToToolbox(detail.flow)}
                    data-tip="鼠标划选任意字段（或直接点击提取当前标签页载荷）送到右侧编码签名箱并自动解码"
                    className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-[11.5px] font-medium cursor-pointer"
                  >
                    <Wrench size={12} /> 送编码箱
                  </button>
                  <button
                    onClick={() => sendFlowToAi(detail.flow)}
                    data-tip="将此报文完整请求头与载荷附加到右侧 AI 逆向台分析"
                    className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-[11.5px] font-medium cursor-pointer"
                  >
                    <Sparkles size={12} /> 送 AI 逆向
                  </button>
                </div>
              </div>

              {/* URL summary banner */}
              <div className="px-3.5 py-1.5 bg-slate-100/70 dark:bg-slate-900/80 border-b border-slate-200/70 dark:border-slate-800 text-[11.5px] font-mono-code text-slate-600 dark:text-slate-300 truncate selectable-text shrink-0">
                {detail.flow.method} {detail.flow.url}
              </div>

              {/* Tab Content */}
              <div className="flex-1 overflow-y-auto p-3.5 text-[12px] font-mono-code selectable-text">
                {activeTab === "req_headers" && (
                  <div className="space-y-1.5">
                    {Object.entries(detail.request_headers || {}).map(([k, v]) => (
                      <div
                        key={k}
                        className="grid grid-cols-[170px_1fr] gap-2 py-1 border-b border-slate-200/50 dark:border-slate-800/60 break-all"
                      >
                        <span className="font-semibold text-blue-600 dark:text-blue-400">
                          {k}
                        </span>
                        <span className="text-slate-800 dark:text-slate-200">{v}</span>
                      </div>
                    ))}
                  </div>
                )}

                {activeTab === "req_body" && (
                  <pre className="whitespace-pre-wrap break-all text-slate-800 dark:text-slate-200">
                    {detail.request_body || "(无请求体 Payload)"}
                  </pre>
                )}

                {activeTab === "resp_headers" && (
                  <div className="space-y-1.5">
                    {Object.entries(detail.response_headers || {}).map(([k, v]) => (
                      <div
                        key={k}
                        className="grid grid-cols-[170px_1fr] gap-2 py-1 border-b border-slate-200/50 dark:border-slate-800/60 break-all"
                      >
                        <span className="font-semibold text-emerald-600 dark:text-emerald-400">
                          {k}
                        </span>
                        <span className="text-slate-800 dark:text-slate-200">{v}</span>
                      </div>
                    ))}
                  </div>
                )}

                {activeTab === "resp_body" && (
                  <pre className="whitespace-pre-wrap break-all text-slate-800 dark:text-slate-200">
                    {detail.response_body || "(无响应体)"}
                  </pre>
                )}

                {activeTab === "ws_frames" && (
                  <div className="space-y-2">
                    {!detail.ws_frames?.length ? (
                      <div className="text-slate-400 font-sans py-8 text-center">
                        该连接暂无 RFC 6455 WebSocket 帧数据
                      </div>
                    ) : (
                      detail.ws_frames.map((fr, idx) => {
                        const isTx =
                          (fr.direction || "").includes("client") ||
                          fr.direction === "tx";
                        return (
                          <div
                            key={idx}
                            className="p-2.5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 space-y-1"
                          >
                            <div className="flex items-center justify-between text-[11px]">
                              <span
                                className={`font-bold ${
                                  isTx ? "text-blue-500" : "text-emerald-500"
                                }`}
                              >
                                #{fr.seq ?? idx + 1}{" "}
                                {isTx ? "↑ 客户端发送" : "↓ 服务端推送"} (opcode=
                                {fr.opcode ?? 1})
                              </span>
                              <span className="text-slate-400">
                                {fr.length || 0} B · {fr.ts || ""}
                              </span>
                            </div>
                            <pre className="whitespace-pre-wrap break-all text-slate-700 dark:text-slate-200 text-[11.5px]">
                              {fr.decoded_body || fr.preview}
                            </pre>
                          </div>
                        );
                      })
                    )}
                  </div>
                )}

                {activeTab === "composer" && (
                  <div className="space-y-2.5 font-sans">
                    <div className="flex gap-2">
                      <select
                        value={compMethod}
                        onChange={(e) => setCompMethod(e.target.value)}
                        className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 font-mono-code text-[12px]"
                      >
                        {["GET", "POST", "PUT", "DELETE", "PATCH"].map((m) => (
                          <option key={m}>{m}</option>
                        ))}
                      </select>
                      <input
                        value={compUrl}
                        onChange={(e) => setCompUrl(e.target.value)}
                        className="flex-1 px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 font-mono-code text-[12px]"
                      />
                      <button
                        disabled={replaying}
                        onClick={handleReplay}
                        className="px-3.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-[12px] font-medium flex items-center gap-1 cursor-pointer"
                      >
                        <Send size={13} />
                        {replaying ? "发送中..." : "立即重发"}
                      </button>
                    </div>
                    <textarea
                      rows={5}
                      value={compHeaders}
                      onChange={(e) => setCompHeaders(e.target.value)}
                      placeholder="Header: Value (每行一条)"
                      className="w-full p-2.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 font-mono-code text-[11.5px]"
                    />
                    <textarea
                      rows={4}
                      value={compBody}
                      onChange={(e) => setCompBody(e.target.value)}
                      placeholder="Request Body..."
                      className="w-full p-2.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 font-mono-code text-[11.5px]"
                    />
                    {compResult && (
                      <pre className="p-3 rounded-xl bg-slate-900 text-emerald-300 font-mono-code text-[11.5px] whitespace-pre-wrap break-all">
                        {compResult}
                      </pre>
                    )}
                  </div>
                )}

                {activeTab === "curl" && (
                  <div className="space-y-2">
                    <button
                      onClick={() => {
                        navigator.clipboard.writeText(detail.curl || "");
                        setCopiedCurl(true);
                        setTimeout(() => setCopiedCurl(false), 1500);
                      }}
                      className="flex items-center gap-1 px-3 py-1 rounded-lg bg-blue-600 text-white font-sans text-[12px] cursor-pointer"
                    >
                      {copiedCurl ? <Check size={13} /> : <Copy size={13} />}
                      {copiedCurl ? "已复制 cURL" : "一键复制 cURL"}
                    </button>
                    <pre className="whitespace-pre-wrap break-all text-slate-700 dark:text-slate-200">
                      {detail.curl}
                    </pre>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
