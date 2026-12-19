import React, { useState } from "react";
import {
  Smartphone,
  Activity,
  Wrench,
  Sparkles,
  Trash2,
  ShieldCheck,
  Keyboard,
  Info,
  PanelLeftClose,
  PanelLeftOpen,
  Copy,
  Check,
  Sun,
  Moon,
  Monitor,
  Columns2,
  Settings2,
} from "lucide-react";
import type { ProxyStatus } from "../types";

export type MainTab = "devices" | "traffic";
export type RightPanelMode = "closed" | "ai" | "toolbox" | "split";
export type ThemeMode = "system" | "light" | "dark";

interface SidebarProps {
  activeTab: MainTab;
  setActiveTab: (tab: MainTab) => void;
  collapsed: boolean;
  setCollapsed: (v: boolean) => void;
  rightMode: RightPanelMode;
  onToggleRightTool: (tool: "ai" | "toolbox" | "split") => void;
  onlineCount: number;
  mirroringCount: number;
  flowCount: number;
  proxyStatus: ProxyStatus | null;
  mcpUrl: string;
  themeMode: ThemeMode;
  cycleTheme: () => void;
  onOpenModal: (modal: "aihub" | "cache" | "env" | "shortcuts" | "about") => void;
}

export const Sidebar: React.FC<SidebarProps> = ({
  activeTab,
  setActiveTab,
  collapsed,
  setCollapsed,
  rightMode,
  onToggleRightTool,
  onlineCount,
  mirroringCount,
  flowCount,
  proxyStatus,
  mcpUrl,
  themeMode,
  cycleTheme,
  onOpenModal,
}) => {
  const [copiedMcp, setCopiedMcp] = useState(false);

  const copyMcp = () => {
    if (!mcpUrl) return;
    navigator.clipboard.writeText(mcpUrl);
    setCopiedMcp(true);
    setTimeout(() => setCopiedMcp(false), 1800);
  };

  const navBtn = (
    id: MainTab,
    icon: React.ReactNode,
    label: string,
    badge?: React.ReactNode
  ) => {
    const active = activeTab === id;
    return (
      <button
        key={id}
        onClick={() => setActiveTab(id)}
        title={collapsed ? label : undefined}
        className={`w-full flex items-center ${
          collapsed ? "justify-center px-0" : "justify-between px-3"
        } py-2.5 rounded-xl text-[13px] font-medium transition-all cursor-pointer ${
          active
            ? "bg-blue-500/12 text-blue-600 dark:bg-blue-500/20 dark:text-blue-400 shadow-xs"
            : "text-slate-600 dark:text-slate-300 hover:bg-slate-200/60 dark:hover:bg-slate-800/70"
        }`}
      >
        <div className="flex items-center gap-2.5 min-w-0">
          <span className="shrink-0">{icon}</span>
          {!collapsed && <span className="truncate">{label}</span>}
        </div>
        {!collapsed && badge}
      </button>
    );
  };

  const isAiVisible = rightMode === "ai" || rightMode === "split";
  const isToolboxVisible = rightMode === "toolbox" || rightMode === "split";

  const ThemeIcon =
    themeMode === "light" ? Sun : themeMode === "dark" ? Moon : Monitor;
  const themeLabel =
    themeMode === "light" ? "浅色" : themeMode === "dark" ? "深色" : "跟随系统";

  return (
    <aside
      className={`${
        collapsed ? "w-[62px]" : "w-[208px]"
      } shrink-0 h-full flex flex-col justify-between border-r border-slate-200/80 dark:border-slate-800/90 bg-slate-50/90 dark:bg-[#14161b]/95 backdrop-blur-xl transition-[width] duration-200 select-none`}
    >
      {/* Top Brand + Primary Workspace + Right Companion Tools */}
      <div className="p-2.5 space-y-3.5">
        <div
          className={`flex items-center ${
            collapsed ? "justify-center" : "justify-between px-1.5"
          } pt-1`}
        >
          {!collapsed && (
            <div className="flex items-center gap-2.5 min-w-0">
              <img
                src="/app_icon.png"
                alt="MuScrcpy"
                className="w-8 h-8 rounded-xl shadow-xs object-cover border border-black/5 dark:border-white/10"
              />
              <div className="min-w-0">
                <div className="text-[14px] font-bold tracking-tight text-slate-900 dark:text-slate-100 leading-tight">
                  MuScrcpy
                </div>
                <div className="text-[10.5px] font-mono-code text-slate-400 dark:text-slate-500">
                  v2.0 · Rust Core
                </div>
              </div>
            </div>
          )}
          <button
            onClick={() => setCollapsed(!collapsed)}
            title={collapsed ? "展开侧栏 (⌘B)" : "收纳侧栏 (⌘B)"}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-200/60 dark:hover:bg-slate-800 cursor-pointer transition-colors"
          >
            {collapsed ? <PanelLeftOpen size={16} /> : <PanelLeftClose size={16} />}
          </button>
        </div>

        {/* Center Main Workspace Views */}
        <div className="space-y-1">
          {!collapsed && (
            <div className="px-2.5 pb-0.5 text-[10.5px] font-semibold uppercase tracking-wider text-slate-400 dark:text-slate-500">
              主工作区 (中间)
            </div>
          )}

          {navBtn(
            "devices",
            <Smartphone size={17} />,
            "设备群控",
            <span className="px-1.5 py-0.5 text-[11px] rounded-full bg-slate-200/80 dark:bg-slate-800 text-slate-600 dark:text-slate-300 font-mono-code">
              {onlineCount}
            </span>
          )}

          {navBtn(
            "traffic",
            <Activity size={17} />,
            "抓包分析",
            <span className="flex items-center gap-1 px-1.5 py-0.5 text-[11px] rounded-full bg-blue-500/12 text-blue-600 dark:text-blue-400 font-mono-code">
              {proxyStatus?.running && (
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
              )}
              {flowCount}
            </span>
          )}
        </div>

        {/* Right Side-by-Side Companion Tools (never replace center view!) */}
        <div className="space-y-1 pt-1 border-t border-slate-200/60 dark:border-slate-800/70">
          {!collapsed && (
            <div className="px-2.5 pb-0.5 pt-1 text-[10.5px] font-semibold uppercase tracking-wider text-slate-400 dark:text-slate-500">
              右侧协同栏 (并排分析)
            </div>
          )}

          <button
            onClick={() => onToggleRightTool("ai")}
            title="在右侧打开/切换 AI 逆向台 (⌘J)"
            className={`w-full flex items-center ${
              collapsed ? "justify-center px-0" : "justify-between px-3"
            } py-2 rounded-xl text-[13px] font-medium transition-all cursor-pointer ${
              isAiVisible
                ? "bg-indigo-500/14 text-indigo-600 dark:bg-indigo-500/22 dark:text-indigo-300"
                : "text-slate-600 dark:text-slate-300 hover:bg-slate-200/60 dark:hover:bg-slate-800/70"
            }`}
          >
            <div className="flex items-center gap-2.5">
              <Sparkles size={16.5} />
              {!collapsed && <span>AI 逆向台</span>}
            </div>
            {!collapsed && (
              <span className="text-[10px] px-1.5 py-0.5 rounded-md bg-indigo-500/10 text-indigo-500 dark:text-indigo-300 font-mono-code">
                {isAiVisible ? "右栏" : "⌘J"}
              </span>
            )}
          </button>

          <button
            onClick={() => onToggleRightTool("toolbox")}
            title="在右侧打开/切换编码签名箱，与抓包并排分析 (⌘E)"
            className={`w-full flex items-center ${
              collapsed ? "justify-center px-0" : "justify-between px-3"
            } py-2 rounded-xl text-[13px] font-medium transition-all cursor-pointer ${
              isToolboxVisible
                ? "bg-emerald-500/14 text-emerald-700 dark:bg-emerald-500/22 dark:text-emerald-300"
                : "text-slate-600 dark:text-slate-300 hover:bg-slate-200/60 dark:hover:bg-slate-800/70"
            }`}
          >
            <div className="flex items-center gap-2.5">
              <Wrench size={16.5} />
              {!collapsed && <span>编码签名箱</span>}
            </div>
            {!collapsed && (
              <span className="text-[10px] px-1.5 py-0.5 rounded-md bg-emerald-500/10 text-emerald-600 dark:text-emerald-300 font-mono-code">
                {isToolboxVisible ? "右栏" : "⌘E"}
              </span>
            )}
          </button>

          <button
            onClick={() => onToggleRightTool("split")}
            title="右侧上下同时开启「编码签名箱 + AI 逆向台」"
            className={`w-full flex items-center ${
              collapsed ? "justify-center px-0" : "justify-between px-3"
            } py-1.5 rounded-xl text-[12px] font-medium transition-all cursor-pointer ${
              rightMode === "split"
                ? "bg-amber-500/14 text-amber-700 dark:bg-amber-500/22 dark:text-amber-300"
                : "text-slate-500 dark:text-slate-400 hover:bg-slate-200/60 dark:hover:bg-slate-800/70"
            }`}
          >
            <div className="flex items-center gap-2.5">
              <Columns2 size={15.5} />
              {!collapsed && <span>AI + 编码双开</span>}
            </div>
            {!collapsed && rightMode === "split" && (
              <span className="text-[10px] px-1.5 py-0.5 rounded bg-amber-500/15">
                开启
              </span>
            )}
          </button>
        </div>
      </div>

      {/* Bottom Live Status & Utility Links */}
      <div className="p-2.5 space-y-2">
        {!collapsed && (
          <div className="p-2.5 rounded-xl bg-white/80 dark:bg-slate-900/80 border border-slate-200/80 dark:border-slate-800 text-[11.5px] space-y-1.5 shadow-2xs">
            <div className="flex items-center justify-between">
              <span className="flex items-center gap-1.5 font-medium text-emerald-600 dark:text-emerald-400">
                <span className="w-2 h-2 rounded-full bg-emerald-500" />
                {onlineCount} 台在线 · {mirroringCount} 路投屏
              </span>
            </div>
            <div className="text-slate-500 dark:text-slate-400 truncate font-mono-code text-[11px]">
              {proxyStatus?.running
                ? `MuProxy ${proxyStatus.proxy_addr}`
                : "MuProxy 未启动"}
            </div>
            <button
              onClick={copyMcp}
              title="复制内置 MCP 地址供外部 Claude / Cursor / Antigravity 直接挂载"
              className="w-full flex items-center justify-between px-2 py-1 rounded-lg bg-slate-100 dark:bg-slate-800/90 hover:bg-slate-200/80 dark:hover:bg-slate-700/80 text-slate-600 dark:text-slate-300 text-[10.5px] font-mono-code cursor-pointer transition-colors"
            >
              <span className="truncate">MCP :18099/mcp</span>
              {copiedMcp ? (
                <Check size={12} className="text-emerald-500 shrink-0" />
              ) : (
                <Copy size={12} className="opacity-60 shrink-0" />
              )}
            </button>
          </div>
        )}

        <div className="pt-1 border-t border-slate-200/70 dark:border-slate-800/80 space-y-0.5">
          {[
            {
              key: "aihub" as const,
              icon: <Settings2 size={15} />,
              label: "AI 供应商中心",
            },
            {
              key: "cache" as const,
              icon: <Trash2 size={15} />,
              label: "清除缓存与日志",
            },
            {
              key: "env" as const,
              icon: <ShieldCheck size={15} />,
              label: "环境与 CLI 检测",
            },
            {
              key: "shortcuts" as const,
              icon: <Keyboard size={15} />,
              label: "快捷键 ⌘/",
            },
            {
              key: "about" as const,
              icon: <Info size={15} />,
              label: "关于作者",
            },
          ].map((item) => (
            <button
              key={item.key}
              onClick={() => onOpenModal(item.key)}
              title={collapsed ? item.label : undefined}
              className={`w-full flex items-center ${
                collapsed ? "justify-center px-0" : "gap-2.5 px-2.5"
              } py-1.5 rounded-lg text-[12px] text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200 hover:bg-slate-200/60 dark:hover:bg-slate-800/70 cursor-pointer transition-colors`}
            >
              {item.icon}
              {!collapsed && <span className="truncate">{item.label}</span>}
            </button>
          ))}

          <button
            onClick={cycleTheme}
            title={`主题外观: ${themeLabel}`}
            className={`w-full flex items-center ${
              collapsed ? "justify-center px-0" : "justify-between px-2.5"
            } py-1.5 rounded-lg text-[12px] text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200 hover:bg-slate-200/60 dark:hover:bg-slate-800/70 cursor-pointer transition-colors`}
          >
            <span className="flex items-center gap-2.5">
              <ThemeIcon size={15} />
              {!collapsed && <span>外观</span>}
            </span>
            {!collapsed && (
              <span className="text-[11px] opacity-75">{themeLabel}</span>
            )}
          </button>
        </div>
      </div>
    </aside>
  );
};
