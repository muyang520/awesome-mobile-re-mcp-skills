import React, { useEffect, useRef, useState } from "react";
import {
  Sparkles,
  Wrench,
  Columns2,
  Plus,
  History,
  Settings2,
  FileDown,
  PanelRightClose,
} from "lucide-react";
import { AiPanel, type AiPanelProps } from "./AiDrawer";
import { ToolboxView } from "./ToolboxView";
import type { RightPanelMode } from "./Sidebar";

interface RightDockProps extends AiPanelProps {
  mode: Exclude<RightPanelMode, "closed">;
  setMode: (m: RightPanelMode) => void;
  width: number;
  onResizeWidth: (w: number) => void;
  onResizeWidthCommit?: (w: number) => void;
  initialSplitTopPct?: number;
  onSplitTopPctCommit?: (pct: number) => void;
  onNewChat: () => Promise<void>;
  onExportMarkdown: () => Promise<void>;
  toolboxExternalInput: { text: string; seq: number } | null;
  onToolboxSendToAi: (prompt: string) => void;
}

export const RightDock: React.FC<RightDockProps> = ({
  mode,
  setMode,
  width,
  onResizeWidth,
  onResizeWidthCommit,
  initialSplitTopPct,
  onSplitTopPctCommit,
  onNewChat,
  onExportMarkdown,
  toolboxExternalInput,
  onToolboxSendToAi,
  ...aiProps
}) => {
  const [splitTopPct, setSplitTopPct] = useState(initialSplitTopPct || 44);
  const containerRef = useRef<HTMLElement | null>(null);
  const draggingWidthRef = useRef(false);
  const draggingSplitRef = useRef(false);
  const latestWidthRef = useRef(width);
  const latestSplitRef = useRef(splitTopPct);

  useEffect(() => {
    if (typeof initialSplitTopPct === "number" && initialSplitTopPct >= 20 && initialSplitTopPct <= 80) {
      setSplitTopPct(initialSplitTopPct);
      latestSplitRef.current = initialSplitTopPct;
    }
  }, [initialSplitTopPct]);

  useEffect(() => {
    latestWidthRef.current = width;
  }, [width]);

  useEffect(() => {
    const onMove = (ev: MouseEvent) => {
      if (draggingWidthRef.current) {
        const nextW = Math.min(
          880,
          Math.max(390, window.innerWidth - ev.clientX)
        );
        latestWidthRef.current = nextW;
        onResizeWidth(nextW);
      } else if (draggingSplitRef.current && containerRef.current) {
        const rect = containerRef.current.getBoundingClientRect();
        const relY = ev.clientY - rect.top - 42;
        const bodyH = Math.max(200, rect.height - 42);
        const pct = Math.round(Math.min(72, Math.max(26, (relY / bodyH) * 100)));
        latestSplitRef.current = pct;
        setSplitTopPct(pct);
      }
    };
    const onUp = () => {
      if (draggingWidthRef.current) {
        draggingWidthRef.current = false;
        onResizeWidthCommit?.(latestWidthRef.current);
      }
      if (draggingSplitRef.current) {
        draggingSplitRef.current = false;
        onSplitTopPctCommit?.(latestSplitRef.current);
      }
      document.body.style.cursor = "";
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    return () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
  }, [onResizeWidth, onResizeWidthCommit, onSplitTopPctCommit]);

  return (
    <section
      ref={containerRef}
      style={{ width: `${width}px` }}
      className="relative shrink-0 h-full flex flex-col border-l border-slate-200/85 dark:border-slate-800/90 bg-slate-50/75 dark:bg-[#13151c] overflow-hidden select-none"
    >
      {/* Left edge horizontal resize handle */}
      <div
        onMouseDown={() => {
          draggingWidthRef.current = true;
          document.body.style.cursor = "col-resize";
        }}
        className="absolute left-0 top-0 bottom-0 w-1.5 cursor-col-resize hover:bg-blue-500/40 z-30 transition-colors"
      />

      {/* Top Header: Mode Switcher + History + Provider Hub + New Chat + Export */}
      <header className="px-2.5 py-2 border-b border-slate-200/80 dark:border-slate-800 flex items-center justify-between gap-1 shrink-0 bg-white/85 dark:bg-[#151821]/90 backdrop-blur-md">
        <div className="flex items-center gap-0.5 p-0.5 rounded-xl bg-slate-100 dark:bg-slate-800/90">
          <button
            onClick={() => setMode("ai")}
            className={`flex items-center gap-1 px-2 py-1 rounded-lg text-[11.5px] font-medium transition-all cursor-pointer ${
              mode === "ai"
                ? "bg-white dark:bg-slate-700 text-indigo-600 dark:text-indigo-300 shadow-2xs"
                : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
            }`}
          >
            <Sparkles size={12.5} />
            <span>AI</span>
          </button>

          <button
            onClick={() => setMode("toolbox")}
            className={`flex items-center gap-1 px-2 py-1 rounded-lg text-[11.5px] font-medium transition-all cursor-pointer ${
              mode === "toolbox"
                ? "bg-white dark:bg-slate-700 text-emerald-600 dark:text-emerald-300 shadow-2xs"
                : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
            }`}
          >
            <Wrench size={12.5} />
            <span>编码箱</span>
          </button>

          <button
            onClick={() => setMode("split")}
            title="上下同时展开「编码签名箱 + AI 逆向台」"
            className={`flex items-center gap-1 px-2 py-1 rounded-lg text-[11.5px] font-medium transition-all cursor-pointer ${
              mode === "split"
                ? "bg-white dark:bg-slate-700 text-amber-600 dark:text-amber-300 shadow-2xs"
                : "text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
            }`}
          >
            <Columns2 size={12.5} />
            <span>双开</span>
          </button>
        </div>

        <div className="flex items-center gap-1">
          {(mode === "ai" || mode === "split") && (
            <>
              <button
                onClick={() => aiProps.setHistoryOpen(!aiProps.historyOpen)}
                title="查看历史对话（点击可无缝接上继续聊，或删除历史）"
                className={`flex items-center gap-1 px-2 py-1 rounded-lg text-[11.5px] font-medium cursor-pointer ${
                  aiProps.historyOpen
                    ? "bg-indigo-500/15 text-indigo-600 dark:text-indigo-300"
                    : "text-slate-600 dark:text-slate-300 hover:bg-slate-200/70 dark:hover:bg-slate-800"
                }`}
              >
                <History size={12.5} />
                <span>历史</span>
                {aiProps.conversations.length > 0 && (
                  <span className="font-mono-code text-[10.5px] opacity-75">
                    ({aiProps.conversations.length})
                  </span>
                )}
              </button>

              <button
                onClick={() => aiProps.onOpenHub(aiProps.selectedCli)}
                title="打开内置 AI 供应商、MCP、Skills 与提示词中心"
                className="flex items-center gap-1 px-2 py-1 rounded-lg text-[11.5px] font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-200/70 dark:hover:bg-slate-800 cursor-pointer"
              >
                <Settings2 size={12.5} />
                <span>供应商</span>
              </button>

              {aiProps.messages.length > 0 && (
                <button
                  onClick={onExportMarkdown}
                  title="导出当前逆向分析报告 (.md) 到桌面"
                  className="p-1.5 rounded-lg text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 hover:bg-slate-200/70 dark:hover:bg-slate-800 cursor-pointer"
                >
                  <FileDown size={13.5} />
                </button>
              )}

              <button
                onClick={onNewChat}
                title="新建逆向对话"
                className="p-1.5 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-200/70 dark:hover:bg-slate-800 cursor-pointer"
              >
                <Plus size={14.5} />
              </button>
            </>
          )}

          <button
            onClick={() => setMode("closed")}
            title="收起右侧协同栏 (⌘J)"
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-200/70 dark:hover:bg-slate-800 cursor-pointer"
          >
            <PanelRightClose size={14.5} />
          </button>
        </div>
      </header>

      <div className="flex-1 flex flex-col min-h-0 overflow-hidden">
        <div
          style={mode === "split" ? { height: `${splitTopPct}%` } : undefined}
          className={`${
            mode === "ai" ? "hidden" : mode === "toolbox" ? "flex-1" : "shrink-0"
          } min-h-0 overflow-hidden flex flex-col`}
        >
          <ToolboxView
            externalInput={toolboxExternalInput}
            onSendToAi={onToolboxSendToAi}
            compact={mode === "split"}
          />
        </div>

        {mode === "split" && (
          <div
            onMouseDown={() => {
              draggingSplitRef.current = true;
              document.body.style.cursor = "row-resize";
            }}
            className="h-2 shrink-0 bg-slate-200/80 dark:bg-slate-800 hover:bg-blue-500/40 cursor-row-resize flex items-center justify-center transition-colors"
          >
            <div className="w-8 h-0.5 rounded-full bg-slate-400/60" />
          </div>
        )}

        <div
          className={`${
            mode === "toolbox" ? "hidden" : "flex-1"
          } min-h-0 overflow-hidden flex flex-col`}
        >
          <AiPanel {...aiProps} onNewChat={onNewChat} compact={mode === "split"} />
        </div>
      </div>
    </section>
  );
};
