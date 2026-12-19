import React, { useEffect, useState } from "react";
import {
  Sparkles,
  Copy,
  Check,
  ArrowUpDown,
  Eraser,
  ClipboardPaste,
} from "lucide-react";
import { api } from "../lib/tauri";

interface ToolboxViewProps {
  externalInput?: { text: string; seq: number } | null;
  onSendToAi: (prompt: string) => void;
  compact?: boolean;
}

const OPS = [
  { id: "b64_decode", label: "Base64 解码" },
  { id: "b64_encode", label: "Base64 编码" },
  { id: "url_decode", label: "URL 解码" },
  { id: "url_encode", label: "URL 编码" },
  { id: "hex_decode", label: "Hex 解码" },
  { id: "hex_encode", label: "转 Hex" },
  { id: "hashes", label: "MD5 / SHA / HMAC" },
  { id: "jwt_decode", label: "JWT 拆解" },
  { id: "protobuf_decode", label: "Protobuf 盲解" },
  { id: "json_pretty", label: "JSON 格式化" },
  { id: "timestamp", label: "时间戳" },
];

export const ToolboxView: React.FC<ToolboxViewProps> = ({
  externalInput,
  onSendToAi,
  compact = false,
}) => {
  const [input, setInput] = useState("");
  const [secret, setSecret] = useState("");
  const [output, setOutput] = useState("");
  const [activeOp, setActiveOp] = useState("b64_decode");
  const [copied, setCopied] = useState(false);

  // Receive 1-click payload sent from TrafficView!
  useEffect(() => {
    if (externalInput && externalInput.text) {
      const t = externalInput.text.trim();
      setInput(t);
      // Smart auto-detect transform on incoming packet text!
      let autoOp = "hashes";
      if (t.startsWith("{") || t.startsWith("[")) {
        autoOp = "json_pretty";
      } else if (t.split(".").length === 3 && t.startsWith("eyJ")) {
        autoOp = "jwt_decode";
      } else if (t.includes("%2") || t.includes("%3") || t.includes("%E")) {
        autoOp = "url_decode";
      } else if (/^[0-9a-fA-F\s]+$/.test(t) && t.replace(/\s+/g, "").length >= 16 && t.replace(/\s+/g, "").length % 2 === 0) {
        autoOp = "hex_decode";
      } else if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(t) && t.length >= 12) {
        autoOp = "b64_decode";
      }
      setActiveOp(autoOp);
      api
        .codecTransform(autoOp, t, secret || undefined)
        .then((res) => setOutput(res.output))
        .catch((err) => setOutput(`[提示] 可点击上方按钮选择转换方式 (${String(err)})`));
    }
  }, [externalInput?.seq]);

  const runOp = async (opId: string, customIn?: string) => {
    setActiveOp(opId);
    const target = customIn !== undefined ? customIn : input;
    try {
      const res = await api.codecTransform(opId, target, secret || undefined);
      setOutput(res.output);
    } catch (err: any) {
      setOutput(`[错误] ${String(err)}`);
    }
  };

  const swapIo = () => {
    if (!output) return;
    setInput(output);
    setOutput("");
  };

  const pasteClipboard = async () => {
    try {
      const txt = await navigator.clipboard.readText();
      if (txt) {
        setInput(txt);
      }
    } catch {}
  };

  const copyOut = () => {
    if (!output) return;
    navigator.clipboard.writeText(output);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div className="h-full flex flex-col bg-slate-50/50 dark:bg-[#12141b] overflow-hidden">
      {/* Compact Action Bar */}
      <div className="px-3 py-2 border-b border-slate-200/80 dark:border-slate-800 flex items-center justify-between gap-1.5 shrink-0 bg-white/60 dark:bg-[#151821]/60">
        <div className="flex items-center gap-1">
          <button
            onClick={pasteClipboard}
            title="从剪贴板粘贴"
            className="flex items-center gap-1 px-2 py-1 rounded-lg text-[11.5px] bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 cursor-pointer"
          >
            <ClipboardPaste size={12.5} /> 粘贴
          </button>
          <button
            onClick={swapIo}
            title="将结果移入输入框继续多层解码"
            className="flex items-center gap-1 px-2 py-1 rounded-lg text-[11.5px] bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 cursor-pointer"
          >
            <ArrowUpDown size={12.5} /> 结果转输入
          </button>
          <button
            onClick={() => {
              setInput("");
              setOutput("");
            }}
            className="flex items-center gap-1 px-2 py-1 rounded-lg text-[11.5px] bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-500 dark:text-slate-300 cursor-pointer"
          >
            <Eraser size={12.5} /> 清空
          </button>
        </div>

        <button
          onClick={() =>
            onSendToAi(
              `请帮我分析以下逆向载荷/签名样本的结构与算法特征：\n\`\`\`\n输入:\n${input}\n\n当前解码/哈希结果:\n${output}\n\`\`\``
            )
          }
          disabled={!input && !output}
          className="flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11.5px] font-medium bg-indigo-600 hover:bg-indigo-500 disabled:opacity-40 text-white cursor-pointer"
        >
          <Sparkles size={12} /> 送 AI 分析
        </button>
      </div>

      {/* Main Stacked Codec Body (fits right drawer cleanly alongside TrafficView!) */}
      <div className="p-2.5 flex flex-col gap-2 flex-1 min-h-0 overflow-y-auto">
        {/* Input Box */}
        <div className="flex flex-col rounded-xl border border-slate-200/90 dark:border-slate-800 bg-white dark:bg-[#0f1117] overflow-hidden shrink-0">
          <div className="px-2.5 py-1 border-b border-slate-100 dark:border-slate-800/80 text-[11px] text-slate-400 flex justify-between">
            <span>待处理字符串 / 抓包提取字段</span>
            <span className="font-mono-code">{input.length} chars</span>
          </div>
          <textarea
            rows={compact ? 3 : 5}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="粘贴或在左侧抓包详情中选中字段点击「送编码箱」..."
            className="w-full p-2.5 bg-transparent resize-y text-[12px] font-mono-code text-slate-800 dark:text-slate-100 focus:outline-none selectable-text"
          />
        </div>

        {/* Operation Buttons Grid */}
        <div className="flex flex-wrap gap-1 shrink-0">
          {OPS.map((op) => (
            <button
              key={op.id}
              onClick={() => runOp(op.id)}
              className={`px-2.5 py-1 rounded-lg text-[11.5px] font-medium transition-colors cursor-pointer ${
                activeOp === op.id
                  ? "bg-emerald-600 text-white shadow-2xs"
                  : "bg-white dark:bg-slate-800/90 border border-slate-200/70 dark:border-slate-700/70 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-700"
              }`}
            >
              {op.label}
            </button>
          ))}
        </div>

        {/* Optional HMAC Key */}
        <input
          value={secret}
          onChange={(e) => setSecret(e.target.value)}
          placeholder="HMAC 密钥 / Salt (可选，用于计算 HMAC-SHA256 / HMAC-MD5)"
          className="px-2.5 py-1.5 rounded-lg text-[11.5px] font-mono-code bg-white dark:bg-[#0f1117] border border-slate-200/90 dark:border-slate-800 text-slate-800 dark:text-slate-100 focus:outline-none focus:border-emerald-500 shrink-0 selectable-text"
        />

        {/* Output Box */}
        <div className="flex-1 min-h-[120px] flex flex-col rounded-xl border border-slate-200/90 dark:border-slate-800 bg-white dark:bg-[#0f1117] overflow-hidden">
          <div className="px-2.5 py-1 border-b border-slate-100 dark:border-slate-800/80 text-[11px] text-slate-400 flex items-center justify-between">
            <span>解码 / 哈希 / Protobuf 拆解结果</span>
            <button
              onClick={copyOut}
              className="flex items-center gap-1 text-emerald-600 dark:text-emerald-400 hover:underline cursor-pointer"
            >
              {copied ? <Check size={11.5} /> : <Copy size={11.5} />}
              {copied ? "已复制" : "复制结果"}
            </button>
          </div>
          <textarea
            readOnly
            value={output}
            placeholder="点击上方任一按钮即时运算..."
            className="flex-1 p-2.5 bg-transparent resize-none text-[12px] font-mono-code text-slate-800 dark:text-slate-100 focus:outline-none selectable-text"
          />
        </div>
      </div>
    </div>
  );
};
