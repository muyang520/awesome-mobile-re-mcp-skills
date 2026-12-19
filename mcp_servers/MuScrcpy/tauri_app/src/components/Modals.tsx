import React, { useEffect, useState } from "react";
import {
  X,
  CheckCircle2,
  XCircle,
  Trash2,
  ExternalLink,
  Plus,
  QrCode,
  Copy,
  Check,
} from "lucide-react";
import QRCode from "qrcode";
import { api } from "../lib/tauri";
import type { ProxyStatus } from "../types";

interface ModalShellProps {
  title: string;
  subtitle?: string;
  onClose: () => void;
  widthClass?: string;
  children: React.ReactNode;
}

const ModalShell: React.FC<ModalShellProps> = ({
  title,
  subtitle,
  onClose,
  widthClass = "max-w-xl",
  children,
}) => (
  <div
    className="fixed inset-0 z-50 flex items-center justify-center bg-black/45 backdrop-blur-xs p-4"
    onClick={onClose}
  >
    <div
      onClick={(e) => e.stopPropagation()}
      className={`w-full ${widthClass} max-h-[86vh] flex flex-col rounded-2xl bg-white dark:bg-[#161920] border border-slate-200 dark:border-slate-800 shadow-2xl overflow-hidden`}
    >
      <div className="px-5 py-3.5 border-b border-slate-200/80 dark:border-slate-800 flex items-center justify-between">
        <div>
          <h2 className="text-[15px] font-semibold text-slate-900 dark:text-slate-100">
            {title}
          </h2>
          {subtitle && (
            <p className="text-[12px] text-slate-500 dark:text-slate-400 mt-0.5">
              {subtitle}
            </p>
          )}
        </div>
        <button
          onClick={onClose}
          data-tip="关闭弹窗 (Esc)"
          className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
        >
          <X size={17} />
        </button>
      </div>
      <div className="p-5 overflow-y-auto space-y-4">{children}</div>
    </div>
  </div>
);

/* 1. Phone Certificate QR Portal Modal */
export const CertQrModal: React.FC<{
  proxyStatus: ProxyStatus | null;
  onClose: () => void;
  onInstallAndroidCa: () => void;
}> = ({ proxyStatus, onClose, onInstallAndroidCa }) => {
  const [qrDataUrl, setQrDataUrl] = useState("");
  const portalUrl =
    proxyStatus?.ca_info?.portal_url ||
    `http://${proxyStatus?.lan_ip || "127.0.0.1"}:${proxyStatus?.port || 8080}/cert`;

  useEffect(() => {
    QRCode.toDataURL(portalUrl, { width: 210, margin: 1 }).then(setQrDataUrl).catch(() => {});
  }, [portalUrl]);

  return (
    <ModalShell
      title="MuProxy HTTPS 根证书安装向导"
      subtitle="iPhone 扫码安装描述文件 · Android Root 一键注入系统级受信任目录"
      onClose={onClose}
    >
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 items-center">
        <div className="flex flex-col items-center justify-center p-4 rounded-xl bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          {qrDataUrl ? (
            <img src={qrDataUrl} alt="Cert QR" className="w-44 h-44 rounded-lg bg-white p-2" />
          ) : (
            <QrCode size={120} className="text-slate-400" />
          )}
          <div className="mt-2.5 text-[12px] font-mono-code text-blue-600 dark:text-blue-400 selectable-text">
            {portalUrl}
          </div>
        </div>

        <div className="space-y-3 text-[12.5px] text-slate-600 dark:text-slate-300">
          <div className="p-3 rounded-xl bg-blue-500/8 border border-blue-500/20 space-y-1">
            <div className="font-semibold text-slate-900 dark:text-slate-100">
              1. iOS (iPhone / iPad) 配置步骤
            </div>
            <div>① 手机 Wi-Fi 代理设为手动：<b className="font-mono-code">{proxyStatus?.proxy_addr}</b></div>
            <div>② Safari 扫码或访问 <b className="font-mono-code">http://muproxy.cert</b> 下载描述文件</div>
            <div>③「设置 → 已下载描述文件」安装，并在「关于本机 → 证书信任设置」开启完全信任。</div>
          </div>

          <div className="p-3 rounded-xl bg-emerald-500/8 border border-emerald-500/20 space-y-2">
            <div className="font-semibold text-slate-900 dark:text-slate-100">
              2. Android 7 ~ 15 一键系统级信任
            </div>
            <div className="text-[12px]">
              自动计算 OpenSSL Hash 并注入 <code className="font-mono-code">/system</code> 与 Android 14+ <code className="font-mono-code">/apex/com.android.conscrypt/cacerts</code> + Zygote 命名空间。
            </div>
            <button
              onClick={onInstallAndroidCa}
              className="w-full py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-medium text-[12.5px] cursor-pointer"
            >
              一键安装并移入 Android 系统受信任目录
            </button>
          </div>
        </div>
      </div>
    </ModalShell>
  );
};

/* 2. Zero-Residue Cache & Capture Log Cleaner Modal */
export const CacheCleanerModal: React.FC<{
  onClose: () => void;
  onCleaned: () => void;
}> = ({ onClose, onCleaned }) => {
  const [stats, setStats] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");

  const refresh = async () => {
    const res = await api.inspectCache();
    setStats(res);
  };

  useEffect(() => {
    refresh();
  }, []);

  const fmtSize = (bytes = 0) => {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  };

  const handleClean = async (target: "captures" | "sessions" | "all") => {
    setBusy(true);
    try {
      const res = await api.cleanCache(target);
      setMsg(
        `已物理粉碎 ${res.removed_files} 个文件 / ${res.removed_dirs} 个目录，释放 ${fmtSize(
          res.freed_bytes
        )}（零日志留存）`
      );
      await refresh();
      onCleaned();
    } finally {
      setBusy(false);
    }
  };

  const toggleAutoPurge = async (val: boolean) => {
    await api.setAutoPurge(val);
    await refresh();
  };

  return (
    <ModalShell
      title="缓存与抓包日志零残留清理"
      subtitle="物理删除磁盘上的原始报文 (.http / .ws.jsonl / flows.jsonl)，绝不留存历史抓包日志"
      onClose={onClose}
    >
      <div className="grid grid-cols-2 gap-3">
        <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-2">
          <div className="text-[12px] text-slate-500">抓包原始报文与历史日志</div>
          <div className="text-xl font-bold font-mono-code text-slate-900 dark:text-slate-100">
            {fmtSize(stats?.captures?.bytes)}
          </div>
          <div className="text-[11px] text-slate-400 font-mono-code">
            {stats?.captures?.files || 0} 个报文文件 · ~/.muscrcpy_captures
          </div>
          <button
            disabled={busy}
            onClick={() => handleClean("captures")}
            className="w-full py-1.5 rounded-lg bg-rose-500/12 hover:bg-rose-500/20 text-rose-600 dark:text-rose-400 text-[12px] font-medium cursor-pointer"
          >
            清空全部抓包日志
          </button>
        </div>

        <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-2">
          <div className="text-[12px] text-slate-500">AI 逆向临时会话缓存</div>
          <div className="text-xl font-bold font-mono-code text-slate-900 dark:text-slate-100">
            {fmtSize(stats?.sessions?.bytes)}
          </div>
          <div className="text-[11px] text-slate-400 font-mono-code">
            {stats?.sessions?.files || 0} 个临时文件 · ~/.muscrcpy_sessions
          </div>
          <button
            disabled={busy}
            onClick={() => handleClean("sessions")}
            className="w-full py-1.5 rounded-lg bg-slate-200/80 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 text-[12px] font-medium cursor-pointer"
          >
            清理临时会话
          </button>
        </div>
      </div>

      <label className="flex items-center justify-between p-3 rounded-xl bg-slate-50 dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 cursor-pointer">
        <div>
          <div className="text-[13px] font-medium text-slate-800 dark:text-slate-200">
            关闭 MuScrcpy 时自动销毁抓包日志
          </div>
          <div className="text-[11.5px] text-slate-500">
            退出软件时自动物理删除 ~/.muscrcpy_captures 全部报文
          </div>
        </div>
        <input
          type="checkbox"
          checked={Boolean(stats?.auto_purge_on_exit)}
          onChange={(e) => toggleAutoPurge(e.target.checked)}
          className="w-4 h-4 accent-blue-600"
        />
      </label>

      {msg && (
        <div className="p-2.5 rounded-lg bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 text-[12px]">
          {msg}
        </div>
      )}

      <button
        disabled={busy}
        onClick={() => handleClean("all")}
        className="w-full py-2.5 rounded-xl bg-rose-600 hover:bg-rose-500 text-white font-medium text-[13px] flex items-center justify-center gap-2 cursor-pointer"
      >
        <Trash2 size={15} />
        一键彻底清空所有抓包日志与本地缓存 ({fmtSize(stats?.total_bytes)})
      </button>
    </ModalShell>
  );
};

/* 3. Rewrite / Mock Rules Modal */
export const RewriteRulesModal: React.FC<{
  onClose: () => void;
}> = ({ onClose }) => {
  const [rules, setRules] = useState<any[]>([]);
  const [urlMatch, setUrlMatch] = useState("");
  const [statusCode, setStatusCode] = useState("200");
  const [replaceBody, setReplaceBody] = useState('{"code":0,"msg":"mocked by MuProxy"}');

  useEffect(() => {
    api.getRewriteRules().then(setRules).catch(() => {});
  }, []);

  const addRule = async () => {
    if (!urlMatch.trim()) return;
    const next = [
      ...rules,
      {
        id: `rw-${Date.now()}`,
        enabled: true,
        url_contains: urlMatch.trim(),
        action: "mock_response",
        status_code: Number(statusCode) || 200,
        body: replaceBody,
      },
    ];
    const res = await api.setRewriteRules(next);
    setRules(res.rules || next);
    setUrlMatch("");
  };

  const removeRule = async (idx: number) => {
    const next = rules.filter((_, i) => i !== idx);
    const res = await api.setRewriteRules(next);
    setRules(res.rules || next);
  };

  return (
    <ModalShell
      title="MuProxy 实时响应重写与 Mock 规则"
      subtitle="命中 URL 关键字时直接在 MITM 层替换响应体或状态码（类似 ProxyPin 重写/Map Local）"
      onClose={onClose}
      widthClass="max-w-2xl"
    >
      <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-2.5">
        <div className="flex gap-2">
          <input
            value={urlMatch}
            onChange={(e) => setUrlMatch(e.target.value)}
            placeholder="匹配 URL 子串，例如 /api/v1/vip/info"
            className="flex-1 px-3 py-1.5 rounded-lg text-[12.5px] font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
          />
          <input
            value={statusCode}
            onChange={(e) => setStatusCode(e.target.value)}
            placeholder="状态码"
            className="w-20 px-2.5 py-1.5 rounded-lg text-[12.5px] font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
          />
          <button
            onClick={addRule}
            className="px-3.5 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-[12.5px] font-medium flex items-center gap-1 cursor-pointer"
          >
            <Plus size={14} /> 添加规则
          </button>
        </div>
        <textarea
          rows={3}
          value={replaceBody}
          onChange={(e) => setReplaceBody(e.target.value)}
          placeholder="Mock 替换响应 JSON 体..."
          className="w-full p-2.5 rounded-lg text-[12px] font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
        />
      </div>

      <div className="space-y-2">
        {rules.length === 0 ? (
          <div className="text-center py-6 text-[12.5px] text-slate-400">
            暂无生效重写规则
          </div>
        ) : (
          rules.map((r, i) => (
            <div
              key={r.id || i}
              className="flex items-center justify-between p-3 rounded-xl border border-slate-200 dark:border-slate-800 text-[12.5px]"
            >
              <div className="min-w-0 pr-3">
                <div className="font-mono-code font-semibold text-blue-600 dark:text-blue-400 truncate">
                  {r.url_contains} → HTTP {r.status_code || 200}
                </div>
                <div className="text-[11.5px] text-slate-500 truncate font-mono-code">
                  {r.body}
                </div>
              </div>
              <button
                onClick={() => removeRule(i)}
                className="text-rose-500 hover:underline text-[12px] shrink-0 cursor-pointer"
              >
                删除
              </button>
            </div>
          ))
        )}
      </div>
    </ModalShell>
  );
};

/* 4. Environment & Official CLI Check Modal */
export const EnvCheckModal: React.FC<{ onClose: () => void }> = ({ onClose }) => {
  const [data, setData] = useState<any>(null);
  const [dbStats, setDbStats] = useState<any>(null);

  useEffect(() => {
    api.checkEnv().then(setData).catch(() => {});
    api.appDbStats().then(setDbStats).catch(() => {});
  }, []);

  return (
    <ModalShell
      title="系统逆向组件、SQLite 配置库与官方 CLI 自检"
      subtitle="全部配置自动持久化至 SQLite · 自动识别 Claude Code / OpenAI Codex / Frida / ADB / usbmuxd"
      onClose={onClose}
      widthClass="max-w-2xl"
    >
      {dbStats && (
        <div className="p-3 rounded-xl bg-blue-500/8 border border-blue-500/20 space-y-1.5 text-[12px]">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-blue-700 dark:text-blue-300 flex items-center gap-1.5">
              <CheckCircle2 size={15} className="text-emerald-500" />
              SQLite 持久化配置数据库 ({dbStats.engine || "SQLite WAL"})
            </span>
            <span className="font-mono-code text-[11px] text-slate-500">
              {((dbStats.size_bytes || 0) / 1024).toFixed(1)} KB
            </span>
          </div>
          <div className="font-mono-code text-[11px] text-slate-500 dark:text-slate-400 truncate selectable-text">
            {dbStats.db_path}
          </div>
          <div className="flex flex-wrap gap-2 pt-0.5 text-[11px] font-mono-code text-slate-600 dark:text-slate-300">
            <span className="px-2 py-0.5 rounded-md bg-white/80 dark:bg-slate-900">
              全局配置: {dbStats.tables?.app_settings ?? 0}
            </span>
            <span className="px-2 py-0.5 rounded-md bg-white/80 dark:bg-slate-900">
              设备档案: {dbStats.tables?.fleet_devices ?? 0}
            </span>
            <span className="px-2 py-0.5 rounded-md bg-white/80 dark:bg-slate-900">
              AI供应商: {dbStats.tables?.ai_providers ?? 0}
            </span>
            <span className="px-2 py-0.5 rounded-md bg-white/80 dark:bg-slate-900">
              历史会话: {dbStats.tables?.ai_conversations ?? 0}
            </span>
            <span className="px-2 py-0.5 rounded-md bg-white/80 dark:bg-slate-900">
              重写规则: {dbStats.tables?.proxy_rewrite_rules ?? 0}
            </span>
          </div>
        </div>
      )}

      <div className="space-y-2">
        {(data?.items || []).map((item: any, idx: number) => (
          <div
            key={idx}
            className="flex items-center justify-between p-2.5 rounded-xl bg-slate-50 dark:bg-slate-900/70 border border-slate-200/80 dark:border-slate-800 text-[12.5px]"
          >
            <div className="flex items-center gap-2.5 min-w-0">
              {item.ok ? (
                <CheckCircle2 size={16} className="text-emerald-500 shrink-0" />
              ) : (
                <XCircle size={16} className="text-amber-500 shrink-0" />
              )}
              <span className="font-medium text-slate-800 dark:text-slate-200 shrink-0">
                {item.name}
              </span>
            </div>
            <span className="text-[11.5px] font-mono-code text-slate-500 dark:text-slate-400 truncate max-w-[330px] selectable-text">
              {item.detail}
            </span>
          </div>
        ))}
      </div>
    </ModalShell>
  );
};

/* 5. Keyboard Shortcuts Modal */
export const ShortcutsModal: React.FC<{ onClose: () => void }> = ({ onClose }) => {
  const rows = [
    ["⌘ + B", "收纳 / 展开左侧工具导航栏"],
    ["⌘ + 1 / 2", "切换中间主视图：设备群控 / 抓包分析（状态保留）"],
    ["⌘ + J", "右侧打开 / 切换 AI 逆向工作台（不遮挡中间抓包）"],
    ["⌘ + E (或 ⌘ + 3)", "右侧打开 / 切换 编码签名箱（与中间抓包并排分析）"],
    ["⌘ + R", "立即扫描刷新 USB 与 Wi-Fi 真机列表"],
    ["⌘ + T", "一键网格平铺全部在线 iPhone 与 Android 60FPS 窗口"],
    ["⌘ + K", "聚焦抓包搜索过滤框"],
    ["Z (抓包界面下)", "一键清空当前抓包区域全部记录（零日志留存）"],
    ["⌘ + /", "打开快捷键速查面板"],
    ["Enter / Shift+Enter", "AI 逆向台发送指令 / 换行"],
    ["投屏窗口内 右键 / ⌘+H", "直接返回 iOS / Android 主屏幕 (Home)"],
    ["投屏窗口内 鼠标拖拽 / 长按", "1:1 原生 60FPS 滑动与 iOS 3D-Touch 长按手势"],
    ["投屏窗口内 键盘直接打字", "零延迟直通输入手机当前焦点输入框 (含⌘V粘贴)"],
  ];
  return (
    <ModalShell title="MuScrcpy 常用快捷键速查" onClose={onClose}>
      <div className="divide-y divide-slate-200/70 dark:divide-slate-800">
        {rows.map(([k, desc]) => (
          <div key={k} className="py-2 flex items-center justify-between text-[12.5px]">
            <span className="text-slate-600 dark:text-slate-300">{desc}</span>
            <kbd className="px-2 py-0.5 rounded-md bg-slate-100 dark:bg-slate-800 border border-slate-300/70 dark:border-slate-700 font-mono-code text-[11.5px] text-slate-800 dark:text-slate-200">
              {k}
            </kbd>
          </div>
        ))}
      </div>
    </ModalShell>
  );
};

/* 6. Author About Modal */
export const AboutModal: React.FC<{ onClose: () => void }> = ({ onClose }) => {
  const [copiedWx, setCopiedWx] = useState(false);

  const copyWx = () => {
    navigator.clipboard.writeText("Ays971124");
    setCopiedWx(true);
    setTimeout(() => setCopiedWx(false), 1600);
  };

  return (
    <ModalShell title="关于 MuScrcpy 与作者" onClose={onClose}>
      <div className="flex items-center gap-4">
        <img
          src="/app_icon.png"
          alt="MuScrcpy"
          className="w-16 h-16 rounded-2xl shadow-md border border-black/10 dark:border-white/10"
        />
        <div>
          <h3 className="text-[16px] font-bold text-slate-900 dark:text-slate-100">
            MuScrcpy · AI 真机同屏逆向工作台
          </h3>
          <p className="text-[12.5px] text-slate-500 dark:text-slate-400">
            v2.0 Rust + Tauri Edition · C/SDL2 60FPS 投屏 · Go MuProxy 抓包内核 · 官方 CLI 直连
          </p>
        </div>
      </div>

      <div className="space-y-2.5 text-[13px]">
        <button
          onClick={() => api.openExternal("https://github.com/muyang520")}
          className="w-full flex items-center justify-between p-3 rounded-xl bg-slate-50 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 border border-slate-200 dark:border-slate-800 cursor-pointer"
        >
          <span className="font-medium text-slate-700 dark:text-slate-200">
            GitHub · @muyang520
          </span>
          <ExternalLink size={14} className="text-slate-400" />
        </button>

        <button
          onClick={() =>
            api.openExternal("https://search.bilibili.com/all?keyword=%E5%92%8C%E6%B2%90%E9%98%B3%E5%AD%A6%E9%80%86%E5%90%91%E4%B8%8EAi")
          }
          className="w-full flex items-center justify-between p-3 rounded-xl bg-slate-50 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 border border-slate-200 dark:border-slate-800 cursor-pointer"
        >
          <span className="font-medium text-slate-700 dark:text-slate-200">
            哔哩哔哩 · 和沐阳学逆向与Ai
          </span>
          <ExternalLink size={14} className="text-slate-400" />
        </button>

        <div className="flex items-center justify-between p-3 rounded-xl bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <span className="font-medium text-slate-700 dark:text-slate-200">
            作者微信 · <span className="font-mono-code selectable-text">Ays971124</span>
          </span>
          <button
            onClick={copyWx}
            className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-blue-500/12 text-blue-600 dark:text-blue-400 text-[12px] cursor-pointer"
          >
            {copiedWx ? <Check size={13} /> : <Copy size={13} />}
            {copiedWx ? "已复制微信号" : "复制微信号"}
          </button>
        </div>
      </div>
    </ModalShell>
  );
};
