import React, { useEffect, useState } from "react";
import {
  X,
  Lock,
  Filter,
  Ban,
  Edit3,
  ArrowLeftRight,
  PauseCircle,
  Globe,
  Gauge,
  Network,
  Plus,
  Trash2,
  Check,
  QrCode,
  ShieldCheck,
  Play,
} from "lucide-react";
import QRCode from "qrcode";
import { api } from "../lib/tauri";
import type { PendingBreakpointItem, ProxyStatus } from "../types";

export type ProxyConfigTab =
  | "general"
  | "filter"
  | "block"
  | "rewrite"
  | "map"
  | "breakpoint"
  | "hosts"
  | "weaknet"
  | "upstream";

interface ProxyConfigModalProps {
  initialTab?: ProxyConfigTab;
  prefillHost?: string;
  prefillPath?: string;
  prefillUrl?: string;
  proxyStatus: ProxyStatus | null;
  onClose: () => void;
  onSaved: () => Promise<void>;
  onNotify: (msg: string, isErr?: boolean) => void;
}

const WEAK_PRESETS = [
  {
    id: "off",
    label: "关闭弱网 (全速)",
    enabled: false,
    reqMs: 0,
    respMs: 0,
    jitter: 0,
    upKbps: 0,
    downKbps: 0,
    loss: 0,
    offline: false,
  },
  {
    id: "4g",
    label: "4G 弱信号 (120ms · 3Mbps)",
    enabled: true,
    reqMs: 40,
    respMs: 80,
    jitter: 30,
    upKbps: 1024,
    downKbps: 3000,
    loss: 1,
    offline: false,
  },
  {
    id: "3g",
    label: "3G 慢速网 (320ms · 750Kbps)",
    enabled: true,
    reqMs: 120,
    respMs: 200,
    jitter: 60,
    upKbps: 350,
    downKbps: 750,
    loss: 3,
    offline: false,
  },
  {
    id: "2g",
    label: "2G / 电梯极弱网 (900ms · 15%丢包)",
    enabled: true,
    reqMs: 350,
    respMs: 550,
    jitter: 180,
    upKbps: 80,
    downKbps: 160,
    loss: 15,
    offline: false,
  },
  {
    id: "timeout",
    label: "高延迟超时测试 (3500ms)",
    enabled: true,
    reqMs: 500,
    respMs: 3000,
    jitter: 200,
    upKbps: 0,
    downKbps: 0,
    loss: 0,
    offline: false,
  },
  {
    id: "offline",
    label: "断网离线模拟 (100% 阻断)",
    enabled: true,
    reqMs: 0,
    respMs: 0,
    jitter: 0,
    upKbps: 0,
    downKbps: 0,
    loss: 0,
    offline: true,
  },
];

function linesToArray(txt: string): string[] {
  return txt
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function arrayToLines(arr: unknown): string {
  if (!Array.isArray(arr)) return "";
  return arr.map((x) => String(x)).join("\n");
}

function parseHeadersText(txt: string): Record<string, string> {
  const map: Record<string, string> = {};
  for (const ln of txt.split("\n")) {
    const idx = ln.indexOf(":");
    if (idx > 0) {
      const k = ln.slice(0, idx).trim();
      const v = ln.slice(idx + 1).trim();
      if (k) map[k] = v;
    }
  }
  return map;
}

export const ProxyConfigModal: React.FC<ProxyConfigModalProps> = ({
  initialTab = "general",
  prefillHost = "",
  prefillPath = "",
  prefillUrl = "",
  proxyStatus,
  onClose,
  onSaved,
  onNotify,
}) => {
  const [tab, setTab] = useState<ProxyConfigTab>(initialTab);
  const [loading, setLoading] = useState(true);
  const [qrDataUrl, setQrDataUrl] = useState("");

  // 1. General & Protocol Settings
  const [portInput, setPortInput] = useState(String(proxyStatus?.port || 8080));
  const [systemProxy, setSystemProxy] = useState(Boolean(proxyStatus?.system_proxy));
  const [autoPurge, setAutoPurge] = useState(Boolean(proxyStatus?.auto_purge_on_exit));
  const [settings, setSettings] = useState({
    enable_ssl: true,
    enable_socks5: true,
    enable_http2: true,
    enable_h3_downgrade: true,
  });

  // 2. Domain Filter & SSL Passthrough
  const [whitelistEnabled, setWhitelistEnabled] = useState(false);
  const [blacklistEnabled, setBlacklistEnabled] = useState(true);
  const [includeHostsTxt, setIncludeHostsTxt] = useState("");
  const [excludeHostsTxt, setExcludeHostsTxt] = useState("");
  const [passthroughHostsTxt, setPassthroughHostsTxt] = useState("");
  const [pathContains, setPathContains] = useState("");

  // 3. Request Block Rules
  const [blocks, setBlocks] = useState<any[]>([]);
  const [blkHost, setBlkHost] = useState(prefillHost);
  const [blkPath, setBlkPath] = useState(prefillPath);
  const [blkType, setBlkType] = useState("block_request");

  // 4. Rewrite & 5. Map Local / Map Remote (stored together in `rewrites` with different `phase`)
  const [allRewrites, setAllRewrites] = useState<any[]>([]);
  const [rwPhase, setRwPhase] = useState<"request" | "response">("response");
  const [rwHost, setRwHost] = useState(prefillHost);
  const [rwPath, setRwPath] = useState(prefillPath);
  const [rwSetHdrTxt, setRwSetHdrTxt] = useState("");
  const [rwRemHdrTxt, setRwRemHdrTxt] = useState("");
  const [rwFrom, setRwFrom] = useState("");
  const [rwTo, setRwTo] = useState("");
  const [rwRegex, setRwRegex] = useState(false);

  // Map Local / Map Remote form
  const [mapKind, setMapKind] = useState<"map_local" | "map_remote">("map_local");
  const [mapHost, setMapHost] = useState(prefillHost);
  const [mapPath, setMapPath] = useState(prefillPath);
  const [mapStatus, setMapStatus] = useState("200");
  const [mapLocalFile, setMapLocalFile] = useState("");
  const [mapMockBody, setMapMockBody] = useState('{"code":0,"msg":"mocked by MuProxy","vip":true}');
  const [mapRemoteUrl, setMapRemoteUrl] = useState(prefillUrl || "http://127.0.0.1:9000");

  // 6. Breakpoint Rules
  const [breakpoints, setBreakpoints] = useState<any[]>([]);
  const [bpHost, setBpHost] = useState(prefillHost);
  const [bpPath, setBpPath] = useState(prefillPath);
  const [bpReq, setBpReq] = useState(true);
  const [bpResp, setBpResp] = useState(true);

  // 7. Hosts Mapping
  const [hosts, setHosts] = useState<any[]>([]);
  const [hstDomain, setHstDomain] = useState(prefillHost);
  const [hstTarget, setHstTarget] = useState("127.0.0.1");
  const [hstNote, setHstNote] = useState("");

  // 8. Weak Network
  const [weakNet, setWeakNet] = useState({
    enabled: false,
    preset: "custom",
    url_pattern: prefillHost || "",
    request_latency_ms: 0,
    response_latency_ms: 300,
    jitter_ms: 50,
    upload_kbps: 0,
    download_kbps: 0,
    loss_rate_pct: 0,
    offline: false,
  });

  // 9. Upstream External Proxy
  const [upstreamEnabled, setUpstreamEnabled] = useState(false);
  const [upstreamUrl, setUpstreamUrl] = useState("http://127.0.0.1:7890");
  const [upstreamBypassTxt, setUpstreamBypassTxt] = useState(
    "127.0.0.1\nlocalhost\n192.168.*\n10.*"
  );

  const portalUrl =
    proxyStatus?.ca_info?.portal_url ||
    `http://${proxyStatus?.lan_ip || "127.0.0.1"}:${proxyStatus?.port || 8080}/cert`;

  useEffect(() => {
    QRCode.toDataURL(portalUrl, { width: 176, margin: 1 })
      .then(setQrDataUrl)
      .catch(() => {});
  }, [portalUrl]);

  const hydrateFromBackend = (cfg: any) => {
    if (!cfg) return;
    if (cfg.port) setPortInput(String(cfg.port));
    setSystemProxy(Boolean(cfg.system_proxy));
    setAutoPurge(Boolean(cfg.auto_purge_on_exit));
    if (cfg.settings) {
      setSettings({
        enable_ssl: cfg.settings.enable_ssl !== false,
        enable_socks5: cfg.settings.enable_socks5 !== false,
        enable_http2: cfg.settings.enable_http2 !== false,
        enable_h3_downgrade: cfg.settings.enable_h3_downgrade !== false,
      });
    }
    if (cfg.filter) {
      setWhitelistEnabled(Boolean(cfg.filter.whitelist_enabled));
      setBlacklistEnabled(cfg.filter.blacklist_enabled !== false);
      setIncludeHostsTxt(arrayToLines(cfg.filter.include_hosts));
      setExcludeHostsTxt(arrayToLines(cfg.filter.exclude_hosts));
      setPassthroughHostsTxt(arrayToLines(cfg.filter.passthrough_hosts));
      setPathContains(cfg.filter.path_contains || "");
    }
    setAllRewrites(Array.isArray(cfg.rewrites) ? cfg.rewrites : []);
    setBreakpoints(Array.isArray(cfg.breakpoints) ? cfg.breakpoints : []);
    setBlocks(Array.isArray(cfg.blocks) ? cfg.blocks : []);
    setHosts(Array.isArray(cfg.hosts) ? cfg.hosts : []);
    if (cfg.weak_network) {
      setWeakNet((prev) => ({ ...prev, ...cfg.weak_network }));
    }
    if (cfg.upstream_proxy) {
      setUpstreamEnabled(Boolean(cfg.upstream_proxy.enabled));
      if (cfg.upstream_proxy.proxy_url) setUpstreamUrl(cfg.upstream_proxy.proxy_url);
      if (Array.isArray(cfg.upstream_proxy.bypass_hosts)) {
        setUpstreamBypassTxt(arrayToLines(cfg.upstream_proxy.bypass_hosts));
      }
    }
  };

  useEffect(() => {
    api
      .proxyGetFullConfig()
      .then((cfg) => hydrateFromBackend(cfg))
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  const persistUpdates = async (updates: Record<string, any>, toastMsg?: string) => {
    try {
      const res = await api.proxySaveFullConfig(updates);
      hydrateFromBackend(res);
      await onSaved();
      if (toastMsg) onNotify(toastMsg);
    } catch (e: any) {
      onNotify(String(e), true);
    }
  };

  const pureRewrites = allRewrites.filter(
    (r) => r.phase === "request" || r.phase === "response"
  );
  const mapRules = allRewrites.filter(
    (r) =>
      r.phase === "map_local" ||
      r.phase === "map_remote" ||
      r.action === "mock_response"
  );

  const navItems: Array<{
    id: ProxyConfigTab;
    icon: React.ReactNode;
    label: string;
    badge?: string | number;
  }> = [
    {
      id: "general",
      icon: <Lock size={14} />,
      label: "HTTPS / 证书 / 协议",
      badge: settings.enable_ssl ? "ON" : "OFF",
    },
    {
      id: "filter",
      icon: <Filter size={14} />,
      label: "域名过滤 & SSL透传",
      badge: whitelistEnabled ? "白名单" : undefined,
    },
    {
      id: "block",
      icon: <Ban size={14} />,
      label: "请求屏蔽 (Block)",
      badge: blocks.filter((b) => b.enabled !== false).length || undefined,
    },
    {
      id: "rewrite",
      icon: <Edit3 size={14} />,
      label: "请求 / 响应重写",
      badge: pureRewrites.filter((r) => r.enabled !== false).length || undefined,
    },
    {
      id: "map",
      icon: <ArrowLeftRight size={14} />,
      label: "请求映射 (Map本地/远程)",
      badge: mapRules.filter((r) => r.enabled !== false).length || undefined,
    },
    {
      id: "breakpoint",
      icon: <PauseCircle size={14} />,
      label: "断点拦截改包",
      badge: breakpoints.filter((b) => b.enabled !== false).length || undefined,
    },
    {
      id: "hosts",
      icon: <Globe size={14} />,
      label: "Hosts 域名定向",
      badge: hosts.filter((h) => h.enabled !== false).length || undefined,
    },
    {
      id: "weaknet",
      icon: <Gauge size={14} />,
      label: "弱网 / 超时 / 丢包模拟",
      badge: weakNet.enabled ? "开启" : undefined,
    },
    {
      id: "upstream",
      icon: <Network size={14} />,
      label: "外部二级代理转发",
      badge: upstreamEnabled ? "开启" : undefined,
    },
  ];

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 backdrop-blur-xs p-4"
      onClick={onClose}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-5xl h-[85vh] flex rounded-2xl bg-white dark:bg-[#14171f] border border-slate-200 dark:border-slate-800 shadow-2xl overflow-hidden text-[12.5px]"
      >
        {/* Left ProxyPin-style Configuration Sidebar */}
        <aside className="w-56 shrink-0 border-r border-slate-200/80 dark:border-slate-800 bg-slate-50/90 dark:bg-[#101218] p-3 flex flex-col justify-between select-none">
          <div className="space-y-2">
            <div className="px-2 pt-1 pb-2 border-b border-slate-200/70 dark:border-slate-800">
              <div className="text-[14px] font-bold text-slate-900 dark:text-slate-100">
                MuProxy 抓包配置中心
              </div>
              <div className="text-[11px] text-slate-400 mt-0.5">
                对标 ProxyPin 全栈拦截引擎 · 自动存库
              </div>
            </div>

            <div className="space-y-0.5">
              {navItems.map((item) => {
                const active = tab === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => setTab(item.id)}
                    className={`w-full flex items-center justify-between px-2.5 py-2 rounded-xl text-[12px] font-medium transition-colors cursor-pointer ${
                      active
                        ? "bg-blue-500/14 text-blue-600 dark:text-blue-400"
                        : "text-slate-600 dark:text-slate-300 hover:bg-slate-200/60 dark:hover:bg-slate-800/70"
                    }`}
                  >
                    <span className="flex items-center gap-2 truncate">
                      {item.icon}
                      <span className="truncate">{item.label}</span>
                    </span>
                    {item.badge !== undefined && (
                      <span className="px-1.5 py-0.5 rounded-md text-[10px] font-mono-code bg-blue-500/15 text-blue-600 dark:text-blue-300 shrink-0">
                        {item.badge}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="px-2 py-1.5 rounded-xl bg-slate-200/50 dark:bg-slate-900 text-[11px] text-slate-500 dark:text-slate-400 font-mono-code">
            <div>监听: {proxyStatus?.proxy_addr || `0.0.0.0:${portInput}`}</div>
            <div>全部配置已绑定 SQLite</div>
          </div>
        </aside>

        {/* Right Content Area */}
        <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
          <header className="px-6 py-3.5 border-b border-slate-200/80 dark:border-slate-800 flex items-center justify-between shrink-0">
            <div>
              <h2 className="text-[15px] font-bold text-slate-900 dark:text-slate-100">
                {navItems.find((n) => n.id === tab)?.label}
              </h2>
              <p className="text-[11.5px] text-slate-500 dark:text-slate-400">
                修改后即时热更新至 Go 抓包内核并持久化保存到本地 SQLite 数据库
              </p>
            </div>
            <button
              onClick={onClose}
              data-tip="关闭抓包配置中心 (Esc)"
              className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              <X size={18} />
            </button>
          </header>

          <div className="flex-1 overflow-y-auto p-6 space-y-5">
            {loading ? (
              <div className="py-20 text-center text-slate-400">正在加载抓包配置...</div>
            ) : (
              <>
                {/* TAB 1: GENERAL / HTTPS / CERTS / PROTOCOLS */}
                {tab === "general" && (
                  <div className="space-y-4">
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
                      <div className="p-4 rounded-2xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/60 space-y-3">
                        <div className="font-semibold text-slate-900 dark:text-slate-100">
                          代理端口与本机系统代理
                        </div>
                        <div className="flex items-center gap-2">
                          <span className="text-slate-500">监听端口:</span>
                          <input
                            value={portInput}
                            onChange={(e) => setPortInput(e.target.value)}
                            className="w-24 px-2.5 py-1.5 rounded-lg font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                          />
                          <button
                            onClick={async () => {
                              const p = Number(portInput) || 8080;
                              try {
                                await api.proxyStart(p);
                                await api.appSaveSettings({ proxy_port: p });
                                await onSaved();
                                onNotify(`已切换代理监听端口至 ${p}`);
                              } catch (e: any) {
                                onNotify(String(e), true);
                              }
                            }}
                            className="px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-[12px] font-medium cursor-pointer"
                          >
                            应用端口并重启内核
                          </button>
                        </div>

                        <label className="flex items-center justify-between pt-1 cursor-pointer">
                          <div>
                            <div className="font-medium text-slate-800 dark:text-slate-200">
                              设为本机系统全局代理 (macOS / Win)
                            </div>
                            <div className="text-[11px] text-slate-500">
                              同时抓取电脑桌面浏览器、微信桌面版或模拟器流量
                            </div>
                          </div>
                          <input
                            type="checkbox"
                            checked={systemProxy}
                            onChange={async (e) => {
                              const next = e.target.checked;
                              try {
                                const r = await api.proxySetSystemProxy(next);
                                setSystemProxy(next);
                                await onSaved();
                                onNotify(r.message);
                              } catch (err: any) {
                                onNotify(String(err), true);
                              }
                            }}
                            className="w-4 h-4 accent-blue-600 cursor-pointer"
                          />
                        </label>

                        <label className="flex items-center justify-between pt-1 cursor-pointer">
                          <div>
                            <div className="font-medium text-slate-800 dark:text-slate-200">
                              退出软件时自动物理销毁抓包日志
                            </div>
                            <div className="text-[11px] text-slate-500">
                              零历史抓包残留保护
                            </div>
                          </div>
                          <input
                            type="checkbox"
                            checked={autoPurge}
                            onChange={(e) => {
                              const next = e.target.checked;
                              setAutoPurge(next);
                              persistUpdates(
                                { auto_purge_on_exit: next },
                                next ? "已开启退出自动销毁日志" : "已关闭退出自动销毁日志"
                              );
                            }}
                            className="w-4 h-4 accent-blue-600 cursor-pointer"
                          />
                        </label>
                      </div>

                      {/* Protocol Switches */}
                      <div className="p-4 rounded-2xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/60 space-y-2.5">
                        <div className="font-semibold text-slate-900 dark:text-slate-100">
                          多协议解密开关 (同端口智能嗅探)
                        </div>
                        {[
                          {
                            key: "enable_ssl" as const,
                            title: "启用 HTTPS / WSS SSL 解密 (MITM)",
                            desc: "关闭后仅透传 CONNECT 隧道，不解密 HTTPS 明文",
                          },
                          {
                            key: "enable_socks5" as const,
                            title: "启用同端口 SOCKS5 代理协议",
                            desc: "支持 Postern / Shadowrocket / Tun2Socks 直连解密",
                          },
                          {
                            key: "enable_http2" as const,
                            title: "启用上游 HTTP/2 协议协商",
                            desc: "自动还原 gRPC / H2 头部并支持明文检视",
                          },
                          {
                            key: "enable_h3_downgrade" as const,
                            title: "强制 HTTP/3 (QUIC) 自动降级至 TCP TLS",
                            desc: "自动剥离 Alt-Svc: h3 头并拦截 UDP:443，防止 App 绕过抓包",
                          },
                        ].map((sw) => (
                          <label
                            key={sw.key}
                            className="flex items-center justify-between py-1 cursor-pointer"
                          >
                            <div className="pr-3">
                              <div className="font-medium text-slate-800 dark:text-slate-200 text-[12px]">
                                {sw.title}
                              </div>
                              <div className="text-[11px] text-slate-500">{sw.desc}</div>
                            </div>
                            <input
                              type="checkbox"
                              checked={settings[sw.key]}
                              onChange={(e) => {
                                const next = { ...settings, [sw.key]: e.target.checked };
                                setSettings(next);
                                persistUpdates({ settings: next }, "协议配置已实时生效");
                              }}
                              className="w-4 h-4 accent-blue-600 shrink-0 cursor-pointer"
                            />
                          </label>
                        ))}
                      </div>
                    </div>

                    {/* CA Root Certificate Suite */}
                    <div className="p-4 rounded-2xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/60 grid grid-cols-1 md:grid-cols-[190px_1fr] gap-4 items-center">
                      <div className="flex flex-col items-center justify-center p-2.5 rounded-xl bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                        {qrDataUrl ? (
                          <img src={qrDataUrl} alt="CA QR" className="w-36 h-36" />
                        ) : (
                          <QrCode size={100} className="text-slate-400" />
                        )}
                        <span className="mt-1 text-[10.5px] font-mono-code text-blue-600 dark:text-blue-400 truncate max-w-full selectable-text">
                          {portalUrl}
                        </span>
                      </div>

                      <div className="space-y-2.5">
                        <div className="font-semibold text-slate-900 dark:text-slate-100">
                          HTTPS 根证书安装管理 (电脑 / iOS / Android 系统级信任)
                        </div>
                        <div className="text-[11.5px] text-slate-500 leading-relaxed">
                          • <b>iPhone / iPad</b>：连上代理 <code className="font-mono-code">{proxyStatus?.proxy_addr}</code> 后用相机扫码（或 Safari 打开 <code className="font-mono-code">http://mitm.it</code>）安装描述文件并在「证书信任设置」开启完全信任。<br />
                          • <b>Android 真机</b>：点击下方按钮自动计算 OpenSSL Hash 并一键注入 Android 7~15 系统受信任目录（含 <code className="font-mono-code">/apex/com.android.conscrypt/cacerts</code>）。
                        </div>
                        <div className="flex flex-wrap gap-2 pt-1">
                          <button
                            onClick={async () => {
                              try {
                                const r = await api.proxyTrustLocalCa();
                                onNotify(r.message);
                              } catch (e: any) {
                                onNotify(String(e), true);
                              }
                            }}
                            className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-[12px] font-medium cursor-pointer"
                          >
                            <ShieldCheck size={14} /> 安装证书到本机电脑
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
                            className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-[12px] font-medium cursor-pointer"
                          >
                            <ShieldCheck size={14} /> 一键注入 Android 系统证书+绑代理
                          </button>
                        </div>
                      </div>
                    </div>
                  </div>
                )}

                {/* TAB 2: DOMAIN FILTER (WHITELIST / BLACKLIST) & SSL PASSTHROUGH */}
                {tab === "filter" && (
                  <div className="space-y-4">
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div className="p-4 rounded-2xl border border-slate-200 dark:border-slate-800 space-y-2">
                        <label className="flex items-center justify-between cursor-pointer">
                          <span className="font-semibold text-emerald-600 dark:text-emerald-400">
                            启用域名白名单 (仅抓以下域名，支持 *.xxx.com)
                          </span>
                          <input
                            type="checkbox"
                            checked={whitelistEnabled}
                            onChange={(e) => setWhitelistEnabled(e.target.checked)}
                            className="w-4 h-4 accent-emerald-600"
                          />
                        </label>
                        <textarea
                          rows={6}
                          value={includeHostsTxt}
                          onChange={(e) => setIncludeHostsTxt(e.target.value)}
                          placeholder={"每行一个域名或通配符，例如:\n*.163.com\napi.m.jd.com"}
                          className="w-full p-2.5 rounded-xl font-mono-code text-[12px] bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                        />
                      </div>

                      <div className="p-4 rounded-2xl border border-slate-200 dark:border-slate-800 space-y-2">
                        <label className="flex items-center justify-between cursor-pointer">
                          <span className="font-semibold text-rose-600 dark:text-rose-400">
                            启用域名黑名单 (忽略噪音域名，不写入抓包列表)
                          </span>
                          <input
                            type="checkbox"
                            checked={blacklistEnabled}
                            onChange={(e) => setBlacklistEnabled(e.target.checked)}
                            className="w-4 h-4 accent-rose-600"
                          />
                        </label>
                        <textarea
                          rows={6}
                          value={excludeHostsTxt}
                          onChange={(e) => setExcludeHostsTxt(e.target.value)}
                          placeholder={"每行一个忽略域名，例如:\n*.icloud.com\n*.apple.com"}
                          className="w-full p-2.5 rounded-xl font-mono-code text-[12px] bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                        />
                      </div>
                    </div>

                    <div className="p-4 rounded-2xl border border-slate-200 dark:border-slate-800 space-y-2">
                      <div className="font-semibold text-amber-600 dark:text-amber-400">
                        SSL 透传绕过域名 (SSL Passthrough · 强证书校验系统服务直接 TCP 透传不拆 TLS)
                      </div>
                      <textarea
                        rows={4}
                        value={passthroughHostsTxt}
                        onChange={(e) => setPassthroughHostsTxt(e.target.value)}
                        placeholder="push.apple.com&#10;gateway.icloud.com"
                        className="w-full p-2.5 rounded-xl font-mono-code text-[12px] bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                      />
                    </div>

                    <div className="flex items-center justify-between gap-3">
                      <div className="flex items-center gap-2 flex-1">
                        <span className="text-slate-500 shrink-0">仅记录包含路径子串:</span>
                        <input
                          value={pathContains}
                          onChange={(e) => setPathContains(e.target.value)}
                          placeholder="留空记录全部路径，例如 /api/"
                          className="flex-1 px-3 py-1.5 rounded-xl font-mono-code bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                        />
                      </div>
                      <button
                        onClick={() =>
                          persistUpdates(
                            {
                              filter: {
                                paused: false,
                                whitelist_enabled: whitelistEnabled,
                                blacklist_enabled: blacklistEnabled,
                                include_hosts: linesToArray(includeHostsTxt),
                                exclude_hosts: linesToArray(excludeHostsTxt),
                                passthrough_hosts: linesToArray(passthroughHostsTxt),
                                path_contains: pathContains.trim(),
                                methods: [],
                                correlation_id: "",
                              },
                            },
                            "域名过滤与 SSL 透传列表已保存生效"
                          )
                        }
                        className="px-5 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white font-semibold cursor-pointer"
                      >
                        保存过滤与透传规则
                      </button>
                    </div>
                  </div>
                )}

                {/* TAB 3: REQUEST BLOCK (屏蔽请求/响应) */}
                {tab === "block" && (
                  <div className="space-y-4">
                    <div className="p-4 rounded-2xl bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3">
                      <div className="font-semibold">添加请求屏蔽规则 (屏蔽广告、埋点上报或风控探针)</div>
                      <div className="grid grid-cols-1 md:grid-cols-4 gap-2">
                        <input
                          value={blkHost}
                          onChange={(e) => setBlkHost(e.target.value)}
                          placeholder="域名匹配 (如 *.umeng.com 或 *)"
                          className="px-3 py-1.5 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                        />
                        <input
                          value={blkPath}
                          onChange={(e) => setBlkPath(e.target.value)}
                          placeholder="路径子串 (如 /log/report 或 *)"
                          className="px-3 py-1.5 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                        />
                        <select
                          value={blkType}
                          onChange={(e) => setBlkType(e.target.value)}
                          className="px-3 py-1.5 rounded-xl bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                        >
                          <option value="block_request">拦截请求 (直接返回 403)</option>
                          <option value="drop_conn">直接断开 TCP 连接</option>
                          <option value="block_response">丢弃响应 (返回 502)</option>
                        </select>
                        <button
                          onClick={() => {
                            if (!blkHost.trim() && !blkPath.trim()) return;
                            const next = [
                              ...blocks,
                              {
                                id: `blk_${Date.now()}`,
                                name: `${blkHost || "*"}${blkPath || ""}`,
                                enabled: true,
                                host_pattern: blkHost.trim() || "*",
                                path_pattern: blkPath.trim() || "*",
                                block_type: blkType,
                              },
                            ];
                            persistUpdates({ blocks: next }, "已添加请求屏蔽规则");
                            setBlkPath("");
                          }}
                          className="px-4 py-1.5 rounded-xl bg-rose-600 hover:bg-rose-500 text-white font-medium flex items-center justify-center gap-1 cursor-pointer"
                        >
                          <Plus size={14} /> 添加屏蔽
                        </button>
                      </div>
                    </div>

                    <div className="space-y-2">
                      {blocks.length === 0 ? (
                        <div className="py-10 text-center text-slate-400">暂无请求屏蔽规则</div>
                      ) : (
                        blocks.map((b, i) => (
                          <div
                            key={b.id || i}
                            className="flex items-center justify-between p-3 rounded-xl border border-slate-200 dark:border-slate-800"
                          >
                            <label className="flex items-center gap-2.5 cursor-pointer min-w-0">
                              <input
                                type="checkbox"
                                checked={b.enabled !== false}
                                onChange={(e) => {
                                  const next = blocks.map((x, idx) =>
                                    idx === i ? { ...x, enabled: e.target.checked } : x
                                  );
                                  persistUpdates({ blocks: next });
                                }}
                                className="accent-rose-600"
                              />
                              <span className="font-mono-code font-semibold text-rose-600 dark:text-rose-400 truncate">
                                {b.host_pattern} · {b.path_pattern}
                              </span>
                              <span className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-[11px] text-slate-500">
                                {b.block_type}
                              </span>
                            </label>
                            <button
                              onClick={() =>
                                persistUpdates(
                                  { blocks: blocks.filter((_, idx) => idx !== i) },
                                  "已删除屏蔽规则"
                                )
                              }
                              data-tip="删除此条屏蔽规则"
                              className="p-1 text-slate-400 hover:text-rose-500 cursor-pointer"
                            >
                              <Trash2 size={14} />
                            </button>
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                )}

                {/* TAB 4: REQUEST / RESPONSE REWRITE */}
                {tab === "rewrite" && (
                  <div className="space-y-4">
                    <div className="p-4 rounded-2xl bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-2.5">
                      <div className="font-semibold">
                        添加自动改包重写规则 (支持增删 Header、正则替换 Body / URL 参数)
                      </div>
                      <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                        <select
                          value={rwPhase}
                          onChange={(e) => setRwPhase(e.target.value as any)}
                          className="px-3 py-1.5 rounded-xl bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                        >
                          <option value="response">重写响应 (Response)</option>
                          <option value="request">重写请求 (Request)</option>
                        </select>
                        <input
                          value={rwHost}
                          onChange={(e) => setRwHost(e.target.value)}
                          placeholder="匹配域名 (留空/* 匹配全部)"
                          className="px-3 py-1.5 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                        />
                        <input
                          value={rwPath}
                          onChange={(e) => setRwPath(e.target.value)}
                          placeholder="匹配路径子串 (如 /api/v1/user)"
                          className="px-3 py-1.5 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                        />
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                        <textarea
                          rows={2}
                          value={rwSetHdrTxt}
                          onChange={(e) => setRwSetHdrTxt(e.target.value)}
                          placeholder={"注入/覆盖 Header (每行 Key: Value)，例如:\nX-Debug-Vip: 1"}
                          className="p-2 rounded-xl font-mono-code text-[11.5px] bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                        />
                        <input
                          value={rwRemHdrTxt}
                          onChange={(e) => setRwRemHdrTxt(e.target.value)}
                          placeholder="要剥离删除的 Header 名 (逗号分隔，如 Content-Security-Policy)"
                          className="px-3 py-1.5 rounded-xl font-mono-code text-[11.5px] bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                        />
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-[1fr_1fr_auto_auto] gap-2 items-center">
                        <input
                          value={rwFrom}
                          onChange={(e) => setRwFrom(e.target.value)}
                          placeholder='查找 Body 内容，如 "is_vip":false'
                          className="px-3 py-1.5 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                        />
                        <input
                          value={rwTo}
                          onChange={(e) => setRwTo(e.target.value)}
                          placeholder='替换为，如 "is_vip":true'
                          className="px-3 py-1.5 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                        />
                        <label className="flex items-center gap-1 text-[12px] cursor-pointer px-2">
                          <input
                            type="checkbox"
                            checked={rwRegex}
                            onChange={(e) => setRwRegex(e.target.checked)}
                            className="accent-blue-600"
                          />
                          正则
                        </label>
                        <button
                          onClick={() => {
                            const next = [
                              ...allRewrites,
                              {
                                id: `rw_${Date.now()}`,
                                name: `${rwPhase.toUpperCase()} ${rwHost || "*"}${rwPath || ""}`,
                                enabled: true,
                                phase: rwPhase,
                                host_pattern: rwHost.trim() || "*",
                                path_pattern: rwPath.trim() || "*",
                                set_headers: parseHeadersText(rwSetHdrTxt),
                                remove_headers: linesToArray(rwRemHdrTxt),
                                replace_from: rwFrom,
                                replace_to: rwTo,
                                use_regex: rwRegex,
                              },
                            ];
                            persistUpdates({ rewrites: next }, "已添加重写规则");
                            setRwFrom("");
                            setRwTo("");
                          }}
                          className="px-4 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white font-medium flex items-center gap-1 cursor-pointer"
                        >
                          <Plus size={14} /> 添加重写
                        </button>
                      </div>
                    </div>

                    <div className="space-y-2">
                      {pureRewrites.length === 0 ? (
                        <div className="py-8 text-center text-slate-400">暂无请求/响应重写规则</div>
                      ) : (
                        pureRewrites.map((r) => (
                          <div
                            key={r.id}
                            className="flex items-center justify-between p-3 rounded-xl border border-slate-200 dark:border-slate-800"
                          >
                            <label className="flex items-center gap-2.5 cursor-pointer min-w-0">
                              <input
                                type="checkbox"
                                checked={r.enabled !== false}
                                onChange={(e) => {
                                  const next = allRewrites.map((x) =>
                                    x.id === r.id ? { ...x, enabled: e.target.checked } : x
                                  );
                                  persistUpdates({ rewrites: next });
                                }}
                                className="accent-blue-600"
                              />
                              <span className="px-1.5 py-0.5 rounded bg-blue-500/12 text-blue-600 dark:text-blue-300 font-mono-code text-[11px]">
                                {r.phase}
                              </span>
                              <div className="min-w-0">
                                <div className="font-mono-code font-semibold truncate">
                                  {r.host_pattern || "*"} {r.path_pattern || "*"}
                                </div>
                                {r.replace_from && (
                                  <div className="text-[11px] font-mono-code text-slate-500 truncate">
                                    {r.replace_from} → {r.replace_to}
                                  </div>
                                )}
                              </div>
                            </label>
                            <button
                              onClick={() =>
                                persistUpdates(
                                  { rewrites: allRewrites.filter((x) => x.id !== r.id) },
                                  "已删除重写规则"
                                )
                              }
                              data-tip="删除此条重写规则"
                              className="p-1 text-slate-400 hover:text-rose-500 cursor-pointer"
                            >
                              <Trash2 size={14} />
                            </button>
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                )}

                {/* TAB 5: MAP LOCAL & MAP REMOTE */}
                {tab === "map" && (
                  <div className="space-y-4">
                    <div className="p-4 rounded-2xl bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-2.5">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold">
                          添加请求映射 (Map Local 本地文件/JSON Mock · Map Remote 转发至测试服)
                        </span>
                        <div className="flex rounded-lg bg-slate-200/70 dark:bg-slate-800 p-0.5 text-[11.5px]">
                          <button
                            onClick={() => setMapKind("map_local")}
                            className={`px-2.5 py-1 rounded-md cursor-pointer ${
                              mapKind === "map_local"
                                ? "bg-white dark:bg-slate-700 font-semibold"
                                : "text-slate-500"
                            }`}
                          >
                            Map Local (本地 Mock)
                          </button>
                          <button
                            onClick={() => setMapKind("map_remote")}
                            className={`px-2.5 py-1 rounded-md cursor-pointer ${
                              mapKind === "map_remote"
                                ? "bg-white dark:bg-slate-700 font-semibold"
                                : "text-slate-500"
                            }`}
                          >
                            Map Remote (远程转发)
                          </button>
                        </div>
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                        <input
                          value={mapHost}
                          onChange={(e) => setMapHost(e.target.value)}
                          placeholder="匹配域名 (如 api.example.com 或 *)"
                          className="px-3 py-1.5 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                        />
                        <input
                          value={mapPath}
                          onChange={(e) => setMapPath(e.target.value)}
                          placeholder="匹配路径子串 (如 /api/v1/vip/info)"
                          className="px-3 py-1.5 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                        />
                        {mapKind === "map_local" ? (
                          <input
                            value={mapStatus}
                            onChange={(e) => setMapStatus(e.target.value)}
                            placeholder="HTTP 状态码 (默认 200)"
                            className="px-3 py-1.5 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                          />
                        ) : (
                          <input
                            value={mapRemoteUrl}
                            onChange={(e) => setMapRemoteUrl(e.target.value)}
                            placeholder="转发目标 URL (如 http://127.0.0.1:9000)"
                            className="px-3 py-1.5 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                          />
                        )}
                      </div>

                      {mapKind === "map_local" && (
                        <>
                          <input
                            value={mapLocalFile}
                            onChange={(e) => setMapLocalFile(e.target.value)}
                            placeholder="本地文件绝对路径 (可选，填写后实时读取该磁盘文件内容返回；留空则使用下方 JSON 体)"
                            className="w-full px-3 py-1.5 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                          />
                          <textarea
                            rows={3}
                            value={mapMockBody}
                            onChange={(e) => setMapMockBody(e.target.value)}
                            placeholder="直接返回的 Mock JSON / HTML 响应体..."
                            className="w-full p-2.5 rounded-xl font-mono-code text-[12px] bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                          />
                        </>
                      )}

                      <div className="flex justify-end">
                        <button
                          onClick={() => {
                            if (!mapHost.trim() && !mapPath.trim()) return;
                            const next = [
                              ...allRewrites,
                              mapKind === "map_local"
                                ? {
                                    id: `map_${Date.now()}`,
                                    name: `${mapHost || "*"}${mapPath}`,
                                    enabled: true,
                                    phase: "map_local",
                                    host_pattern: mapHost.trim() || "*",
                                    path_pattern: mapPath.trim() || "*",
                                    mock_status: Number(mapStatus) || 200,
                                    local_file_path: mapLocalFile.trim(),
                                    mock_body: mapMockBody,
                                  }
                                : {
                                    id: `mapr_${Date.now()}`,
                                    name: `${mapHost || "*"}${mapPath} -> ${mapRemoteUrl}`,
                                    enabled: true,
                                    phase: "map_remote",
                                    host_pattern: mapHost.trim() || "*",
                                    path_pattern: mapPath.trim() || "*",
                                    map_remote_url: mapRemoteUrl.trim(),
                                  },
                            ];
                            persistUpdates({ rewrites: next }, "请求映射规则已保存生效");
                          }}
                          className="px-4 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white font-medium flex items-center gap-1 cursor-pointer"
                        >
                          <Plus size={14} /> 添加映射规则
                        </button>
                      </div>
                    </div>

                    <div className="space-y-2">
                      {mapRules.length === 0 ? (
                        <div className="py-8 text-center text-slate-400">暂无 Map Local / Map Remote 规则</div>
                      ) : (
                        mapRules.map((r) => (
                          <div
                            key={r.id}
                            className="flex items-center justify-between p-3 rounded-xl border border-slate-200 dark:border-slate-800"
                          >
                            <label className="flex items-center gap-2.5 cursor-pointer min-w-0">
                              <input
                                type="checkbox"
                                checked={r.enabled !== false}
                                onChange={(e) => {
                                  const next = allRewrites.map((x) =>
                                    x.id === r.id ? { ...x, enabled: e.target.checked } : x
                                  );
                                  persistUpdates({ rewrites: next });
                                }}
                                className="accent-blue-600"
                              />
                              <span className="px-1.5 py-0.5 rounded bg-emerald-500/12 text-emerald-600 dark:text-emerald-300 font-mono-code text-[11px] shrink-0">
                                {r.phase === "map_remote" ? "Map Remote" : "Map Local"}
                              </span>
                              <div className="min-w-0">
                                <div className="font-mono-code font-semibold truncate">
                                  {r.host_pattern || "*"} {r.path_pattern || r.url_contains || "*"}
                                </div>
                                <div className="text-[11px] font-mono-code text-slate-500 truncate">
                                  {r.phase === "map_remote"
                                    ? `转发至 → ${r.map_remote_url}`
                                    : r.local_file_path
                                    ? `本地文件: ${r.local_file_path}`
                                    : `HTTP ${r.mock_status || r.status_code || 200} · ${r.mock_body || r.body || ""}`}
                                </div>
                              </div>
                            </label>
                            <button
                              onClick={() =>
                                persistUpdates(
                                  { rewrites: allRewrites.filter((x) => x.id !== r.id) },
                                  "已删除映射规则"
                                )
                              }
                              data-tip="删除此条映射规则"
                              className="p-1 text-slate-400 hover:text-rose-500 cursor-pointer"
                            >
                              <Trash2 size={14} />
                            </button>
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                )}

                {/* TAB 6: INTERACTIVE BREAKPOINTS (断点实时拦截改包) */}
                {tab === "breakpoint" && (
                  <div className="space-y-4">
                    <div className="p-4 rounded-2xl bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3">
                      <div className="font-semibold">
                        添加实时断点规则 (命中后自动挂起流量并弹出实时改包窗口，改完再放行！)
                      </div>
                      <div className="grid grid-cols-1 md:grid-cols-[1fr_1fr_auto_auto_auto] gap-2 items-center">
                        <input
                          value={bpHost}
                          onChange={(e) => setBpHost(e.target.value)}
                          placeholder="匹配域名 (如 api.m.163.com 或 *)"
                          className="px-3 py-1.5 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                        />
                        <input
                          value={bpPath}
                          onChange={(e) => setBpPath(e.target.value)}
                          placeholder="匹配路径子串 (如 /login)"
                          className="px-3 py-1.5 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                        />
                        <label className="flex items-center gap-1 cursor-pointer px-1">
                          <input
                            type="checkbox"
                            checked={bpReq}
                            onChange={(e) => setBpReq(e.target.checked)}
                            className="accent-amber-600"
                          />
                          拦请求
                        </label>
                        <label className="flex items-center gap-1 cursor-pointer px-1">
                          <input
                            type="checkbox"
                            checked={bpResp}
                            onChange={(e) => setBpResp(e.target.checked)}
                            className="accent-amber-600"
                          />
                          拦响应
                        </label>
                        <button
                          onClick={() => {
                            if (!bpHost.trim() && !bpPath.trim()) return;
                            const next = [
                              ...breakpoints,
                              {
                                id: `bp_${Date.now()}`,
                                name: `${bpHost || "*"}${bpPath}`,
                                enabled: true,
                                host_pattern: bpHost.trim() || "*",
                                path_pattern: bpPath.trim() || "*",
                                break_request: bpReq,
                                break_response: bpResp,
                              },
                            ];
                            persistUpdates({ breakpoints: next }, "实时断点规则已开启");
                          }}
                          className="px-4 py-1.5 rounded-xl bg-amber-600 hover:bg-amber-500 text-white font-medium flex items-center gap-1 cursor-pointer"
                        >
                          <Plus size={14} /> 添加断点
                        </button>
                      </div>
                    </div>

                    <div className="space-y-2">
                      {breakpoints.length === 0 ? (
                        <div className="py-10 text-center text-slate-400">暂无实时断点规则</div>
                      ) : (
                        breakpoints.map((bp, i) => (
                          <div
                            key={bp.id || i}
                            className="flex items-center justify-between p-3 rounded-xl border border-slate-200 dark:border-slate-800"
                          >
                            <label className="flex items-center gap-2.5 cursor-pointer">
                              <input
                                type="checkbox"
                                checked={bp.enabled !== false}
                                onChange={(e) => {
                                  const next = breakpoints.map((x, idx) =>
                                    idx === i ? { ...x, enabled: e.target.checked } : x
                                  );
                                  persistUpdates({ breakpoints: next });
                                }}
                                className="accent-amber-600"
                              />
                              <span className="font-mono-code font-semibold text-amber-600 dark:text-amber-400">
                                {bp.host_pattern} · {bp.path_pattern}
                              </span>
                              <span className="text-[11px] text-slate-500">
                                ({bp.break_request ? "请求 " : ""}
                                {bp.break_response ? "响应" : ""})
                              </span>
                            </label>
                            <button
                              onClick={() =>
                                persistUpdates(
                                  { breakpoints: breakpoints.filter((_, idx) => idx !== i) },
                                  "已删除断点规则"
                                )
                              }
                              data-tip="删除此条断点规则"
                              className="p-1 text-slate-400 hover:text-rose-500 cursor-pointer"
                            >
                              <Trash2 size={14} />
                            </button>
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                )}

                {/* TAB 7: HOSTS MAPPING */}
                {tab === "hosts" && (
                  <div className="space-y-4">
                    <div className="p-4 rounded-2xl bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-2.5">
                      <div className="font-semibold">
                        添加 Hosts 域名映射 (无需改手机或电脑 /etc/hosts，一键切测试服/预发环境 IP)
                      </div>
                      <div className="grid grid-cols-1 md:grid-cols-[1fr_1fr_1fr_auto] gap-2">
                        <input
                          value={hstDomain}
                          onChange={(e) => setHstDomain(e.target.value)}
                          placeholder="域名 (如 api.example.com 或 *.test.com)"
                          className="px-3 py-1.5 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                        />
                        <input
                          value={hstTarget}
                          onChange={(e) => setHstTarget(e.target.value)}
                          placeholder="目标 IP 或 IP:端口 (如 192.168.0.200)"
                          className="px-3 py-1.5 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                        />
                        <input
                          value={hstNote}
                          onChange={(e) => setHstNote(e.target.value)}
                          placeholder="环境备注 (如 测试环境A)"
                          className="px-3 py-1.5 rounded-xl bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                        />
                        <button
                          onClick={() => {
                            if (!hstDomain.trim() || !hstTarget.trim()) return;
                            const next = [
                              ...hosts,
                              {
                                id: `hst_${Date.now()}`,
                                enabled: true,
                                domain: hstDomain.trim(),
                                target: hstTarget.trim(),
                                note: hstNote.trim(),
                              },
                            ];
                            persistUpdates({ hosts: next }, "已添加 Hosts 映射");
                            setHstDomain("");
                          }}
                          className="px-4 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white font-medium flex items-center gap-1 cursor-pointer"
                        >
                          <Plus size={14} /> 添加 Hosts
                        </button>
                      </div>
                    </div>

                    <div className="space-y-2">
                      {hosts.length === 0 ? (
                        <div className="py-10 text-center text-slate-400">暂无 Hosts 域名定向规则</div>
                      ) : (
                        hosts.map((h, i) => (
                          <div
                            key={h.id || i}
                            className="flex items-center justify-between p-3 rounded-xl border border-slate-200 dark:border-slate-800"
                          >
                            <label className="flex items-center gap-2.5 cursor-pointer">
                              <input
                                type="checkbox"
                                checked={h.enabled !== false}
                                onChange={(e) => {
                                  const next = hosts.map((x, idx) =>
                                    idx === i ? { ...x, enabled: e.target.checked } : x
                                  );
                                  persistUpdates({ hosts: next });
                                }}
                                className="accent-blue-600"
                              />
                              <span className="font-mono-code font-semibold text-blue-600 dark:text-blue-400">
                                {h.domain} → {h.target}
                              </span>
                              {h.note && (
                                <span className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-[11px] text-slate-500">
                                  {h.note}
                                </span>
                              )}
                            </label>
                            <button
                              onClick={() =>
                                persistUpdates(
                                  { hosts: hosts.filter((_, idx) => idx !== i) },
                                  "已删除 Hosts 映射"
                                )
                              }
                              data-tip="删除此条 Hosts 规则"
                              className="p-1 text-slate-400 hover:text-rose-500 cursor-pointer"
                            >
                              <Trash2 size={14} />
                            </button>
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                )}

                {/* TAB 8: WEAK NETWORK SIMULATION (弱网 / 限速 / 丢包 / 离线) */}
                {tab === "weaknet" && (
                  <div className="space-y-4">
                    <div className="space-y-2">
                      <div className="font-semibold">一键选择弱网场景预设:</div>
                      <div className="flex flex-wrap gap-2">
                        {WEAK_PRESETS.map((pr) => (
                          <button
                            key={pr.id}
                            onClick={() => {
                              const next = {
                                ...weakNet,
                                enabled: pr.enabled,
                                preset: pr.id,
                                request_latency_ms: pr.reqMs,
                                response_latency_ms: pr.respMs,
                                jitter_ms: pr.jitter,
                                upload_kbps: pr.upKbps,
                                download_kbps: pr.downKbps,
                                loss_rate_pct: pr.loss,
                                offline: pr.offline,
                              };
                              setWeakNet(next);
                              persistUpdates({ weak_network: next }, `已应用: ${pr.label}`);
                            }}
                            className={`px-3 py-1.5 rounded-xl border text-[12px] font-medium cursor-pointer ${
                              weakNet.preset === pr.id && weakNet.enabled === pr.enabled
                                ? "bg-amber-500/15 border-amber-500 text-amber-700 dark:text-amber-300"
                                : "bg-slate-50 dark:bg-slate-900 border-slate-200 dark:border-slate-800"
                            }`}
                          >
                            {pr.label}
                          </button>
                        ))}
                      </div>
                    </div>

                    <div className="p-4 rounded-2xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/60 space-y-3">
                      <label className="flex items-center justify-between cursor-pointer">
                        <span className="font-semibold text-slate-900 dark:text-slate-100">
                          开启弱网模拟拦截器
                        </span>
                        <input
                          type="checkbox"
                          checked={weakNet.enabled}
                          onChange={(e) =>
                            setWeakNet({ ...weakNet, enabled: e.target.checked, preset: "custom" })
                          }
                          className="w-4 h-4 accent-amber-600"
                        />
                      </label>

                      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                        <div>
                          <label className="text-[11.5px] text-slate-500">仅针对指定 URL 子串 (留空全局):</label>
                          <input
                            value={weakNet.url_pattern}
                            onChange={(e) => setWeakNet({ ...weakNet, url_pattern: e.target.value })}
                            placeholder="例如 /api/pay 或留空全部生效"
                            className="w-full mt-1 px-3 py-1.5 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                          />
                        </div>
                        <div>
                          <label className="text-[11.5px] text-slate-500">请求上行延迟 (ms):</label>
                          <input
                            type="number"
                            value={weakNet.request_latency_ms}
                            onChange={(e) =>
                              setWeakNet({ ...weakNet, request_latency_ms: Number(e.target.value) || 0 })
                            }
                            className="w-full mt-1 px-3 py-1.5 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                          />
                        </div>
                        <div>
                          <label className="text-[11.5px] text-slate-500">响应下行延迟 (ms):</label>
                          <input
                            type="number"
                            value={weakNet.response_latency_ms}
                            onChange={(e) =>
                              setWeakNet({ ...weakNet, response_latency_ms: Number(e.target.value) || 0 })
                            }
                            className="w-full mt-1 px-3 py-1.5 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                          />
                        </div>
                        <div>
                          <label className="text-[11.5px] text-slate-500">随机抖动 Jitter (±ms):</label>
                          <input
                            type="number"
                            value={weakNet.jitter_ms}
                            onChange={(e) =>
                              setWeakNet({ ...weakNet, jitter_ms: Number(e.target.value) || 0 })
                            }
                            className="w-full mt-1 px-3 py-1.5 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                          />
                        </div>
                        <div>
                          <label className="text-[11.5px] text-slate-500">下行带宽限速 (Kbps, 0=不限):</label>
                          <input
                            type="number"
                            value={weakNet.download_kbps}
                            onChange={(e) =>
                              setWeakNet({ ...weakNet, download_kbps: Number(e.target.value) || 0 })
                            }
                            className="w-full mt-1 px-3 py-1.5 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                          />
                        </div>
                        <div>
                          <label className="text-[11.5px] text-slate-500">随机丢包率 (0 ~ 100%):</label>
                          <input
                            type="number"
                            min={0}
                            max={100}
                            value={weakNet.loss_rate_pct}
                            onChange={(e) =>
                              setWeakNet({ ...weakNet, loss_rate_pct: Number(e.target.value) || 0 })
                            }
                            className="w-full mt-1 px-3 py-1.5 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                          />
                        </div>
                      </div>

                      <div className="flex justify-end pt-2">
                        <button
                          onClick={() =>
                            persistUpdates({ weak_network: weakNet }, "弱网模拟参数已保存生效")
                          }
                          className="px-5 py-2 rounded-xl bg-amber-600 hover:bg-amber-500 text-white font-semibold cursor-pointer"
                        >
                          保存并应用弱网配置
                        </button>
                      </div>
                    </div>
                  </div>
                )}

                {/* TAB 9: UPSTREAM EXTERNAL PROXY (二级代理) */}
                {tab === "upstream" && (
                  <div className="space-y-4">
                    <div className="p-4 rounded-2xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/60 space-y-3">
                      <label className="flex items-center justify-between cursor-pointer">
                        <div>
                          <div className="font-semibold text-slate-900 dark:text-slate-100">
                            启用外部二级代理链 (External Upstream Proxy)
                          </div>
                          <div className="text-[11.5px] text-slate-500">
                            手机流量经 MuProxy 解密抓包后，自动串联转发到 Clash / Surge / V2RayN / BurpSuite（解决海外 App 抓包无法联网问题！）
                          </div>
                        </div>
                        <input
                          type="checkbox"
                          checked={upstreamEnabled}
                          onChange={(e) => setUpstreamEnabled(e.target.checked)}
                          className="w-4 h-4 accent-blue-600"
                        />
                      </label>

                      <div className="space-y-1">
                        <label className="text-slate-500">
                          上游代理地址 (支持 http:// 或 socks5://，含可选账号密码):
                        </label>
                        <input
                          value={upstreamUrl}
                          onChange={(e) => setUpstreamUrl(e.target.value)}
                          placeholder="例如 http://127.0.0.1:7890 或 socks5://127.0.0.1:7890"
                          className="w-full px-3 py-2 rounded-xl font-mono-code bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                        />
                      </div>

                      <div className="space-y-1">
                        <label className="text-slate-500">绕过二级代理直连的域名/内网段 (每行一条):</label>
                        <textarea
                          rows={4}
                          value={upstreamBypassTxt}
                          onChange={(e) => setUpstreamBypassTxt(e.target.value)}
                          className="w-full p-2.5 rounded-xl font-mono-code text-[12px] bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                        />
                      </div>

                      <div className="flex justify-end">
                        <button
                          onClick={() =>
                            persistUpdates(
                              {
                                upstream_proxy: {
                                  enabled: upstreamEnabled,
                                  proxy_url: upstreamUrl.trim(),
                                  bypass_hosts: linesToArray(upstreamBypassTxt),
                                },
                              },
                              upstreamEnabled
                                ? `已开启二级代理转发 -> ${upstreamUrl.trim()}`
                                : "已关闭外部二级代理"
                            )
                          }
                          className="px-5 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white font-semibold cursor-pointer"
                        >
                          保存二级代理设置
                        </button>
                      </div>
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

/* Live Interactive Breakpoint Hit Interceptor Modal */
export const LiveBreakpointModal: React.FC<{
  pendingList: PendingBreakpointItem[];
  onResolved: () => void;
  onNotify: (msg: string, isErr?: boolean) => void;
}> = ({ pendingList, onResolved, onNotify }) => {
  const current = pendingList[0];
  const [method, setMethod] = useState("");
  const [statusCode, setStatusCode] = useState("200");
  const [headersTxt, setHeadersTxt] = useState("");
  const [bodyTxt, setBodyTxt] = useState("");
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!current) return;
    setMethod(current.method || "GET");
    setStatusCode(String(current.status_code || 200));
    setHeadersTxt(
      Object.entries(current.headers || {})
        .map(([k, v]) => `${k}: ${v}`)
        .join("\n")
    );
    setBodyTxt(current.body || "");
  }, [current?.id]);

  if (!current) return null;

  const submitDecision = async (action: "continue" | "drop") => {
    setSubmitting(true);
    try {
      await api.proxyResolveBreakpoint({
        id: current.id,
        action,
        method,
        status_code: current.phase === "response" ? Number(statusCode) || 200 : undefined,
        headers: parseHeadersText(headersTxt),
        body: bodyTxt,
      });
      onResolved();
      onNotify(action === "continue" ? "已修改并放行该断点报文" : "已拦截丢弃该报文");
    } catch (e: any) {
      onNotify(String(e), true);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-[60] flex items-center justify-center bg-black/55 backdrop-blur-xs p-4">
      <div className="w-full max-w-3xl max-h-[88vh] flex flex-col rounded-2xl bg-white dark:bg-[#151822] border-2 border-amber-500 shadow-2xl overflow-hidden text-[12.5px]">
        <header className="px-5 py-3 bg-amber-500/12 border-b border-amber-500/25 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <span className="w-2.5 h-2.5 rounded-full bg-amber-500 animate-ping" />
            <span className="font-bold text-amber-700 dark:text-amber-300 text-[14px]">
              断点命中 ({current.phase === "request" ? "请求发往服务端前" : "响应返回 App 前"}) · 队列 {pendingList.length}
            </span>
          </div>
          <span className="font-mono-code text-[11.5px] text-slate-500">
            规则: {current.rule_name}
          </span>
        </header>

        <div className="p-5 overflow-y-auto space-y-3">
          <div className="flex items-center gap-2">
            {current.phase === "request" ? (
              <input
                value={method}
                onChange={(e) => setMethod(e.target.value)}
                className="w-20 px-2.5 py-1.5 rounded-lg font-mono-code font-bold bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800"
              />
            ) : (
              <input
                value={statusCode}
                onChange={(e) => setStatusCode(e.target.value)}
                title="修改响应 HTTP 状态码"
                className="w-20 px-2.5 py-1.5 rounded-lg font-mono-code font-bold bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800"
              />
            )}
            <div className="flex-1 px-3 py-1.5 rounded-lg font-mono-code bg-slate-100 dark:bg-slate-900 truncate selectable-text">
              {current.url}
            </div>
          </div>

          <div>
            <div className="text-[11.5px] text-slate-500 mb-1">Headers (可直接在线篡改):</div>
            <textarea
              rows={5}
              value={headersTxt}
              onChange={(e) => setHeadersTxt(e.target.value)}
              className="w-full p-2.5 rounded-xl font-mono-code text-[11.5px] bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
            />
          </div>

          <div>
            <div className="text-[11.5px] text-slate-500 mb-1">Body 明文载荷 (可直接在线篡改):</div>
            <textarea
              rows={7}
              value={bodyTxt}
              onChange={(e) => setBodyTxt(e.target.value)}
              className="w-full p-2.5 rounded-xl font-mono-code text-[12px] bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
            />
          </div>
        </div>

        <footer className="px-5 py-3 border-t border-slate-200 dark:border-slate-800 flex items-center justify-end gap-2.5 bg-slate-50/70 dark:bg-slate-900/60">
          <button
            disabled={submitting}
            onClick={() => submitDecision("drop")}
            className="px-4 py-2 rounded-xl bg-rose-500/15 hover:bg-rose-500/25 text-rose-600 dark:text-rose-300 font-semibold cursor-pointer"
          >
            丢弃阻断 (Drop)
          </button>
          <button
            disabled={submitting}
            onClick={() => submitDecision("continue")}
            className="flex items-center gap-1.5 px-5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white font-semibold cursor-pointer"
          >
            <Play size={14} /> 应用修改并放行 (Continue)
          </button>
        </footer>
      </div>
    </div>
  );
};
