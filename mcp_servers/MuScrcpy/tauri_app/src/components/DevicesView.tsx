import React, { useEffect, useState } from "react";
import {
  RefreshCw,
  LayoutGrid,
  Square,
  PackagePlus,
  Wifi,
  Play,
  Video,
  Home,
  ArrowLeft,
  Sun,
  Lock,
  Camera,
  Shield,
  RotateCcw,
  FileArchive,
  Trash2,
  Edit3,
  Check,
  Plus,
} from "lucide-react";
import { api } from "../lib/tauri";
import type { FleetDevice, MirrorOptions } from "../types";

interface DevicesViewProps {
  devices: FleetDevice[];
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, isErr?: boolean) => void;
  onSendToAi: (prompt: string) => void;
  savedSettings?: Record<string, any>;
  onSaveSettings?: (updates: Record<string, any>) => void;
}

const QUALITY_OPTIONS = [
  { label: "原画 (4K 原生)", width: 3840, bitrate: 16_000_000 },
  { label: "1080P 超清", width: 1080, bitrate: 10_000_000 },
  { label: "900P 均衡", width: 900, bitrate: 6_000_000 },
  { label: "720P 极速", width: 720, bitrate: 4_000_000 },
];

export const DevicesView: React.FC<DevicesViewProps> = ({
  devices,
  onRefresh,
  onNotify,
  onSendToAi,
  savedSettings,
  onSaveSettings,
}) => {
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [qualityIdx, setQualityIdx] = useState(0); // Default: 原画 3840
  const [alwaysOnTop, setAlwaysOnTop] = useState(false);
  const [groupSync, setGroupSync] = useState(false);
  const [masterId, setMasterId] = useState("");
  const [scanning, setScanning] = useState(false);

  useEffect(() => {
    if (!savedSettings) return;
    if (typeof savedSettings.mirror_quality_idx === "number") {
      setQualityIdx(savedSettings.mirror_quality_idx);
    }
    if (typeof savedSettings.mirror_always_on_top === "boolean") {
      setAlwaysOnTop(savedSettings.mirror_always_on_top);
    }
    if (typeof savedSettings.mirror_group_sync === "boolean") {
      setGroupSync(savedSettings.mirror_group_sync);
    }
  }, [savedSettings]);

  // Inline remark editor
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editingAlias, setEditingAlias] = useState("");

  // Add Wi-Fi / Frida Dump bar
  const [showAddBar, setShowAddBar] = useState(false);
  const [iosIp, setIosIp] = useState("");
  const [iosToken, setIosToken] = useState("");
  const [androidAddr, setAndroidAddr] = useState("");
  const [dumpBundleId, setDumpBundleId] = useState("");
  const [dumpFridaHost, setDumpFridaHost] = useState("");
  const [dumpingId, setDumpingId] = useState<string | null>(null);

  const currentMirrorOpts = (): MirrorOptions => {
    const q = QUALITY_OPTIONS[qualityIdx] || QUALITY_OPTIONS[0];
    return {
      width: q.width,
      bitrate: q.bitrate,
      fps: 60,
      max_height: 840,
      always_on_top: alwaysOnTop,
      group_sync: groupSync,
      master_id: masterId || devices.find((d) => d.online)?.id || "",
    };
  };

  const handleScan = async () => {
    setScanning(true);
    try {
      await onRefresh();
    } finally {
      setScanning(false);
    }
  };

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const handleTileAll = async () => {
    try {
      const res = await api.tileMirrors(selectedIds, currentMirrorOpts());
      onNotify(`已启动并网格平铺 ${res.count} 台 60FPS 真机窗口`);
      await onRefresh();
    } catch (e: any) {
      onNotify(String(e), true);
    }
  };

  const handleInstallPkg = async () => {
    try {
      const pick = await api.pickPackageFile();
      if (!pick.ok || !pick.path) return;
      onNotify(`正在安装 ${pick.path.split("/").pop()} ...`);
      const res = await api.installPackage(selectedIds, pick.path);
      const summary = (res.results || [])
        .map((r: any) => `${r.device}: ${r.ok ? r.message : r.error}`)
        .join(" | ");
      onNotify(summary || "安装完成", !res.ok);
    } catch (e: any) {
      onNotify(String(e), true);
    }
  };

  const saveAlias = async (id: string) => {
    try {
      await api.setDeviceAlias(id, editingAlias);
      setEditingId(null);
      await onRefresh();
      onNotify("设备备注已保存");
    } catch (e: any) {
      onNotify(String(e), true);
    }
  };

  const handleDumpIpa = async (dev: FleetDevice) => {
    setDumpingId(dev.id);
    onNotify(`正在启动 Frida 脱壳 (${dumpBundleId || "当前前台 App"})，预计 10~35 秒...`);
    try {
      const res = await api.fridaDumpIpa(
        dev.id,
        dumpBundleId || undefined,
        dumpFridaHost || undefined
      );
      onNotify(`脱壳成功: ${res.ipa_path || "已保存至桌面 MuScrcpy_Dumps"}`);
    } catch (e: any) {
      onNotify(String(e), true);
    } finally {
      setDumpingId(null);
    }
  };

  const handleCaptureToAi = async (dev: FleetDevice) => {
    try {
      const res = await api.screenObserve(dev.id, false);
      onSendToAi(
        `我刚刚截取了真机「${dev.alias}」(${dev.platform}, 前台: ${
          res.frontmost || "未知"
        }) 的屏幕：\`${res.screenshot_path}\`，请观察当前页面并协助我进行逆向操作。`
      );
    } catch (e: any) {
      onNotify(String(e), true);
    }
  };

  return (
    <div className="h-full flex flex-col bg-white dark:bg-[#0f1115] overflow-hidden">
      {/* Apple HIG Header Toolbar */}
      <header className="px-5 py-3 border-b border-slate-200/80 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2.5 shrink-0">
        <div className="flex items-center gap-2 flex-wrap">
          <button
            onClick={handleScan}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-[12.5px] font-medium bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 cursor-pointer transition-colors"
          >
            <RefreshCw size={13.5} className={scanning ? "animate-spin" : ""} />
            刷新
          </button>

          <button
            onClick={handleTileAll}
            className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-[12.5px] font-medium bg-blue-600 hover:bg-blue-500 text-white shadow-2xs cursor-pointer transition-colors"
          >
            <LayoutGrid size={13.5} />
            平铺多开 60FPS
          </button>

          <button
            onClick={async () => {
              await api.stopAllMirrors();
              await onRefresh();
              onNotify("已关闭所有投屏窗口");
            }}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-[12.5px] font-medium bg-rose-500/12 hover:bg-rose-500/20 text-rose-600 dark:text-rose-400 cursor-pointer"
          >
            <Square size={12.5} />
            全停
          </button>

          <button
            onClick={handleInstallPkg}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-[12.5px] font-medium bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 cursor-pointer"
          >
            <PackagePlus size={13.5} />
            安装 APK / IPA
          </button>

          <button
            onClick={() => setShowAddBar(!showAddBar)}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-[12.5px] font-medium cursor-pointer ${
              showAddBar
                ? "bg-indigo-500/15 text-indigo-600 dark:text-indigo-300"
                : "bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-200 dark:hover:bg-slate-700"
            }`}
          >
            <Plus size={13.5} />
            无线连接 / 砸壳设置
          </button>
        </div>

        {/* Right Quality & Group Sync Controls */}
        <div className="flex items-center gap-3 text-[12px]">
          <div className="flex items-center gap-1.5">
            <span className="text-slate-400">画质</span>
            <select
              value={qualityIdx}
              onChange={(e) => {
                const next = Number(e.target.value);
                setQualityIdx(next);
                onSaveSettings?.({ mirror_quality_idx: next });
              }}
              className="px-2.5 py-1 rounded-lg bg-slate-100 dark:bg-slate-800 border border-slate-200/80 dark:border-slate-700 text-slate-800 dark:text-slate-200 focus:outline-none cursor-pointer"
            >
              {QUALITY_OPTIONS.map((q, idx) => (
                <option key={q.width} value={idx}>
                  {q.label}
                </option>
              ))}
            </select>
          </div>

          <label className="flex items-center gap-1.5 text-slate-600 dark:text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={alwaysOnTop}
              onChange={(e) => {
                const next = e.target.checked;
                setAlwaysOnTop(next);
                onSaveSettings?.({ mirror_always_on_top: next });
              }}
              className="accent-blue-600"
            />
            置顶
          </label>

          <label className="flex items-center gap-1.5 text-slate-600 dark:text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={groupSync}
              onChange={(e) => {
                const next = e.target.checked;
                setGroupSync(next);
                onSaveSettings?.({ mirror_group_sync: next });
              }}
              className="accent-blue-600"
            />
            同步群控
          </label>

          {groupSync && (
            <select
              value={masterId}
              onChange={(e) => setMasterId(e.target.value)}
              className="px-2 py-1 rounded-lg bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200"
            >
              {devices
                .filter((d) => d.online && d.platform === "ios")
                .map((d) => (
                  <option key={d.id} value={d.id}>
                    主控: {d.alias}
                  </option>
                ))}
            </select>
          )}
        </div>
      </header>

      {/* Collapsible Wireless & Frida Dump Drawer */}
      {showAddBar && (
        <div className="px-5 py-3 bg-slate-50/90 dark:bg-slate-900/70 border-b border-slate-200/80 dark:border-slate-800 grid grid-cols-1 lg:grid-cols-3 gap-3 text-[12px]">
          <div className="flex items-center gap-1.5">
            <input
              value={iosIp}
              onChange={(e) => setIosIp(e.target.value)}
              placeholder="iOS Wi-Fi IP (如 192.168.0.117)"
              className="flex-1 px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800 font-mono-code"
            />
            <input
              value={iosToken}
              onChange={(e) => setIosToken(e.target.value)}
              placeholder="Token(可选)"
              className="w-28 px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800 font-mono-code"
            />
            <button
              onClick={async () => {
                try {
                  await api.addIosWifi(iosIp, iosToken, "");
                  setIosIp("");
                  await onRefresh();
                  onNotify("已添加 iOS 无线设备");
                } catch (e: any) {
                  onNotify(String(e), true);
                }
              }}
              className="px-3 py-1.5 rounded-lg bg-blue-600 text-white font-medium shrink-0 cursor-pointer"
            >
              +iOS
            </button>
          </div>

          <div className="flex items-center gap-1.5">
            <input
              value={androidAddr}
              onChange={(e) => setAndroidAddr(e.target.value)}
              placeholder="Android Wi-Fi ADB (如 192.168.0.112:5555)"
              className="flex-1 px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800 font-mono-code"
            />
            <button
              onClick={async () => {
                try {
                  await api.addAndroidWifi(androidAddr, "");
                  setAndroidAddr("");
                  await onRefresh();
                  onNotify("已连接 Android 无线调试");
                } catch (e: any) {
                  onNotify(String(e), true);
                }
              }}
              className="px-3 py-1.5 rounded-lg bg-emerald-600 text-white font-medium shrink-0 cursor-pointer"
            >
              +Android
            </button>
          </div>

          <div className="flex items-center gap-1.5">
            <input
              value={dumpBundleId}
              onChange={(e) => setDumpBundleId(e.target.value)}
              placeholder="砸壳 Bundle ID (留空=前台App)"
              className="flex-1 px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800 font-mono-code"
            />
            <input
              value={dumpFridaHost}
              onChange={(e) => setDumpFridaHost(e.target.value)}
              placeholder="远程 Frida IP:27042 (可选)"
              className="w-40 px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800 font-mono-code"
            />
          </div>
        </div>
      )}

      {/* Main Fleet Cards */}
      <div className="flex-1 overflow-y-auto p-5">
        {devices.length === 0 ? (
          <div className="h-full flex flex-col items-center justify-center text-center text-slate-400 space-y-2">
            <div className="text-[15px] font-medium text-slate-600 dark:text-slate-300">
              暂未发现连接的 iPhone 或 Android 真机
            </div>
            <div className="text-[12.5px] max-w-md">
              插上 USB 数据线即可自动通过原生 usbmuxd / ADB 识别，或点击上方「无线连接」输入局域网 IP 免线 60FPS 同屏。
            </div>
          </div>
        ) : (
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-3.5">
            {devices.map((dev) => {
              const isIos = dev.platform === "ios";
              const checked = selectedIds.includes(dev.id);
              return (
                <div
                  key={dev.id}
                  className={`p-4 rounded-2xl border transition-all ${
                    checked
                      ? "border-blue-500/70 bg-blue-500/4 dark:bg-blue-500/8"
                      : "border-slate-200/85 dark:border-slate-800/90 bg-slate-50/45 dark:bg-[#14171f]"
                  }`}
                >
                  {/* Top Row: Platform + Alias + Status + Primary Mirror Button */}
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex items-center gap-3 min-w-0">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleSelect(dev.id)}
                        className="w-4 h-4 accent-blue-600 cursor-pointer"
                      />
                      <div
                        className={`w-10 h-10 rounded-xl flex items-center justify-center font-bold text-[12px] shrink-0 ${
                          isIos
                            ? "bg-blue-500/12 text-blue-600 dark:text-blue-400"
                            : "bg-emerald-500/12 text-emerald-600 dark:text-emerald-400"
                        }`}
                      >
                        {isIos ? "iOS" : "AND"}
                      </div>

                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          {editingId === dev.id ? (
                            <div className="flex items-center gap-1">
                              <input
                                autoFocus
                                value={editingAlias}
                                onChange={(e) => setEditingAlias(e.target.value)}
                                onKeyDown={(e) => e.key === "Enter" && saveAlias(dev.id)}
                                className="px-2 py-0.5 rounded-md text-[13px] bg-white dark:bg-slate-900 border border-blue-500"
                              />
                              <button
                                onClick={() => saveAlias(dev.id)}
                                data-tip="保存机型备注"
                                className="p-1 text-emerald-600 cursor-pointer"
                              >
                                <Check size={14} />
                              </button>
                            </div>
                          ) : (
                            <>
                              <span className="text-[14.5px] font-semibold text-slate-900 dark:text-slate-100 truncate">
                                {dev.alias || dev.name}
                              </span>
                              <button
                                onClick={() => {
                                  setEditingId(dev.id);
                                  setEditingAlias(dev.alias || dev.name);
                                }}
                                data-tip="修改机型备注名称"
                                className="p-1 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
                              >
                                <Edit3 size={12.5} />
                              </button>
                            </>
                          )}
                          <span
                            className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium ${
                              dev.online
                                ? "bg-emerald-500/12 text-emerald-600 dark:text-emerald-400"
                                : "bg-slate-200 dark:bg-slate-800 text-slate-500"
                            }`}
                          >
                            <span
                              className={`w-1.5 h-1.5 rounded-full ${
                                dev.online ? "bg-emerald-500" : "bg-slate-400"
                              }`}
                            />
                            {dev.online ? "在线" : "离线"}
                          </span>
                        </div>

                        <div className="text-[12px] text-slate-500 dark:text-slate-400 mt-0.5 font-mono-code truncate">
                          {dev.os_version} ·{" "}
                          {dev.transport === "wifi"
                            ? `Wi-Fi ${dev.wifi_ip}:${dev.wifi_port}`
                            : "USB 直连"}
                          {dev.jb_scheme ? ` · ${dev.jb_scheme}` : ""}
                          {dev.agent_version ? ` · v${dev.agent_version}` : ""}
                        </div>
                      </div>
                    </div>

                    {/* Right Mirror & Record Buttons */}
                    <div className="flex items-center gap-1.5 shrink-0">
                      {dev.mirroring ? (
                        <button
                          onClick={async () => {
                            await api.stopMirror(dev.id);
                            await onRefresh();
                          }}
                          className="flex items-center gap-1 px-3 py-1.5 rounded-xl bg-amber-500/15 text-amber-600 dark:text-amber-300 text-[12.5px] font-medium cursor-pointer"
                        >
                          <Square size={12.5} /> 停止投屏
                        </button>
                      ) : (
                        <button
                          disabled={!dev.online}
                          onClick={async () => {
                            try {
                              await api.startMirror(dev.id, currentMirrorOpts());
                              await onRefresh();
                            } catch (e: any) {
                              onNotify(String(e), true);
                            }
                          }}
                          className="flex items-center gap-1 px-3.5 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-40 text-white text-[12.5px] font-medium shadow-2xs cursor-pointer"
                        >
                          <Play size={13} /> 60FPS 投屏
                        </button>
                      )}

                      <button
                        disabled={!dev.online}
                        onClick={async () => {
                          try {
                            if (dev.recording) {
                              const r = await api.stopRecording(dev.id);
                              onNotify(`录屏已保存至: ${r.output_path}`);
                            } else {
                              const r = await api.startRecording(dev.id);
                              onNotify(`开始无损录制 -> ${r.output_path}`);
                            }
                            await onRefresh();
                          } catch (e: any) {
                            onNotify(String(e), true);
                          }
                        }}
                        className={`flex items-center gap-1 px-2.5 py-1.5 rounded-xl text-[12px] font-medium cursor-pointer ${
                          dev.recording
                            ? "bg-rose-600 text-white animate-pulse"
                            : "bg-slate-200/70 dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-300/70 dark:hover:bg-slate-700 disabled:opacity-40"
                        }`}
                      >
                        <Video size={13} />
                        {dev.recording ? "停止保存" : "录屏"}
                      </button>
                    </div>
                  </div>

                  {/* Bottom Quick Action Pills */}
                  <div className="mt-3 pt-2.5 border-t border-slate-200/70 dark:border-slate-800/80 flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {[
                        { key: "home", icon: <Home size={12.5} />, label: "主屏" },
                        { key: "back", icon: <ArrowLeft size={12.5} />, label: "返回" },
                        { key: "wake", icon: <Sun size={12.5} />, label: "唤醒" },
                        { key: "lock", icon: <Lock size={12.5} />, label: "锁屏" },
                      ].map((btn) => (
                        <button
                          key={btn.key}
                          disabled={!dev.online || dev.usb_watch_only}
                          onClick={() =>
                            api
                              .deviceAct(dev.id, "press", { key: btn.key })
                              .catch((e) => onNotify(String(e), true))
                          }
                          className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-white dark:bg-slate-900 border border-slate-200/80 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 text-[11.5px] text-slate-600 dark:text-slate-300 disabled:opacity-35 cursor-pointer"
                        >
                          {btn.icon}
                          {btn.label}
                        </button>
                      ))}

                      <button
                        disabled={!dev.online}
                        onClick={() => handleCaptureToAi(dev)}
                        className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-indigo-500/10 hover:bg-indigo-500/20 text-indigo-600 dark:text-indigo-300 text-[11.5px] font-medium disabled:opacity-35 cursor-pointer"
                      >
                        <Camera size={12.5} />
                        截图送 AI
                      </button>
                    </div>

                    {/* Platform-Specific Reverse Engineering Shortcuts */}
                    <div className="flex flex-wrap items-center gap-1.5">
                      {isIos ? (
                        <>
                          {dev.usb_connected && !dev.usb_watch_only && (
                            <button
                              onClick={async () => {
                                try {
                                  const r = await api.pairIosUsbToWifi(dev.id);
                                  onNotify(r.message);
                                  await onRefresh();
                                } catch (e: any) {
                                  onNotify(String(e), true);
                                }
                              }}
                              className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-blue-500/10 hover:bg-blue-500/20 text-blue-600 dark:text-blue-400 text-[11.5px] font-medium cursor-pointer"
                            >
                              <Wifi size={12} /> 配对无线
                            </button>
                          )}

                          <button
                            disabled={!dev.online || dumpingId === dev.id}
                            onClick={() => handleDumpIpa(dev)}
                            className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-500/12 hover:bg-emerald-500/22 text-emerald-700 dark:text-emerald-300 text-[11.5px] font-medium disabled:opacity-40 cursor-pointer"
                          >
                            <FileArchive size={12.5} />
                            {dumpingId === dev.id ? "脱壳中..." : "一键砸壳 .ipa"}
                          </button>
                        </>
                      ) : (
                        <>
                          <button
                            disabled={!dev.online}
                            onClick={async () => {
                              try {
                                const r = await api.androidSetProxy(dev.id, true);
                                onNotify(r.message);
                              } catch (e: any) {
                                onNotify(String(e), true);
                              }
                            }}
                            className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-blue-500/10 hover:bg-blue-500/20 text-blue-600 dark:text-blue-400 text-[11.5px] font-medium disabled:opacity-40 cursor-pointer"
                          >
                            <Wifi size={12} /> 绑抓包代理
                          </button>

                          <button
                            disabled={!dev.online}
                            onClick={async () => {
                              try {
                                const r = await api.androidInstallCa(dev.id);
                                onNotify(r.message);
                              } catch (e: any) {
                                onNotify(String(e), true);
                              }
                            }}
                            className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-500/12 hover:bg-emerald-500/22 text-emerald-700 dark:text-emerald-300 text-[11.5px] font-medium disabled:opacity-40 cursor-pointer"
                          >
                            <Shield size={12} /> 装系统证书
                          </button>

                          <button
                            disabled={!dev.online}
                            onClick={async () => {
                              try {
                                const r = await api.androidClearAppCache(
                                  dev.id,
                                  undefined,
                                  false,
                                  true
                                );
                                onNotify(r.message);
                              } catch (e: any) {
                                onNotify(String(e), true);
                              }
                            }}
                            title="清空当前前台 App 网络/QUIC/OkHttp 缓存并冷启动触发首屏发包"
                            className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-amber-500/12 hover:bg-amber-500/22 text-amber-700 dark:text-amber-300 text-[11.5px] font-medium disabled:opacity-40 cursor-pointer"
                          >
                            <RotateCcw size={12} /> 清缓存重开
                          </button>
                        </>
                      )}

                      <button
                        onClick={async () => {
                          await api.removeDevice(dev.id);
                          await onRefresh();
                          onNotify("已移除设备保存记录");
                        }}
                        data-tip="移除该设备的保存记录"
                        className="p-1 rounded-lg text-slate-400 hover:text-rose-500 cursor-pointer"
                      >
                        <Trash2 size={13.5} />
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
  );
};
