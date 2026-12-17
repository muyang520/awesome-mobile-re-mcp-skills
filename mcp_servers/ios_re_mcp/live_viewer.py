#!/usr/bin/env python3
"""Cross-platform 60 FPS WebCodecs H.264 + MJPEG + PNG live viewer, mouse & keyboard controller
for `ios-re-agent` (macOS, Windows, and Linux — 100% Python 3 standard library).

Features:
- Pure Wi-Fi LAN mode (no USB cable needed after 1-time pairing!) with cryptographic Token auth,
  OR USB `iproxy` auto-tunneling.
- 60 FPS pipelined hardware-encoded H.264 streaming from `ios-re-agent v1.2.0+` (`/stream/h264`)
  bridged with `TCP_NODELAY` + pure-stdlib RFC 6455 WebSocket (`/ws/h264`) -> Browser WebCodecs
  `<canvas>` with `requestAnimationFrame` zero-backlog rendering.
- Automatic seamless fallback to MJPEG (`/stream/mjpeg`) or PNG polling (`/screenshot`)
  when connected to `v1.0.3` or a browser without WebCodecs.
- Direct mouse click (`/tap`), drag (`/swipe`), scroll wheel (`/swipe`), right-click Home,
  and full PC keyboard + Chinese IME input (`/key` & `/type`).

Usage:
  # 1-time USB Wi-Fi pairing (enables en0 listener + random token, saves ~/.ios_re_wifi.json):
  python3 mcp_servers/ios_re_mcp/live_viewer.py --pair-wifi --open
  # Pure Wi-Fi thereafter (unplug USB! Works on Mac / Windows / Linux without iproxy):
  python3 mcp_servers/ios_re_mcp/live_viewer.py --wifi --open
  python3 mcp_servers/ios_re_mcp/live_viewer.py --agent-url http://192.168.x.x:8099 --token <TOKEN> --open
  # USB mode:
  python3 mcp_servers/ios_re_mcp/live_viewer.py --open
"""
import argparse
import base64
import hashlib
import http.server
import json
import math
import os
import select
import socket
import struct
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
import webbrowser

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from drivers import IproxyManager  # noqa: E402

MAX_JSON_BODY = 65536
ALLOWED_PRESS_KEYS = {"home", "lock", "volume_up", "volume_down"}
WS_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WIFI_PROFILE_PATH = os.path.expanduser("~/.ios_re_wifi.json")


def load_wifi_profile(path=WIFI_PROFILE_PATH):
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and data.get("agent_url") and data.get("token"):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return None


def save_wifi_profile(agent_url, token, wifi_ip="", wifi_port=8099, path=WIFI_PROFILE_PATH):
    payload = {
        "agent_url": str(agent_url).rstrip("/"),
        "token": str(token),
        "wifi_ip": str(wifi_ip),
        "wifi_port": int(wifi_port),
    }
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)
    return payload

INDEX_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>iOS RE Scrcpy Web (60 FPS WebCodecs)</title>
<style>
  :root {
    --bg: #0f1115;
    --panel: #171b22;
    --border: #2a3140;
    --text: #e6ebf5;
    --muted: #8b95a7;
    --accent: #4c8dff;
    --ok: #38c172;
    --bad: #ff5c72;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", sans-serif;
    display: flex;
    justify-content: center;
    align-items: center;
    padding: 10px;
  }
  .app {
    display: flex;
    gap: 14px;
    align-items: flex-start;
    justify-content: center;
  }
  .phone-wrap {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 18px;
    padding: 8px 8px 6px;
    box-shadow: 0 20px 50px rgba(0,0,0,0.5);
    user-select: none;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .stage {
    position: relative;
    border-radius: 12px;
    overflow: hidden;
    background: #000;
    cursor: crosshair;
    touch-action: none;
    outline: none;
  }
  .mini-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    padding: 2px 2px 0;
  }
  .mini-bar .btns { display: flex; gap: 4px; align-items: center; }
  .mini-bar button { padding: 4px 8px; font-size: 11px; border-radius: 6px; }
  .mini-stat { font-size: 11px; color: var(--muted); font-family: ui-monospace, SFMono-Regular, monospace; }
  .panel.collapsed { display: none; }
  #videoCanvas, #screenImg {
    display: block;
    height: min(86vh, 800px);
    width: auto;
    max-width: 100%;
    pointer-events: none;
    -webkit-user-drag: none;
  }
  #screenImg { display: none; }
  #imeSink {
    position: absolute;
    left: 50%;
    bottom: 18px;
    width: 1px;
    height: 20px;
    opacity: 0;
    border: 0;
    padding: 0;
    margin: 0;
    background: transparent;
    color: transparent;
    caret-color: transparent;
    resize: none;
    outline: none;
    pointer-events: none;
  }
  .ripple {
    position: absolute;
    width: 22px;
    height: 22px;
    margin-left: -11px;
    margin-top: -11px;
    border-radius: 50%;
    border: 2px solid var(--accent);
    background: rgba(76, 141, 255, 0.25);
    pointer-events: none;
    animation: pop 0.42s ease-out forwards;
  }
  @keyframes pop {
    0% { transform: scale(0.4); opacity: 1; }
    100% { transform: scale(2.1); opacity: 0; }
  }
  .drag-line {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    pointer-events: none;
  }
  .panel {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 16px;
    width: 356px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  h1 {
    font-size: 15px;
    margin: 0;
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .dot {
    width: 9px;
    height: 9px;
    border-radius: 50%;
    background: var(--muted);
    display: inline-block;
  }
  .dot.ok { background: var(--ok); }
  .dot.bad { background: var(--bad); }
  .meta {
    font-size: 12px;
    color: var(--muted);
    display: grid;
    grid-template-columns: auto 1fr;
    gap: 5px 12px;
    background: #12151b;
    padding: 9px 11px;
    border-radius: 10px;
    border: 1px solid var(--border);
  }
  .meta .k { color: var(--muted); }
  .meta .v { color: var(--text); font-family: ui-monospace, SFMono-Regular, monospace; word-break: break-all; }
  .group { display: flex; flex-direction: column; gap: 6px; }
  .label { font-size: 12px; color: var(--muted); display: flex; justify-content: space-between; }
  .row { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; }
  button, select, input {
    background: #202633;
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 6px 10px;
    font-size: 12px;
  }
  button { cursor: pointer; transition: background 0.12s, border-color 0.12s; }
  button:hover { background: #293142; border-color: #3d485e; }
  button.primary { background: #254a8a; border-color: #3c6dc2; }
  button.primary:hover { background: #2d59a6; }
  button.danger { background: #4a1e28; border-color: #7c3040; }
  button.danger:hover { background: #5e2431; }
  input { flex: 1; min-width: 0; font-family: ui-monospace, SFMono-Regular, monospace; }
  #log {
    font-size: 11px;
    font-family: ui-monospace, SFMono-Regular, monospace;
    background: #12151b;
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 8px 10px;
    height: 125px;
    overflow-y: auto;
    color: #b7c2d6;
    white-space: pre-wrap;
    line-height: 1.45;
  }
  .hint { font-size: 11px; color: var(--muted); line-height: 1.45; }
  .badge { font-size: 11px; color: var(--accent); }
</style>
</head>
<body>
<div class="app">
  <div class="phone-wrap">
    <div class="stage" id="stage" title="直接敲键盘即可输入到手机（支持中英文）">
      <canvas id="videoCanvas" width="390" height="844"></canvas>
      <img id="screenImg" alt="iPhone Screen" draggable="false" />
      <svg class="drag-line" id="dragSvg"></svg>
      <textarea id="imeSink" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false"></textarea>
    </div>
    <div class="mini-bar">
      <div class="btns">
        <button data-press="home">Home</button>
        <button data-press="lock">锁屏</button>
        <button id="btnTogglePanel" title="展开/收起设置面板">⚙️</button>
      </div>
      <span class="mini-stat" id="miniStat">连接中...</span>
    </div>
  </div>

  <div class="panel collapsed" id="sidePanel">
    <h1><span class="dot" id="statusDot"></span>iOS RE Scrcpy Web</h1>
    <div class="meta">
      <div class="k">连接</div><div class="v" id="mConn">连接中...</div>
      <div class="k">设备</div><div class="v" id="mDev">-</div>
      <div class="k">视频流</div><div class="v" id="mStream">初始化...</div>
      <div class="k">前台</div><div class="v" id="mFront">-</div>
      <div class="k">键盘</div><div class="v" id="mKbd">点击画面激活直接打字</div>
      <div class="k">鼠标</div><div class="v" id="mCursor">-</div>
    </div>

    <div class="group">
      <div class="label"><span>画面引擎（Mac / Win / Linux · Wi-Fi / USB）</span><span class="badge" id="mCodec"></span></div>
      <div class="row">
        <select id="selEngine" title="视频流模式">
          <option value="h264" selected>H.264 60FPS (WebCodecs)</option>
          <option value="mjpeg">MJPEG 流</option>
          <option value="poll">单帧轮询 (兼容 v1.0.3)</option>
        </select>
        <select id="selFps" title="目标帧率">
          <option value="15">15 FPS</option>
          <option value="30">30 FPS</option>
          <option value="60" selected>60 FPS</option>
        </select>
        <select id="selWidth" title="推流宽度">
          <option value="420">420p</option>
          <option value="540" selected>540p</option>
          <option value="720">720p</option>
          <option value="900">900p</option>
        </select>
        <select id="selBitrate" title="码率（Wi-Fi 5GHz 推荐 3.5~6M）">
          <option value="1500000">1.5M</option>
          <option value="3500000" selected>3.5M</option>
          <option value="6000000">6M</option>
          <option value="8000000">8M</option>
        </select>
        <button id="btnReconnect" class="primary">重连</button>
      </div>
      <div class="row">
        <button id="btnPairWifi">📶 一键开启 Wi-Fi 免线</button>
        <span class="hint" id="mWifiInfo"></span>
      </div>
    </div>

    <div class="group">
      <div class="label">电脑键盘输入（支持中英文、退格、回车、粘贴）</div>
      <div class="row">
        <input id="typeInput" placeholder="输入中英文后回车发送，或点画面直接打字" />
        <button id="btnSendText" class="primary">发送</button>
      </div>
      <div class="row">
        <button data-hkey="backspace">⌫ 退格</button>
        <button data-hkey="enter">↵ 回车</button>
        <button data-hkey="escape">Esc</button>
        <button id="btnPasteCmdV">⌘V 粘贴</button>
      </div>
    </div>

    <div class="group">
      <div class="label">硬件按键</div>
      <div class="row">
        <button data-press="home">Home</button>
        <button data-press="lock">锁屏</button>
        <button data-press="volume_up">音量 +</button>
        <button data-press="volume_down">音量 -</button>
      </div>
    </div>

    <div class="group">
      <div class="label">启停 App（Bundle ID）</div>
      <div class="row">
        <input id="bundleInput" placeholder="com.netease.news" />
        <button id="btnLaunch" class="primary">启动</button>
        <button id="btnTerminate" class="danger">终止</button>
      </div>
    </div>

    <div class="group">
      <div class="label">操作日志</div>
      <div id="log"></div>
    </div>

    <div class="hint">
      单击 = <code>/tap</code>，拖动 = <code>/swipe</code>，滚轮 = 滑屏，右键 = <code>Home</code>。<br>
      点击手机画面后（出现蓝框），直接敲键盘（含中文输入法）即可同步输入到手机。
    </div>
  </div>
</div>

<script>
(() => {
  const stage = document.getElementById("stage");
  const canvas = document.getElementById("videoCanvas");
  const ctx = canvas.getContext("2d");
  const screenImg = document.getElementById("screenImg");
  const dragSvg = document.getElementById("dragSvg");
  const imeSink = document.getElementById("imeSink");
  const statusDot = document.getElementById("statusDot");
  const mConn = document.getElementById("mConn");
  const mDev = document.getElementById("mDev");
  const mStream = document.getElementById("mStream");
  const mFront = document.getElementById("mFront");
  const mKbd = document.getElementById("mKbd");
  const mCursor = document.getElementById("mCursor");
  const mCodec = document.getElementById("mCodec");
  const selEngine = document.getElementById("selEngine");
  const selFps = document.getElementById("selFps");
  const selWidth = document.getElementById("selWidth");
  const selBitrate = document.getElementById("selBitrate");
  const mWifiInfo = document.getElementById("mWifiInfo");
  const miniStat = document.getElementById("miniStat");
  const sidePanel = document.getElementById("sidePanel");
  const typeInput = document.getElementById("typeInput");
  const bundleInput = document.getElementById("bundleInput");
  const logEl = document.getElementById("log");

  const INITIAL_FPS = __INITIAL_FPS__;
  const INITIAL_WIDTH = __INITIAL_WIDTH__;
  const INITIAL_BITRATE = __INITIAL_BITRATE__;
  if ([15, 30, 60].includes(INITIAL_FPS)) selFps.value = String(INITIAL_FPS);
  if ([420, 540, 720, 900].includes(INITIAL_WIDTH)) selWidth.value = String(INITIAL_WIDTH);
  if ([1500000, 3500000, 6000000, 8000000].includes(INITIAL_BITRATE)) selBitrate.value = String(INITIAL_BITRATE);

  let screenW = 390;
  let screenH = 844;
  let kbdReady = false;
  let dragStart = null;
  let scrollAccumX = 0, scrollAccumY = 0, scrollAnchor = null, scrollTimer = null;

  // Video state
  let ws = null;
  let decoder = null;
  let decoderConfigured = false;
  let waitingKey = true;
  let pendingFrame = null;
  let rafScheduled = false;
  let frameCount = 0;
  let totalDecodedFrames = 0;
  let bytesInSec = 0;
  let fpsStart = performance.now();
  let streamBackend = "";
  let pollTimer = null;
  let pollInFlight = false;
  let activeEngine = "h264";

  function log(msg) {
    const ts = new Date().toLocaleTimeString();
    logEl.textContent = `[${ts}] ${msg}\n` + logEl.textContent.slice(0, 4500);
  }

  function activeDisplayEl() {
    return canvas.style.display !== "none" ? canvas : screenImg;
  }

  function toLogical(clientX, clientY) {
    const el = activeDisplayEl();
    const r = el.getBoundingClientRect();
    if (!r.width || !r.height) return null;
    const nx = Math.max(0, Math.min(1, (clientX - r.left) / r.width));
    const ny = Math.max(0, Math.min(1, (clientY - r.top) / r.height));
    return {
      x: Math.round(nx * screenW),
      y: Math.round(ny * screenH),
      px: clientX - r.left,
      py: clientY - r.top,
    };
  }

  function showRipple(px, py) {
    const el = document.createElement("div");
    el.className = "ripple";
    el.style.left = px + "px";
    el.style.top = py + "px";
    stage.appendChild(el);
    setTimeout(() => el.remove(), 440);
  }

  function drawDrag(x1, y1, x2, y2) {
    dragSvg.innerHTML = `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="#4c8dff" stroke-width="3" stroke-linecap="round" stroke-dasharray="6 4"/>`;
  }
  function clearDrag() { dragSvg.innerHTML = ""; }

  async function apiJson(path, body) {
    const opts = body === undefined ? { method: "GET" } : {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    };
    const resp = await fetch(path, opts);
    return await resp.json();
  }

  // Extract avc1.PPCCLL codec string from Annex-B SPS NALU (nalType == 7).
  function parseCodecFromAnnexB(bytes) {
    for (let i = 0; i + 7 < bytes.length; i++) {
      let scLen = 0;
      if (bytes[i] === 0 && bytes[i+1] === 0 && bytes[i+2] === 1) scLen = 3;
      else if (bytes[i] === 0 && bytes[i+1] === 0 && bytes[i+2] === 0 && bytes[i+3] === 1) scLen = 4;
      if (scLen > 0) {
        const hdrIdx = i + scLen;
        if ((bytes[hdrIdx] & 0x1f) === 7 && hdrIdx + 3 < bytes.length) {
          const hex = (v) => v.toString(16).padStart(2, "0").toUpperCase();
          return `avc1.${hex(bytes[hdrIdx+1])}${hex(bytes[hdrIdx+2])}${hex(bytes[hdrIdx+3])}`;
        }
        i = hdrIdx;
      }
    }
    return "avc1.42E01F";
  }

  function stopVideo() {
    clearTimeout(pollTimer);
    pollTimer = null;
    pollInFlight = false;
    if (ws) {
      try { ws.onclose = null; ws.close(); } catch (_) {}
      ws = null;
    }
    if (decoder) {
      try { if (decoder.state !== "closed") decoder.close(); } catch (_) {}
      decoder = null;
    }
    if (pendingFrame) {
      try { pendingFrame.close(); } catch (_) {}
      pendingFrame = null;
    }
    rafScheduled = false;
    decoderConfigured = false;
    waitingKey = true;
    screenImg.src = "";
  }

  function paintLatestFrame() {
    rafScheduled = false;
    if (!pendingFrame) return;
    const frame = pendingFrame;
    pendingFrame = null;
    if (canvas.width !== frame.displayWidth || canvas.height !== frame.displayHeight) {
      canvas.width = frame.displayWidth;
      canvas.height = frame.displayHeight;
    }
    ctx.drawImage(frame, 0, 0);
    frame.close();
  }

  function startH264() {
    stopVideo();
    if (typeof VideoDecoder === "undefined") {
      log("当前浏览器不支持 WebCodecs，自动切换 MJPEG");
      selEngine.value = "mjpeg";
      startMJPEG();
      return;
    }
    activeEngine = "h264";
    canvas.style.display = "block";
    screenImg.style.display = "none";
    mStream.textContent = "连接 H.264 60FPS 流...";
    mCodec.textContent = "";

    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const fps = selFps.value || "60";
    const width = selWidth.value || "540";
    const bitrate = selBitrate.value || "3500000";
    const wsUrl = `${proto}//${location.host}/ws/h264?fps=${fps}&width=${width}&bitrate=${bitrate}`;

    decoder = new VideoDecoder({
      output: (frame) => {
        // Coalesce decoded frames on vsync so latency never builds up even on Wi-Fi bursts.
        if (pendingFrame) {
          try { pendingFrame.close(); } catch (_) {}
        }
        pendingFrame = frame;
        if (!rafScheduled) {
          rafScheduled = true;
          requestAnimationFrame(paintLatestFrame);
        }
        frameCount++;
        totalDecodedFrames++;
        const now = performance.now();
        if (now - fpsStart >= 1000) {
          const realFps = (frameCount * 1000 / (now - fpsStart)).toFixed(1);
          const kbps = Math.round((bytesInSec * 8) / (now - fpsStart));
          mStream.textContent = `${realFps} FPS · ${canvas.width}×${canvas.height} · ${kbps} kbps` + (streamBackend ? ` (${streamBackend})` : "");
          miniStat.textContent = `${Math.round(Number(realFps))} FPS · ${canvas.width}p`;
          frameCount = 0;
          bytesInSec = 0;
          fpsStart = now;
        }
      },
      error: (err) => {
        log(`WebCodecs 解码错误: ${err.message || err}`);
        waitingKey = true;
        if (totalDecodedFrames === 0 && activeEngine === "h264") {
          log("H.264 解码未出帧，自动切换 MJPEG");
          selEngine.value = "mjpeg";
          startMJPEG();
        }
      },
    });

    ws = new WebSocket(wsUrl);
    ws.binaryType = "arraybuffer";
    ws.onopen = () => {
      frameCount = 0; totalDecodedFrames = 0; bytesInSec = 0; fpsStart = performance.now();
      log(`H.264 WebSocket 已连接 (${fps} FPS, ${width}p)`);
    };
    ws.onmessage = (ev) => {
      if (typeof ev.data === "string") {
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === "config") {
            streamBackend = msg.backend || "";
            if (msg.width && msg.height) {
              canvas.width = msg.width;
              canvas.height = msg.height;
            }
            mStream.textContent = `就绪 ${msg.width}×${msg.height} (${streamBackend})`;
          } else if (msg.type === "error") {
            log(`H.264 不可用: ${msg.message} -> 自动降级`);
            if (msg.fallback === "mjpeg") {
              selEngine.value = "mjpeg";
              startMJPEG();
            } else {
              selEngine.value = "poll";
              startPoll();
            }
          }
        } catch (_) {}
        return;
      }
      const buf = new Uint8Array(ev.data);
      if (buf.length <= 9 || !decoder || decoder.state === "closed") return;
      const isKey = (buf[0] & 1) === 1;
      const view = new DataView(ev.data);
      const hi = view.getUint32(1, false);
      const lo = view.getUint32(5, false);
      const tsUs = hi * 4294967296 + lo;
      const payload = buf.subarray(9);
      bytesInSec += payload.length;

      if (!decoderConfigured) {
        if (!isKey) return;
        const codec = parseCodecFromAnnexB(payload);
        mCodec.textContent = codec;
        try {
          decoder.configure({ codec, optimizeForLatency: true, hardwareAcceleration: "no-preference" });
          decoderConfigured = true;
          waitingKey = false;
        } catch (err) {
          log(`VideoDecoder 配置失败 (${codec}): ${err}`);
          selEngine.value = "mjpeg";
          startMJPEG();
          return;
        }
      }
      if (waitingKey && !isKey) return;
      waitingKey = false;
      // Drop late delta frames if decoder queue backs up to keep latency minimal.
      if (!isKey && decoder.decodeQueueSize > 3) return;
      try {
        decoder.decode(new EncodedVideoChunk({
          type: isKey ? "key" : "delta",
          timestamp: tsUs,
          data: payload,
        }));
      } catch (err) {
        waitingKey = true;
      }
    };
    ws.onclose = () => {
      if (activeEngine === "h264") {
        mStream.textContent = "H.264 流已断开，点击「重连」恢复";
      }
    };
  }

  function startMJPEG() {
    stopVideo();
    activeEngine = "mjpeg";
    canvas.style.display = "none";
    screenImg.style.display = "block";
    mCodec.textContent = "MJPEG";
    const fps = Math.min(20, Number(selFps.value || 15));
    mStream.textContent = `MJPEG 流 (${fps} FPS)`;
    screenImg.onerror = () => {
      if (activeEngine === "mjpeg") {
        log("MJPEG 不可用（旧版 .deb?），自动降级单帧轮询");
        selEngine.value = "poll";
        startPoll();
      }
    };
    screenImg.src = `/api/mjpeg?fps=${fps}&scale=1&quality=0.65&t=${Date.now()}`;
  }

  function startPoll() {
    stopVideo();
    activeEngine = "poll";
    canvas.style.display = "none";
    screenImg.style.display = "block";
    mCodec.textContent = "POLL";
    function nextFrame() {
      if (activeEngine !== "poll" || pollInFlight) return;
      pollInFlight = true;
      const t0 = performance.now();
      const img = new Image();
      img.onload = () => {
        screenImg.src = img.src;
        const ms = Math.round(performance.now() - t0);
        mStream.textContent = `单帧轮询 (${ms} ms)`;
        pollInFlight = false;
        pollTimer = setTimeout(nextFrame, Math.max(50, 350 - ms));
      };
      img.onerror = () => {
        pollInFlight = false;
        pollTimer = setTimeout(nextFrame, 1000);
      };
      img.src = `/api/screenshot?format=jpeg&scale=1&quality=0.72&t=${Date.now()}`;
    }
    nextFrame();
  }

  function startSelectedEngine() {
    const mode = selEngine.value;
    if (mode === "h264") startH264();
    else if (mode === "mjpeg") startMJPEG();
    else startPoll();
  }

  async function refreshHealth() {
    try {
      const h = await apiJson("/api/health");
      if (h.ok) {
        statusDot.className = "dot ok";
        const modeTag = h.transport === "wifi" ? `Wi-Fi ${h.wifi_ip || ""}` : "USB iproxy";
        mConn.textContent = `ios-re-agent v${h.version || "?"} (${modeTag})`;
        mDev.textContent = `${h.jb_scheme || "?"} · ${h.arch || "?"} · iOS ${h.ios_version || "?"}`;
        if (h.wifi_listening && h.wifi_ip) {
          mWifiInfo.textContent = `Wi-Fi 在线: ${h.wifi_ip}:${h.wifi_port || 8099}`;
        } else if (h.wifi_ip) {
          mWifiInfo.textContent = `本机 Wi-Fi IP: ${h.wifi_ip}（未开启）`;
        }
        kbdReady = Boolean(h.keyboard_ready);
        if (h.screen && h.screen.width && h.screen.height) {
          screenW = h.screen.width;
          screenH = h.screen.height;
        }
        if (h.frontmost_bundle_id) mFront.textContent = h.frontmost_bundle_id;
        if (!kbdReady && h.version === "1.0.3") {
          mKbd.textContent = "需安装 v1.1.0 .deb 启用键盘与 H.264";
        }
      } else {
        statusDot.className = "dot bad";
        mConn.textContent = h.error || "离线";
      }
    } catch (e) {
      statusDot.className = "dot bad";
      mConn.textContent = String(e);
    }
    try {
      const fm = await apiJson("/api/frontmost");
      if (fm.ok && fm.frontmost_bundle_id) {
        mFront.textContent = fm.frontmost_bundle_id + (fm.pid ? ` (${fm.pid})` : "");
      }
    } catch (_) {}
  }

  // Focus helper: keep hidden IME sink focused whenever user is not editing panel inputs.
  function keepKeyboardReady() {
    const active = document.activeElement;
    if (active === typeInput || active === bundleInput || active === selEngine || active === selFps || active === selWidth || active === selBitrate) {
      return;
    }
    imeSink.focus({ preventScroll: true });
    mKbd.textContent = "键盘常驻直输（中英文/快捷键）";
  }

  // Ordered FIFO queue so rapid typing never reorders over Wi-Fi.
  const inputQueue = [];
  let inputBusy = false;
  async function enqueueInput(path, body, logLabel) {
    if (path === "/api/type" && body.method === "auto" && inputQueue.length > 0) {
      const last = inputQueue[inputQueue.length - 1];
      if (last.path === "/api/type" && last.body.method === "auto" && !last.body.submit && !body.submit) {
        last.body.text += body.text;
        last.logLabel = `输入 "${last.body.text}"`;
        return;
      }
    }
    inputQueue.push({ path, body, logLabel });
    if (inputBusy) return;
    inputBusy = true;
    while (inputQueue.length > 0) {
      const item = inputQueue.shift();
      try {
        const r = await apiJson(item.path, item.body);
        if (item.logLabel) log(`${item.logLabel} -> ${r.ok ? "OK" : r.error}`);
      } catch (err) {
        log(`键盘异常: ${err}`);
      }
    }
    inputBusy = false;
  }

  // Pointer tap & drag
  stage.addEventListener("mousedown", (e) => {
    if (e.button === 0) e.preventDefault(); // Prevent browser from stealing focus away from imeSink!
  });
  stage.addEventListener("pointerdown", (e) => {
    if (e.button === 2) return;
    if (e.button !== 0) return;
    imeSink.focus({ preventScroll: true });
    const pt = toLogical(e.clientX, e.clientY);
    if (!pt) return;
    dragStart = { ...pt, t: performance.now() };
    stage.setPointerCapture(e.pointerId);
  });

  stage.addEventListener("pointermove", (e) => {
    const pt = toLogical(e.clientX, e.clientY);
    if (!pt) return;
    mCursor.textContent = `(${pt.x}, ${pt.y})`;
    if (dragStart) drawDrag(dragStart.px, dragStart.py, pt.px, pt.py);
  });

  stage.addEventListener("pointerup", async (e) => {
    if (!dragStart) return;
    const start = dragStart;
    dragStart = null;
    clearDrag();
    const end = toLogical(e.clientX, e.clientY) || start;
    const dist = Math.hypot(end.x - start.x, end.y - start.y);
    const dt = (performance.now() - start.t) / 1000;
    try {
      if (dist < 10) {
        showRipple(end.px, end.py);
        const r = await apiJson("/api/tap", { x: start.x, y: start.y, duration: 0.05 });
        log(`tap (${start.x}, ${start.y}) -> ${r.ok ? "OK" : r.error}`);
      } else {
        const dur = Math.max(0.14, Math.min(0.75, dt || 0.28));
        const r = await apiJson("/api/swipe", {
          x1: start.x, y1: start.y, x2: end.x, y2: end.y,
          duration: Number(dur.toFixed(2)), steps: 14,
        });
        log(`swipe (${start.x},${start.y})→(${end.x},${end.y}) -> ${r.ok ? "OK" : r.error}`);
      }
    } catch (err) { log(`触控异常: ${err}`); }
  });

  stage.addEventListener("pointercancel", () => { dragStart = null; clearDrag(); });

  stage.addEventListener("contextmenu", async (e) => {
    e.preventDefault();
    const r = await apiJson("/api/press", { key: "home" });
    log(`right-click Home -> ${r.ok ? "OK" : r.error}`);
  });

  stage.addEventListener("wheel", (e) => {
    e.preventDefault();
    const pt = toLogical(e.clientX, e.clientY);
    if (!pt) return;
    scrollAccumX -= e.deltaX * 1.4;
    scrollAccumY -= e.deltaY * 1.4;
    scrollAnchor = pt;
    clearTimeout(scrollTimer);
    scrollTimer = setTimeout(async () => {
      const dx = Math.max(-220, Math.min(220, scrollAccumX));
      const dy = Math.max(-280, Math.min(280, scrollAccumY));
      scrollAccumX = 0; scrollAccumY = 0;
      if (Math.hypot(dx, dy) < 12 || !scrollAnchor) return;
      const x1 = Math.max(30, Math.min(screenW - 30, scrollAnchor.x));
      const y1 = Math.max(60, Math.min(screenH - 60, scrollAnchor.y));
      const x2 = Math.max(15, Math.min(screenW - 15, Math.round(x1 + dx)));
      const y2 = Math.max(30, Math.min(screenH - 30, Math.round(y1 + dy)));
      await apiJson("/api/swipe", { x1, y1, x2, y2, duration: 0.22, steps: 10 });
    }, 75);
  }, { passive: false });

  // Direct always-on keyboard + Chinese IME capture
  let composing = false;
  window.addEventListener("focus", keepKeyboardReady);
  document.addEventListener("keydown", (e) => {
    const active = document.activeElement;
    if (active === typeInput || active === bundleInput || active === imeSink) return;
    imeSink.focus({ preventScroll: true });
  }, true);
  imeSink.addEventListener("compositionstart", () => { composing = true; });
  imeSink.addEventListener("compositionend", (e) => {
    composing = false;
    const text = (e.data || "");
    imeSink.value = "";
    if (!text) return;
    enqueueInput("/api/type", { text, method: "paste", submit: false }, `IME输入 "${text}"`);
  });
  imeSink.addEventListener("input", () => {
    if (composing) return;
    const text = imeSink.value;
    imeSink.value = "";
    if (!text) return;
    enqueueInput("/api/type", { text, method: "auto", submit: false }, `输入 "${text}"`);
  });
  imeSink.addEventListener("keydown", async (e) => {
    if (composing || e.isComposing) return;
    const specialMap = {
      Backspace: "backspace",
      Enter: "enter",
      Tab: "tab",
      Escape: "escape",
      Delete: "delete",
      ArrowUp: "up",
      ArrowDown: "down",
      ArrowLeft: "left",
      ArrowRight: "right",
    };
    if ((e.metaKey || e.ctrlKey) && ["a", "c", "v", "x", "z"].includes(e.key.toLowerCase())) {
      e.preventDefault();
      const k = e.key.toLowerCase();
      if (k === "v" && navigator.clipboard && navigator.clipboard.readText) {
        try {
          const clip = await navigator.clipboard.readText();
          if (clip) {
            enqueueInput("/api/type", { text: clip, method: "paste", submit: false }, `粘贴 (${clip.length}字)`);
            return;
          }
        } catch (_) {}
      }
      enqueueInput("/api/key", { key: k, modifiers: ["cmd"] }, `⌘${k.toUpperCase()}`);
      return;
    }
    const mapped = specialMap[e.key];
    if (mapped) {
      e.preventDefault();
      enqueueInput("/api/key", { key: mapped }, `key ${mapped}`);
    }
  });

  // Panel controls
  document.getElementById("btnTogglePanel").addEventListener("click", () => {
    sidePanel.classList.toggle("collapsed");
    keepKeyboardReady();
  });
  document.getElementById("btnReconnect").addEventListener("click", () => { startSelectedEngine(); keepKeyboardReady(); });
  selEngine.addEventListener("change", startSelectedEngine);
  selFps.addEventListener("change", startSelectedEngine);
  selWidth.addEventListener("change", startSelectedEngine);
  selBitrate.addEventListener("change", startSelectedEngine);
  document.getElementById("btnPairWifi").addEventListener("click", async () => {
    try {
      const r = await apiJson("/api/wifi/pair", { enabled: true });
      if (r.ok && r.connect_url) {
        mWifiInfo.textContent = `已配对: ${r.connect_url}`;
        log(`Wi-Fi 免线已开启并保存 (~/.ios_re_wifi.json): ${r.connect_url}`);
        if (r.cli_hint) log(`无 USB 启动命令: ${r.cli_hint}`);
        refreshHealth();
      } else {
        log(`开启 Wi-Fi 失败: ${r.error || "请先升级 v1.2.0 .deb"}`);
      }
    } catch (e) {
      log(`开启 Wi-Fi 异常: ${e}`);
    }
  });

  async function sendTextBox(submit) {
    const text = typeInput.value;
    if (!text && !submit) return;
    typeInput.value = "";
    const r = await apiJson("/api/type", { text, method: "auto", submit: Boolean(submit) });
    log(`发送文本 (${r.method || "?"}) "${text}" -> ${r.ok ? "OK" : r.error}`);
  }
  document.getElementById("btnSendText").addEventListener("click", () => sendTextBox(false));
  typeInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.isComposing) {
      e.preventDefault();
      sendTextBox(true);
    }
  });
  document.getElementById("btnPasteCmdV").addEventListener("click", async () => {
    const r = await apiJson("/api/key", { key: "v", modifiers: ["cmd"] });
    log(`⌘V -> ${r.ok ? "OK" : r.error}`);
  });
  document.querySelectorAll("button[data-hkey]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const key = btn.getAttribute("data-hkey");
      const r = await apiJson("/api/key", { key });
      log(`key ${key} -> ${r.ok ? "OK" : r.error}`);
    });
  });
  document.querySelectorAll("button[data-press]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const key = btn.getAttribute("data-press");
      const r = await apiJson("/api/press", { key });
      log(`press ${key} -> ${r.ok ? "OK" : r.error}`);
    });
  });
  document.getElementById("btnLaunch").addEventListener("click", async () => {
    const bid = bundleInput.value.trim();
    if (!bid) return log("请先填写 Bundle ID");
    const r = await apiJson("/api/launch", { bundle_id: bid });
    log(`launch ${bid} -> ${r.ok ? "OK" : r.error}`);
    setTimeout(refreshHealth, 600);
  });
  document.getElementById("btnTerminate").addEventListener("click", async () => {
    const bid = bundleInput.value.trim();
    if (!bid) return log("请先填写 Bundle ID");
    const r = await apiJson("/api/terminate", { bundle_id: bid });
    log(`terminate ${bid} -> ${r.ok ? "OK" : r.error}`);
    setTimeout(refreshHealth, 400);
  });

  refreshHealth().then(() => { startSelectedEngine(); keepKeyboardReady(); });
  setInterval(refreshHealth, 4000);
})();
</script>
</body>
</html>
"""


def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def _ws_send_frame(sock, opcode, payload: bytes):
    length = len(payload)
    header = bytearray([0x80 | (opcode & 0x0F)])
    if length < 126:
        header.append(length)
    elif length < 65536:
        header.append(126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", length))
    sock.sendall(bytes(header) + payload)


class AgentProxy:
    def __init__(self, agent_url=None, udid=None, remote_port=8099, auth_token=None):
        self._fixed_url = agent_url.rstrip("/") if agent_url else None
        self._udid = udid
        self._remote_port = int(remote_port)
        self._auth_token = (auth_token or "").strip()
        self._iproxy = IproxyManager() if not self._fixed_url else None
        self._lock = threading.Lock()

    def set_wifi_endpoint(self, agent_url, token):
        with self._lock:
            self._fixed_url = agent_url.rstrip("/")
            self._auth_token = (token or "").strip()
            if self._iproxy:
                self._iproxy.cleanup()
                self._iproxy = None

    def auth_token(self):
        with self._lock:
            return self._auth_token

    def resolve_host_port(self):
        with self._lock:
            fixed = self._fixed_url
        if fixed:
            p = urllib.parse.urlsplit(fixed)
            return p.hostname or "127.0.0.1", p.port or 80, None
        with self._lock:
            host, port, err = self._iproxy.resolve_endpoint(self._remote_port, udid=self._udid)
        if err:
            return None, None, err
        return host, port, None

    def base_url(self):
        with self._lock:
            fixed = self._fixed_url
        if fixed:
            return fixed, None
        host, port, err = self.resolve_host_port()
        if err:
            return None, err
        return f"http://{host}:{port}", None

    def request(self, method, path, payload=None, timeout=6.0):
        base, err = self.base_url()
        if err:
            return 503, "application/json", json.dumps({"ok": False, "error": err}).encode("utf-8")
        data = None
        headers = {}
        tok = self.auth_token()
        if tok:
            headers["X-Auth-Token"] = tok
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                ctype = resp.headers.get("Content-Type", "application/octet-stream")
                return resp.status, ctype, resp.read()
        except urllib.error.HTTPError as exc:
            body = exc.read() if exc.fp else json.dumps({"ok": False, "error": str(exc)}).encode("utf-8")
            return exc.code, exc.headers.get("Content-Type", "application/json"), body
        except Exception as exc:
            return 502, "application/json", json.dumps({"ok": False, "error": str(exc)}).encode("utf-8")

    def close(self):
        with self._lock:
            if self._iproxy:
                self._iproxy.cleanup()


def make_handler(proxy, initial_fps=60, initial_width=540, initial_bitrate=3500000):
    html_bytes = (
        INDEX_HTML
        .replace("__INITIAL_FPS__", str(int(initial_fps)))
        .replace("__INITIAL_WIDTH__", str(int(initial_width)))
        .replace("__INITIAL_BITRATE__", str(int(initial_bitrate)))
        .encode("utf-8")
    )

    class ViewerHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            return

        def _send(self, status, content_type, body):
            try:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                return

        def _send_json(self, status, obj):
            self._send(status, "application/json; charset=utf-8", json.dumps(obj).encode("utf-8"))

        def _read_json(self):
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None, "invalid Content-Length"
            if length < 0 or length > MAX_JSON_BODY:
                return None, "body too large"
            raw = self.rfile.read(length) if length else b"{}"
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return None, "invalid JSON"
            if not isinstance(data, dict):
                return None, "JSON object required"
            return data, None

        def _handle_ws_h264(self, qs):
            ws_key = self.headers.get("Sec-WebSocket-Key", "").strip()
            if not ws_key:
                self._send_json(400, {"ok": False, "error": "Missing Sec-WebSocket-Key"})
                return
            accept = base64.b64encode(hashlib.sha1((ws_key + WS_MAGIC).encode("ascii")).digest()).decode("ascii")
            handshake = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            ).encode("ascii")
            self.connection.sendall(handshake)
            self.close_connection = True
            try:
                self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 524288)
            except OSError:
                pass

            try:
                fps = max(5, min(60, int(qs.get("fps", ["60"])[0])))
            except ValueError:
                fps = 60
            try:
                width = max(240, min(1080, int(qs.get("width", ["540"])[0])))
            except ValueError:
                width = 540
            try:
                bitrate = max(400000, min(12000000, int(qs.get("bitrate", ["3500000"])[0])))
            except ValueError:
                bitrate = 3500000
            host, port, err = proxy.resolve_host_port()
            if err:
                _ws_send_frame(self.connection, 0x01, json.dumps({"type": "error", "fallback": "poll", "message": err}).encode("utf-8"))
                return

            up = None
            try:
                up = socket.create_connection((host, int(port)), timeout=5.0)
                up.settimeout(8.0)
                try:
                    up.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    up.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 524288)
                except OSError:
                    pass
                tok = proxy.auth_token()
                auth_hdr = f"X-Auth-Token: {tok}\r\n" if tok else ""
                req = (
                    f"GET /stream/h264?fps={fps}&width={width}&bitrate={bitrate} HTTP/1.1\r\n"
                    f"Host: {host}:{port}\r\n"
                    f"{auth_hdr}"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                up.sendall(req)

                # Read upstream HTTP response headers
                hdr_buf = bytearray()
                while b"\r\n\r\n" not in hdr_buf and len(hdr_buf) < 8192:
                    ch = up.recv(4096)
                    if not ch:
                        break
                    hdr_buf.extend(ch)
                sep_idx = hdr_buf.find(b"\r\n\r\n")
                if sep_idx < 0:
                    _ws_send_frame(self.connection, 0x01, json.dumps({"type": "error", "fallback": "poll", "message": "upstream closed"}).encode("utf-8"))
                    return
                hdr_lines = hdr_buf[:sep_idx].decode("utf-8", errors="replace").split("\r\n")
                status_parts = hdr_lines[0].split(" ", 2)
                up_status = int(status_parts[1]) if len(status_parts) >= 2 and status_parts[1].isdigit() else 500
                up_headers = {}
                for ln in hdr_lines[1:]:
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        up_headers[k.strip().lower()] = v.strip()
                rx_buf = bytearray(hdr_buf[sep_idx + 4:])
                rx_pos = 0

                if up_status != 200:
                    fb = "poll" if up_status == 404 else "mjpeg"
                    _ws_send_frame(
                        self.connection,
                        0x01,
                        json.dumps({"type": "error", "status": up_status, "fallback": fb, "message": f"upstream HTTP {up_status}"}).encode("utf-8"),
                    )
                    return

                # Large-buffer reader minimizes syscalls at 60 FPS over Wi-Fi.
                def read_n(n):
                    nonlocal rx_buf, rx_pos
                    while len(rx_buf) - rx_pos < n:
                        if rx_pos > 0:
                            del rx_buf[:rx_pos]
                            rx_pos = 0
                        chunk = up.recv(65536)
                        if not chunk:
                            return None
                        rx_buf.extend(chunk)
                    out = bytes(rx_buf[rx_pos:rx_pos + n])
                    rx_pos += n
                    return out

                shdr = read_n(12)
                if not shdr or shdr[:4] != b"IRH2":
                    _ws_send_frame(self.connection, 0x01, json.dumps({"type": "error", "fallback": "mjpeg", "message": "invalid IRH2 stream header"}).encode("utf-8"))
                    return
                w, h, real_fps, flags = struct.unpack("!HHHH", shdr[4:12])
                cfg = {
                    "type": "config",
                    "width": w,
                    "height": h,
                    "fps": real_fps,
                    "backend": up_headers.get("x-capture-backend", "render_server" if (flags & 1) else "ui_screen_image"),
                }
                _ws_send_frame(self.connection, 0x01, json.dumps(cfg).encode("utf-8"))

                # Stream binary frames: [flags(1B) + ts_us(8B) + annexB_payload]
                while True:
                    # Check if client closed WebSocket cleanly
                    rlist, _, _ = select.select([self.connection], [], [], 0.0)
                    if rlist:
                        try:
                            peek = self.connection.recv(128)
                            if not peek or (peek[0] & 0x0F) == 0x08:
                                break
                            if (peek[0] & 0x0F) == 0x09:
                                _ws_send_frame(self.connection, 0x0A, b"")
                        except OSError:
                            break
                    phdr = read_n(13)
                    if not phdr:
                        break
                    pflags = phdr[0]
                    ts_bytes = phdr[1:9]
                    plen = struct.unpack("!I", phdr[9:13])[0]
                    if plen == 0 or plen > 8 * 1024 * 1024:
                        break
                    payload = read_n(plen)
                    if not payload:
                        break
                    _ws_send_frame(self.connection, 0x02, bytes([pflags]) + ts_bytes + payload)
            except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
                pass
            finally:
                if up:
                    try:
                        up.close()
                    except OSError:
                        pass

        def _handle_mjpeg_proxy(self, qs):
            try:
                fps = max(1, min(20, int(qs.get("fps", ["15"])[0])))
            except ValueError:
                fps = 15
            try:
                scale = float(qs.get("scale", ["1"])[0])
                scale = scale if (math.isfinite(scale) and 0.1 <= scale <= 3.0) else 1.0
            except ValueError:
                scale = 1.0
            try:
                quality = float(qs.get("quality", ["0.65"])[0])
                quality = quality if (math.isfinite(quality) and 0.2 <= quality <= 0.95) else 0.65
            except ValueError:
                quality = 0.65
            base, err = proxy.base_url()
            if err:
                self._send_json(503, {"ok": False, "error": err})
                return
            url = f"{base}/stream/mjpeg?fps={fps}&scale={scale}&quality={quality}"
            headers = {}
            tok = proxy.auth_token()
            if tok:
                headers["X-Auth-Token"] = tok
            try:
                req = urllib.request.Request(url, headers=headers, method="GET")
                with urllib.request.urlopen(req, timeout=8.0) as resp:
                    self.send_response(200)
                    self.send_header("Content-Type", resp.headers.get("Content-Type", "multipart/x-mixed-replace; boundary=frame"))
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.close_connection = True
                    while True:
                        chunk = resp.read(16384)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        self.wfile.flush()
            except urllib.error.HTTPError as exc:
                self._send_json(exc.code, {"ok": False, "error": f"upstream HTTP {exc.code}"})
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass

        def do_GET(self):
            parsed = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if parsed.path in ("/", "/index.html"):
                self._send(200, "text/html; charset=utf-8", html_bytes)
                return
            if parsed.path == "/ws/h264":
                self._handle_ws_h264(qs)
                return
            if parsed.path == "/api/mjpeg":
                self._handle_mjpeg_proxy(qs)
                return
            if parsed.path == "/api/health":
                st, ct, body = proxy.request("GET", "/health", timeout=4.0)
                self._send(st, ct, body)
                return
            if parsed.path == "/api/frontmost":
                st, ct, body = proxy.request("GET", "/frontmost", timeout=4.0)
                self._send(st, ct, body)
                return
            if parsed.path == "/api/screenshot":
                fmt = qs.get("format", ["png"])[0].lower()
                extra = []
                if "scale" in qs:
                    try:
                        sc = float(qs["scale"][0])
                        if math.isfinite(sc) and 0.1 <= sc <= 3.0:
                            extra.append(f"scale={sc:g}")
                    except ValueError:
                        pass
                if "quality" in qs:
                    try:
                        q = float(qs["quality"][0])
                        if math.isfinite(q) and 0.1 <= q <= 1.0:
                            extra.append(f"quality={q:g}")
                    except ValueError:
                        pass
                suffix = ("&" + "&".join(extra)) if extra else ""
                if fmt == "jpeg":
                    st, ct, body = proxy.request("GET", f"/screenshot?format=jpeg{suffix}", timeout=8.0)
                    if st != 200:
                        st, ct, body = proxy.request("GET", "/screenshot", timeout=8.0)
                else:
                    q = ("?" + "&".join(extra)) if extra else ""
                    st, ct, body = proxy.request("GET", f"/screenshot{q}", timeout=8.0)
                self._send(st, ct, body)
                return
            self._send_json(404, {"ok": False, "error": "not found"})

        def do_POST(self):
            parsed = urllib.parse.urlsplit(self.path)
            data, err = self._read_json()
            if err:
                self._send_json(400, {"ok": False, "error": err})
                return

            if parsed.path == "/api/tap":
                if "x" not in data or "y" not in data:
                    self._send_json(400, {"ok": False, "error": "x and y required"})
                    return
                try:
                    x_val = float(data["x"])
                    y_val = float(data["y"])
                    dur_val = float(data.get("duration", 0.05))
                    if not (math.isfinite(x_val) and math.isfinite(y_val) and math.isfinite(dur_val)):
                        raise ValueError("non-finite")
                    payload = {"x": x_val, "y": y_val, "duration": dur_val}
                except (TypeError, ValueError):
                    self._send_json(400, {"ok": False, "error": "x, y, duration must be finite numbers"})
                    return
                st, ct, body = proxy.request("POST", "/tap", payload=payload, timeout=6.0)
                self._send(st, ct, body)
                return

            if parsed.path == "/api/swipe":
                required = ("x1", "y1", "x2", "y2")
                if any(k not in data for k in required):
                    self._send_json(400, {"ok": False, "error": "x1, y1, x2, y2 required"})
                    return
                try:
                    x1 = float(data["x1"])
                    y1 = float(data["y1"])
                    x2 = float(data["x2"])
                    y2 = float(data["y2"])
                    dur = float(data.get("duration", 0.3))
                    steps = int(data.get("steps", 12))
                    if not all(math.isfinite(v) for v in (x1, y1, x2, y2, dur)) or steps < 1:
                        raise ValueError("invalid numeric")
                    payload = {"x1": x1, "y1": y1, "x2": x2, "y2": y2, "duration": dur, "steps": steps}
                except (TypeError, ValueError):
                    self._send_json(400, {"ok": False, "error": "swipe fields must be finite numbers"})
                    return
                st, ct, body = proxy.request("POST", "/swipe", payload=payload, timeout=8.0)
                self._send(st, ct, body)
                return

            if parsed.path == "/api/press":
                key = str(data.get("key", "")).strip().lower()
                if key not in ALLOWED_PRESS_KEYS:
                    self._send_json(400, {"ok": False, "error": f"unsupported key: {key}"})
                    return
                st, ct, body = proxy.request("POST", "/press", payload={"key": key}, timeout=6.0)
                self._send(st, ct, body)
                return

            if parsed.path == "/api/key":
                key = data.get("key")
                code = data.get("code", 0)
                mods = data.get("modifiers", [])
                if not key and not code:
                    self._send_json(400, {"ok": False, "error": "key or code required"})
                    return
                try:
                    code_int = int(code) if code else 0
                except (TypeError, ValueError):
                    self._send_json(400, {"ok": False, "error": "code must be integer"})
                    return
                payload = {"key": str(key) if key is not None else "", "code": code_int, "modifiers": list(mods) if isinstance(mods, list) else []}
                st, ct, body = proxy.request("POST", "/key", payload=payload, timeout=6.0)
                self._send(st, ct, body)
                return

            if parsed.path == "/api/type":
                text = data.get("text", "")
                if not isinstance(text, str):
                    self._send_json(400, {"ok": False, "error": "text must be string"})
                    return
                method = str(data.get("method", "auto")).strip().lower()
                if method not in ("auto", "hid", "paste"):
                    method = "auto"
                submit = bool(data.get("submit", False))
                st, ct, body = proxy.request("POST", "/type", payload={"text": text, "method": method, "submit": submit}, timeout=10.0)
                self._send(st, ct, body)
                return

            if parsed.path in ("/api/launch", "/api/terminate"):
                bid = str(data.get("bundle_id", "")).strip()
                if not bid:
                    self._send_json(400, {"ok": False, "error": "bundle_id required"})
                    return
                target = "/launch" if parsed.path == "/api/launch" else "/terminate"
                st, ct, body = proxy.request("POST", target, payload={"bundle_id": bid}, timeout=8.0)
                self._send(st, ct, body)
                return

            if parsed.path == "/api/wifi/pair":
                enabled = bool(data.get("enabled", True))
                rotate = bool(data.get("rotate_token", False))
                st, ct, body = proxy.request("POST", "/wifi", payload={"enabled": enabled, "rotate_token": rotate}, timeout=6.0)
                if st == 200:
                    try:
                        j = json.loads(body.decode("utf-8"))
                        if j.get("ok") and j.get("connect_url") and j.get("token"):
                            save_wifi_profile(j["connect_url"], j["token"], j.get("wifi_ip", ""), j.get("wifi_port", 8099))
                            j["cli_hint"] = f"python3 mcp_servers/ios_re_mcp/live_viewer.py --agent-url {j['connect_url']} --token {j['token']} --open"
                            self._send_json(200, j)
                            return
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        pass
                self._send(st, ct, body)
                return

            self._send_json(404, {"ok": False, "error": "not found"})

    return ViewerHandler


def main():
    ap = argparse.ArgumentParser(description="Cross-platform 60 FPS WebCodecs H.264 live viewer & keyboard/mouse controller for ios-re-agent (Wi-Fi / USB)")
    ap.add_argument("--port", type=int, default=8765, help="Local viewer port (default: 8765)")
    ap.add_argument("--udid", default=None, help="Target iOS device UDID for auto-iproxy")
    ap.add_argument("--agent-port", type=int, default=8099, help="Remote ios-re-agent port (default: 8099)")
    ap.add_argument("--agent-url", default=None, help="Existing ios-re-agent URL (e.g. http://192.168.1.50:8099; disables auto-iproxy)")
    ap.add_argument("--token", default=None, help="X-Auth-Token for Wi-Fi LAN mode (or env IOS_RE_AGENT_TOKEN)")
    ap.add_argument("--wifi", action="store_true", help="Connect wirelessly using saved ~/.ios_re_wifi.json (no USB needed)")
    ap.add_argument("--pair-wifi", action="store_true", help="Enable Wi-Fi en0 mode once over USB, save ~/.ios_re_wifi.json, and switch immediately to Wi-Fi")
    ap.add_argument("--fps", type=int, default=60, choices=(15, 30, 60), help="Initial target FPS (default: 60)")
    ap.add_argument("--width", type=int, default=540, choices=(420, 540, 720, 900), help="Initial H.264 stream width (default: 540)")
    ap.add_argument("--bitrate", type=int, default=3500000, choices=(1500000, 3500000, 6000000, 8000000), help="Initial H.264 bitrate bps (default: 3500000)")
    ap.add_argument("--open", action="store_true", help="Open browser automatically")
    args = ap.parse_args()

    agent_url = args.agent_url
    auth_token = args.token or os.environ.get("IOS_RE_AGENT_TOKEN", "").strip()

    if args.wifi and not agent_url:
        prof = load_wifi_profile()
        if not prof:
            print(f"[ERROR] No saved Wi-Fi profile at {WIFI_PROFILE_PATH}. Run once with USB plugged in: --pair-wifi", file=sys.stderr)
            sys.exit(1)
        agent_url = prof["agent_url"]
        auth_token = auth_token or prof["token"]

    proxy = AgentProxy(agent_url=agent_url, udid=args.udid, remote_port=args.agent_port, auth_token=auth_token)

    if args.pair_wifi:
        st, _, body = proxy.request("POST", "/wifi", payload={"enabled": True}, timeout=6.0)
        try:
            res = json.loads(body.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            res = {"ok": False, "error": f"HTTP {st}"}
        if st != 200 or not res.get("ok") or not res.get("connect_url") or not res.get("token"):
            print(f"[ERROR] Wi-Fi pairing failed (ensure ios-re-agent v1.2.0+ is installed & iPhone is on Wi-Fi): {res}", file=sys.stderr)
            proxy.close()
            sys.exit(1)
        save_wifi_profile(res["connect_url"], res["token"], res.get("wifi_ip", ""), res.get("wifi_port", 8099))
        proxy.set_wifi_endpoint(res["connect_url"], res["token"])
        print(f"[OK] Wi-Fi pairing saved -> {WIFI_PROFILE_PATH}", flush=True)
        print(f"[OK] You can unplug USB now! Future wireless launch:", flush=True)
        print(f"     python3 mcp_servers/ios_re_mcp/live_viewer.py --wifi --open", flush=True)
        print(f"     (On Windows/Linux): python3 mcp_servers/ios_re_mcp/live_viewer.py --agent-url {res['connect_url']} --token {res['token']} --open", flush=True)

    handler = make_handler(proxy, initial_fps=args.fps, initial_width=args.width, initial_bitrate=args.bitrate)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), handler)
    url = f"http://127.0.0.1:{args.port}/"
    print(f"iOS RE Scrcpy Web (60 FPS WebCodecs) running at {url} (Ctrl+C to stop)", flush=True)
    cur_base, _ = proxy.base_url()
    if cur_base:
        print(f"Upstream ios-re-agent: {cur_base}" + (" (Wi-Fi token auth)" if proxy.auth_token() else ""), flush=True)
    else:
        print(f"Upstream ios-re-agent: auto-iproxy -> device:{args.agent_port}" + (f" (udid={args.udid})" if args.udid else ""), flush=True)
    if args.open:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping viewer...", flush=True)
    finally:
        server.server_close()
        proxy.close()


if __name__ == "__main__":
    main()
