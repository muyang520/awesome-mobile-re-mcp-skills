# `ios-re-agent` — 超薄 SpringBoard 越狱 60 FPS 投屏、触控与键盘桥接 Tweak（Roothide / Rootless / Rootful）

`ios-re-agent`（`v1.3.0`）是为本仓库 [`ios-re-mcp`](../mcp_servers/ios_re_mcp/README.md) 配套打造的 **46 KB 超薄 iOS 越狱端 Tweak**，面向 **Roothide（`iphoneos-arm64e`，优先适配 iPhone 13 Pro 等 A15+ 设备）、Rootless（`iphoneos-arm64`）与 Rootful（`iphoneos-arm`）** 三大越狱架构，彻底免除 Xcode 编译 WDA、7 天重签、`go-ios` 与 Appium。

## 设计原则（为什么极轻、支持纯 Wi-Fi 且能稳跑 60 FPS？）

1. **仅注入 `SpringBoard`，零 `backboardd` / 业务 App 注入（防崩安全设计）**：
   - `IosReAgent.dylib` 只过滤 `com.apple.springboard`，无需重启用户空间（安装/升级只需 Respring），不碰 `backboardd` 也没有业务 App 注入；
   - 通过苹果原生 `AXBackBoardServer` + `AXEventRepresentation`（**内部自动将逻辑点 `(x, y)` 归一化为 `[0.0, 1.0]`**）经系统 Mach IPC 投递真实触摸/滑动/硬件按键/电脑键盘 HID 键码（中文/Unicode 经 `UIPasteboard + ⌘V` 直写），并保留 `ax_finger` / `hid` 作为备用引擎；
   - **Wi-Fi / USB 双通道 60 FPS 硬件异步流水线 + 自动横竖屏旋转（`v1.3.0` 升级）**：`CARenderServerRenderDisplay` + `VTPixelTransferSession` 硬件缩放直出 `NV12 (420v)` + 3 缓冲异步环 + `VTCompressionSession`（H.264 Main Profile 无 B 帧低延迟 + 码率限峰）+ `TCP_NODELAY` 单包直推；`IRH2` 帧头内嵌 2-bit 实时横竖屏旋转标记，无需重启编码器即可让桌面端 GPU 自动旋转并反向映射触摸坐标；同时支持双向剪贴板（`GET/POST /clipboard`）、亮屏唤醒（`POST /wake`）与 Bonjour 局域网自动发现（`_iosreagent._tcp.`，仅在开启 Wi-Fi 时广播且绝不泄露 Token）。
   - 仅静态链接系统公开框架，所有私有符号全部通过 `dlsym` 运行时解析。
2. **USB 默认回环 + 可选安全 Wi-Fi `en0` 直连（零 `INADDR_ANY`）**：
   - 默认监听 `127.0.0.1:8099`（`INADDR_LOOPBACK`）供 USB `iproxy` 访问；
   - 开启 Wi-Fi 免线模式（`POST /wifi` 或 `--pair-wifi`）后，仅绑定检测到的 `en0` 局域网 IPv4（不绑 `0.0.0.0`），持久化保存随机 24 位十六进制 Token（`/var/mobile/Library/Preferences/com.muyang.iosreagent.plist`，权限 `0600`，Respring 不丢），并对所有 Wi-Fi 请求强制校验私网来源 IP + 常量时间 `X-Auth-Token`（无 Token 一律返回 `401`）。
   - 不含任何远程 Shell / 任意文件读取 / 提权后门，仅提供 UI 自动化、60 FPS 画面流、键盘输入与读屏所需的受控端点。
3. **零 SpringBoard OCR 膨胀、无内存泄漏、防 `SIGPIPE` 崩桌面**：
   - OCR 全部交由电脑端 `ios-re-mcp` 完成，不拖慢 SpringBoard；
   - `_UICreateScreenUIImage()` 经 8-bit sRGB 重绘修复 16-bit DisplayP3 JPEG 编码失败，采用 ARC `(__bridge_transfer UIImage *)` 归还所有权并包裹 `@autoreleasepool`；
   - 流并发限制上限为 2 路、配置 3s `SO_SNDTIMEO` 与背压丢帧防延迟堆积，每个客户端套接字显式启用 `SO_NOSIGPIPE`。

## 预编译 `.deb` 安装包（`ios_agent/dist/`）

| 越狱架构 | 适用环境示例 | 预编译 `.deb` | 安装路径 |
| :--- | :--- | :--- | :--- |
| **Roothide**（首选测试） | iPhone 13 Pro (`arm64e`) · Dopamine-roothide | [`roothide-mu_ios_agent_1.3.0_iphoneos-arm64e.deb`](./dist/roothide-mu_ios_agent_1.3.0_iphoneos-arm64e.deb) | `.jbroot-<hash>/Library/MobileSubstrate/DynamicLibraries/` |
| **Rootless** | Dopamine / palera1n rootless (`arm64` / `arm64e`) | [`rootless-mu_ios_agent_1.3.0_iphoneos-arm64.deb`](./dist/rootless-mu_ios_agent_1.3.0_iphoneos-arm64.deb) | `/var/jb/Library/MobileSubstrate/DynamicLibraries/` |
| **Rootful** | palera1n rootful / unc0ver / checkra1n | [`rootful-mu_ios_agent_1.3.0_iphoneos-arm.deb`](./dist/rootful-mu_ios_agent_1.3.0_iphoneos-arm.deb) | `/Library/MobileSubstrate/DynamicLibraries/` |

> **Bootstrap 半越狱说明**：若手机使用无 SpringBoard 注入能力的纯 Bootstrap 环境（如 iOS 17.0），无需强装此 `.deb`——`ios-re-mcp` 会自动降级到 **0-Tweak Frida UIKit** 驱动工作。

## 3 步上机验证（含纯 Wi-Fi 免线配对）

1. **安装 `.deb` 并注销桌面（Respring）**：
   - 将 `ios_agent/dist/roothide-mu_ios_agent_1.3.0_iphoneos-arm64e.deb` 通过 AirDrop 传到 iPhone，用 **Sileo / Zebra** 覆盖安装后点击 **Restart SpringBoard**（只需注销桌面，无需重启手机）。
2. **启动可视化群控中心（免敲命令，插 USB 零 `iproxy` 自动发现多台 iPhone + Android）**：
   ```bash
   python3 mcp_servers/ios_re_mcp/mobile_scrcpy_gui.py
   ```
   在界面里一键点击 **「一键配对 Wi-Fi」** 即可开启手机 `en0:8099` 加密 Token 监听并保存到多设备库 `~/.ios_re_fleet.json`（权限 `0600`，同时向后兼容 `~/.ios_re_wifi.json`），之后拔掉 USB 即可多机无线 60 FPS 投屏与同步群控。
3. **或使用命令行直连单机 / 多机平铺**：
   - **三平台原生独立窗口（推荐，脱离浏览器，类安卓 `scrcpy`）**：
     ```bash
     # 列出所有 USB/Wi-Fi iPhone 与 Android 设备
     python3 mcp_servers/ios_re_mcp/ios_scrcpy.py --list
     # 一键平铺多开全部在线手机
     python3 mcp_servers/ios_re_mcp/ios_scrcpy.py --all
     # 指定别名/UDID/IP 投屏（macOS 自动跑原生 IosScrcpy.app；Win/Linux 自动跑 C11+SDL2+FFmpeg）
     python3 mcp_servers/ios_re_mcp/ios_scrcpy.py --wifi
     ```
   - **备用：免编译浏览器极简 60 FPS 窗口（WebCodecs）**：
     ```bash
     python3 mcp_servers/ios_re_mcp/live_viewer.py --wifi --open
     ```

## 暴露的本地 HTTP 端点（`127.0.0.1:8099` + 可选 Token 鉴权 `en0:8099`）

| 方法与路径 | 说明 | 请求/响应示例 |
| :--- | :--- | :--- |
| `GET /health` | 存活探测、版本、设备名/型号、横竖屏角度、`wifi_listening`/`wifi_ip`、`clipboard_ready`/`keyboard_ready`/`h264_stream_ready` | `{"ok":true,"version":"1.3.0","agent":"ios-re-agent","device_name":"iPhone","model_identifier":"iPhone14,2","rotation_deg":0,"transport":"wifi","clipboard_ready":true,"h264_stream_ready":true}` |
| `POST /wifi` | 开启/关闭/轮换 Wi-Fi `en0:8099` Token（持久化保存并启停 Bonjour `_iosreagent._tcp.` 广播） | `{"enabled":true}` 或 `{"enabled":false}` 或 `{"enabled":true,"rotate_token":true}` |
| `GET /clipboard` / `POST /clipboard` | **双向剪贴板（`v1.3.0`）**：读取手机 `UIPasteboard` 到电脑 / 写入电脑文本到手机 | `GET` -> `{"ok":true,"text":"..."}` · `POST` -> `{"text":"hello"}` |
| `POST /wake` | **亮屏唤醒（`v1.3.0`）**：通过 `SBSUndimScreen` 唤醒息屏设备 | `{}` -> `{"ok":true}` |
| `GET /frontmost` | 当前前台 App 的 `frontmost_bundle_id`、`display_name`、`pid`、`screen_locked` | `{"ok":true,"frontmost_bundle_id":"com.example.app","pid":1234}` |
| `GET /screenshot` | 截取当前全屏 PNG（支持 `?format=jpeg&scale=1&quality=0.78`） | Binary `image/png` 或 `image/jpeg` |
| `GET /stream/h264` | 硬件编码 NV12 异步流水线 H.264 实时流（`?fps=60&width=540&bitrate=3500000`，默认带 `IRH2` 帧头，加 `&raw=1` 为纯 Annex-B） | Binary `IRH2` framed / `video/H264` |
| `GET /stream/mjpeg` | MJPEG 实时流（`?fps=15&scale=1&quality=0.65`） | `multipart/x-mixed-replace; boundary=frame` |
| `POST /tap` | 系统级触摸点击逻辑点坐标 `(x, y)`（支持 `ax_server` / `ax_finger` / `hid` 引擎） | `{"x":195,"y":420,"duration":0.05,"engine":"auto"}` |
| `POST /swipe` | 多步插值系统级滑动 | `{"x1":195,"y1":650,"x2":195,"y2":220,"duration":0.3,"steps":12}` |
| `POST /press` | 硬件按键事件（`home` / `lock` / `volume_up` / `volume_down`） | `{"key":"home"}` |
| `POST /key` | 键盘 HID 按键与组合键（`backspace`/`enter`/`tab`/`escape`/`up`/`down`/`left`/`right`/字母数字 + `modifiers: ["cmd","ctrl","alt","shift"]`） | `{"key":"backspace"}` 或 `{"key":"v","modifiers":["cmd"]}` |
| `POST /type` | 文本输入（`method`: `"auto"` 自动 ASCII 走 HID、中文/Unicode 走 `UIPasteboard+⌘V`；可选 `"submit": true`） | `{"text":"网易新闻","method":"auto","submit":false}` |
| `POST /launch` | 通过 `SBSLaunchApplicationWithIdentifier` 启动指定 App | `{"bundle_id":"com.example.app"}` |
| `POST /terminate` | 通过 `BKSTerminateApplicationForReasonAndReportWithDescription` 终止 App | `{"bundle_id":"com.example.app"}` |

## 本地自行重新编译（需要 macOS + Theos）

```bash
cd ios_agent
THEOS=/opt/theos ./build_all.sh
```

脚本会依次以 `THEOS_PACKAGE_SCHEME=roothide`、`THEOS_PACKAGE_SCHEME=rootless`、`THEOS_PACKAGE_SCHEME=` 编译 `arm64 + arm64e` 通用 Fat 二进制并输出 3 个 `.deb` 到 `ios_agent/dist/`。
