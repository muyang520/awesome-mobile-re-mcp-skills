# `ios-re-mcp` — 面向 iOS 越狱逆向的 Mac 端统一 MCP Server（Roothide / Rootless / Rootful）

`ios-re-mcp` 是本仓库内置的 **零第三方 pip 依赖**（纯 Python 3 标准库）MCP Server，专为 **iPhone 越狱逆向闭环** 设计（默认针对 `arm64e` PAC 指针与 **Roothide / Rootless / Rootful** 环境加固，优先适配 iPhone 13 Pro 等 A15+ 设备）。

## 为什么比通用点击 MCP 更适合 iOS 逆向？

1. **逆向级读屏（`ios_screen_inspect`）**：不只返回坐标，还直接返回当前 `topViewController`、每个 `UIControl` 绑定的 **`targetClass` + `actionSelector` + 所属模块与静态 IDA 地址**，点击前即可锁定代码入口。
2. **Mac/PC 做大脑，手机极薄（零 `iproxy` 原生 `usbmuxd`）**：OCR 直接调用 macOS 原生 `Vision.framework`（零依赖、不占手机 SpringBoard 内存），Python 与 C11 客户端均内置原生 `usbmuxd` 协议直连（macOS/Linux `/var/run/usbmuxd`，Windows `127.0.0.1:27015`），插上多台 iPhone 即可直接通信，无需安装或手敲 `iproxy`。
3. **5 种点击驱动热插拔（免 Xcode / 免 WDA / 免 `go-ios`）**：
   - `ios_re_agent`（**首选，自带 46 KB 超薄 SpringBoard Tweak `v1.3.0`**，支持 **Roothide / Rootless / Rootful**，见 [`ios_agent/README.md`](../../ios_agent/README.md)：支持 USB 零 `iproxy` 直连与可选 Token 鉴权 Wi-Fi `en0:8099` 免线直连，提供系统级 `AXBackBoardServer` 归一化坐标点击/滑动/硬件键/中英文键盘输入/双向剪贴板/亮屏唤醒/自动横竖屏 60 FPS 异步 NV12 H.264 硬编推流/全局截图/启停 App，通吃原生、Flutter、Unity 与系统弹窗，不注入目标 App）
   - `frida`（**0 Tweak 透视与点击**，只需 `frida-server`，既可透视 `topViewController` + `UIControl` 绑定的 `targetClass`/`actionSelector`/静态 IDA 地址，也可直接通过 UIKit `sendActionsForControlEvents:` 点击并处理 `arm64e` PAC 指针）
   - `witchan`（自动转发 `:8090` 桥接 `witchan/ios-mcp`）
   - `zxtouch`（自动转发 `:6000` 桥接 `ZXTouch` 系统级触摸）
   - `wda`（自动转发 `:8100` 桥接巨魔/越狱永久签名 WDA）
4. **1 次调用完成「点击 + 抓包 + 候选字段差分」（`ios_act_and_capture`）**：内置有界 `mitmproxy` 插件（自动屏蔽 Apple/iCloud/Crashlytics 噪声）与 `http_packet_differ`，抓到包后自动列出动态签名/密文字段并触发目标字段确认门禁。
5. **11 个精简工具替代 3–4 个独立 MCP**：搭配 `ida-pro-mcp` + `lldb-mcp`，整套越狱 iOS 自动逆向仅需挂载 **3 个 MCP Server**（`ios-jb-auto-re` profile）。

## Roothide（iPhone 13 Pro `arm64e`）测试前检查

1. 确认手机已通过 USB 连接并信任电脑，运行预检：
   ```bash
   python3 install.py --device-info
   ```
2. **Roothide 专属提醒**：若使用 Roothide / Bootstrap 越狱，需确认目标 App 已在 Roothide/Bootstrap 的注入白名单（AppList）中启用（或 `frida-server` 可正常 `frida-ps -Uai` 列出并附加该进程）。
3. **点击驱动选择**：
   - 推荐先将 [`ios_agent/dist/roothide-mu_ios_agent_1.3.0_iphoneos-arm64e.deb`](../../ios_agent/dist/roothide-mu_ios_agent_1.3.0_iphoneos-arm64e.deb)（Rootless / Rootful 见 `ios_agent/dist/`）安装到手机并 Respring；
   - 默认 `driver="auto"`：截图/坐标点击/滑动/硬件键/启停 App 优先走 **`ios_re_agent:8099`**（优先零 `iproxy` 原生 `usbmuxd` 或多机 Wi-Fi 配置 `~/.ios_re_fleet.json`），按文本/控件点击同时利用 **Frida UIKit** 透视绑定回调与静态地址（未装 `.deb` 时自动无缝降级到 `frida` / `witchan:8090` / `zxtouch:6000` / `wda:8100`）。
   - **可视化多机群控中心（多台 iPhone + 多台 Android，免敲命令）**：运行 `python3 mcp_servers/MuScrcpy/mobile_scrcpy_gui.py` 即可在 `QtScrcpy` 风格暗黑桌面端中统一管理多台 iPhone（USB/Wi-Fi）与 Android（ADB/Wi-Fi `scrcpy`），一键 Wi-Fi 配对、多窗口平铺、跨分辨率同步群控、JSON 宏录制回放、无损 MP4 录屏、拖拽安装 `.ipa`/`.apk` 与一键 Frida IDA 地址定位 / 砸壳。

## 启动与自检

```bash
# 查看 11 个内置工具
python3 mcp_servers/MuScrcpy/server.py --list-tools

# 通过 install.py 跑真实 MCP JSON-RPC 2.0 stdio 握手测试
python3 install.py --doctor --profile ios-jb-auto-re --smoke-server ios-re-mcp

# 首次插 USB 一键配对 Wi-Fi（之后即可彻底拔掉 USB，Mac / Win / Linux 通用 60 FPS）
python3 mcp_servers/MuScrcpy/live_viewer.py --pair-wifi

# 推荐 1：QtScrcpy 风格多机可视化控制中心（多 iPhone + 多 Android，免命令行）
python3 mcp_servers/MuScrcpy/mobile_scrcpy_gui.py

# 推荐 2：原生独立窗口 60 FPS（支持 --list / --device <别名|UDID|IP> / --all 多机平铺）
python3 mcp_servers/MuScrcpy/ios_scrcpy.py --wifi
python3 mcp_servers/MuScrcpy/ios_scrcpy.py --all

# 备用：零编译跨平台浏览器极简 60 FPS 窗口（WebCodecs）
python3 mcp_servers/MuScrcpy/live_viewer.py --wifi --open
```

### `ios_scrcpy.py`（三端统一原生 `ios-scrcpy`：macOS SDL2+VideoToolbox+CoreMediaIO / Win+Linux SDL2+FFmpeg）与 `mobile_scrcpy_gui.py` 操作说明
- **鼠标与拖拽**：**单击** = `/tap`，**左键拖动** = `/swipe`，**滚轮 / 触控板双指滚动** = 自动滑屏，**右键** = `Home`，**拖入 `.ipa` / `.apk`** = 一键安装
- **开窗即打字 & 双向剪贴板（`v1.3.0+`）**：直接输入英文、中文拼音/五笔、`Backspace`、`Enter`、`Tab`、`Esc`、方向键、`Ctrl/⌘+V` 粘贴电脑剪贴板到手机、`Ctrl/⌘+C` 自动回拉手机剪贴板到电脑
- **自动横竖屏 & 无损录屏**：手机切换横屏时窗口与触摸坐标自动跟随旋转；按 `Mod+E` 一键无损流复制录制 `.mp4`（`-c:v copy`）
- **窗口快捷键**（macOS 用 `⌘`，Windows/Linux 原生版用 `Alt`）：`Mod+H` Home、`Mod+L` 锁屏、`Mod+U` 亮屏唤醒、`Mod+S` 保存 PNG 截图到桌面、`Mod+E` 启停 MP4 录屏、`Mod+T` 置顶、`Mod+2/3/4/5` 切 `540p/720p/900p/原画4K`、`Mod+R` 重连、`Mod+Q` 退出
- **常用参数**：`ios_scrcpy.py --list`、`--device <别名|UDID|IP>`、`--all`、`--wifi --width 3840 --always-on-top`、`--usb-watch`（macOS 未越狱 USB 仅观看）、`--check --json`；三端原生构建见 [`ios_scrcpy_native/README.md`](./ios_scrcpy_native/README.md)
