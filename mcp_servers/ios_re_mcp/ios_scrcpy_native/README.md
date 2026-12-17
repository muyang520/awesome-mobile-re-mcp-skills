# `ios-scrcpy` Native — 跨平台 C11 + SDL2 + FFmpeg 原生 60 FPS iOS 投屏与直控客户端

类安卓 `scrcpy` 架构的**跨平台原生独立可执行文件**，彻底脱离浏览器内核，支持 **Windows / Linux / macOS**，直连手机端 `ios-re-agent v1.3.0` 的 Wi-Fi（Token 鉴权）或**原生零 `iproxy` USB `usbmuxd`**（`usbmux://<UDID>:8099`）60 FPS `IRH2` H.264 实时流、自动横竖屏旋转、无损 MP4 录屏、双向剪贴板与中英文键盘接口。

## 技术特点
- **零 `iproxy` / 零 `libcurl` / 零 `libswscale`**：纯标准 C11 + OS Socket（Winsock2 / POSIX，`TCP_NODELAY=1`）+ 内置 `usbmuxd` 二进制 plist 协议直连（macOS/Linux `/var/run/usbmuxd`，Windows `127.0.0.1:27015`）+ `libavcodec` 低延迟 H.264 解码（`AV_CODEC_FLAG_LOW_DELAY` + `FF_THREAD_SLICE`）+ `SDL2` GPU 硬件旋转渲染 `IYUV`/`NV12`（Windows Direct3D11 / Linux OpenGL / macOS Metal）。
- **开窗即打字（中英文 IME）+ 双向剪贴板**：启动自动激活 `SDL_StartTextInput()`，直接输入英文与中文拼音，`Ctrl/⌘+V` 粘贴到手机，`Ctrl/⌘+C` 复制后自动拉取手机剪贴板回写电脑，底层 FIFO 队列严格保序。
- **多机平铺 + 同步群控 + 无损录屏**：支持 `--title`、`--pos-x`、`--pos-y`、`--sync-hub`（与 `mobile_scrcpy_gui.py` 协同群控）、`Mod+E` 无损流复制录屏（`-c:v copy` -> `.mp4`）、拖拽 `.ipa` 安装。
- **GitHub Actions 自动打包**：仓库内置 [`.github/workflows/build-ios-scrcpy.yml`](../../../.github/workflows/build-ios-scrcpy.yml)，自动构建 Windows `.exe`+DLL 压缩包、Linux tar.gz 与 macOS `.app`+二进制。

## 各平台编译步骤

### 1. Windows（推荐 MSYS2 UCRT64，或 MSVC + vcpkg）

**方式 A（MSYS2 UCRT64 终端，最省心）**：
```bash
pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-cmake mingw-w64-ucrt-x86_64-pkgconf mingw-w64-ucrt-x86_64-SDL2 mingw-w64-ucrt-x86_64-ffmpeg
cd mcp_servers/ios_re_mcp/ios_scrcpy_native
./build.sh
```

**方式 B（PowerShell + vcpkg + Visual Studio）**：
```powershell
vcpkg install sdl2:x64-windows ffmpeg:x64-windows
$env:VCPKG_ROOT = "C:\vcpkg"
.\mcp_servers\ios_re_mcp\ios_scrcpy_native\build.ps1
```

### 2. Linux（Ubuntu / Debian / Arch / Fedora）
```bash
# Ubuntu / Debian:
sudo apt update && sudo apt install -y build-essential cmake pkg-config libsdl2-dev libavcodec-dev libavutil-dev
# Fedora:  sudo dnf install -y gcc cmake pkgconf-pkg-config SDL2-devel ffmpeg-free-devel
# Arch:    sudo pacman -S --needed base-devel cmake pkgconf sdl2 ffmpeg

cd mcp_servers/ios_re_mcp/ios_scrcpy_native
./build.sh
```

### 3. macOS（Homebrew）
```bash
brew install cmake pkg-config sdl2 ffmpeg
cd mcp_servers/ios_re_mcp/ios_scrcpy_native
./build.sh
```

## 运行与快捷键

```bash
# 通过统一启动器（Windows / Linux 默认优先启动本原生程序；macOS 可加 --engine native）：
python3 mcp_servers/ios_re_mcp/ios_scrcpy.py --wifi

# 或直接运行编译出的可执行文件（无需 Python）：
./mcp_servers/ios_re_mcp/ios_scrcpy_native/build/ios-scrcpy --wifi
./mcp_servers/ios_re_mcp/ios_scrcpy_native/build/ios-scrcpy --agent-url http://192.168.x.x:8099 --token <TOKEN>
```

- **鼠标与拖拽**：左键单击 = 点按，左键拖动 = 滑动，滚轮 = 滑屏，右键 = Home，拖入 `.ipa` = 一键安装
- **键盘与剪贴板**：直接敲字（含中文输入法）、`Backspace/Enter/Tab/Esc/方向键`、`Ctrl/⌘+V` 粘贴到手机、`Ctrl/⌘+C` 同步手机剪贴板到电脑
- **窗口快捷键**（Windows/Linux 用 `Alt`，macOS 用 `⌘`）：`Mod+H` Home、`Mod+L` 锁屏、`Mod+U` 亮屏唤醒、`Mod+S` 保存 PNG 截图到桌面、`Mod+E` 启停无损 MP4 录屏、`Mod+T` 置顶、`Mod+R` 重连、`Mod+2/3/4` 切 `540p/720p/900p`、`Mod+Q` 退出
