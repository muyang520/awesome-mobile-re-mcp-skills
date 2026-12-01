# 从 d502113 到 v2.2.0 的完整实施记录

本文从图片中的审查起点 `d502113`（v2.0 基线）开始，按提交顺序记录到当前 `main` 的 `4ac2bbf`。记录范围覆盖代码、配置、测试、文档、插件清单和 CI；逐行差异仍以 Git 提交为准，本文保证重要功能变更、修复项、验证项和已知边界没有遗漏。

## 0. 起点、提交时间线与完整范围

### 0.1 基线

- 起点：`d502113 feat(v2.0): 8 full-spectrum mobile RE skills, zero-dep binary triage CLIs, install.py --doctor, 50+ MCP matrix, and binary fixture test suite`
- 图片中看到的下一状态：`afbf012`，相对 `d502113` 新增 3 个提交、29 个文件，`+2465/-501`。
- 当前状态：`4ac2bbf feat: add evidence-driven mobile auto-RE orchestration (#1)`，相对 `d502113` 共 39 个文件，`+5620/-533`。

### 0.2 提交时间线

| 提交 | 阶段 | 主要内容 |
| :--- | :--- | :--- |
| `79c720b` | v2.1.0 主提交 | 依赖锁、多客户端 MCP 生成、安全安装器、严格 Doctor、MCP 握手、编码与异常输入修复、三系统 CI |
| `10c06f7` | v2.1.0 修复 | Windows IDE 目录监听锁、备份目录隔离、安装事务重试 |
| `afbf012` | v2.1.0 发布 | Python 3.8 矩阵改到 `ubuntu-22.04`，增加 `cancel-in-progress` |
| `b8cd714` | 安装器与 Doctor 加固 | 安全升级事务、Codex managed block、profile 工具判定、新增回归测试 |
| `4d21acc` | CI 维护 | GitHub Actions 升级到当前主版本 |
| `2f2952c` | 设备预检 | `install.py --device-info [--json]` 只读 Android/Frida/iOS 预检 |
| `4ac2bbf` | v2.2.0 合并 | Auto-RE 编排、六阶段证据总线、Android/iOS profiles、完整 iOS 流程和本文档 |

### 0.3 v2.1.0：依赖、配置和安装器

- 新增 `configs/dependencies.lock.json`，锁定 PyPI `==`、npm `@x.y.z`、40 位 Git commit SHA、Python/Node 版本、宿主工具版本、scenario profiles 和平台要求。
- 将 lockfile 中的 `radare2` 最低版本校正为 `>=6.2.6`，与 README 的安装说明和排障基线保持一致。
- 新增 `install.py --render-mcp`，从 lockfile 生成 Claude/Claude Code、VS Code 和 Codex 配置，消除 `/PATH/TO`、`YOUR_*` 等占位符。
- 支持 `--auto-device` 注入当前 ADB serial；Codex `config.toml` 使用 managed block，保留用户已有设置并拒绝重复 MCP table。
- 所有实际场景 profile 限制为最多 5 个活动 MCP Server；`full` 仅作为 11 个 Server 的参考字典，不用于整组常驻。
- 安装器默认拒绝覆盖用户修改过的 Skill 目录，并输出 SHA-256 文件差异摘要、返回退出码 `2`。
- `--force` 会创建时间戳备份，再逐文件原子替换；失败时从备份回滚，而不是先移走正在使用的目标目录。
- `10c06f7` 进一步修复 Windows IDE 目录监听锁，重试短暂的目录占用，并把备份与目标目录隔离。
- `b8cd714` 加固已有目录升级事务和回滚快照，补齐 Codex managed block 边界测试，避免消费者吃掉落在外面的换行。

### 0.4 v2.1.0：Doctor、MCP 握手和错误处理

- `install.py --doctor --strict --smoke-mcp` 从 lockfile 和所选 profile 推导必需工具，不再只看版本号表面通过。
- Doctor 检查工具退出码、最低语义版本、Python/Node 引擎、宿主与设备 Frida 版本对齐，以及 JSON-RPC 2.0 `initialize` MCP stdio 握手。
- 增加平台门禁，例如 `ios-re` / `ios-auto-re` 在非 Darwin 平台不能误报为完整可用。
- `b8cd714` 补齐 JADX/Java、IDA、Ghidra、LLDB、Xcrun、`r2pm` 等 profile 依赖判定。
- 所有 CLI 在 Windows 默认编码下显式配置 UTF-8，消除 GBK/cp936 环境中的 `UnicodeDecodeError`。
- APK/ELF/Mach-O/HTTP 等初筛脚本对空文件、损坏文件、错误参数返回稳定退出码和 `--json` 错误对象，不抛原始 traceback。
- 新增异常输入回归测试，覆盖非 ZIP APK、截断 ELF、错误 Mach-O magic、空 HTTP packet 和缺失文件。

### 0.5 v2.1.0：Skill 脚本、CI、链接巡检和治理

- 扩充 `apk_packer_detector.py`，维持 18 个商业加固壳和 6 个跨端框架共 24 组签名，并强化 V1/V2/V3/V3.1 签名块解析。
- 更新 Frida 17 脚本：移除废弃 `Memory.*` 写法，增加 `.overloads`、`byte[]` Hex 序列化、`DexClassLoader` 回退和 ARM64 inline `svc #0` / `svc #0x80` 扫描。
- 强化 `elf_so_triage.py`、`macho_ipa_triage.py` 和 `http_packet_differ.py` 的跨平台解析、错误处理和结构化输出。
- 新增 `scripts/check_links.py` 与 `.github/workflows/link_audit.yml`，每周/手动采集 GitHub 仓库 HTTP 可达性快照；该检查只证明链接可达，不等同于 MCP 工具功能验收。
- 新增 `SECURITY.md`、Issue 模板和 PR 模板，建立版本、变更、漏洞报告和贡献边界。
- CI 从单一环境扩展到 Ubuntu、Windows、macOS 三系统矩阵，覆盖 Python 3.8/3.11/3.12/3.13、Node/Frida V8 mock、默认 GBK 编码、损坏二进制和 MCP 握手。
- `afbf012` 将 Python 3.8 放到 `ubuntu-22.04` runner，并启用同分支旧 workflow 的 `cancel-in-progress`；`4d21acc` 将 GitHub Actions 升级到当前主版本。
- 该阶段测试基线为 9 项，图片中的验证结果是 9/9 通过；Windows 默认环境不再要求额外设置 `PYTHONUTF8`。

### 0.6 设备预检

- `2f2952c` 新增只读 `install.py --device-info [--json]`。
- Android 输出连接/授权状态、厂商、型号、Android release/SDK、CPU ABI、可调试性、只读 `su` 检测、`/data/local/tmp/frida-server` 是否存在及版本。
- Frida 部分输出宿主和设备可见性；iOS 部分根据平台说明静态 IPA/Mach-O 可行性与 Darwin 动态分析边界。
- 无设备或未授权时返回明确 hint，不伪造 serial、package、PID 或 iOS 动态结果。
- 该命令只读设备属性和工具状态，不安装 Agent、不启动 frida-server、不修改 host 配置。

### 0.7 v2.2.0

- 新增 `mobile-auto-re-orchestrator`，把 APK/IPA 基线、真机 UI、抓包、静态定位、动态真值和独立实现验证串成一条闭环。
- 新增 `evidence_bus.py`，使用同一 `correlation_id` 强制六阶段：`artifact`、`screen`、`traffic`、`static`、`dynamic`、`verification`。
- 文件事件记录 path/size/SHA-256；`validate` 对缺失文件、哈希变化、缺阶段、空 expected/actual 和不一致结果返回非零退出码和结构化 JSON。
- 新增 Android Auto-RE profile（mobile-mcp + ADB + Frida + mitmproxy + JADX）和 Darwin iOS Auto-RE profile（mobile-mcp + Frida + mitmproxy + IDA + LLDB），均不超过 5 个 Server。
- 新增完整 iOS 参考流程：主程序和嵌入式 Framework 的 FairPlay `cryptid`、Certificate Trust Settings、NSURLSession/AFNetworking/Alamofire Pinning 分流、ObjC/Swift 派发、LLDB ASLR 和 Darwin-only 动态边界。
- 新增 Claude、VS Code、Codex 三套 Auto-RE 配置，并保持 lockfile 渲染结果与静态提交文件一致。
- 插件和文档升级到 2.2.0；`llms.txt` 将“live-verified”修正为“HTTP link-audited”，证据总线将“防篡改”修正为准确的“SHA-256 文件完整性校验”。
- 最终测试扩展到 14 项，覆盖 Auto-RE 证据链、artifact 归属错误、设备契约、安装器回滚、Codex 非破坏写入和插件清单一致性。
- 最终 GitHub Actions 为 7/7 通过，覆盖 Ubuntu 22.04/最新版、Windows 和 macOS 的 Python 3.8/3.11/3.12/3.13 矩阵。

### 0.8 完整性和未纳入逐行复制的内容

- 上述记录覆盖了 `d502113..4ac2bbf` 中全部 39 个变更文件对应的功能类别。
- Git 的逐行 diff、历史版本和 commit hash 是原始事实来源；本文不复制数 MB 的二进制 fixture、完整 lockfile 内容和每一行脚本。
- 图片之后新增的 `b8cd714`、`4d21acc`、`2f2952c` 和 `4ac2bbf` 也已纳入，不只记录图片当时看到的 `afbf012`。

## 1. 目标与背景

只把 JADX、Frida、mitmproxy、ADB 或 iOS 工具并列成清单，仍然无法回答一个关键问题：

> AI 拿到的屏幕、流量、静态定位、动态 Hook 和最终验证结果，是否来自同一个目标、同一个用户旅程和同一组证据？

v2.2.0 新增 `mobile-auto-re-orchestrator`，把 Android / iOS 自动逆向拆成一条可记录、可校验的闭环：

1. 先确认授权范围、目标 APK/IPA 和测试设备。
2. 读取当前屏幕、进程和设备基线。
3. 执行受控 UI 动作并记录前后截图。
4. 在有限时间窗内采集 mitmproxy 流量。
5. 从精确接口字符串回溯 JADX/IDA 静态位置。
6. 用 Frida 或 LLDB 获取动态真值。
7. 用独立 Python 实现验证 `expected == actual`。
8. 只有证据总线返回 `complete: true` 才输出“已重建”结论。

## 2. 六阶段证据契约

同一个 `correlation_id` 必须包含以下六个阶段：

| 阶段 | 记录内容 |
| :--- | :--- |
| `artifact` | APK/IPA/SO 路径、SHA-256、包名或 Bundle ID、版本与 FairPlay/签名基线 |
| `screen` | 设备、PID、前台页面、无障碍树摘要、操作前后截图 |
| `traffic` | 有界 mitmproxy 请求/响应、目标域名、时间窗、变化字段 |
| `static` | JADX/IDA/Ghidra 中的类、方法、符号、地址和调用链 |
| `dynamic` | Frida/LLDB 真值向量、模块基址、Hook 目标、脚本哈希 |
| `verification` | 独立实现的 `expected` 与 `actual`，二者必须非空且完全相等 |

`evidence_bus.py` 提供 `init`、`append`、`list`、`validate` 四个标准库命令。验证失败时返回非零退出码和结构化 JSON，不允许用最后一条“看起来能过”的记录覆盖历史失败。

## 3. 文件完整性与安全边界

证据总线会记录每个引用文件的相对路径、大小和 SHA-256；使用 `--ingest` 时会把截图、抓包或 Hook 日志复制进 case 的 `assets/` 目录。

需要明确的是：

- 当前实现做的是**文件完整性校验**，不是对 `events.jsonl` 的数字签名。
- 拥有本地写权限的人仍可重写事件并重新计算文件哈希。
- 如果需要对恶意本地编辑具备更强抗性，应在仓库/目录访问控制之外，把完整证据目录打包并使用独立签名或只追加存储。
- 本仓库不会把 SHA-256 校验夸大为不可伪造的审计证明。

## 4. Android 与 iOS 自动逆向流程

### Android

- 只读预检：ADB 设备状态、型号、Android/SDK、ABI、包属性、`su` 与 `frida-server` 可见性。
- UI：`mobile-mcp` 读取无障碍树和截图，优先使用文本/resource ID，坐标操作必须附带截图。
- 抓包：有界 mitmproxy 窗口；Flutter/BoringSSL、Native TLS 或 Pinning 时转到对应 Skill。
- 静态：JADX 搜索精确 header/body key、OkHttp/Retrofit 拦截器、JNI 和加密调用点。
- 动态：Frida 17 安全脚本抓明文、密钥、IV/nonce、输入输出和模块偏移。

### iOS

- IPA 先跑 `macho_ipa_triage.py`，检查主可执行文件和嵌入式 Framework 的 FairPlay `cryptid`。
- `cryptid=1` 时停止对加密二进制做静态结论，先进入授权的内存/解密流程。
- 检查 Certificate Trust Settings、`NSURLSession`、AFNetworking/Alamofire 和嵌入式 Framework 的证书校验路径。
- 区分 Objective-C `objc_msgSend` 与 Swift 静态/direct dispatch。
- 使用结构化 Frida 设备/PID 基线和 LLDB `image list -o -f` 计算 ASLR slide。
- 完整流程见 `skills/mobile-auto-re-orchestrator/references/ios-full-flow.md`。

## 5. 平台与人工检查点

- Android 全动态流程需要已授权测试设备、ADB/Frida 和 `android-auto-re` profile。
- iOS 全动态流程需要 macOS/Xcode，以及授权的越狱 `frida-server`、Gadget 测试包或等效插桩条件。
- Windows/Linux 可以完成 IPA/Mach-O 静态初筛，但不能声称拥有 iOS 动态证据。
- 登录、OTP、CAPTCHA、Face ID、证书信任、支付、删除账号和不可逆业务操作必须由人工完成或明确确认。
- 未观察到的流量、未解密的 Framework、失败 Hook 和缺失阶段必须保留为限制，不能补写成成功。

## 6. MCP 配置与安装器

v2.2.0 新增或收口了以下基础设施：

- `android-auto-re`：`mobile-mcp` + ADB + Frida + mitmproxy + JADX，最多 5 个活动 Server。
- `ios-auto-re`：`mobile-mcp` + Frida + mitmproxy + IDA + LLDB，仅 Darwin，最多 5 个活动 Server。
- `configs/dependencies.lock.json`：锁定 PyPI/npm 版本、Git commit SHA、Python/Node 与宿主工具要求。
- `install.py --render-mcp`：从 lockfile 生成 Claude、VS Code 和 Codex 配置。
- `install.py --doctor --strict --smoke-mcp`：检查工具退出码、版本、Frida 设备匹配和 MCP JSON-RPC 握手。
- `install.py --device-info [--json]`：只读输出 Android/Frida/iOS 目标状态，不修改设备。
- 安装器保护本地修改，默认拒绝覆盖；`--force` 先完整备份，再逐文件原子替换，失败时回滚。

## 7. 客户端与发布物料

- 新增 Claude 插件清单提示词。
- 新增 VS Code 和 Codex 的 Android/iOS Auto-RE 配置。
- README、README_EN、`llms.txt` 和 CHANGELOG 统一为 v2.2.0。
- 新增本中文实施总结，便于后续维护者理解改动边界。
- 插件提示词从 Android-only 的 JADX 描述改为 Android/iOS 中性的 JADX/IDA 描述。

## 8. 主要文件

| 文件 | 作用 |
| :--- | :--- |
| `skills/mobile-auto-re-orchestrator/SKILL.md` | Android/iOS 自动逆向总 SOP 与完成门槛 |
| `skills/mobile-auto-re-orchestrator/references/ios-full-flow.md` | iOS FairPlay、Pinning、Frida/LLDB 全流程 |
| `skills/mobile-auto-re-orchestrator/scripts/evidence_bus.py` | 证据时间线、六阶段关联与文件哈希校验 |
| `configs/dependencies.lock.json` | 版本锁定、profiles 和宿主依赖要求 |
| `configs/mcp_config.android-auto-re.json` | Android Auto-RE MCP profile |
| `configs/mcp_config.ios-auto-re.json` | Darwin iOS Auto-RE MCP profile |
| `configs/vscode/` | VS Code 客户端配置 |
| `configs/codex/` | Codex TOML 配置 |
| `install.py` | 安装、渲染、Doctor 和设备预检 |
| `tests/test_all.py` | 配置、二进制初筛、安装器、设备契约和证据总线回归测试 |

## 9. 验证命令

```powershell
python -m unittest discover -s tests -p "test_*.py" -v
python -m py_compile install.py tests\test_all.py skills\mobile-auto-re-orchestrator\scripts\evidence_bus.py
git diff --check
python scripts/check_links.py --verify-snapshot
```

合并前要求：

- 本地单元测试全部通过。
- Python 编译检查通过。
- Markdown 相对链接、TOC anchor 和外部链接快照检查通过。
- GitHub Actions 在 Ubuntu、Windows、macOS 的 Python 版本矩阵全部通过。

## 10. 使用示例

Android：

```text
使用 mobile-auto-re-orchestrator，在已授权设备上创建证据 case。
先记录 target.apk 的 SHA-256 和设备基线，再完成一个无敏感数据的受控登录后查询流程。
用同一 correlation_id 关联截图、mitmproxy 流量、JADX 定位、Frida 向量和 expected/actual 验证。
登录、验证码和支付必须停下来等人工确认；validate 不返回 complete=true 就只报告 INCOMPLETE。
```

iOS：

```text
使用 mobile-auto-re-orchestrator 并遵循 references/ios-full-flow.md。
先检查主可执行文件和嵌入式 Framework 的 FairPlay cryptid，再在授权 Darwin 环境记录设备/PID、
Certificate Trust Settings、NSURLSession 校验路径、Frida/LLDB 真值和 expected/actual。
No jailbreak、No Gadget 或 No Darwin 时只能报告静态分析结果，不能声称完成动态闭环。
```

## 11. 已知限制

- 这不是“任意 App 完全无人值守自动化”；安全控制和不可逆操作仍需人工检查点。
- 证据 JSONL 没有内置数字签名或防回滚机制。
- iOS 动态链路高度依赖授权测试环境和可插桩构建，普通 App Store 安装不保证可用。
- MCP 上游服务可能变更协议或版本；lockfile 只保证本仓库生成配置时的锁定状态。
- 链接巡检只验证 GitHub 仓库 HTTP 可达性，不证明每个 MCP Server 的全部工具功能。
