# v2.2.0 Auto-RE 实施总结

本文记录 Awesome Mobile RE MCP & Skills v2.2.0 从“工具和 Skill 清单”升级为“可验证移动端自动逆向闭环”的实现内容、边界和验证方法。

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
