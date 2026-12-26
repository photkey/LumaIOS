# AGENTS.md — LumaIOS 客户端规范

本仓库是 **Luma** 的独立自包含 iOS 采集与硬件编码推流客户端（Bundle ID `com.luma.app`）。

关联仓库：
- `../Luma`：桌面工作站及三端唯一共享网络核心权威源 `../Luma/crates/luma-net`（架构与跨端契约文档位于 `../Luma/docs/`）。
- `../LumaAndroid`：同构的 Android 采集推流客户端。

## 一、 目录与模块职责边界

```text
LumaIOS/
├── project.yml                  # XcodeGen 工程唯一声明源（用于生成 Luma.xcodeproj）
├── sync_rust_core.ps1           # 从 ../Luma/crates/luma-net 镜像源码并重生成 Swift 绑定的脚本
├── build_ios_ci.ps1             # 一键提交/推送、静默等待 GitHub Actions CI、拉回校验 IPA 并输出精简诊断结果的唯一发布工具
├── .github/workflows/ios.yml    # macOS CI 自动构建 XCFramework、执行 LumaTests 与打包 IPA 流水线
├── rust-core/                   # 自动镜像的 luma-net 副本（保证仓库独立自包含构建，禁手改）
├── LumaKit/                     # 本地 Swift Package（封装 LumaFFI.xcframework 与自动生成的 luma.swift）
├── Tests/                       # macOS 单元测试目标 LumaTests（选档优先级、曝光数学、HEVC CSD、网络格式化等）
└── Sources/
    ├── Info.plist               # 权限说明与局域网服务声明唯一真源
    ├── App/                     # 应用入口、全局状态中枢、前后台生命周期与排空保活
    ├── Capture/                 # 相机设备探测、高帧率选档与降级、会话热切换、时钟同步与本地镜头持久化
    ├── Codec/                   # VideoToolbox 硬件编码封装与零拷贝帧输出
    ├── Network/                 # Network.framework 局域网发现桥接与按需 5G 热备门控
    └── UI/                      # SwiftUI 控制台、共享相机预览桥接层与 OLED 纯黑省电层
```

## 二、 本仓工程规则

1. **同步镜像与工程配置唯一真源**：
   - `rust-core/` 与 `LumaKit/Sources/LumaCore/luma.swift` 均为同步生成物，严禁在本仓直接手改；凡涉及跨端网络与协议改动，一律先修改 `../Luma/crates/luma-net`，再执行 `.\sync_rust_core.ps1` 同步。
   - `project.yml` 与 `Sources/Info.plist` 是 Xcode 工程配置的唯一真源（避免两处属性重复），一律通过 `xcodegen generate` 生成 `.xcodeproj`，禁止手改 `.pbxproj`。
2. **纯系统原生与现代 Swift 严格并发**：
   - 坚持使用 Apple 原生系统框架，不引入无必要的第三方依赖。
   - 遵循现代 Swift 严格并发安全模型与闭包回调 API，严禁使用 `@preconcurrency` 垫片绕过并发检查，也不使用手工非托管指针引用计数传递回调上下文。
3. **单一采集管线与零拷贝热路径**：
   - 视频采集与伪装扫码对位预览统一复用单一相机采集管线，未连接且无预览需求时保持待机停机省电；相机帧率、曝光与对焦参数设置必须严格钳制在当前激活格式的合法区间内。
   - 高帧率编码输出直推 Rust 核心时保持底层内存块指针直读，避免逐帧内存拷贝；录制及断点续传尾流排空切入后台时须申请后台任务保活防止数据截断，且 5G 蜂窝热备严格门控至 `MODE_RECORD` 及排空未完期间。
4. **GitHub Actions 强制发布闭环、低 Token 工具化流程与公开仓隔离红线**：
   - **强制触发时机**：凡涉及**较大修改**（功能新增/重构、核心采集/编码/网络逻辑或跨端契约变更），或**经用户反馈测试成功的修改**，必须及时推送至 GitHub 触发 macOS Actions（`.github/workflows/ios.yml`）执行远程 Swift 编译、`LumaTests` 单元测试与 IPA 打包验证。
   - **闭环修复铁律（不通过不收尾）**：
     - CI 通过（`RESULT: SUCCESS`）后，工具自动原子下载并校验最新 `build/ipa/Luma-unsigned.ipa`（含 ZIP 完整性与 SHA-256），及时交付用户；
     - CI 失败（`RESULT: FAILED` 且 `FAILURE_KIND: build_or_test_failed`）时，必须依据工具输出的 `DIAGNOSTICS`（必要时再按需读取 `FULL_LOG`）查明根因并修复，然后重新运行发布工具，循环直至 `RESULT: SUCCESS` 并产出最新 IPA；
     - 若返回 `FAILURE_KIND: infra_runner_unavailable`（工具已自动重试 1 次），明确告知用户系 GitHub macOS runner 容量故障而非代码问题，待恢复后用 `-Trigger` 重试。
   - **唯一发布工具与省 Token 规则**：Windows 开发机无 Xcode/Swift 工具链，**所有发布与远程验证一律直接运行 `.\build_ios_ci.ps1` 单一工具**（支持 `-CommitMessage "<msg>"` 自动暂存提交并推送，或已提交后运行 `-Push`；`rust-core/` 有改动时自动先本地 `cargo check` 快速拦截），**严禁 AI 手工拆步执行 `git push` / `gh run list` / `gh run watch` / `gh run view --log` / `gh run download` / `Get-FileHash` 等多轮命令，也严禁在等待期间轮询**（以后台异步方式执行并等待其结束通知，通常 4–8 分钟；脚本静默轮询并在结束时输出单段紧凑结果，退出码 `0` = 成功、`1` = 预检/构建/单测失败、`2` = runner 故障/超时，可选 `-Json`）。
   - **仅 `LumaIOS` 允许推送至 GitHub（Public 仓库）**；严禁将关联仓库 `../Luma` 或 `../LumaAndroid` 上传/推送至 GitHub。
   - **零明文密钥架构与 CI Secret 注入**：`rust-core/` 源码中 `DEFAULT_RELAY_TOKEN` 恒为空串 `""`（严禁在任何受版本控制文件中写入或提交明文密钥）；本地构建由 `rust-core/build.rs` 自动读取受 `.gitignore` 保护的 `../Luma/state/relay_token`，GitHub Actions CI（`.github/workflows/ios.yml`）已配置 Encrypted Secrets（`LUMA_DEFAULT_RELAY_TOKEN`、`LUMA_DEFAULT_IROH_RELAY_URL`、`LUMA_DEFAULT_UDP_RELAY_ADDR`、`LUMA_DEFAULT_RELAY_CA_PEM`）在构建期安全注入，因此 `LumaIOS` 可安全推送至公开仓库触发远程编译与 IPA 构建。

## 三、 跨仓同步与一键发布验证命令

```powershell
# 1. Windows / 跨平台开发机：同步 ../Luma/crates/luma-net 并重新生成 luma.swift 绑定
.\sync_rust_core.ps1

# 2. 校验镜像后的 rust-core 在 mobile 特性下零警告编译通过
cargo check --manifest-path rust-core/Cargo.toml --no-default-features --features mobile

# 3. 一键提交（可选）、推送、静默等待 macOS Actions、下载校验 build\ipa\Luma-unsigned.ipa 并返回精简结果
#    方式 A：自动暂存提交当前改动并推送打包（最省步骤/Token）
.\build_ios_ci.ps1 -CommitMessage "fix: <summary>"
#    方式 B：已提交后直接推送打包（遇 runner 故障重跑用 -Trigger；输出 JSON 加 -Json）
.\build_ios_ci.ps1 -Push
```

macOS / CI 完整构建通过编译 `aarch64-apple-ios` 静态库打包 `LumaFFI.xcframework`、运行 `xcodegen generate` 与 `xcodebuild`（先跑 `LumaTests`，再归档 `Luma` 并产出 `Luma-unsigned.ipa`）完成（详见 `.github/workflows/ios.yml`）。
