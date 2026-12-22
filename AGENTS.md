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
├── build_ios_ci.ps1             # 通过 GitHub Actions 远程编译/单测并拉回本地 IPA 的标准脚本
├── .github/workflows/ios.yml    # macOS CI 自动构建 XCFramework、执行 LumaTests 与打包 IPA 流水线
├── rust-core/                   # 自动镜像的 luma-net 副本（保证仓库独立自包含构建，禁手改）
├── LumaKit/                     # 本地 Swift Package（封装 LumaFFI.xcframework 与自动生成的 luma.swift）
└── Sources/
    ├── Info.plist               # 权限说明与局域网服务声明唯一真源
    ├── App/                     # 应用入口、全局状态中枢、前后台生命周期与排空保活
    ├── Capture/                 # 相机设备探测、高帧率选档与降级、会话热切换、时钟同步与原生扫码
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
   - 视频采集、辅助预览与二维码扫描统一复用单一相机采集管线，未连接且无预览需求时保持待机停机省电；相机帧率、曝光与对焦参数设置必须严格钳制在当前激活格式的合法区间内。
   - 高帧率编码输出直推 Rust 核心时保持底层内存块指针直读，避免逐帧内存拷贝；录制及断点续传尾流排空切入后台时须申请后台任务保活防止数据截断，且 5G 蜂窝热备严格门控至 `MODE_RECORD` 及排空未完期间。
4. **GitHub Actions 唯一远程编译验证与公开仓隔离红线**：
   - Windows 开发机无 Xcode/Swift 工具链，**所有 Swift 语法校验、`LumaTests` 单元测试与 iOS IPA 构建验证必须通过 GitHub Actions（`.github/workflows/ios.yml`）在 macOS runner 执行**，并在完成后通过 `.\build_ios_ci.ps1`（或 `gh run download`）将 `Luma-unsigned.ipa` 下载回本地 `build/ipa/`（已加入 `.gitignore`）。
   - **仅 `LumaIOS` 允许推送至 GitHub（Public 仓库）**；严禁将关联仓库 `../Luma` 或 `../LumaAndroid` 上传/推送至 GitHub。
   - **当前快速联调阶段直接推送跑通流程**：`LumaIOS`（含从 `../Luma/crates/luma-net` 同步的内置联调中继默认参数）可直接推送至 GitHub 触发 macOS CI 编译与 IPA 构建，无需拦截内置中继默认参数；正式上线前再统一切换服务器与密钥配置（届时改用 GitHub Actions Secrets `LUMA_DEFAULT_*` 在构建期注入）。

## 三、 跨仓同步与验证命令

```powershell
# 1. Windows / 跨平台开发机：同步 ../Luma/crates/luma-net 并重新生成 luma.swift 绑定
.\sync_rust_core.ps1

# 2. 校验镜像后的 rust-core 在 mobile 特性下零警告编译通过
cargo check --manifest-path rust-core/Cargo.toml --no-default-features --features mobile

# 3. 推送已提交代码至 GitHub，等待 macOS Actions 完成编译/单测并下载 IPA 回本地 build\ipa\Luma-unsigned.ipa
.\build_ios_ci.ps1 -Push
```

macOS / CI 完整构建通过编译 `aarch64-apple-ios` 静态库打包 `LumaFFI.xcframework`、运行 `xcodegen generate` 与 `xcodebuild`（先跑 `LumaTests`，再归档 `Luma` 并产出 `Luma-unsigned.ipa`）完成（详见 `.github/workflows/ios.yml`）。
