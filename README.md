<div align="center">
  <img src="Design/2026-10-11-app-icon/EdgeSwitch-Icon.png" width="88" alt="EdgeSwitch 图标">
  <h1>EdgeSwitch</h1>
  <p>自动找 IP，实测可用性，确认后切换。</p>
  <p>面向 WebSocket / HTTP 节点的原生 macOS 与 Windows 本机解析工具。</p>
  <p><a href="README.en.md">English</a> · <a href="#快速开始">快速开始</a> · <a href="#从源码构建">构建</a> · <a href="SECURITY.md">安全</a> · <a href="LICENSE">MIT License</a></p>
</div>

---

CDN 解析出的 IP 不一定在当前网络可达。EdgeSwitch 从域名自动发现候选，按原域名完成 TCP、TLS 和 HTTP / WebSocket 检测，再将你确认的 IP 写入系统 `hosts` 的独立管理区。无需自己找 IP，也不需要手动编辑文件。

**EdgeSwitch 不是代理客户端。** 它不读取订阅、UUID、密码或节点私有配置，不修改系统代理、DNS 服务器或网卡设置。适合配合 Shadowrocket、Clash 等客户端使用，但客户端内置 DNS / Fake-IP 可能绕过系统 `hosts`。

> **预览阶段：** 当前源码对应 macOS 1.1.4 与 Windows 1.0.0。已完成构建和隔离视觉核对，不代表所有功能、系统权限流程和目标系统均已验收。详细范围见 [验证状态](docs/VALIDATION.md)。此仓库暂不发布本机开发签名的二进制包，请按下文自行构建。

## 界面

石墨深色界面，紧凑主窗口与菜单栏 / 系统托盘快捷面板，共用同一份状态。

| macOS 主窗口 | Windows 主窗口 |
| --- | --- |
| <img src="docs/screenshots/macos-main.png" width="532" alt="macOS 主窗口，隔离视觉数据"> | <img src="docs/screenshots/windows-main.png" width="532" alt="Windows 主窗口，隔离 WPF 组件渲染"> |

| macOS 菜单栏 | Windows 托盘面板 |
| --- | --- |
| <img src="docs/screenshots/macos-menu.png" width="294" alt="macOS 菜单栏组件，隔离视觉数据"> | <img src="docs/screenshots/windows-tray.png" width="294" alt="Windows 托盘组件，隔离视觉数据"> |

截图为**明确标注的隔离视觉数据**，不是实际节点结果；Windows 图片为真实 WPF 组件离线渲染，不作为托盘点击或物理显示器 DPI 的验收证据。

## 核心功能

- **域名自动找 IP**：Google / Cloudflare DoH 查询 A、AAAA，可选择 DNS 来源，保留 TTL 与来源信息。
- **按需补充 CDN 候选**：仅本轮 DNS 地址属于新鲜的 Cloudflare 官方代理网段时，补充少量入口；不扫描整个网段。
- **真实分层检测**：直连候选 IP，保留原域名的 TLS SNI 与 HTTP Host；WebSocket 校验 `101`、升级头和随机挑战响应。不把“TCP 通”当作节点可用。
- **只推荐有效结果**：推荐受当前网络、配置和有效期约束；取消、网络变化或修改配置后，旧结果不会继续作为自动推荐依据。
- **预览后切换**：展示实际规则差异，确认后才请求系统变更。不会自动选 IP 或自动写规则。
- **恢复与撤销**：恢复当前 / 全部管理规则；撤销基于当前管理区摘要，不用旧的整份 `hosts` 覆盖外部修改。
- **菜单栏 / 托盘快捷操作**：重新检测、切换、恢复与打开主窗口；关闭窗口不等于退出应用。
- **配置与诊断**：域名管理、v1 JSON 导入导出、高级手工候选、分层详情与脱敏诊断。导入不执行系统变更。

## 支持范围

| 平台 | 当前构建目标 | 实现与权限 |
| --- | --- | --- |
| macOS | macOS 14+，Apple Silicon / arm64 | SwiftUI + AppKit；写入使用经过签名验证和系统批准的 `SMAppService` helper |
| Windows | Intel / AMD x64；Windows 11 为首要目标，Windows 10 为兼容目标 | WPF / .NET 10；普通权限 UI，仅确认切换 / 恢复 / 撤销后启动一次性 UAC writer |

不提供 macOS Intel、Windows ARM64 / x86、Windows 7 / 8 的发行构建。Windows 10 的逐版本兼容性尚待验收；运行时官方支持范围以 [Microsoft 文档](https://learn.microsoft.com/en-us/dotnet/core/install/windows) 为准。

## 快速开始

1. 构建并启动对应平台的应用，添加节点域名或 URL，例如：

   ```text
   wss://edge.example.com:443/ws
   ```

2. 将端口和 WebSocket 路径改为你的实际配置。当前模式要求**服务器域名、TLS SNI、WebSocket Host 相同**；不需要任何节点凭据。
3. 点击「寻找可用线路 / 重新检测」，等待候选的分层检测完成。
4. 点击「切换…」，核对规则差异，再确认系统授权。没有健康候选时先看失败详情，不要关闭证书验证。
5. 断开并重新连接代理客户端，核对客户端是否使用了新的系统解析。
6. 不再需要覆盖时选择「恢复系统解析…」。**退出、重启或删除程序不会自动移除已写规则。**

完整说明：[macOS 使用指南](docs/使用指南.md) · [Windows 使用指南](Windows/README.zh-CN.md)。

### 为什么切换后客户端可能没有变化？

EdgeSwitch 修改的是系统 `hosts`。客户端自己的 DNS、Fake-IP、远端解析、TUN 行为或连接缓存可能不采用系统解析。请核对客户端的 DNS / hosts 支持方式并重连；EdgeSwitch 不代改客户端配置。分层检测通过也不代表已验证节点业务鉴权。

## 从源码构建

```bash
git clone https://github.com/s045pd/EdgeSwitch.git
cd EdgeSwitch
```

### macOS

需要 macOS、完整 Xcode 和 [XcodeGen](https://github.com/yonaskolb/XcodeGen)。项目使用 Swift 5.9 包清单；当前脚本固定构建 arm64。

```bash
./Scripts/build.sh
open build/Release/EdgeSwitch.app
```

默认 **ad-hoc 签名**用于构建、界面、网络检测及只读预览；**不能用于系统写入**。需要使用自己已有的 Apple 签名身份和真实 Team ID，保持 app / helper 同一 Team：

```bash
EDGESWITCH_SIGN_IDENTITY='Apple Development' \
EDGESWITCH_TEAM='<YOUR_TEAM_ID>' \
./Scripts/build.sh
```

然后在应用设置中注册辅助服务，并完成 macOS 的系统批准。开发签名不是面向其他机器的生产分发；正式分发仍需自己的 Developer ID、Hardened Runtime 与公证。不要绕过 Gatekeeper 或禁用系统安全保护。详见 [macOS 指南](docs/使用指南.md#签名与辅助服务)。

### Windows x64

在 Windows 上执行。固定 SDK 版本见 [`Windows/global.json`](Windows/global.json)，运行时版本见 [`Directory.Build.props`](Windows/Directory.Build.props)。

```powershell
cd Windows
# 没有对应 SDK 时：下载并核对到用户级隔离目录，不改全局 PATH。
.\scripts\Bootstrap-SDK.ps1
$dotnet = "$env:LOCALAPPDATA\EdgeSwitchBuild\20261011-x64\dotnet\dotnet.exe"
.\scripts\Build.ps1 -Dotnet $dotnet
.\scripts\Publish.ps1 -Dotnet $dotnet
```

输出位于 `Windows/publish/`。完整解压自包含 ZIP 后运行 `EdgeSwitch.exe`，保留 `Writer/` 和 DLL；终端用户无需另装 .NET。构建脚本不执行测试、启动生产应用或修改系统规则。

Windows 版不安装常驻服务或自启动项。未配置 Authenticode 签名时属于未签名包，不承诺消除 SmartScreen 来源提示。脚本执行策略与构建细节见 [Windows 构建 / 测试说明](Windows/TESTING.md)。

## 测试与验证

以下命令由开发者**主动选择执行**，不是本次公开仓库的测试通过声明：

```bash
# macOS：核心隔离测试
swift test
# macOS：隔离 AppModel 回归
./Scripts/test-app-model.sh
```

```powershell
# Windows/ 目录：先按上文构建，再执行纯 / 假传输 / 沙盒断言
& $dotnet run --project tests/EdgeSwitch.Tests -c Release --no-build
```

真实网络、原生交互、辅助服务 / UAC 和 `hosts` 系统操作应单独验收，不能从编译或截图推导通过。公开仓库没有配置会自动触发这些操作的工作流。

- [验证状态与限制](docs/VALIDATION.md)
- [Windows 手动验收清单](Windows/TESTING.md)
- [macOS 安全实现](docs/SECURITY.md)
- [Windows 安全实现](Windows/SECURITY.md) / [异常恢复说明](Windows/SAFETY.zh-CN.md)

## 安全原则

写入程序独立重新校验输入，只接受固定系统目标和受限操作；保护未管理内容、检查摘要与文件身份，并保留事务证据。外部并发编辑、进程中断或无法证明的结果进入「需核对」，不自动重放、删除 pending 或盲目整文件回滚。

Windows 为保护完整备份，提交期间有短暂收紧 `hosts` DACL 的阶段；此时崩溃可能留下受限 ACL 或缺失目标，需要管理员核对。TLS 使用系统信任与域名验证，但 Windows 检测禁止在线中间证书下载且不查询吊销状态。请先读对应平台安全说明。

请勿在公开 Issue 中粘贴订阅链接、密码、UUID、真实节点配置、完整 `hosts` 或未脱敏日志。漏洞反馈见 [SECURITY.md](SECURITY.md)。

## 项目结构

```text
Sources/                 macOS App、Core 与受限 helper
Tests/                   macOS 核心、AppModel 与 UI 测试源码
Resources/               macOS 图标、Info 与 launchd 配置
Scripts/                 macOS 构建与独立检测脚本
Windows/src/             Core、Network、Platform、WPF App、一次性 Writer
Windows/tests/           Windows 断言与跨平台 JSON 契约样例
Windows/scripts/         SDK 引导、构建、自包含发布与包检查
docs/                    使用、安全、验证说明与隔离视觉截图
```

两端共享行为和配置格式，不共享 UI 或特权二进制。运行时依赖和系统框架说明见 [第三方声明](THIRD_PARTY_NOTICES.md)。

## 参与贡献

欢迎提交可复现的问题和小范围改进。请先阅读 [贡献说明](CONTRIBUTING.md)，不要提交本地配置、签名材料、构建产物或真实节点数据。

## 许可证

项目采用 [MIT License](LICENSE)。第三方运行时及系统组件遵循各自许可，不因本项目许可证而改变。
