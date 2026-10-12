# Windows x64 构建与交付记录

日期：2026-10-11；独立新增 Windows 实现，不改 macOS 版本。

## 实施范围

原生 WPF 紧凑主窗口 + 通知区域快捷面板，共用状态。真实多源 DoH / Cloudflare 候选、固定 IP TCP/TLS/HTTP/WebSocket 严格检测、预览确认、一次性 UAC writer、受管理区恢复/撤销和待确认核对。没有常驻服务、自动系统变更或生产模拟数据。

## 构建环境与锁定

- 实际构建宿主：Windows 11 内核 10.0.26200 x64；不等于该系统交互验收。
- 隔离 SDK：10.0.401，MSBuild 18.9.11，.NET / WindowsDesktop 10.0.12。没有替换全局 SDK、修改全局 PATH 或安装管理员工具。
- 官方 SDK 元数据：[Microsoft .NET 10 releases](https://builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json)。固定包：[dotnet-sdk-10.0.401-win-x64.zip](https://builds.dotnet.microsoft.com/dotnet/Sdk/10.0.401/dotnet-sdk-10.0.401-win-x64.zip)。下载后及交付前重新核对 SHA-512：

```
24b670ad3d923bfcf47df6c3b034152398b42f6dbc388e10d783aee1cfb5e5817d399fc0ae2a12cfa822a55e61d34830ccb15c50ef6efee437ab874bb7c79430
```

- `global.json` 固定 SDK；`Directory.Build.props` 固定运行时与 RID；项目 `packages.lock.json` 记录项目依赖，官方 NuGet 源，无第三方应用包。
- 发行入口普通权限 `EdgeSwitch.exe`；独立 `Writer/EdgeSwitch.Writer.exe` 仅经明确确认后请求管理员权限。
- 固定 win-x64，自包含目录，不做单文件或 trimming；两套运行时提高包体，但避免用户另装 .NET 或共享 runtime 状态。
- 未签名（无 Authenticode），没有公证/商店发布/SmartScreen 信誉声明。

## 已执行与未执行

| 项目 | 状态 |
| --- | --- |
| Core、Network、Platform、Writer、WPF、Tests Release 编译 | Windows 宿主成功，0 警告、0 错误；测试程序集只编译 |
| 源码独立审查 | Core 契约/质量、Network 协议/TLS、UI 状态/托盘、Writer 安全边界分别审查并修复；记录见随源码 REVIEW.md |
| 隔离视觉 | 两轮实际 WPF 组件渲染并与现有 macOS 视觉基准同密度合图检查；最终主窗口 532×420 DIP，托盘 294 DIP；100/125/150/200% 渲染文件 |
| 原生 UI/托盘点击、混合 DPI 显示器、键盘运行验收 | **未执行，待独立验收**；组件像素与静态审查不是交互验证 |
| Core/网络/恢复断言执行 | **未执行**，测试源码与命令已提供 |
| 真实 DNS/节点探测、UAC、Windows hosts 写入/恢复 | **未执行**，无开发方真实系统变更 |
| macOS 代码、交付 .app/helper/图标 | 对照任务开始 47 项 SHA-256，保持不变；未启动/替换 macOS 应用 |

既有本地自包含包已进行 PE / manifest、680 项文件 SHA-256 和 ZIP CRC 检查。本机交付记录不随公开源码上传；自行发布时可使用 `scripts/Inspect-Package.py` 对新包生成自己的检查记录。成功编译或产出 EXE 不代表 Win32 权限、实际切换、恢复与各目标版本已经通过测试。

## 已知运行边界

1. Windows 11 24H2/25H2 为首要目标，Windows 10 22H2/LTSC2021 为兼容目标；未声称逐版本运行通过。Windows 10 官方 .NET 支持限仍受支持的 LTSC/Enterprise，见[Microsoft 支持表](https://learn.microsoft.com/en-us/dotnet/core/install/windows)。
2. TLS 使用系统信任、域名校验、禁止在线下载证书，不查询吊销状态。它不会信任所有证书；缺失本地/服务端中间链会失败。
3. 客户端 Fake-IP/自带 DNS 可能不使用系统 hosts；请重连并核对客户端行为，不代改客户端设置。
4. 完整备份独立保护需要短暂收紧 live hosts DACL。该窗口内崩溃可能留下受限 ACL 或缺失目标，需要管理员核对；保留证据、不自动重放或盲回滚。详见 SECURITY.md。完整审计 SACL 保存不在本版声明范围。
5. 便携未签名包不能防御已控制同一用户并替换程序包的攻击者；系统管理员也不在防御边界内。
