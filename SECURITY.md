# Security policy / 安全反馈

EdgeSwitch 会在明确授权后修改系统 hosts，因此权限边界、文件完整性和恢复行为都是安全问题。当前项目处于预览阶段，不提供生产审计或无漏洞保证。

## 报告漏洞

优先使用本仓库 GitHub **Security → Report a vulnerability** 的私密报告入口：

[提交私密漏洞报告](https://github.com/s045pd/EdgeSwitch/security/advisories/new)

如果该入口不可用，请先通过维护者个人主页提供的私密联系渠道取得联系。不要为了通知维护者而在公开 Issue 中贴出可利用细节、真实节点或凭据。普通功能问题可使用 Issue 模板。

建议提供受影响版本 / 平台、最小复现、预期边界与实际结果，以及不含真实系统数据的证明。不得附私钥、订阅、密码、完整 hosts、备份或未脱敏日志。维护者没有承诺固定响应时限。

## 支持范围

问题优先针对 `main` 的当前源码排查；没有长期支持分支或已完成全平台安全验收的版本承诺。修复后仍需按平台验证权限、并发、中断和恢复路径。

## 实现说明

- [macOS helper、XPC 与文件事务](docs/SECURITY.md)
- [Windows UAC writer、IPC、ACL 与事务](Windows/SECURITY.md)
- [Windows 异常恢复说明](Windows/SAFETY.zh-CN.md)
- [验证状态](docs/VALIDATION.md)

发现「需核对」并不等于没有写入。请保留证据，不要手动清空 pending / 日志、关闭系统保护或用旧整文件覆盖新的 hosts。

## English summary

Please report security issues privately using GitHub's **Report a vulnerability** feature. Do not include credentials, subscriptions, real endpoint configuration, full hosts files or transaction backups. The project is preview software; there is no audited-release or response-time guarantee. Review the platform security documents before performing privileged operations.
