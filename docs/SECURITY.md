# 安全边界与审计说明

## 信任边界

应用用户配置不可信；helper 重新校验每个请求的版本、长度、规范化主机名、公网地址、地址族及映射数量。XPC 操作只有状态读取、预览、应用映射、查询 UUID 请求、明确核对退役未提交请求、固定缓存刷新和受限服务移除保护；没有“path + content”、shell、管理员密码、通用 sudo/setuid 或特权网络测速接口。

UI/client 和 helper 均先验证自身 Apple 签名和 Team。双方在 resume 前一次性设置经过 Security 编译核对的 peer requirement（anchor apple generic + 精确 identifier + certificate leaf subject.OU）。校验由 Apple 的真实 XPC peer 安全机制完成；从不依赖 PID、路径或私有 auditToken。移除保护的 UID 取自已验证的 connection.effectiveUserIdentifier，绝不接受前端传入 UID。

## 事务生命周期

1. root/helper actor 串行处理，固定私有 lock 加跨进程 flock。
2. 重新 nofollow/nonblocking 打开受信目录中的 hosts，fstat owner/mode/type/nlink/size，读取前后核对 inode/size/mtime。
3. 严格解析版本化专属区块；目标精确主机在外部存在规则则拒绝。区块外字节、注释/行序不重排。
4. 映射从当前真实完整管理状态派生，不能从某一用户不完整的 DomainStore 构造全区块。派生映射的同一快照摘要用于后续 CAS，不能用新摘要包装旧值。
5. 私有目录同步保存原文备份和 prepared intent（UUID/payload hash/before/after digest/inode/device）。同 ID 不同 payload 拒绝。
6. 同目录 O_EXCL 临时文件，完整有界写/fsync、fcopyfile(COPYFILE_METADATA) 保留 ACL/xattr/POSIX。
7. 最后重新摘要与 inode 比较；RENAME_SWAP 原子交换，保留被置换原文件。外部不合作编辑器在最后检查与交换之间仍存在窗口，因此还必须核验 displaced file。归档/权限保护/目录同步失败返回不确定。
8. 回读匹配后写 committed receipt。崩溃恢复只有在实际目标与持久 intent 一致且被置换原文件也经过验证时才能确认成功；不能仅看相同映射。
9. 缓存刷新、系统解析、HTTPS 健康各自报告；不自动整文件回滚。日常 undo 核对管理区块 digest，再只换规则，保留外部新编辑。

## 非合作编辑器的最后窗口

flock 是应用自己的稳定协作锁，不是通用系统强制文件锁。RENAME_SWAP 可保留晚到编辑，但如果发现它，当前文件可能已经有本应用的新区块，而晚到内容在受限备份/同目录残留中；状态明确为不确定，保留内容并停止自动成功/回滚。用户需人工核对合并。不存在能向所有任意 root 编辑器保证无竞态的“digest + rename”文件 CAS。

## 移除与更新

空管理区块回读后开启持久 removal lease。各账号的新 apply 都被阻止，然后由普通用户 App 调用 SMAppService.unregister，等待完成并再次只读检查规则。失败时发起账号显式取消 lease；其他账号不能解除保护。更新复用同一保护流程，而不是另行直接 unregister。UI 测试模式禁止 register/unregister/update/cache/apply 等真实变更路径。

## 本地配置与异步预览

配置、检测和对账在首个 await 前保留互斥 busy 状态；添加/编辑/导入/删除与提交不允许并发覆盖持久 JSON。预览在 await 前捕获完整域名配置版本，确认前重新校验；包括 hosts diff 为空的本地变更，也不能以旧快照吞掉后续新增域名。表单固定原目标 ID，不因为窗口选择改变而把 A 的设置保存到 B。网络变化只在内存标记过期，不能用历史完整快照覆盖已经落盘的 pending intent；重启加载的检测结果全部过期。

恢复已提交的本地记录同时要求原 UUID 的 durable receipt、匹配的当前 pending ID 和**新鲜**系统规则，不单靠旧回执。核验途中网络/设置变化使旧访问证据无效；规则回读仍独立保留。

## 未提交请求的明确退役

超时或重启后，当前规则仍等于 before 不足以证明原 XPC 请求永远不会迟到。普通对账不擅自丢弃 intent。用户在设置明确触发退役，helper 在稳定跨进程锁下核对 payload/历史摘要和交换证据，持久保存原 UUID 的 tombstone 后才返回成功；任何迟到 apply 必须先读 tombstone 并拒绝。

没有 helper intent 的 crash-before-XPC 可在管理摘要仍等于历史 before 时退役，允许区块外新编辑。已有 helper intent 要求完整 before 文件一致且无 uncertain/displaced/swap 证据；外部将交换后的文件恢复为 before 不能抹掉已交换事实。已提交则返回原回执和新鲜状态；不写 hosts，不回滚。丢回复、无法持久化或无法确定时保留 intent。

退役 UUID 固定上限256且不自动剪掉，不占8条未解决请求或100条普通回执保留名额。第257个新退役停止；日志验证在 prune 前，损坏日志不能先丢失备份。相关测试源码在 `Tests/EdgeSwitchCoreTests/PendingRecoveryTests.swift`；实际验收范围见 [验证说明](VALIDATION.md)。该 API 的最终真实 root XPC 调用尚未实测；此前经用户批准的系统闭环不涵盖此后新增方法。

## 审计证据与实际范围

测试源码覆盖文件损坏、注入、特殊 IP、CRLF/无末尾换行、外部插入行、别的账号规则、快照漂移、目录枚举/保留、FIFO、磁盘/备份/归档/回读故障、最早交换后崩溃、请求重放、真实 Apple XPC 对错误调用方拒绝、网络取消和子进程回收。生产 Developer ID 分发、公证、Intel、macOS14 现场、跨账号真实登录未验证；不要从编译或隔离测试推导其通过。

官方核对：
- [Apple SMAppService](https://developer.apple.com/documentation/servicemanagement/smappservice)
- [Apple helper 更新和 BundleProgram](https://developer.apple.com/documentation/servicemanagement/updating-helper-executables-from-earlier-versions-of-macos)
- [Apple XPC code signing requirement](https://developer.apple.com/documentation/foundation/nsxpcconnection/setcodesigningrequirement(_:))
- [curl 参数](https://curl.se/docs/manpage.html)
- [Cloudflare IP/Anycast](https://developers.cloudflare.com/fundamentals/concepts/cloudflare-ip-addresses/)

## 自动发现（1.1.0）

- 只由用户点击发起：目标域名发送给所选固定 Google / Cloudflare DoH；启动 / 切换 UI 选择不外发用户记录。A/AAAA每族独立，最多4子任务，超容量整体拒绝；部分普通失败可保留成功地址。
- CDN只用固定 `https://api.cloudflare.com/client/v4/ips`，无需账号/Token。官方API主机经所选DoH bootstrap，再 `--resolve` 原主机严格HTTPS获取，最多2个连接，拒绝重定向、非公网 / 非规范 CIDR及过期目录。24小时进程内缓存无用户域名，不接受任意目录URL、不使用 baked 兜底。仅本轮DNS属于官方代理网段时抽样最多6v4+2v6；总候选64、不扫描整个网段。
- 候选取得后全部以原域名/SNI/Host实测；正常推荐还需本轮地址见证、当前networkID、新鲜严格TCP/TLS/HTTP / WSS101+随机挑战证据。专家手填 / 导入检测不会独立进入正常推荐；相同IP若有本轮DNS见证则保留身份。
- 自动候选替换为纯DomainRecord变换：手工/导入及稳定ID保留；超总容量原配置不变。清理孤立desired字段不改变实际hosts、undo、pending或恢复权限；实际状态独立显示。设置 / 网络变化、取消、过期结果不可自动推荐。
- `--ui-testing` 的私有临时配置和明确标注测试数据不访问网络 / 注册 / 系统写入。额外 `--discovery-applied-fixture` 只在 testing 分支读**不可变内存**保留测试主机文档并生成预览；apply仍硬拒绝。全失败/慢速flags仅隔离transport。正常模式不会调用任何fixture，即使额外flag存在。
- Core服务真实公开HTTPS实测与AppModel生命周期测试不替代用户节点或最终root现场验收；权限 / 事务 / 签名边界没有放宽。本轮没有再次注册或写系统规则。
