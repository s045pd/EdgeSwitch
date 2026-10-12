import SwiftUI
import EdgeSwitchCore

struct DomainEditor:View {
    @EnvironmentObject var model:AppModel; @Environment(\.dismiss) var dismiss
    let editing:Bool
    @State private var input = ""
    @State private var note = ""
    @State private var port = "443"
    @State private var path = "/"
    @State private var submitting = false
    @State private var targetID:UUID?
    var normalized:String? {
        guard let parsed = try? DomainValidator.parse(input), parsed.hostname != input.trimmingCharacters(in:.whitespacesAndNewlines) else { return nil }
        return parsed.hostname
    }
    var body:some View {
        VStack(alignment:.leading,spacing:14) {
            Text(editing ? "编辑域名" : "添加域名").font(.title2)
            TextField("域名或 wss://example.com/ws",text:$input).textFieldStyle(.roundedBorder).accessibilityIdentifier("domainInput")
            if let normalized { Text(normalized).font(.caption).foregroundStyle(.secondary).textSelection(.enabled) }
            if !editing {
                HStack { Text("端口"); TextField("443",text:$port).frame(width:75).accessibilityIdentifier("newNodePort"); Text("路径"); TextField("/",text:$path).accessibilityIdentifier("newNodePath") }.help("填写节点真实端口和 WebSocket 路径；裸域名默认 WSS。")
                DiscoveryDNSPicker().environmentObject(model)
            }
            if let error = model.errorMessage { Text(error).font(.caption).foregroundStyle(.red).accessibilityIdentifier("domainValidationError") }
            TextField("备注（可选）",text:$note).textFieldStyle(.roundedBorder).accessibilityIdentifier("domainNote")
            HStack {
                Button("取消",role:.cancel) { model.clearError(); dismiss() }.keyboardShortcut(.cancelAction)
                Spacer()
                if !editing { Button("仅添加") { submit(find:false) }.disabled(submitting || input.isEmpty || model.busy).accessibilityIdentifier("addDomainOnly").help("暂不进行网络查询，稍后可寻找可用线路") }
                Button(editing ? "保存" : "添加并检测") { submit(find:!editing) }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction).disabled(submitting || input.isEmpty || model.busy).accessibilityIdentifier("confirmDomain")
            }
        }.padding(22).frame(width:500)
            .onAppear { model.clearError(); if editing,let d = model.selectedDomain { targetID = d.id; input = d.hostname; note = d.note } }
            .onChange(of:input) { _,value in if !editing,let parsed = try? DomainValidator.parse(value),let scheme = parsed.scheme { port = String(parsed.port ?? (scheme == "https" ? 443 : 80)); path = parsed.path ?? "/" } }
    }
    private func submit(find:Bool) {
        submitting = true
        let submittedInput = input, submittedNote = note, submittedPort = port, submittedPath = path
        let submittedTargetID = targetID
        Task {
            let ok:Bool
            var createdID:UUID?
            if editing,let targetID = submittedTargetID { ok = await model.editDomain(input:submittedInput,note:submittedNote,domainID:targetID) }
            else if editing { ok = false; model.errorMessage = "原表单域名已不存在，请重新打开" }
            else {
                do {
                    let parsed = try DomainValidator.parse(submittedInput)
                    var settings = ProbeSettings(); settings.mode = parsed.mode ?? .websocket
                    settings.scheme = ProbeScheme(rawValue:parsed.scheme ?? "https") ?? .https
                    settings.port = Int(submittedPort) ?? 0; settings.path = submittedPath; _ = try settings.validated()
                    ok = await model.addDomain(input:submittedInput,note:submittedNote,settingsOverride:settings)
                    // Selection may change in another window while addDomain awaits its log.
                    // Resolve the actually created exact hostname, never the current selection.
                    if ok { createdID = model.domains.first(where:{$0.hostname == parsed.hostname})?.id }
                } catch { ok = false; model.errorMessage = error.localizedDescription }
            }
            submitting = false
            if ok { dismiss(); if find,let id = createdID { model.findAvailableRoutes(domainID:id) } }
        }
    }
}
struct IPInputSheet:View {
    @EnvironmentObject var model:AppModel; @Environment(\.dismiss) var dismiss
    @State private var input = ""
    @State private var targetID:UUID?
    var body:some View {
        VStack(alignment:.leading,spacing:14) {
            Text("添加候选 IP").font(.title2)
            Text("每行一个 IP · 最多 64 个").font(.caption).foregroundStyle(.secondary)
            TextEditor(text:$input).font(.system(.body,design:.monospaced)).frame(height:180).border(.quaternary).accessibilityIdentifier("ipInput")
            if let error = model.errorMessage { Text(error).font(.caption).foregroundStyle(.red).accessibilityIdentifier("ipValidationError") }
            HStack { Spacer(); Button("取消",role:.cancel) { dismiss() }.keyboardShortcut(.cancelAction); Button("验证并添加") { Task { if let targetID, await model.addIPs(input,domainID:targetID) { dismiss() } } }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction).disabled(input.isEmpty || model.busy || targetID == nil).accessibilityIdentifier("confirmIPs") }
        }.padding(24).frame(width:500).onAppear { model.clearError(); targetID = model.selectedDomainID }.onDisappear { model.clearError() }
    }
}
struct ChangeConfirmation:View {
    @EnvironmentObject var model:AppModel; @Environment(\.dismiss) var dismiss
    let transaction:PendingUITransaction
    var body:some View {
        VStack(alignment:.leading,spacing:14) {
            Text(transaction.title).font(.title2)
            HStack(alignment:.top) { mappingList(transaction.preview.before.mappings,title:"当前"); Divider(); mappingList(transaction.preview.after,title:"变更后") }.frame(maxHeight:190)
            Text("规则差异").font(.caption.weight(.medium))
            ScrollView { Text(transaction.preview.diff.isEmpty ? "规则无变化；仅更新本地记录" : transaction.preview.diff).font(.system(.callout,design:.monospaced)).textSelection(.enabled).frame(maxWidth:.infinity,alignment:.leading) }.frame(height:140).padding(10).background(.quaternary.opacity(0.4),in:RoundedRectangle(cornerRadius:6)).accessibilityIdentifier("mappingDiff")
            Text("本机所有账号生效，退出后保留。切换后请重连客户端；恢复仅移除本应用规则。").font(.caption).fixedSize(horizontal:false,vertical:true)
            Text("辅助服务：\(model.serviceStatus)").font(.caption).foregroundStyle(.secondary)
            HStack { Spacer(); Button("取消",role:.cancel) { dismiss() }.keyboardShortcut(.cancelAction); Button(transaction.preview.diff.isEmpty ? "确认变更" : "确认写入") { model.commit(transaction) }.buttonStyle(.borderedProminent).accessibilityIdentifier("confirmWrite") }
        }.padding(24).frame(width:680)
    }
    func mappingList(_ mappings:[HostMapping],title:String) -> some View {
        VStack(alignment:.leading,spacing:5) { Text(title).font(.caption.weight(.semibold)); ScrollView { VStack(alignment:.leading,spacing:5) { if mappings.isEmpty { Text("无本应用覆盖").foregroundStyle(.secondary) }; ForEach(mappings,id:\.hostname) { m in Text("\(m.hostname) → \(m.addresses.joined(separator:" + "))").font(.caption).textSelection(.enabled) } } } }.frame(maxWidth:.infinity,alignment:.leading)
    }
}
struct GeneralSettings:View {
    @EnvironmentObject var model:AppModel; @Environment(\.dismiss) var dismiss
    @State private var settings = ProbeSettings()
    @State private var port = "443"
    @State private var statusCodes = "200,204"
    @State private var confirmRegistration = false
    @State private var confirmPendingRetirement = false
    @State private var targetID:UUID?
    var targetDomain:DomainRecord? { model.domains.first { $0.id == targetID } }
    var body:some View {
        VStack(alignment:.leading,spacing:14) {
            Text("设置与辅助服务").font(.title2)
            Text(model.serviceStatus).font(.headline).accessibilityIdentifier("helperStatus")
            if let error = model.errorMessage { Text(error).font(.caption).foregroundStyle(.red).accessibilityIdentifier("settingsError") }
            Text(model.signingStatus).font(.caption).foregroundStyle(.secondary).textSelection(.enabled).help("当前构建为本机开发签名，未公证；不等同于 Developer ID 分发版。")
            HStack { Button("注册辅助服务…") { confirmRegistration = true }.disabled(model.busy); Button("系统批准…") { model.openApprovalSettings() }; Button("刷新状态") { Task { await model.reconcile() } } }
            HStack { Button("更新辅助服务注册…") { model.updateHelper() }.disabled(model.busy || model.overrideCount > 0); Button("恢复规则并移除辅助服务…") { dismiss(); model.prepareRestoreAll(uninstall:true) }.disabled(model.busy) }
            if model.actual?.removalLease != nil { Button("解除未完成服务移除保护（发起账号）") { model.cancelRemovalProtection() }.disabled(model.busy) }
            if model.snapshot.pending != nil {
                Button("核对并放弃未提交请求…") { confirmPendingRetirement = true }.disabled(model.busy).accessibilityIdentifier("resolvePending")
            }
            Divider()
            if let d = targetDomain {
                Text(d.hostname).font(.headline)
                Picker("检测方式",selection:$settings.mode) { Text("WebSocket 节点").tag(ProbeMode.websocket); Text("网页 / HTTP").tag(ProbeMode.http) }.pickerStyle(.segmented).accessibilityIdentifier("probeMode")
                Picker("协议",selection:$settings.scheme) { Text(settings.mode == .websocket ? "WSS" : "HTTPS").tag(ProbeScheme.https); Text(settings.mode == .websocket ? "WS · 无 TLS" : "HTTP · 无 TLS").tag(ProbeScheme.http) }.pickerStyle(.segmented).help("WSS / HTTPS 严格验证证书；WebSocket 仅验证升级握手，不验证节点账号。")
                HStack { Text("端口"); TextField("443",text:$port).frame(width:90).accessibilityIdentifier("probePort"); Text("路径"); TextField("/",text:$settings.path).accessibilityIdentifier("probePath") }.help("填写节点真实端口和路径。")
                if settings.mode == .http { HStack { Text("健康状态码"); TextField("200,204",text:$statusCodes).accessibilityIdentifier("healthStatusCodes") } }
            } else { Text("未选择域名").foregroundStyle(.secondary) }
            Divider()
            HStack { Spacer(); Button("关闭",role:.cancel) { dismiss() }.keyboardShortcut(.cancelAction); if let targetID { Button("保存检测设置") { Task {
                settings.port = Int(port) ?? 0
                if settings.mode == .http {
                    let parts = statusCodes.components(separatedBy:",").map { $0.trimmingCharacters(in:.whitespaces) }
                    if parts.isEmpty || parts.contains(where: { Int($0) == nil }) { model.errorMessage = "健康状态码必须是逗号分隔的完整数字，不能忽略无效项"; return }
                    settings.expectedStatusCodes = parts.compactMap(Int.init)
                }
                if await model.saveSettings(settings,domainID:targetID) { dismiss() }
            } }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction).disabled(model.busy).accessibilityIdentifier("saveProbeSettings") } }
        }.padding(20).frame(width:600)
            .onAppear { model.clearError(); targetID = model.selectedDomainID; if let d = targetDomain { settings = d.settings; port = String(settings.port); statusCodes = settings.expectedStatusCodes.map(String.init).joined(separator:",") } }.onDisappear { model.clearError() }
            .alert("注册系统级辅助服务？",isPresented:$confirmRegistration) { Button("取消",role:.cancel) {}; Button("注册") { model.registerHelper() } } message:{ Text("需在系统设置批准。注册不写入规则，也不收集密码。当前为本机开发签名、未公证。") }
            .alert("核对并封锁原请求？",isPresented:$confirmPendingRetirement) { Button("取消",role:.cancel) {}; Button("核对并安全放弃") { model.resolvePendingByRetirement() } } message:{ Text("不重复应用，也不回滚 hosts。辅助进程会在事务锁下核对：已提交则恢复记录；确定未提交则永久封锁原 UUID；不确定则保留请求和证据。") }
    }
}
struct ImportConfirmation:View {
    @EnvironmentObject var model:AppModel; @Environment(\.dismiss) var dismiss
    let preview:ImportPreview
    var body:some View {
        VStack(alignment:.leading,spacing:14) { Text("导入配置").font(.title2); Text("仅导入配置，不切换线路。").font(.caption).foregroundStyle(.secondary)
            if let error = model.errorMessage { Text(error).font(.caption).foregroundStyle(.red) }
            List(preview.domains) { d in Text("\(d.hostname) · \(d.candidates.count) 个候选") }.frame(height:240)
            HStack { Spacer(); Button("取消",role:.cancel) { dismiss() }; Button("确认导入") { Task { await model.acceptImport(preview.domains) } }.buttonStyle(.borderedProminent).disabled(model.busy) }
        }.padding(24).frame(width:550).onAppear { model.clearError() }.onDisappear { model.clearError() }
    }
}
