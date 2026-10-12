import SwiftUI
import EdgeSwitchCore

struct ContentView:View {
    @EnvironmentObject var model:AppModel
    var body:some View {
        VStack(spacing:0) {
            MainWindowTitlebar()
            GraphiteDivider()
            HStack(spacing:GraphiteMetrics.scaled(6)) {
                MainDomainPicker().frame(maxWidth:.infinity,alignment:.leading)
                MainToolsMenu()
            }.padding(.horizontal,GraphiteMetrics.scaled(8)).padding(.top,GraphiteMetrics.scaled(6)).padding(.bottom,GraphiteMetrics.scaled(4))
            if let domain = model.selectedDomain {
                ScrollView(.vertical,showsIndicators:false) { DomainDetail(domain:domain) }.frame(maxWidth:.infinity,maxHeight:.infinity)
            } else {
                VStack(spacing:16) {
                    Image(systemName:"network").font(.system(size:30,weight:.light)).foregroundStyle(Graphite.secondary)
                    Button("添加域名…") { model.showAddDomain = true }
                        .buttonStyle(GraphiteButtonStyle(prominent:true)).accessibilityIdentifier("emptyAddDomain")
                }.frame(maxWidth:.infinity,maxHeight:.infinity)
            }
            GraphiteDivider()
            MainStatusBar()
        }
        .frame(minWidth:GraphiteMetrics.mainMinWidth,minHeight:GraphiteMetrics.mainMinHeight).background(Graphite.background).graphiteAppearance()
        .sheet(isPresented:$model.showAddDomain) { DomainEditor(editing:false).environmentObject(model).graphiteAppearance() }
        .sheet(isPresented:$model.showEditDomain) { DomainEditor(editing:true).environmentObject(model).graphiteAppearance() }
        .sheet(isPresented:$model.showAddIPs) { IPInputSheet().environmentObject(model).graphiteAppearance() }
        .sheet(isPresented:$model.showSettings) { GeneralSettings().environmentObject(model).graphiteAppearance() }
        .sheet(item:$model.pendingTransaction) { transaction in ChangeConfirmation(transaction:transaction).environmentObject(model).graphiteAppearance() }
        .sheet(item:$model.pendingImport) { preview in ImportConfirmation(preview:preview).environmentObject(model).graphiteAppearance() }
        .alert("操作未完成",isPresented:Binding(get:{ model.errorMessage != nil && !model.menuActive && !model.showAddDomain && !model.showEditDomain && !model.showAddIPs && !model.showSettings && model.pendingImport == nil },set:{ if !$0 && !model.menuActive && !model.showAddDomain && !model.showEditDomain && !model.showAddIPs && !model.showSettings && model.pendingImport == nil { model.clearError() } })) { Button("知道了",role:.cancel) { model.clearError() } } message:{ Text(model.errorMessage ?? "") }
    }
}

private struct MainWindowTitlebar:View {
    @EnvironmentObject var model:AppModel
    var body:some View {
        HStack(spacing:8) {
            Text("EdgeSwitch").font(.system(size:14,weight:.semibold))
            Spacer()
            if model.hasUncertainty {
                Image(systemName:"exclamationmark.shield").font(.system(size:13)).foregroundStyle(Graphite.amber)
                    .help("\(model.serviceStatus)\n\(model.signingStatus)").accessibilityLabel(model.serviceStatus)
            }
        }.padding(.leading,88).padding(.trailing,12).frame(height:34)
    }
}

private struct MainDomainPicker:View {
    @EnvironmentObject var model:AppModel
    @State private var showing = false
    var body:some View {
        Button { showing.toggle() } label:{
            HStack(spacing:GraphiteMetrics.scaled(10)) {
                Text(model.selectedDomain?.hostname ?? "选择域名").font(.system(size:GraphiteMetrics.scaled(12)))
                    .lineLimit(1).truncationMode(.middle).accessibilityIdentifier("selectedHostname")
                Spacer(minLength:GraphiteMetrics.scaled(8))
                Image(systemName:"chevron.down").font(.system(size:GraphiteMetrics.scaled(10),weight:.semibold)).foregroundStyle(Graphite.secondary)
            }.padding(.horizontal,GraphiteMetrics.scaled(8)).frame(height:GraphiteMetrics.scaled(26)).graphitePanel(highlighted:true).contentShape(Rectangle())
        }.buttonStyle(.plain).disabled(model.busy).frame(maxWidth:.infinity)
            .help(model.selectedDomain.flatMap { $0.note.isEmpty ? nil : $0.note } ?? "选择或管理域名")
            .accessibilityIdentifier("domainPicker")
            .popover(isPresented:$showing,arrowEdge:.bottom) {
                VStack(spacing:0) {
                    HStack(spacing:8) {
                        Image(systemName:"magnifyingglass").foregroundStyle(Graphite.secondary)
                        TextField("搜索域名或备注",text:$model.search).textFieldStyle(.plain).accessibilityIdentifier("domainSearch")
                    }.padding(14)
                    GraphiteDivider()
                    ScrollView {
                        LazyVStack(spacing:2) {
                            ForEach(model.filteredDomains) { domain in
                                Button { model.select(domain.id); showing = false } label:{
                                    HStack(spacing:10) {
                                        Image(systemName:model.actual?.mappings.contains(where: { $0.hostname == domain.hostname }) == true ? "checkmark.shield" : "globe").frame(width:18).foregroundStyle(Graphite.secondary)
                                        VStack(alignment:.leading,spacing:3) {
                                            Text(domain.hostname).lineLimit(1).truncationMode(.middle)
                                            if !domain.note.isEmpty { Text(domain.note).font(.caption).foregroundStyle(Graphite.secondary).lineLimit(1) }
                                        }
                                        Spacer(minLength:0)
                                        if domain.id == model.selectedDomainID { Image(systemName:"checkmark").foregroundStyle(Graphite.blue) }
                                    }.padding(10).frame(maxWidth:.infinity,alignment:.leading)
                                        .background(domain.id == model.selectedDomainID ? Graphite.elevated : Color.clear,in:RoundedRectangle(cornerRadius:7))
                                        .contentShape(Rectangle())
                                }.buttonStyle(.plain).accessibilityLabel("\(domain.hostname)，\(model.actual?.mappings.contains(where: { $0.hostname == domain.hostname }) == true ? "已覆盖" : "无本地覆盖")")
                            }
                            if model.filteredDomains.isEmpty { Text("无匹配域名").font(.callout).foregroundStyle(Graphite.secondary).padding(20) }
                        }.padding(6)
                    }.frame(height:min(260,CGFloat(max(2,model.filteredDomains.count))*54)).accessibilityIdentifier("domainList")
                    GraphiteDivider()
                    HStack {
                        Button { showing = false; model.showAddDomain = true } label:{ Label("添加域名",systemImage:"plus") }.accessibilityIdentifier("addDomain")
                        Spacer()
                        Button { showing = false; model.prepareDeleteDomain() } label:{ Image(systemName:"trash") }
                            .disabled(model.selectedDomain == nil || model.busy).accessibilityLabel("删除域名").help("先撤销当前覆盖，再删除域名")
                    }.buttonStyle(.plain).font(.system(size:12)).padding(14)
                }.frame(width:350).background(Graphite.background).graphiteAppearance()
            }
    }
}

private struct MainToolsMenu:View {
    @EnvironmentObject var model:AppModel
    var body:some View {
        Menu {
            Button("设置与辅助服务…") { model.showSettings = true }
            Picker("查询 DNS",selection:$model.discoverySelection) {
                ForEach(DiscoveryDNSSelection.allCases,id:\.self) { selection in Text(selection.label).tag(selection) }
            }.disabled(model.busy).accessibilityIdentifier("discoveryDNSPicker")
            Button("编辑域名…") { model.showEditDomain = true }.disabled(model.busy || model.selectedDomain == nil)
            Button("添加域名…") { model.showAddDomain = true }
            Button("删除域名…") { model.prepareDeleteDomain() }.disabled(model.selectedDomain == nil || model.busy)
            Divider()
            Button("重新对账") { Task { await model.reconcile() } }.disabled(model.busy)
            Button("撤销最近一次规则变更…") { model.prepareUndo() }.disabled(model.snapshot.undo == nil || model.busy)
            Button("恢复本应用全部覆盖…") { model.prepareRestoreAll() }.disabled(model.busy)
            Button("恢复规则并移除辅助服务…") { model.prepareRestoreAll(uninstall:true) }.disabled(model.busy)
            Divider()
            Button("导入配置（先预览）…") { model.importConfig() }
            Button("导出配置…") { model.exportConfig() }
            Button("导出脱敏诊断…") { model.exportDiagnostics() }
        } label:{
            Label("设置",systemImage:"gearshape")
        }.menuStyle(.borderlessButton).menuIndicator(.visible).controlSize(.regular).tint(Graphite.text)
            .font(.system(size:GraphiteMetrics.scaled(11))).padding(.horizontal,GraphiteMetrics.scaled(8)).frame(width:GraphiteMetrics.scaled(82),height:GraphiteMetrics.scaled(26)).graphitePanel(highlighted:true)
            .accessibilityIdentifier("toolsMenu")
    }
}

struct DomainDetail:View {
    @EnvironmentObject var model:AppModel
    let domain:DomainRecord
    @State private var advanced = false
    @State private var showingDetails = false
    private var routes:[Candidate] { model.availableRoutes(for:domain) }
    private var visibleRoutes:[Candidate] { Array(routes.prefix(model.selectedMapping == nil ? 3 : 2)) }
    private var additionalCurrent:[String] { (model.selectedMapping?.addresses ?? []).filter { ip in !visibleRoutes.contains { $0.ip == ip } } }
    var body:some View {
        VStack(alignment:.leading,spacing:GraphiteMetrics.scaled(4)) {
            HStack(spacing:GraphiteMetrics.scaled(8)) {
                Text(RouteText.configuration(domain.settings)).font(.system(size:GraphiteMetrics.scaled(10))).foregroundStyle(Graphite.secondary)
                    .lineLimit(1).textSelection(.enabled).help(RouteText.configuration(domain.settings))
                Spacer(minLength:GraphiteMetrics.scaled(0))

            }
            HStack(spacing:GraphiteMetrics.scaled(4)) {
                CurrentRouteLabel(mapping:model.selectedMapping,known:model.actual != nil,compact:true,evidence:routes).accessibilityIdentifier("currentMapping")
                if model.routeSearchStates[domain.id] != nil {
                    Button { showingDetails = true } label:{ Image(systemName:"info.circle") }
                        .buttonStyle(GraphiteIconButtonStyle()).foregroundStyle(Graphite.secondary).help("检测详情").accessibilityLabel("检测详情")
                        .popover(isPresented:$showingDetails) { DiscoveryReportDetails(domain:domain).padding(GraphiteMetrics.scaled(16)).frame(width:GraphiteMetrics.scaled(310)).graphiteAppearance() }
                }
                Button { model.findAvailableRoutes(domainID:domain.id) } label:{ Image(systemName:"arrow.clockwise") }
                    .buttonStyle(GraphiteIconButtonStyle()).foregroundStyle(Graphite.secondary)
                    .disabled(model.busy || model.snapshot.pending != nil).accessibilityIdentifier("findRoutes").accessibilityLabel("寻找可用线路").help("重新检测")
                Button { model.prepareRestore() } label:{ Image(systemName:"arrow.uturn.backward") }
                    .buttonStyle(GraphiteIconButtonStyle()).foregroundStyle(Graphite.secondary)
                    .disabled(model.busy).accessibilityIdentifier("restoreSelected").accessibilityLabel("恢复系统解析…").help("恢复系统解析…")
            }.padding(.horizontal,GraphiteMetrics.scaled(8)).frame(minHeight:GraphiteMetrics.scaled(28)).graphitePanel()
            if let state = model.routeSearchStates[domain.id], state.stage != .complete { RouteSearchSummary(domain:domain) }
            if model.busy && (!model.detecting || model.activeSearchDomainID != domain.id) {
                HStack(spacing:GraphiteMetrics.scaled(8)) {
                    ProgressView().controlSize(.small)
                    Text(model.detecting ? "检测 \(model.progress.done) / \(model.progress.total)" : "正在核对…").font(.caption).foregroundStyle(Graphite.secondary)
                    Spacer()
                    if model.detecting { Button("取消检测") { model.cancelDetection() }.buttonStyle(GraphiteButtonStyle(compact:true)) }
                }
            }
            if routes.isEmpty {
                VStack(spacing:GraphiteMetrics.scaled(12)) {
                    Image(systemName:"network").font(.system(size:GraphiteMetrics.scaled(23),weight:.light))
                    Text(model.routeSearchStates[domain.id] == nil ? "尚未检测" : (model.detecting ? "检测中…" : "暂无可用线路")).font(.system(size:GraphiteMetrics.scaled(13)))
                    Button("寻找可用线路") { model.findAvailableRoutes(domainID:domain.id) }
                        .buttonStyle(GraphiteButtonStyle(prominent:true)).disabled(model.busy || model.snapshot.pending != nil).accessibilityIdentifier("emptyFindRoutes")
                }.foregroundStyle(Graphite.secondary).frame(maxWidth:.infinity).frame(height:GraphiteMetrics.scaled(100)).graphitePanel().accessibilityIdentifier("noAvailableRoutes")
            } else {
                VStack(spacing:GraphiteMetrics.scaled(0)) {
                    MainRouteHeader()
                    GraphiteDivider()
                    ForEach(Array(visibleRoutes.enumerated()),id:\.element.id) { index,candidate in
                        MainRouteRow(candidate:candidate,recommended:index == 0,active:model.selectedMapping?.addresses.contains(candidate.ip) == true,disabled:model.busy) {
                            model.prepareAutomaticRoute(candidate,domainID:domain.id)
                        }
                        if index < visibleRoutes.count-1 || !additionalCurrent.isEmpty { GraphiteDivider().padding(.horizontal,GraphiteMetrics.scaled(10)) }
                    }
                    ForEach(Array(additionalCurrent.enumerated()),id:\.element) { index,address in
                        CurrentMappingRow(address:address,evidence:routes.first { $0.ip == address })
                        if index < additionalCurrent.count-1 { GraphiteDivider().padding(.horizontal,GraphiteMetrics.scaled(10)) }
                    }
                    if routes.count > visibleRoutes.count {
                        GraphiteDivider()
                        Button("更多线路（\(routes.count-visibleRoutes.count)）") { advanced = true }
                            .buttonStyle(.plain).font(.system(size:GraphiteMetrics.scaled(11))).foregroundStyle(Graphite.secondary).padding(GraphiteMetrics.scaled(8))
                    }
                }.graphitePanel().clipShape(RoundedRectangle(cornerRadius:GraphiteMetrics.cornerRadius))
            }
            Button { advanced.toggle() } label:{
                HStack(spacing:GraphiteMetrics.scaled(8)) { Image(systemName:advanced ? "chevron.down" : "chevron.right").font(.system(size:GraphiteMetrics.scaled(10))); Text("高级"); Spacer() }
                    .frame(height:GraphiteMetrics.scaled(16)).contentShape(Rectangle())
            }.buttonStyle(.plain).font(.system(size:GraphiteMetrics.scaled(11))).foregroundStyle(Graphite.text)
                .accessibilityIdentifier("toggleAdvanced").accessibilityValue(advanced ? "已展开" : "已收起").help("候选详情与手工覆盖")
            if advanced { AdvancedRoutesSection(domain:domain) }
            else if let recommended = routes.first { RouteProbeSummary(candidate:recommended) }
        }.padding(.horizontal,GraphiteMetrics.scaled(8)).padding(.bottom,GraphiteMetrics.scaled(6)).frame(maxWidth:.infinity,alignment:.topLeading)
            .onChange(of:domain.id) { _,_ in advanced = false }
    }
}

private struct AdvancedRoutesSection:View {
    @EnvironmentObject var model:AppModel
    let domain:DomainRecord
    var body:some View {
        VStack(alignment:.leading,spacing:10) {
            HStack {
                Button("手填 IP…") { model.showAddIPs = true }.accessibilityIdentifier("addIPs")
                Menu("仅获取 DNS") { ForEach(DNSResolver.allCases,id:\.self) { resolver in Button(resolver.label) { model.queryDNS(resolver:resolver) } } }
                Button("检测候选") { model.detect() }.accessibilityIdentifier("detectAll").disabled(domain.candidates.isEmpty)
                Menu("更多") { Button("检测选中") { model.detect(selectedOnly:true) }.disabled(model.selectedCandidateIDs.isEmpty); Button("检测系统访问") { model.detect(system:true) }; Button("读取系统解析") { model.refreshSystemResolution() } }
            }.disabled(model.busy).controlSize(.small)
            if !model.systemAddresses.isEmpty { Text("系统解析：\(model.systemAddresses.joined(separator:"，"))").font(.caption).textSelection(.enabled) }
            CandidateTable(domain:domain)
            HStack {
                Button("应用选中 IP…") { model.prepareApply() }.disabled(model.busy || model.selectedCandidateIDs.isEmpty).accessibilityIdentifier("applySelected")
                if model.recommended != nil { Button("选择健康候选") { model.chooseRecommended() }.disabled(model.busy) }
                Spacer(); Button { model.prepareDeleteCandidates() } label:{ Image(systemName:"trash") }.help("先撤销生效地址再删除").accessibilityLabel("删除选中 IP").disabled(model.busy || model.selectedCandidateIDs.isEmpty)
            }.controlSize(.small)
            if let result = model.systemProbe { VerificationSummary(result:result) }
        }.padding(10).graphitePanel()
    }
}

private struct MainStatusBar:View {
    @EnvironmentObject var model:AppModel
    @State private var showingActivity = false
    @State private var showingStatus = false
    var body:some View {
        HStack(spacing:GraphiteMetrics.scaled(6)) {
            Button { showingStatus.toggle() } label:{
                HStack(spacing:GraphiteMetrics.scaled(7)) {
                    Image(systemName:model.online ? (model.hasUncertainty ? "exclamationmark.circle" : "checkmark.circle") : "wifi.slash")
                    Text(model.busy ? "处理中…" : (model.errorMessage != nil ? "操作未完成" : (model.hasUncertainty ? "状态待核对" : "查看状态"))).lineLimit(1)
                }.font(.system(size:GraphiteMetrics.scaled(11))).foregroundStyle(model.hasUncertainty ? Graphite.amber : Graphite.secondary)
            }.buttonStyle(.plain).help(model.message).accessibilityIdentifier("statusMessage")
                .popover(isPresented:$showingStatus) {
                    VStack(alignment:.leading,spacing:GraphiteMetrics.scaled(10)) {
                        Text(model.message).textSelection(.enabled)
                        GraphiteDivider()
                        Text(model.serviceStatus).foregroundStyle(Graphite.secondary)
                        Text(model.signingStatus).foregroundStyle(Graphite.secondary)
                    }.font(.system(size:GraphiteMetrics.scaled(12))).padding(GraphiteMetrics.scaled(16)).frame(width:GraphiteMetrics.scaled(360)).graphiteAppearance()
                }
            Spacer(minLength:GraphiteMetrics.scaled(0))
            if model.testing { Text("测试数据 · 非真实网络 · 禁止系统写入").font(.system(size:GraphiteMetrics.scaled(9))).foregroundStyle(Graphite.amber).accessibilityIdentifier("discoveryTestingNotice") }
            Spacer(minLength:GraphiteMetrics.scaled(0))
            Button { showingActivity.toggle() } label:{ Image(systemName:"clock.arrow.circlepath") }
                .buttonStyle(GraphiteIconButtonStyle()).foregroundStyle(Graphite.secondary).help("活动记录").accessibilityLabel("活动记录")
                .popover(isPresented:$showingActivity) {
                    VStack(alignment:.leading,spacing:GraphiteMetrics.scaled(10)) {
                        Text("活动记录").font(.headline)
                        ScrollView {
                            VStack(alignment:.leading,spacing:GraphiteMetrics.scaled(8)) {
                                ForEach(model.activities.reversed()) { item in
                                    HStack(alignment:.top) { Text(item.date,style:.time).monospacedDigit().foregroundStyle(Graphite.secondary); Text(item.message).textSelection(.enabled) }.font(.caption)
                                }
                            }.frame(maxWidth:.infinity,alignment:.leading)
                        }.frame(height:GraphiteMetrics.scaled(220))
                    }.padding(GraphiteMetrics.scaled(16)).frame(width:GraphiteMetrics.scaled(420)).graphiteAppearance()
                }
        }.padding(.horizontal,GraphiteMetrics.scaled(8)).frame(height:GraphiteMetrics.scaled(22))
    }
}
