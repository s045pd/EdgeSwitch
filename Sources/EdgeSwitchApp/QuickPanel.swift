import SwiftUI
import AppKit
import EdgeSwitchCore

struct EdgeSwitchQuickPanel:View {
    @EnvironmentObject var model:AppModel
    @Environment(\.openWindow) private var openWindow
    @State private var domainID:UUID?
    @State private var showingStatus = false
    @State private var showingDomains = false
    private var domain:DomainRecord? { model.domains.first { $0.id == domainID } ?? model.domains.first }
    private var routes:[Candidate] { domain.map { model.availableRoutes(for:$0) } ?? [] }
    private var mapping:HostMapping? { model.actual?.mappings.first { $0.hostname == domain?.hostname } }
    private var visibleRoutes:[Candidate] { Array(routes.prefix(mapping == nil ? 3 : 2)) }
    private var additionalCurrent:[String] { (mapping?.addresses ?? []).filter { ip in !visibleRoutes.contains { $0.ip == ip } } }
    var body:some View {
        VStack(alignment:.leading,spacing:GraphiteMetrics.scaled(3)) {
            HStack(spacing:GraphiteMetrics.scaled(6)) {
                Image(systemName:"globe").font(.system(size:GraphiteMetrics.scaled(14),weight:.regular))
                Text("EdgeSwitch").font(.system(size:GraphiteMetrics.scaled(12),weight:.semibold))
                Spacer()
                if model.hasUncertainty {
                    Button { showingStatus = true } label:{ Image(systemName:"exclamationmark.shield").foregroundStyle(Graphite.amber) }
                        .buttonStyle(GraphiteIconButtonStyle()).help(model.message).accessibilityLabel(model.serviceStatus)
                }
                Menu {
                    Button("设置与辅助服务…",action:openSettings).disabled(model.busy)
                    Picker("查询 DNS",selection:$model.discoverySelection) {
                        ForEach(DiscoveryDNSSelection.allCases,id:\.self) { selection in Text(selection.label).tag(selection) }
                    }.disabled(model.busy).accessibilityIdentifier("quickDNSPicker")
                    Button("查看状态与检测详情…") { showingStatus = true }
                    Divider()
                    Button("恢复全部覆盖…") { model.prepareRestoreAll(inMenu:true) }.disabled(model.busy)
                    Button("退出（保留规则）") { NSApp.terminate(nil) }
                } label:{ Image(systemName:"gearshape").font(.system(size:GraphiteMetrics.scaled(12))).frame(width:GraphiteMetrics.scaled(20),height:GraphiteMetrics.scaled(20)) }
                    .menuStyle(.borderlessButton).menuIndicator(.hidden).tint(Graphite.text).fixedSize()
                    .disabled(model.menuTransaction != nil).accessibilityLabel("设置与更多操作")
            }.frame(height:GraphiteMetrics.scaled(20)).padding(.horizontal,GraphiteMetrics.scaled(4))
            if let transaction = model.menuTransaction {
                QuickConfirmation(transaction:transaction)
            } else if let domain {
                VStack(alignment:.leading,spacing:GraphiteMetrics.scaled(2)) {
                    Button { showingDomains.toggle() } label:{
                        HStack(spacing:GraphiteMetrics.scaled(8)) {
                            Text(domain.hostname).font(.system(size:GraphiteMetrics.scaled(11))).lineLimit(1).truncationMode(.middle)
                            Spacer(minLength:GraphiteMetrics.scaled(0))
                            Image(systemName:"chevron.down").font(.system(size:GraphiteMetrics.scaled(9))).foregroundStyle(Graphite.secondary)
                        }.padding(.horizontal,GraphiteMetrics.scaled(8)).frame(maxWidth:.infinity).frame(height:GraphiteMetrics.scaled(24)).graphitePanel(highlighted:true).contentShape(Rectangle())
                    }.buttonStyle(.plain)
                        .disabled(model.busy).accessibilityIdentifier("quickDomainPicker").accessibilityLabel("节点域名：\(domain.hostname)")
                        .popover(isPresented:$showingDomains,arrowEdge:.bottom) {
                            ScrollView {
                                VStack(spacing:GraphiteMetrics.scaled(2)) {
                                    ForEach(model.domains) { item in
                                        Button { domainID = item.id; showingDomains = false } label:{
                                            HStack(spacing:GraphiteMetrics.scaled(8)) {
                                                Text(item.hostname).lineLimit(2).truncationMode(.middle)
                                                Spacer(minLength:GraphiteMetrics.scaled(0))
                                                if item.id == domain.id { Image(systemName:"checkmark").foregroundStyle(Graphite.blue) }
                                            }.font(.system(size:GraphiteMetrics.scaled(12))).padding(GraphiteMetrics.scaled(8)).frame(maxWidth:.infinity,alignment:.leading).contentShape(Rectangle())
                                        }.buttonStyle(.plain)
                                    }
                                }.padding(GraphiteMetrics.scaled(4))
                            }.frame(width:GraphiteMetrics.scaled(260),height:min(220,CGFloat(max(1,model.domains.count))*36+8)).graphiteAppearance()
                        }
                    Text(RouteText.configuration(domain.settings)).font(.system(size:GraphiteMetrics.scaled(10))).foregroundStyle(Graphite.secondary)
                        .lineLimit(1).truncationMode(.middle).help(RouteText.configuration(domain.settings)).padding(.horizontal,GraphiteMetrics.scaled(5))
                }.padding(.horizontal,GraphiteMetrics.scaled(2))
                VStack(spacing:GraphiteMetrics.scaled(0)) {
                    Button { showingStatus = true } label:{
                        HStack(spacing:GraphiteMetrics.scaled(4)) {
                            CurrentRouteLabel(mapping:mapping,known:model.actual != nil,compact:true,evidence:routes)
                            Image(systemName:"chevron.right").font(.system(size:GraphiteMetrics.scaled(11))).foregroundStyle(Graphite.secondary)
                        }.padding(.horizontal,GraphiteMetrics.scaled(8)).frame(minHeight:GraphiteMetrics.scaled(26)).contentShape(Rectangle())
                    }.buttonStyle(.plain).accessibilityIdentifier("quickCurrentMapping")
                    if routes.isEmpty {
                        GraphiteDivider().padding(.horizontal,GraphiteMetrics.scaled(10))
                        HStack(spacing:GraphiteMetrics.scaled(10)) {
                            Image(systemName:"network").font(.system(size:GraphiteMetrics.scaled(15)))
                            Text(model.routeSearchStates[domain.id] == nil ? "尚未检测" : (model.detecting ? "检测中…" : "暂无可用线路")).font(.system(size:GraphiteMetrics.scaled(13)))
                            Spacer()
                        }.foregroundStyle(Graphite.secondary).padding(.horizontal,GraphiteMetrics.scaled(12)).frame(height:GraphiteMetrics.scaled(52)).accessibilityIdentifier("quickNoRoutes")
                    } else {
                        ForEach(Array(visibleRoutes.enumerated()),id:\.element.id) { index,candidate in
                            MenuRouteRow(candidate:candidate,recommended:index == 0,active:mapping?.addresses.contains(candidate.ip) == true,disabled:model.busy) {
                                model.prepareAutomaticRoute(candidate,domainID:domain.id,inMenu:true)
                            }
                            if index < visibleRoutes.count-1 || !additionalCurrent.isEmpty { GraphiteDivider().padding(.horizontal,GraphiteMetrics.scaled(10)) }
                        }
                        ForEach(Array(additionalCurrent.enumerated()),id:\.element) { index,address in
                            CurrentMappingRow(address:address,compact:true,evidence:routes.first { $0.ip == address })
                            if index < additionalCurrent.count-1 { GraphiteDivider().padding(.horizontal,GraphiteMetrics.scaled(10)) }
                        }
                        if routes.count > visibleRoutes.count {
                            GraphiteDivider()
                            Button("更多线路（\(routes.count-visibleRoutes.count)）",action:openManagement)
                                .buttonStyle(.plain).font(.system(size:GraphiteMetrics.scaled(11))).foregroundStyle(Graphite.secondary).padding(GraphiteMetrics.scaled(8))
                        }
                    }
                }.graphitePanel().clipShape(RoundedRectangle(cornerRadius:GraphiteMetrics.cornerRadius))
                if model.detecting && model.activeSearchDomainID != domain.id {
                    HStack(spacing:GraphiteMetrics.scaled(8)) {
                        Text("检测中…"); Spacer(minLength:GraphiteMetrics.scaled(0))
                        Text("\(model.progress.done) / \(model.progress.total)").monospacedDigit()
                    }.font(.system(size:GraphiteMetrics.scaled(11))).foregroundStyle(Graphite.secondary)
                        .accessibilityElement(children:.combine).accessibilityIdentifier("quickProbeProgress")
                } else if let state = model.routeSearchStates[domain.id], state.stage != .complete || !state.warnings.isEmpty {
                    RouteSearchSummary(domain:domain,compact:true,showsCancel:false)
                }
                VStack(spacing:GraphiteMetrics.scaled(0)) {
                    GraphiteMenuAction(title:model.detecting ? "取消寻找" : (model.routeSearchStates[domain.id] == nil ? "寻找可用线路" : "重新检测"),symbol:model.detecting ? "xmark.circle" : "arrow.clockwise",action:findOrCancel,busy:model.detecting)
                        .disabled((model.busy && !model.detecting) || model.snapshot.pending != nil).accessibilityIdentifier("quickDetect")
                    GraphiteDivider().padding(.horizontal,GraphiteMetrics.scaled(10))
                    GraphiteMenuAction(title:"恢复系统解析…",symbol:"point.3.connected.trianglepath.dotted") {
                        model.prepareRestore(domainID:domain.id,inMenu:true)
                    }.disabled(model.busy).accessibilityIdentifier("quickRestore")
                    GraphiteDivider().padding(.horizontal,GraphiteMetrics.scaled(10))
                    GraphiteMenuAction(title:"打开主窗口",symbol:"macwindow",action:openManagement).accessibilityIdentifier("openManagement")
                }.graphitePanel().clipShape(RoundedRectangle(cornerRadius:GraphiteMetrics.cornerRadius))
            } else {
                Button("添加域名…",action:addDomain).buttonStyle(GraphiteButtonStyle(prominent:true)).padding(.vertical,GraphiteMetrics.scaled(12))
            }
            if let error = model.errorMessage {
                VStack(alignment:.leading,spacing:GraphiteMetrics.scaled(6)) {
                    ScrollView {
                        Text(error).font(.system(size:GraphiteMetrics.scaled(11))).foregroundStyle(.red).fixedSize(horizontal:false,vertical:true)
                            .frame(maxWidth:.infinity,alignment:.leading).textSelection(.enabled).accessibilityIdentifier("quickError")
                    }.frame(maxHeight:100)
                    Button("知道了") { model.clearError() }.buttonStyle(GraphiteButtonStyle(compact:true)).accessibilityIdentifier("quickDismissError")
                }
            }
            if model.testing { Text("测试数据 · 非真实网络 · 禁止系统写入").font(.system(size:GraphiteMetrics.scaled(9))).foregroundStyle(Graphite.amber).textSelection(.enabled).accessibilityIdentifier("quickTestingNotice") }
        }.padding(GraphiteMetrics.scaled(6)).frame(width:GraphiteMetrics.menuWidth).background(Graphite.background).graphiteAppearance()
            .popover(isPresented:$showingStatus) {
                VStack(alignment:.leading,spacing:GraphiteMetrics.scaled(10)) {
                    Text(model.message).textSelection(.enabled)
                    if let domain { DiscoveryReportDetails(domain:domain) }
                    GraphiteDivider()
                    Text(model.serviceStatus).foregroundStyle(Graphite.secondary)
                    Text(model.signingStatus).foregroundStyle(Graphite.secondary)
                    Text(model.actual == nil ? "规则未知" : "\(model.overrideCount) 个覆盖").foregroundStyle(Graphite.secondary)
                }.font(.system(size:GraphiteMetrics.scaled(12))).padding(GraphiteMetrics.scaled(16)).frame(width:GraphiteMetrics.scaled(330)).graphiteAppearance()
            }
            .onAppear { model.menuActive = true; if domainID == nil { domainID = model.selectedDomainID } }
            .onDisappear { model.menuActive = false }
            .task { if !model.busy { await model.reconcile() } }
    }
    private func findOrCancel() {
        if model.detecting { model.cancelDetection() }
        else if let domain { model.findAvailableRoutes(domainID:domain.id) }
    }
    private func openManagement() {
        if let domain, model.selectedDomainID != domain.id { model.select(domain.id) }
        openWindow(id:"main"); NSApp.activate(ignoringOtherApps:true)
    }
    private func openSettings() { openManagement(); model.showSettings = true }
    private func addDomain() { openManagement(); model.showAddDomain = true }
}

struct QuickConfirmation:View {
    @EnvironmentObject var model:AppModel
    let transaction:PendingUITransaction
    var body:some View {
        VStack(alignment:.leading,spacing:GraphiteMetrics.scaled(6)) {
            Text(transaction.title).font(.system(size:GraphiteMetrics.scaled(13),weight:.semibold)).fixedSize(horizontal:false,vertical:true)
            ScrollView {
                Text(transaction.preview.diff.isEmpty ? "规则无变化" : transaction.preview.diff)
                    .font(.system(.caption,design:.monospaced)).textSelection(.enabled)
                    .frame(maxWidth:.infinity,alignment:.leading).fixedSize(horizontal:false,vertical:true).padding(GraphiteMetrics.scaled(10))
            }.frame(height:GraphiteMetrics.scaled(110)).graphitePanel().accessibilityIdentifier("quickDiff")
            Text("本机所有账号生效，退出后保留；切换后请重连客户端。").font(.caption2).foregroundStyle(Graphite.secondary)
            Text(model.serviceStatus).font(.caption2).foregroundStyle(Graphite.secondary)
            HStack {
                Button("返回",role:.cancel) { model.menuTransaction = nil }.buttonStyle(GraphiteButtonStyle()).accessibilityIdentifier("quickCancel")
                Spacer()
                Button("确认切换") { model.commit(transaction) }.buttonStyle(GraphiteButtonStyle(prominent:true))
                    .disabled(model.busy).accessibilityIdentifier("quickConfirm")
            }
        }
    }
}
