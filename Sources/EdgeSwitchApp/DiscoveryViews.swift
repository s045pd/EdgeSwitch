import SwiftUI
import EdgeSwitchCore

struct DiscoveryDNSPicker:View {
    @EnvironmentObject var model:AppModel
    var identifier = "discoveryDNSPicker"
    var body:some View {
        HStack(spacing:4) {
            Text("DNS").foregroundStyle(Graphite.secondary)
            Picker("DNS",selection:$model.discoverySelection) {
                ForEach(DiscoveryDNSSelection.allCases,id:\.self) { selection in
                    Text(selection == .automatic ? "自动多源" : selection.label).tag(selection)
                }
            }.labelsHidden().pickerStyle(.menu).controlSize(.small).disabled(model.busy)
                .accessibilityIdentifier(identifier).help("\(model.discoverySelection.label)；只查询，不修改系统 DNS。")
        }.font(.system(size:10)).fixedSize()
    }
}

struct RouteSearchSummary:View {
    @EnvironmentObject var model:AppModel
    let domain:DomainRecord
    var compact = false
    var showsCancel = true
    @State private var showingDetails = false
    var body:some View {
        if let state = model.routeSearchStates[domain.id] {
            HStack(spacing:8) {
                if model.detecting && model.activeSearchDomainID == domain.id {
                    if showsCancel { ProgressView().controlSize(.small) }
                    Text(state.stage == .probing ? "实测 \(model.progress.done) / \(model.progress.total)" : state.stage.label)
                        .accessibilityIdentifier(compact ? "quickProbeProgress" : "probeProgress")
                    Spacer(minLength:0)
                    if showsCancel {
                        Button("取消") { model.cancelDetection() }.buttonStyle(GraphiteButtonStyle(compact:true)).accessibilityIdentifier("cancelRouteSearch")
                    }
                } else {
                    Text(state.stage.label).accessibilityIdentifier(compact ? "quickSearchSummary" : "routeSearchSummary")
                    Spacer(minLength:0)
                    Button { showingDetails.toggle() } label:{
                        HStack(spacing:4) { Text("\(model.availableRoutes(for:domain).count) 可用 / \(state.candidateIPs.count)"); Image(systemName:"info.circle") }
                    }.buttonStyle(.plain).accessibilityLabel("检测详情：\(state.candidateIPs.count) 候选，\(model.availableRoutes(for:domain).count) 可用，\(state.failedCandidateCount) 未通过")
                        .popover(isPresented:$showingDetails) {
                            VStack(alignment:.leading,spacing:8) {
                                Text(state.stage.label).font(.headline)
                                Text("\(state.candidateIPs.count) 候选 · \(model.availableRoutes(for:domain).count) 可用")
                                if state.stage == .complete {
                                    Text("\(state.failedCandidateCount) 个候选实测未通过")
                                        .accessibilityIdentifier(compact ? "quickFailedCandidateCount" : "failedCandidateCount")
                                }
                            }.font(.system(size:12)).padding(16).frame(width:250,alignment:.leading).graphiteAppearance()
                        }
                }
                if !state.warnings.isEmpty { DiscoveryWarningsButton(warnings:state.warnings,iconOnly:true) }
            }.font(.system(size:compact ? 10 : 11)).foregroundStyle(Graphite.secondary)
        }
    }
}

struct DiscoveryWarningsButton:View {
    let warnings:[String]
    var iconOnly = false
    @State private var showing = false
    var body:some View {
        Button { showing.toggle() } label:{
            HStack(spacing:4) {
                Image(systemName:"exclamationmark.triangle")
                if !iconOnly { Text("\(warnings.count) 条查询提示") }
            }
        }.buttonStyle(.plain).font(.caption2).foregroundStyle(Graphite.amber)
            .accessibilityLabel("\(warnings.count) 条查询提示").help(warnings.joined(separator:"\n"))
            .popover(isPresented:$showing) {
                VStack(alignment:.leading,spacing:10) {
                    Text("查询提示").font(.headline)
                    ForEach(Array(warnings.enumerated()),id:\.offset) { _,warning in
                        Text(warning).font(.caption).textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
                    }
                }.padding(14).frame(width:320).graphiteAppearance()
            }
    }
}

struct DiscoveryReportDetails:View {
    @EnvironmentObject var model:AppModel
    let domain:DomainRecord
    var body:some View {
        if let state = model.routeSearchStates[domain.id] {
            VStack(alignment:.leading,spacing:10) {
                Text(state.stage.label).font(.headline)
                Text("\(state.candidateIPs.count) 候选 · \(model.availableRoutes(for:domain).count) 可用")
                if state.stage == .complete { Text("\(state.failedCandidateCount) 个候选实测未通过").accessibilityIdentifier("failedCandidateCount") }
                ForEach(Array(state.warnings.enumerated()),id:\.offset) { _,warning in Text(warning).textSelection(.enabled) }
            }.font(.system(size:12))
        }
    }
}
