import SwiftUI
import EdgeSwitchCore

enum RouteText {
    static func configuration(_ settings:ProbeSettings) -> String {
        let scheme = settings.mode == .websocket ? (settings.scheme == .https ? "WSS" : "WS") : settings.scheme.rawValue.uppercased()
        return "\(scheme) · \(settings.port) · \(settings.path)\(settings.scheme == .http ? " · 无 TLS" : "")"
    }
    static func source(_ candidate:Candidate) -> String {
        if candidate.cdn != nil && candidate.dns == nil { return "Cloudflare" }
        if candidate.dns != nil || candidate.source == .dns { return "DNS" }
        return candidate.source.label
    }
    static func milliseconds(_ value:Double?) -> String { value.map { String(format:"%.0f ms",$0) } ?? "—" }
    static func role(recommended:Bool,active:Bool) -> String {
        active ? (recommended ? "当前 · 推荐" : "当前线路") : (recommended ? "推荐线路" : "备用线路")
    }
}

struct CurrentRouteLabel:View {
    let mapping:HostMapping?
    let known:Bool
    var compact = false
    // Only current automatically verified routes are supplied as health evidence.
    var evidence:[Candidate] = []
    private var healthy:Bool { mapping.map { !$0.addresses.isEmpty && $0.addresses.allSatisfy { ip in evidence.contains { $0.ip == ip } } } ?? false }
    private var latency:Double? { guard let mapping,mapping.addresses.count == 1 else { return nil }; return evidence.first { $0.ip == mapping.addresses[0] }?.result?.medianFirstByte }
    var body:some View {
        HStack(spacing:GraphiteMetrics.scaled(4)) {
            if mapping != nil {
                Circle().fill(healthy ? Graphite.green : Graphite.blue).frame(width:GraphiteMetrics.scaled(7),height:GraphiteMetrics.scaled(7)).frame(width:GraphiteMetrics.scaled(12))
            } else {
                Image(systemName:known ? "globe" : "exclamationmark.circle").font(.system(size:GraphiteMetrics.scaled(10)))
                    .foregroundStyle(known ? Graphite.secondary : Graphite.amber).frame(width:GraphiteMetrics.scaled(12))
            }
            Text(compact ? "当前" : "当前使用：").font(.system(size:GraphiteMetrics.scaled(10.5)))
            Text(mapping?.addresses.joined(separator:" + ") ?? (known ? "系统解析" : "规则未知"))
                .font(.system(size:GraphiteMetrics.scaled(10.5),design:mapping == nil ? .default : .monospaced))
                .lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                .help(mapping?.addresses.joined(separator:" + ") ?? (known ? "无本应用覆盖" : "请重新对账"))
            if !compact,let latency { Text(RouteText.milliseconds(latency)).font(.system(size:GraphiteMetrics.scaled(10))).foregroundStyle(Graphite.secondary).monospacedDigit() }
            Spacer(minLength:GraphiteMetrics.scaled(0))
        }.accessibilityElement(children:.combine)
    }
}

struct RouteIdentity:View {
    let recommended:Bool
    let active:Bool
    var body:some View {
        Image(systemName:active ? "checkmark.circle.fill" : (recommended ? "star.fill" : "circle"))
            .font(.system(size:GraphiteMetrics.scaled(13),weight:.regular))
            .foregroundStyle(active || recommended ? Graphite.blue : Graphite.secondary)
            .frame(width:GraphiteMetrics.scaled(16)).accessibilityLabel(RouteText.role(recommended:recommended,active:active))
            .help(RouteText.role(recommended:recommended,active:active))
    }
}

struct MainRouteHeader:View {
    var body:some View {
        HStack(spacing:GraphiteMetrics.scaled(6)) {
            Text("线路").frame(width:GraphiteMetrics.scaled(16),alignment:.leading).hidden()
            Text("IP 地址").frame(maxWidth:.infinity,alignment:.leading)
            Text("来源").frame(width:GraphiteMetrics.scaled(62),alignment:.leading)
            Text("延迟").frame(width:GraphiteMetrics.scaled(42),alignment:.leading).help("首字节中位数")
            Text("操作").frame(width:GraphiteMetrics.scaled(44),alignment:.center)
        }.font(.system(size:GraphiteMetrics.scaled(10))).foregroundStyle(Graphite.secondary)
            .padding(.horizontal,GraphiteMetrics.scaled(8)).frame(height:GraphiteMetrics.scaled(18)).background(Color.white.opacity(0.025))
    }
}

struct MainRouteRow:View {
    let candidate:Candidate
    let recommended:Bool
    let active:Bool
    let disabled:Bool
    let switchAction:() -> Void
    @State private var hovered = false
    @FocusState private var actionFocused:Bool
    var body:some View {
        HStack(spacing:GraphiteMetrics.scaled(6)) {
            RouteIdentity(recommended:recommended,active:active)
            Text(candidate.ip).font(.system(size:GraphiteMetrics.scaled(11),design:.monospaced))
                .lineLimit(1).truncationMode(.middle).frame(maxWidth:.infinity,alignment:.leading).textSelection(.enabled).help(candidate.ip)
            Text(active ? "本机覆盖" : RouteText.source(candidate)).font(.system(size:GraphiteMetrics.scaled(10.5))).lineLimit(1).frame(width:GraphiteMetrics.scaled(62),alignment:.leading)
            Text(RouteText.milliseconds(candidate.result?.medianFirstByte))
                .font(.system(size:GraphiteMetrics.scaled(10.5),weight:.medium)).monospacedDigit().foregroundStyle(Graphite.green).frame(width:GraphiteMetrics.scaled(42),alignment:.leading)
                .help("可用 · 首字节中位数；\(candidate.result?.healthyCount ?? 0)/\(candidate.result?.attempts.count ?? 0) 次通过")
                .accessibilityLabel("可用，首字节中位数 \(RouteText.milliseconds(candidate.result?.medianFirstByte))")
            Button(action:switchAction) { Text(recommended || hovered || actionFocused ? "切换…" : "—") }
                .buttonStyle(GraphiteRouteButtonStyle(prominent:recommended,visible:recommended || hovered || actionFocused))
                .disabled(disabled).focused($actionFocused).help("切换至 \(candidate.ip)…")
                .accessibilityIdentifier(recommended ? "applyRecommended" : "route-\(candidate.ip)")
                .accessibilityLabel("切换至\(RouteText.role(recommended:recommended,active:active))，\(candidate.ip)")
        }.padding(.horizontal,GraphiteMetrics.scaled(8)).frame(height:GraphiteMetrics.scaled(28))
            .background(hovered ? Color.white.opacity(0.025) : Color.clear)
            .contentShape(Rectangle()).onHover { hovered = $0 }.accessibilityElement(children:.contain)
    }
}

/// An applied mapping is not automatically a healthy candidate. No synthetic probe result.
struct CurrentMappingRow:View {
    let address:String
    var compact = false
    var evidence:Candidate?
    var body:some View {
        if compact {
            HStack(spacing:GraphiteMetrics.scaled(4)) {
                RouteIdentity(recommended:false,active:true)
                VStack(alignment:.leading,spacing:GraphiteMetrics.scaled(1)) {
                    Text(address).font(.system(size:GraphiteMetrics.scaled(10.5),design:.monospaced)).lineLimit(1).truncationMode(.middle).help(address)
                    HStack(spacing:GraphiteMetrics.scaled(4)) {
                        Text("本机覆盖").foregroundStyle(Graphite.secondary)
                        Text(evidence.map { RouteText.milliseconds($0.result?.medianFirstByte) } ?? "待验证")
                            .foregroundStyle(evidence == nil ? Graphite.secondary : Graphite.green)
                    }.font(.system(size:GraphiteMetrics.scaled(9.5))).lineLimit(1)
                }.frame(maxWidth:.infinity,alignment:.leading)
                Text("—").foregroundStyle(Graphite.secondary).frame(width:GraphiteMetrics.scaled(40))
            }.padding(.horizontal,GraphiteMetrics.scaled(8)).frame(height:GraphiteMetrics.scaled(32)).accessibilityElement(children:.combine)
        } else {
            HStack(spacing:GraphiteMetrics.scaled(6)) {
                RouteIdentity(recommended:false,active:true)
                Text(address).font(.system(size:GraphiteMetrics.scaled(11),design:.monospaced)).lineLimit(1).truncationMode(.middle)
                    .frame(maxWidth:.infinity,alignment:.leading).textSelection(.enabled).help(address)
                Text("本机覆盖").font(.system(size:GraphiteMetrics.scaled(10.5))).foregroundStyle(Graphite.secondary).frame(width:GraphiteMetrics.scaled(62),alignment:.leading)
                Text(evidence.map { RouteText.milliseconds($0.result?.medianFirstByte) } ?? "待验证").font(.system(size:GraphiteMetrics.scaled(10.5))).monospacedDigit()
                    .foregroundStyle(evidence == nil ? Graphite.secondary : Graphite.green).frame(width:GraphiteMetrics.scaled(42),alignment:.leading)
                Text("—").foregroundStyle(Graphite.secondary).frame(width:GraphiteMetrics.scaled(44))
            }.padding(.horizontal,GraphiteMetrics.scaled(8)).frame(height:GraphiteMetrics.scaled(28)).accessibilityElement(children:.combine)
        }
    }
}

struct MenuRouteRow:View {
    let candidate:Candidate
    let recommended:Bool
    let active:Bool
    let disabled:Bool
    let switchAction:() -> Void
    @State private var hovered = false
    @FocusState private var actionFocused:Bool
    var body:some View {
        HStack(spacing:GraphiteMetrics.scaled(4)) {
            RouteIdentity(recommended:recommended,active:active)
            VStack(alignment:.leading,spacing:GraphiteMetrics.scaled(1)) {
                Text(candidate.ip).font(.system(size:GraphiteMetrics.scaled(10.5),design:.monospaced))
                    .lineLimit(1).truncationMode(.middle).textSelection(.enabled).help(candidate.ip)
                HStack(spacing:GraphiteMetrics.scaled(4)) {
                    Text(active ? "本机覆盖" : RouteText.source(candidate)).foregroundStyle(Graphite.secondary)
                    Text(RouteText.milliseconds(candidate.result?.medianFirstByte)).monospacedDigit().foregroundStyle(Graphite.green)
                        .help("可用 · 首字节中位数；\(candidate.result?.healthyCount ?? 0)/\(candidate.result?.attempts.count ?? 0) 次通过")
                }.font(.system(size:GraphiteMetrics.scaled(9.5))).lineLimit(1)
            }.frame(maxWidth:.infinity,alignment:.leading)
            Button(action:switchAction) { Text(recommended || hovered || actionFocused ? "切换…" : "—") }
                .buttonStyle(GraphiteRouteButtonStyle(prominent:recommended,visible:recommended || hovered || actionFocused,width:GraphiteMetrics.scaled(40)))
                .disabled(disabled).focused($actionFocused).help("切换至 \(candidate.ip)…")
                .accessibilityIdentifier(recommended ? "quickApplyRecommended" : "quickApply-\(candidate.ip)")
                .accessibilityLabel("切换至\(RouteText.role(recommended:recommended,active:active))，\(candidate.ip)")
        }.padding(.horizontal,GraphiteMetrics.scaled(8)).frame(height:GraphiteMetrics.scaled(32))
            .background(recommended || hovered ? Color.white.opacity(0.035) : Color.clear)
            .contentShape(Rectangle()).onHover { hovered = $0 }.accessibilityElement(children:.contain)
    }
}

struct RouteProbeSummary:View {
    let candidate:Candidate
    var body:some View {
        if let result = candidate.result?.latest {
            HStack(spacing:GraphiteMetrics.scaled(8)) {
                ProbeLayerValue(title:"TCP",state:result.tcp,detail:RouteText.milliseconds(result.tcpMilliseconds))
                ProbeLayerValue(title:"TLS",state:result.tls,detail:RouteText.milliseconds(result.tlsMilliseconds))
                ProbeLayerValue(title:result.webSocket == nil ? "HTTP" : "WebSocket",state:result.webSocket ?? result.http,detail:result.statusCode.map { "HTTP \($0)" } ?? "—")
                Spacer(minLength:GraphiteMetrics.scaled(0))
                Text(RouteText.milliseconds(candidate.result?.medianFirstByte)).font(.system(size:GraphiteMetrics.scaled(10.5),weight:.medium)).monospacedDigit()
                    .help("\(candidate.ip) · 首字节中位数").accessibilityLabel("首字节中位数 \(RouteText.milliseconds(candidate.result?.medianFirstByte))")
            }.padding(.horizontal,GraphiteMetrics.scaled(8)).frame(height:GraphiteMetrics.scaled(28)).graphitePanel()
        }
    }
}

private struct ProbeLayerValue:View {
    let title:String
    let state:LayerState
    let detail:String
    private var status:String { switch state { case .passed:return "通过"; case .failed:return "失败"; case .notApplicable:return "不适用"; case .unavailable:return "未检测" } }
    var body:some View {
        HStack(spacing:GraphiteMetrics.scaled(4)) {
            Image(systemName:state == .passed ? "checkmark.circle.fill" : (state == .failed ? "xmark.circle.fill" : "minus.circle"))
                .font(.system(size:GraphiteMetrics.scaled(11))).foregroundStyle(state == .passed ? Graphite.green : (state == .failed ? Color.red : Graphite.secondary))
            Text(title).font(.system(size:GraphiteMetrics.scaled(10.5)))
        }.help("\(title)：\(status) · \(detail)").accessibilityElement(children:.ignore).accessibilityLabel("\(title)，\(status)，\(detail)")
    }
}
