import SwiftUI
import EdgeSwitchCore

struct CandidateTable:View {
    @EnvironmentObject var model:AppModel
    let domain:DomainRecord
    var body:some View {
        VStack(alignment:.leading,spacing:5) {
            Text("候选 IP · \(domain.candidates.count)").font(.caption.weight(.medium))
            ScrollView {
                LazyVStack(spacing:1) {
                    ForEach(domain.candidates) { c in CandidateRow(candidate:c,mapping:model.selectedMapping,selection:Binding(get:{ model.selectedCandidateIDs.contains(c.id) },set:{ model.selectCandidate(c,on:$0) })) }
                }
            }.frame(height:min(240,CGFloat(max(2,domain.candidates.count))*80)).accessibilityIdentifier("candidateTable")
        }
    }
}
struct CandidateRow:View {
    let candidate:Candidate
    let mapping:HostMapping?
    @Binding var selection:Bool
    @State private var details = false
    func ms(_ value:Double?) -> String { value.map { String(format:"%.1f ms",$0) } ?? "不可用" }
    var body:some View {
        VStack(alignment:.leading,spacing:5) {
            HStack {
                Toggle(isOn:$selection) { Text(candidate.ip).font(.system(.callout,design:.monospaced)) }.toggleStyle(.checkbox).accessibilityIdentifier("candidate-\(candidate.ip)")
                Text("IPv\(IPValidator.family(candidate.ip))").font(.caption2).foregroundStyle(.secondary)
                Spacer()
                if mapping?.addresses.contains(candidate.ip) == true { Label("生效",systemImage:"checkmark.shield").font(.caption2) }
                Button { details.toggle() } label:{ Image(systemName:"info.circle") }.buttonStyle(.plain).help("查看全部检测指标与来源").accessibilityLabel("\(candidate.ip) 检测详情")
                    .popover(isPresented:$details) { detailsView.padding(14).frame(width:340) }
            }
            if let summary = candidate.result,let attempt = summary.latest {
                HStack(spacing:8) {
                    Text("TCP \(attempt.tcp.symbol) · TLS \(attempt.tls.symbol)\(attempt.webSocket.map { " · WS \($0.symbol)" } ?? "")")
                    Spacer(); Text(attempt.statusCode.map { "HTTP \($0)" } ?? "无 HTTP")
                }.font(.caption)
                HStack { Text(summary.stale ? "结果过期，请重测" : attempt.health.label); Spacer(); Text(String(format:"%.0f%%",summary.successRate*100)); Text("TTFB \(ms(summary.medianFirstByte))") }.font(.caption2).foregroundStyle(.secondary)
            } else { Text("\(candidate.source.label) · 尚未检测").font(.caption).foregroundStyle(.secondary) }
        }.padding(9).background(selection ? Color.accentColor.opacity(0.09) : Color.primary.opacity(0.035),in:RoundedRectangle(cornerRadius:6)).accessibilityElement(children:.contain)
    }
    var detailsView:some View {
        VStack(alignment:.leading,spacing:8) {
            Text(candidate.ip).font(.headline).textSelection(.enabled)
            Text("\(candidate.source.label) · 添加于 \(candidate.addedAt.formatted())").font(.caption)
            ForEach(Array((candidate.dnsSources ?? candidate.dns.map { [$0] } ?? []).enumerated()),id:\.offset) { _,dns in Text("公开 DNS：\(dns.resolver) · \(dns.recordType) · TTL \(dns.ttl.map(String.init) ?? "不可用") · \(dns.queriedAt.formatted())").font(.caption) }
            if let cdn = candidate.cdn { Text("官方目录：\(cdn.sourceURL)\n网段：\(cdn.cidr) · \(cdn.queriedAt.formatted())\n入口候选不是该域名的 DNS 记录，没有 DNS TTL").font(.caption).textSelection(.enabled) }
            if let summary = candidate.result,let a = summary.latest {
                Text("实际连接：\(a.connectedIP ?? "不可用")").textSelection(.enabled)
                Text("TCP \(a.tcp.symbol) / \(ms(a.tcpMilliseconds))\nTLS \(a.tls.symbol) / \(ms(a.tlsMilliseconds))\nHTTP \(a.statusCode.map(String.init) ?? "不可用") · \(a.health.label)\nWebSocket \(a.webSocket?.symbol ?? "未检测")\n首字节 \(ms(a.firstByteMilliseconds)) · 成功率 \(Int(summary.successRate*100))%\n最近：\(a.date.formatted())\(summary.stale ? "（过期）" : "")").font(.caption)
                if let error = a.error { Text(error).font(.caption).foregroundStyle(.secondary) }
                if let host = a.redirectHost { Text("重定向到 \(host)，未跟随").font(.caption) }
            } else { Text("暂无检测记录").font(.caption) }
        }
    }
}
struct VerificationSummary:View {
    let result:ProbeAttempt
    var body:some View {
        VStack(alignment:.leading,spacing:4) {
            Text("系统访问核验 · \(result.health.label)").font(.caption.weight(.medium))
            Text("实际 IP：\(result.connectedIP ?? "不可用") · TCP \(result.tcp.symbol) · TLS \(result.tls.symbol)\(result.webSocket.map { " · WS \($0.symbol)" } ?? "") · HTTP \(result.statusCode.map(String.init) ?? "不可用")").font(.caption).textSelection(.enabled)
            if let error = result.error { Text(error).font(.caption).foregroundStyle(.secondary) }
        }.padding(10).frame(maxWidth:.infinity,alignment:.leading).background(.quaternary.opacity(0.4),in:RoundedRectangle(cornerRadius:6))
    }
}
