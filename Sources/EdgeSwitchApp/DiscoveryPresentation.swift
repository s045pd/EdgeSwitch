import SwiftUI
import EdgeSwitchCore

enum RouteSearchStage:Equatable {
    case dns, catalog, probing, complete, cancelled, failed, expired
    var label:String {
        switch self {
        case .dns: return "查询 DNS"
        case .catalog: return "获取 CDN 候选"
        case .probing: return "检测线路"
        case .complete: return "检测完成"
        case .cancelled: return "已取消"
        case .failed: return "检测未完成"
        case .expired: return "结果已过期"
        }
    }
}
struct RouteSearchState {
    var stage:RouteSearchStage = .dns
    var candidateIPs = Set<String>()
    var dnsIPs = Set<String>()
    var warnings:[String] = []
    var cloudflareDetected = false
    var failedCandidateCount = 0
    var source = ""
    var completedAt:Date?
}

