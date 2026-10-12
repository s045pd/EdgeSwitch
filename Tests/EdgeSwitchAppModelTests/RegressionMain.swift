import Foundation
import EdgeSwitchCore

/// Runs the actual AppModel without UI automation or an NSApplication event loop.
/// --ui-testing is mandatory: private temporary store, deterministic transport, apply denied.
@main struct AppModelRegressionMain {
    struct Failure:Error,CustomStringConvertible { let description:String }
    @MainActor static func require(_ condition:Bool,_ message:String) throws {
        if !condition { throw Failure(description:message) }
    }
    @MainActor static func settled(_ model:AppModel) async throws {
        try await Task.sleep(nanoseconds:60_000_000)
        let deadline = Date().addingTimeInterval(15)
        while model.busy && Date() < deadline { try await Task.sleep(nanoseconds:30_000_000) }
        try require(!model.busy,"AppModel exceeded the bounded test deadline")
    }
    @MainActor static func add(_ model:AppModel) async throws -> DomainRecord {
        try require(await model.addDomain(input:"wss://edgeswitch-check.example:8443/ws",note:""),"reserved domain could not be added")
        guard let domain = model.selectedDomain else { throw Failure(description:"added domain was not selected") }
        try require(domain.settings.mode == .websocket && domain.settings.port == 8443 && domain.settings.path == "/ws","WSS endpoint was not preserved")
        return domain
    }
    @MainActor static func find(_ model:AppModel,_ id:UUID) async throws {
        model.findAvailableRoutes(domainID:id); try await settled(model)
        try require(model.routeSearchStates[id]?.stage == .complete,"discovery did not complete")
    }
    @MainActor static func main() async {
        guard CommandLine.arguments.contains("--ui-testing"), let argument = CommandLine.arguments.first(where:{$0.hasPrefix("--case=")}) else { print("FAIL: only explicit --ui-testing --case is supported"); exit(2) }
        let name = String(argument.dropFirst(7))
        let allowedCases:Set<String> = ["domain-preview","manual","manual-dns-witness","manual-pool-collision","settings","repeat","cancel","all-failed","applied-disappeared"]
        guard allowedCases.contains(name) else { print("FAIL: unknown test case: \(name)"); exit(2) }
        do {
            let hosts = try Data(contentsOf:URL(fileURLWithPath:"/private/etc/hosts"))
            let model = AppModel(); try await settled(model)
            switch name {
            case "applied-disappeared":
                try require(model.domains.count == 1,"applied fixture missing its original domain")
                let domain = model.domains[0], undo = model.snapshot.undo
                try require(domain.desiredIPv4 == "104.19.1.1" && domain.candidates.first?.ip == "104.19.1.1","applied fixture missing original candidate")
                try require(model.selectedMapping?.ipv4 == "104.19.1.1","applied state was not read independently")
                try await find(model,domain.id)
                try require(model.selectedDomain?.candidates.contains(where:{$0.ip == "104.19.1.1"}) == false,"old automatic candidate accumulated")
                try require(model.selectedDomain?.desiredIPv4 == nil,"disappeared desired address was not cleaned")
                try require(model.selectedMapping?.ipv4 == "104.19.1.1" && model.snapshot.undo == undo && model.snapshot.pending == nil,"discovery altered applied state, undo or pending")
                model.prepareRestore(domainID:domain.id); try await settled(model)
                try require(model.pendingTransaction?.preview.before.mappings.first?.ipv4 == "104.19.1.1" && model.pendingTransaction?.preview.after.isEmpty == true,"disappeared applied address could not be restored in a preview")
                model.pendingTransaction = nil
            case "cancel":
                let domain = try await add(model); model.findAvailableRoutes(domainID:domain.id)
                try await Task.sleep(nanoseconds:60_000_000); model.cancelDetection(); try await settled(model)
                try require(model.routeSearchStates[domain.id]?.stage == .cancelled && model.availableRoutes(for:model.selectedDomain!).isEmpty,"cancelled search published healthy routes")
            default:
                let domain = try await add(model)
                if name == "manual" || name == "manual-dns-witness" || name == "manual-pool-collision" {
                    let ip = name == "manual" ? "8.8.8.8" : (name == "manual-dns-witness" ? "104.16.1.1" : "104.17.1.1")
                    try require(await model.addIPs(ip,domainID:domain.id),"manual fixture could not be saved")
                    model.detect(domainID:domain.id); try await settled(model)
                    try require(model.availableRoutes(for:model.selectedDomain!).isEmpty,"advanced-only results leaked into normal recommendations")
                }
                try await find(model,domain.id)
                let routes = model.availableRoutes(for:model.selectedDomain!)
                if name == "all-failed" {
                    try require(routes.isEmpty,"all-failed discovery incorrectly recommended an address")
                    try require(model.message.contains("3 个实测未通过"),"all-failed message omitted the actual failure count")
                } else if name == "manual-pool-collision" {
                    try require(routes.map(\.ip) == ["104.16.1.1"],"CDN-only collision promoted arbitrary manual address")
                    try require(model.message.contains("1 个实测未通过"),"failure count incorrectly included an excluded but healthy manual address")
                } else {
                    try require(routes.map(\.ip) == ["104.16.1.1","104.17.1.1"],"automatic discovery did not produce measured ranked routes")
                    if name == "manual-dns-witness" { try require(routes.first?.source == .manual,"independent DNS witness did not preserve the manual identity") }
                    if name == "settings" {
                        var settings = model.selectedDomain!.settings; settings.port = 9443; settings.path = "/changed"
                        try require(await model.saveSettings(settings,domainID:domain.id),"new settings could not be saved")
                        try require(model.availableRoutes(for:model.selectedDomain!).isEmpty,"settings change left old health evidence eligible")
                        try require(model.message.contains("旧结果已过期"),"settings invalidated health but left a misleading completed recommendation message")
                    } else if name == "repeat" {
                        let ids = Dictionary(uniqueKeysWithValues:model.selectedDomain!.candidates.map { ($0.ip,$0.id) })
                        try await find(model,domain.id)
                        try require(model.selectedDomain!.candidates.count == 3 && Dictionary(uniqueKeysWithValues:model.selectedDomain!.candidates.map { ($0.ip,$0.id) }) == ids,"repeated discovery accumulated candidates or changed stable IDs")
                    } else if name == "domain-preview" {
                        model.prepareAutomaticRoute(domainID:domain.id); try await settled(model)
                        guard let preview = model.pendingTransaction else { throw Failure(description:"automatic route had no explicit preview") }
                        try require(preview.preview.after.first?.ipv4 == "104.16.1.1","recommended preview targeted the wrong address")
                        model.commit(preview); try await settled(model)
                        try require(model.errorMessage?.contains("没有写入") == true,"UI test helper did not deny system apply")
                    }
                }
            }
            try require(hosts == Data(contentsOf:URL(fileURLWithPath:"/private/etc/hosts")),"REAL hosts changed during isolated AppModel test")
            print("PASS: \(name); actual AppModel lifecycle; real hosts unchanged; no public network or helper registration")
        } catch { print("FAIL: \(name): \(error)"); exit(1) }
    }
}
