import Foundation
import ServiceManagement
import EdgeSwitchCore

final class HelperService: NSObject, EdgeSwitchHelperProtocol {
    let engine: HostsTransactionEngine; let callerUID:UInt32
    init(engine: HostsTransactionEngine,callerUID:UInt32) { self.engine = engine; self.callerUID = callerUID }
    private func perform<T:Encodable & Sendable>(_ reply:@escaping (Data?,String?)->Void,_ work:@escaping @Sendable () async throws -> T) {
        Task { do { let value = try await work(); let data = try JSONEncoder().encode(value); guard data.count <= HelperConstants.maximumReplyBytes else { throw EdgeSwitchError.invalid("辅助进程结果超过上限") }; reply(data,nil) } catch { reply(nil,String(error.localizedDescription.prefix(2000))) } }
    }
    func readManagedState(reply:@escaping (Data?,String?)->Void) { perform(reply) { try await self.engine.readState() } }
    func previewMappings(_ request:Data,reply:@escaping (Data?,String?)->Void) {
        perform(reply) { let r = try HelperWire.decodeRequest(request); return try await self.engine.preview(r) }
    }
    func applyMappings(_ request:Data,reply:@escaping (Data?,String?)->Void) {
        perform(reply) { let r = try HelperWire.decodeRequest(request); return try await self.engine.apply(r) }
    }
    func lookupRequest(_ requestID:String,reply:@escaping (Data?,String?)->Void) {
        perform(reply) { guard requestID.utf8.count == 36, let id = UUID(uuidString:requestID) else { throw EdgeSwitchError.invalid("请求 ID 无效") }; return RequestLookup(receipt:try await self.engine.status(requestID:id)) }
    }
    func retireUncommitted(_ request:Data,reply:@escaping (Data?,String?)->Void) {
        perform(reply) { let r = try HelperWire.decodeRetirementRequest(request); return try await self.engine.retireUncommitted(r) }
    }
    func refreshDNSCaches(reply:@escaping (Data?,String?)->Void) {
        perform(reply) { await DNSCacheCommands.run() }
    }
    func canUnregister(_ token:String,reply:@escaping (Data?,String?)->Void) {
        perform(reply) { guard token.utf8.count == 36, let id = UUID(uuidString:token) else { throw EdgeSwitchError.invalid("移除请求 ID 无效") }; return try await self.engine.beginServiceRemoval(token:id,callerUID:self.callerUID) }
    }
    func cancelServiceRemoval(_ token:String,reply:@escaping (Data?,String?)->Void) {
        perform(reply) { guard token.utf8.count == 36, let id = UUID(uuidString:token) else { throw EdgeSwitchError.invalid("移除请求 ID 无效") }; return try await self.engine.cancelServiceRemoval(token:id,callerUID:self.callerUID) }
    }

}
final class ListenerDelegate: NSObject, NSXPCListenerDelegate {
    let engine: HostsTransactionEngine; let requirement: String
    init(engine:HostsTransactionEngine,requirement:String) { self.engine = engine; self.requirement = requirement }
    func listener(_ listener:NSXPCListener,shouldAcceptNewConnection connection:NSXPCConnection) -> Bool {
        connection.setCodeSigningRequirement(requirement) // Must be set once BEFORE resume; no insecure dev fallback.
        connection.exportedInterface = NSXPCInterface(with:EdgeSwitchHelperProtocol.self); connection.exportedObject = HelperService(engine:engine,callerUID:connection.effectiveUserIdentifier)
        connection.resume(); return true
    }
}
do {
    let team = try SigningPolicy.currentTeam(expectedIdentifier:HelperConstants.helperIdentifier)
    let requirement = try SigningPolicy.requirement(identifier:HelperConstants.appIdentifier,team:team)
    let engine = try HostsTransactionEngine.system()
    let delegate = ListenerDelegate(engine:engine,requirement:requirement)
    let listener = NSXPCListener(machServiceName:HelperConstants.helperIdentifier); listener.delegate = delegate; listener.resume()
    RunLoop.current.run()
} catch { fputs("EdgeSwitch helper refused startup: \(error.localizedDescription)\n",stderr); exit(1) }
