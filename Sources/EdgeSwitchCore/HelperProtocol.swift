import Foundation
public enum HelperConstants {
    public static let appIdentifier = "com.edgeswitch.app", helperIdentifier = "com.edgeswitch.helper"
    public static let plistName = "com.edgeswitch.helper.plist", maximumRequestBytes = 65_536, maximumReplyBytes = 524_288
}
@objc public protocol EdgeSwitchHelperProtocol {
    func readManagedState(reply: @escaping (Data?, String?) -> Void)
    func previewMappings(_ request: Data, reply: @escaping (Data?, String?) -> Void)
    func applyMappings(_ request: Data, reply: @escaping (Data?, String?) -> Void)
    func lookupRequest(_ requestID: String, reply: @escaping (Data?, String?) -> Void)
    func retireUncommitted(_ request: Data, reply: @escaping (Data?, String?) -> Void)
    func refreshDNSCaches(reply: @escaping (Data?, String?) -> Void)
    func cancelServiceRemoval(_ token:String,reply:@escaping (Data?,String?)->Void)
    func canUnregister(_ token:String,reply: @escaping (Data?, String?) -> Void)
}
public enum HelperWire {
    public static func decodeRetirementRequest(_ data: Data) throws -> PendingRetirementRequest {
        guard data.count <= HelperConstants.maximumRequestBytes else { throw EdgeSwitchError.invalid("XPC 退役请求超过安全上限") }
        let retirement = try JSONDecoder().decode(PendingRetirementRequest.self, from: data)
        _ = try validateRequest(retirement.request)
        guard isDigest(retirement.beforeManagedDigest) else { throw EdgeSwitchError.invalid("XPC 退役请求的管理摘要无效") }
        return retirement
    }
    public static func decodeRequest(_ data: Data) throws -> ChangeRequest {
        guard data.count <= HelperConstants.maximumRequestBytes else { throw EdgeSwitchError.invalid("XPC 请求超过安全上限") }
        let r = try JSONDecoder().decode(ChangeRequest.self, from: data)
        return try validateRequest(r)
    }
    internal static func isDigest(_ digest: String) -> Bool {
        digest.utf8.count == 64 && digest.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
    private static func validateRequest(_ request: ChangeRequest) throws -> ChangeRequest {
        guard request.version == 1, isDigest(request.expectedDigest) else { throw EdgeSwitchError.invalid("XPC 请求版本/摘要无效") }
        _ = try HostsDocument.validateMappings(request.mappings); return request
    }
}
public struct RequestLookup: Codable, Sendable { public var receipt: ChangeReceipt?; public init(receipt:ChangeReceipt?) { self.receipt = receipt } }
public struct PendingRetirementRequest: Codable, Sendable {
    public var request: ChangeRequest; public var beforeManagedDigest: String
    public init(request: ChangeRequest, beforeManagedDigest: String) { self.request = request; self.beforeManagedDigest = beforeManagedDigest }
}
public struct PendingResolution: Codable, Sendable {
    public var state: ManagedState; public var retired: Bool; public var receipt: ChangeReceipt?
    public init(state: ManagedState, retired: Bool, receipt: ChangeReceipt? = nil) { self.state = state; self.retired = retired; self.receipt = receipt }
}
