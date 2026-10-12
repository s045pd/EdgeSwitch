import Foundation

public struct LocalConfigurationExpectation:Sendable {
    private let domains:[DomainRecord]
    public init(domains:[DomainRecord]) { self.domains = domains }
    public func validateCurrent(_ current:[DomainRecord]) throws {
        guard current == domains else { throw EdgeSwitchError.conflict("本地配置在预览后发生变化；未写入，请重新预览。新的域名、候选和检测设置不会被旧预览覆盖") }
    }
}
public struct DetectionContext:Sendable {
    private let captured:DomainRecord
    private let networkID:UUID
    public init(domain:DomainRecord,networkID:UUID) { captured = domain; self.networkID = networkID }
    public func isCurrent(domain:DomainRecord?,networkID:UUID) -> Bool {
        guard let domain else { return false }
        return networkID == self.networkID && domain.id == captured.id
            && domain.hostname == captured.hostname && domain.settings == captured.settings
    }
}
