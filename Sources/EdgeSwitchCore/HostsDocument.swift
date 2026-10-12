import Foundation
import CryptoKit
public struct HostsDocument: Sendable {
    public static let begin = "# BEGIN EdgeSwitch Managed Hosts v1", end = "# END EdgeSwitch Managed Hosts v1"
    public static let appID = "# app=com.edgeswitch.app", separator = "# EdgeSwitch separator-added=1"
    public static let separatorPrefix = "# EdgeSwitch separator-prefix-sha256="
    private let original: Data
    private let blockRange: Range<Int>?
    public let mappings: [HostMapping]
    public let newline: String
    private struct Line { let text: String; let range: Range<Int>; let ending: Int }
    public init(data: Data) throws {
        guard data.count <= 1_048_576, !data.contains(0), String(data: data, encoding: .utf8) != nil else { throw EdgeSwitchError.invalid("hosts 不是受支持的有界 UTF-8 文本") }
        original = data
        let bytes = Array(data); var lines: [Line] = []; var start = 0
        for i in bytes.indices where bytes[i] == 10 {
            let cr = i > start && bytes[i-1] == 13
            lines.append(Line(text: String(decoding: bytes[start..<(cr ? i-1 : i)], as: UTF8.self), range: start..<(i+1), ending: cr ? 2 : 1)); start = i + 1
        }
        if start < bytes.count { lines.append(Line(text: String(decoding: bytes[start...], as: UTF8.self), range: start..<bytes.count, ending: 0)) }
        newline = lines.first(where: { $0.ending > 0 }).map { $0.ending == 2 ? "\r\n" : "\n" } ?? "\n"
        let markerLines = lines.indices.filter { lines[$0].text.contains("EdgeSwitch Managed Hosts") }
        guard markerLines.allSatisfy({ lines[$0].text == Self.begin || lines[$0].text == Self.end }) else { throw EdgeSwitchError.invalid("本应用 hosts 标记损坏或版本未知；已停止写入") }
        if markerLines.isEmpty { blockRange = nil; mappings = []; return }
        guard markerLines.count == 2, lines[markerLines[0]].text == Self.begin, lines[markerLines[1]].text == Self.end, markerLines[1] > markerLines[0] else { throw EdgeSwitchError.invalid("本应用 hosts 标记重复、不完整或顺序错误") }
        let first = markerLines[0], last = markerLines[1]; let middle = Array(lines[(first+1)..<last])
        guard middle.first?.text == Self.appID else { throw EdgeSwitchError.invalid("管理区块缺少稳定应用标识") }
        var parsed: [String: HostMapping] = [:]; var addedSeparator = false; var prefixDigest: String?
        for (index, line) in middle.enumerated() {
            if index == 0 { continue }
            if line.text == Self.separator {
                guard index == 1, !addedSeparator else { throw EdgeSwitchError.invalid("分隔标记损坏") }; addedSeparator = true; continue
            }
            if line.text.hasPrefix(Self.separatorPrefix) {
                let digest = String(line.text.dropFirst(Self.separatorPrefix.count))
                guard addedSeparator, index == 2, digest.count == 64, digest.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { throw EdgeSwitchError.invalid("分隔符所有权摘要损坏") }
                prefixDigest = digest; continue
            }
            let fields = line.text.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard fields.count == 2 else { throw EdgeSwitchError.invalid("管理区块存在未知/损坏内容") }
            let ip = try IPValidator.normalize(String(fields[0])), h = try DomainValidator.hostname(String(fields[1]))
            guard ip == String(fields[0]), h == String(fields[1]) else { throw EdgeSwitchError.invalid("管理规则不是规范格式") }
            var m = parsed[h] ?? HostMapping(hostname: h)
            if IPValidator.family(ip) == 4 { guard m.ipv4 == nil else { throw EdgeSwitchError.invalid("管理区块重复 IPv4 规则") }; m.ipv4 = ip }
            else { guard m.ipv6 == nil else { throw EdgeSwitchError.invalid("管理区块重复 IPv6 规则") }; m.ipv6 = ip }
            parsed[h] = m
        }
        var lower = lines[first].range.lowerBound
        if addedSeparator {
            guard first > 0, lines[first-1].ending > 0 else { throw EdgeSwitchError.invalid("拥有的换行分隔符缺失") }
            guard let prefixDigest else { throw EdgeSwitchError.invalid("分隔符缺少所有权摘要") }
            // If an external editor changed the prefix, its newline is not ours to remove.
            let candidate = lower - lines[first-1].ending
            if Self.digest(original.prefix(candidate)) == prefixDigest { lower = candidate }
        }
        blockRange = lower..<lines[last].range.upperBound
        mappings = parsed.values.sorted { $0.hostname < $1.hostname }
    }
    public static func digest(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
    public var state: ManagedState { ManagedState(digest: Self.digest(original), mappings: mappings, managedDigest: Self.digest(Data(Self.mappingText(mappings).utf8))) }
    public func replacing(with input: [HostMapping]) throws -> Data {
        let desired = try Self.validateMappings(input)
        try checkConflicts(for: Set(desired.map(\.hostname)))
        if desired == mappings { return original }
        let range = blockRange ?? original.count..<original.count
        let prefix = original.prefix(range.lowerBound), suffix = original.suffix(original.count-range.upperBound)
        if desired.isEmpty { return Data(prefix) + Data(suffix) }
        let needsSeparator = !prefix.isEmpty && prefix.last != 10
        var text = (needsSeparator ? newline : "") + Self.begin + newline + Self.appID + newline
        if needsSeparator { text += Self.separator + newline + Self.separatorPrefix + Self.digest(Data(prefix)) + newline }
        for m in desired { for ip in m.addresses { text += "\(ip)\t\(m.hostname)\(newline)" } }
        text += Self.end + newline
        return Data(prefix) + Data(text.utf8) + Data(suffix)
    }
    public func preview(_ request: ChangeRequest) throws -> ChangePreview {
        guard request.version == 1, request.expectedDigest == state.digest else { throw EdgeSwitchError.versionConflict }
        let afterData = try replacing(with: request.mappings), after = try HostsDocument(data: afterData).mappings
        let oldLines = Set(Self.mappingText(mappings).split(separator: "\n").map(String.init)), newLines = Set(Self.mappingText(after).split(separator: "\n").map(String.init))
        let removed = oldLines.subtracting(newLines).sorted().map { "- " + $0 }, added = newLines.subtracting(oldLines).sorted().map { "+ " + $0 }
        return ChangePreview(request: request, before: state, after: after, diff: (removed + added).joined(separator: "\n"))
    }
    public static func validateMappings(_ input: [HostMapping]) throws -> [HostMapping] {
        guard input.count <= ProbeLimits.maxDomains else { throw EdgeSwitchError.invalid("管理主机数超过 128") }
        let v = try input.map { try $0.validated() }
        guard Set(v.map(\.hostname)).count == v.count else { throw EdgeSwitchError.invalid("同一主机名存在重复映射") }
        return v.sorted { $0.hostname < $1.hostname }
    }
    public static func mappingText(_ input: [HostMapping]) -> String { input.sorted { $0.hostname < $1.hostname }.flatMap { m in m.addresses.map { "\($0)\t\(m.hostname)" } }.joined(separator: "\n") }
    private func checkConflicts(for hosts: Set<String>) throws {
        var outside = original
        if let range = blockRange { outside.removeSubrange(range) }
        let text = String(decoding: outside, as: UTF8.self)
        for line in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let content = line.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)[0]
            let f = content.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\r" })
            guard f.count >= 2 else { continue }
            for host in f.dropFirst() {
                let normalized = String(host).lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
                if hosts.contains(normalized) { throw EdgeSwitchError.conflict("\(normalized) 在本应用区块外已有 hosts 映射。请自行检查冲突，本应用不会改写外部规则") }
            }
        }
    }
}
