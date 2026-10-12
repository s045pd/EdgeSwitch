import Foundation
import Darwin

public struct NormalizedDomain: Equatable, Sendable { public let hostname: String; public let scheme: String?; public let port: Int?; public let path: String?; public let mode:ProbeMode? }
public enum ValidationError: Error, LocalizedError, Equatable {
    case invalid(String)
    public var errorDescription: String? { if case .invalid(let s) = self { return s }; return nil }
}
public enum DomainValidator {
    public static func parse(_ input: String) throws -> NormalizedDomain {
        guard !input.isEmpty, input.utf8.count <= 2048, input.utf8.allSatisfy({ $0 > 32 && $0 < 127 }), !input.contains("\\") else {
            throw ValidationError.invalid("请输入不含空格/控制字符的 ASCII 域名或合法 punycode；本版不转换 Unicode IDNA")
        }
        if input.contains("://") {
            guard let c = URLComponents(string: input), let inputScheme = c.scheme?.lowercased(), ["https", "http", "wss", "ws"].contains(inputScheme),
                  c.user == nil, c.password == nil, c.fragment == nil, let host = c.host,
                  c.port.map({ (1...65535).contains($0) }) ?? true else { throw ValidationError.invalid("仅接受无凭据、无片段的 HTTP(S) / WS(S) URL") }
            let scheme = ["https","wss"].contains(inputScheme) ? "https" : "http"
            let mode:ProbeMode = ["wss","ws"].contains(inputScheme) ? .websocket : .http
            let h = try hostname(host)
            let path = (c.percentEncodedPath.isEmpty ? "/" : c.percentEncodedPath) + (c.percentEncodedQuery.map { "?" + $0 } ?? "")
            var setting = ProbeSettings(); setting.path = path; setting.port = c.port ?? (scheme == "https" ? 443 : 80)
            _ = try setting.validated()
            return NormalizedDomain(hostname: h, scheme: scheme, port: c.port, path: path,mode:mode)
        }
        return NormalizedDomain(hostname: try hostname(input), scheme: nil, port: nil, path: nil,mode:nil)
    }
    public static func hostname(_ input: String) throws -> String {
        guard !input.isEmpty, input.utf8.allSatisfy({ $0 > 32 && $0 < 127 }) else { throw ValidationError.invalid("域名必须是 ASCII 或合法 punycode") }
        var h = input.lowercased(); if h.hasSuffix(".") { h.removeLast() }
        let labels = h.split(separator: ".", omittingEmptySubsequences: false)
        guard h.utf8.count <= 253, labels.count >= 2, !h.allSatisfy({ $0.isNumber || $0 == "." }) else { throw ValidationError.invalid("请输入完整主机名，不接受 IP、通配符或单标签名称") }
        for label in labels {
            let b = Array(label.utf8)
            func alnum(_ x: UInt8) -> Bool { (97...122).contains(x) || (48...57).contains(x) }
            guard !b.isEmpty, b.count <= 63, alnum(b.first!), alnum(b.last!), b.allSatisfy({ alnum($0) || $0 == 45 }),
                  !(b.count >= 4 && b[2] == 45 && b[3] == 45 && !label.hasPrefix("xn--")) else { throw ValidationError.invalid("域名标签无效") }
            if label.hasPrefix("xn--") { try validatePunycode(String(label.dropFirst(4))) }
        }
        return h
    }
    // Validate an existing A-label, never silently convert Unicode input to IDNA.
    private static func validatePunycode(_ payload: String) throws {
        func fail() throws -> Never { throw ValidationError.invalid("punycode 标签无效") }
        guard !payload.isEmpty else { try fail() }
        var output: [UInt32] = [], rest = payload[...]
        if let last = payload.lastIndex(of: "-") {
            output = payload[..<last].unicodeScalars.map(\.value); rest = payload[payload.index(after: last)...]
        }
        var n: UInt64 = 128, i: UInt64 = 0, bias: UInt64 = 72
        let bytes = Array(rest.utf8); var cursor = 0; var nonASCII = false
        func adapt(_ value: UInt64, _ count: UInt64, _ first: Bool) -> UInt64 {
            var d = first ? value / 700 : value / 2; d += d / count; var k: UInt64 = 0
            while d > 455 { d /= 35; k += 36 }; return k + (36 * d) / (d + 38)
        }
        while cursor < bytes.count {
            let old = i; var w: UInt64 = 1; var k: UInt64 = 36
            while true {
                guard cursor < bytes.count else { try fail() }; let c = bytes[cursor]; cursor += 1
                let digit: UInt64
                if (97...122).contains(c) { digit = UInt64(c - 97) } else if (48...57).contains(c) { digit = UInt64(c - 48 + 26) } else { try fail() }
                guard digit <= (UInt64.max - i) / w else { try fail() }; i += digit * w
                let t: UInt64 = k <= bias ? 1 : (k >= bias + 26 ? 26 : k - bias)
                if digit < t { break }; guard w <= UInt64.max / (36 - t), k < 1000 else { try fail() }; w *= 36 - t; k += 36
            }
            let count = UInt64(output.count + 1); bias = adapt(i - old, count, old == 0)
            guard i / count <= 0x10ffff - n else { try fail() }; n += i / count; i %= count
            guard let scalar = UnicodeScalar(UInt32(n)), n >= 128, !CharacterSet.controlCharacters.contains(scalar), !CharacterSet.whitespacesAndNewlines.contains(scalar), ![0x200b, 0x200c, 0x200d, 0x202e, 0xfeff].contains(n) else { try fail() }
            output.insert(UInt32(n), at: Int(i)); nonASCII = true; i += 1
            guard output.count <= 63 else { try fail() }
        }
        guard nonASCII else { try fail() }
    }
}
public enum IPValidator {
    public static func family(_ input: String) -> Int { input.contains(":") ? 6 : 4 }
    public static func normalize(_ input: String) throws -> String {
        guard !input.isEmpty, input.utf8.count <= 45, input.utf8.allSatisfy({ $0 > 32 && $0 < 127 }), !input.contains("%") else { throw ValidationError.invalid("IP 包含非法字符") }
        var addr4 = in_addr(), addr6 = in6_addr(); var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        if input.withCString({ inet_pton(AF_INET, $0, &addr4) }) == 1 {
            let bytes = withUnsafeBytes(of: addr4) { Array($0) }
            guard isPublicV4(bytes) else { throw ValidationError.invalid("默认仅接受公网 IP：已排除私网、保留、文档、回环等地址") }
            _ = inet_ntop(AF_INET, &addr4, &text, socklen_t(text.count)); let canonical = String(cString: text)
            guard canonical == input else { throw ValidationError.invalid("IPv4 不接受前导零或非规范数字形式") }; return canonical
        }
        if input.withCString({ inet_pton(AF_INET6, $0, &addr6) }) == 1 {
            let b = withUnsafeBytes(of: addr6) { Array($0) }
            guard (b[0] & 0xe0) == 0x20,
                  !(b[0] == 0x20 && b[1] == 0x01 && ((b[2] == 0x0d && b[3] == 0xb8) || (b[2] < 2))),
                  !(b[0] == 0x20 && b[1] == 0x02), !(b[0] == 0x3f && b[1] == 0xff && b[2] < 0x10) else { throw ValidationError.invalid("IPv6 不是受支持的公网单播地址") }
            _ = inet_ntop(AF_INET6, &addr6, &text, socklen_t(text.count)); return String(cString: text).lowercased()
        }
        throw ValidationError.invalid("IPv4 / IPv6 格式无效")
    }
    private static func isPublicV4(_ b: [UInt8]) -> Bool {
        let a = b[0], c = b[1], d = b[2]
        if a == 0 || a == 10 || a == 127 || a >= 224 { return false }
        if a == 100 && (64...127).contains(c) || a == 169 && c == 254 || a == 172 && (16...31).contains(c) || a == 192 && c == 168 { return false }
        if a == 192 && c == 0 && (d == 0 || d == 2) || a == 192 && c == 88 && d == 99 || a == 198 && (c == 18 || c == 19) || a == 198 && c == 51 && d == 100 || a == 203 && c == 0 && d == 113 { return false }
        return true
    }
    public static func batch(_ input: String) throws -> [String] {
        guard input.utf8.count <= 8192 else { throw ValidationError.invalid("IP 输入过长") }
        let parts = input.components(separatedBy: CharacterSet(charactersIn: ",;\n\r\t ")).filter { !$0.isEmpty }
        guard !parts.isEmpty, parts.count <= 128 else { throw ValidationError.invalid("请粘贴小规模 IP 列表（至多 64 个候选）") }
        var seen = Set<String>(), result: [String] = []
        for p in parts { let ip = try normalize(p); if seen.insert(ip).inserted { result.append(ip) } }
        guard result.count <= ProbeLimits.maxCandidates else { throw ValidationError.invalid("候选列表上限为 64") }; return result
    }
}
