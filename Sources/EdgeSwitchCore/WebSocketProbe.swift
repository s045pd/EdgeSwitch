import Foundation
import CryptoKit
import Security

internal struct WebSocketRequest: Sendable {
    var command: ProcessCommand; var key: String; var metricsMarker: String
}
public struct WebSocketProbe: Sendable {
    private let execute: @Sendable (ProcessCommand) async throws -> ProcessResult
    private let checkSystemCurl: Bool
    public init() {
        checkSystemCurl = true
        execute = { command in
            try await BoundedProcess().run(command, stdoutLimit: ProbeLimits.maxOutputBytes - 4096,
                stderrLimit: 4096, deadline: ProbeLimits.requestTimeout + 0.5)
        }
    }
    internal init(execute: @escaping @Sendable (ProcessCommand) async throws -> ProcessResult, checkSystemCurl: Bool = false) {
        self.execute = execute; self.checkSystemCurl = checkSystemCurl
    }
    /// Tests only the RFC 6455 opening handshake, not proxy credentials or business traffic.
    public func probe(hostname: String, ip: String?, settings: ProbeSettings) async throws -> ProbeAttempt {
        try Task.checkCancellation()
        let request = try Self.request(hostname: hostname, ip: ip, settings: settings)
        if checkSystemCurl { try await CurlCapabilityGate.shared.check() }
        try Task.checkCancellation()
        let result = try await execute(request.command)
        try Task.checkCancellation()
        return Self.interpret(result, request: request, expectedIP: try ip.map(IPValidator.normalize), settings: settings)
    }
    internal static func expectedAccept(for key: String) -> String {
        // SHA-1 is mandated by RFC 6455 for this challenge response, not used for trust/signing.
        let input = Data((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").utf8)
        return Data(Insecure.SHA1.hash(data: input)).base64EncodedString()
    }
    internal static func request(hostname: String, ip: String?, settings: ProbeSettings, key: String? = nil) throws -> WebSocketRequest {
        var command = try ConnectivityProbe.command(hostname: hostname, ip: ip, settings: settings)
        let key = try key ?? freshKey()
        guard let decoded = Data(base64Encoded: key), decoded.count == 16, decoded.base64EncodedString() == key else {
            throw ValidationError.invalid("WebSocket 随机 challenge 无效")
        }
        // This random delimiter is local curl write-out, never a header sent to the server.
        let marker = "\nEDGESWITCH_WS_METRICS_\(UUID().uuidString)\n"
        if let i = command.arguments.firstIndex(of: "--write-out") { command.arguments[i + 1] = marker + "%{json}\n" }
        if let i = command.arguments.firstIndex(of: "--max-filesize") { command.arguments[i + 1] = "1024" }
        command.arguments += ["--dump-header", "-", "--header", "Upgrade: websocket", "--header", "Connection: Upgrade",
            "--header", "Sec-WebSocket-Key: \(key)", "--header", "Sec-WebSocket-Version: 13"]
        return WebSocketRequest(command: command, key: key, metricsMarker: marker)
    }
    private static func freshKey() throws -> String {
        var bytes = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, 16, &bytes) == errSecSuccess else {
            throw EdgeSwitchError.unavailable("无法生成 WebSocket 安全随机 challenge；未启动检测")
        }
        return Data(bytes).base64EncodedString()
    }
    internal static func interpret(_ result: ProcessResult, request: WebSocketRequest, expectedIP: String?, settings: ProbeSettings) -> ProbeAttempt {
        var attempt = ProbeAttempt(); attempt.webSocket = .unavailable
        if settings.scheme == .http { attempt.tls = .notApplicable }
        guard !result.stdoutTruncated, !result.stderrTruncated,
              let separator = result.stdout.range(of: Data(request.metricsMarker.utf8), options: .backwards) else {
            attempt.error = "WebSocket 响应或指标不完整/超出上限；没有把未验证握手判为健康"
            return attempt
        }
        let metrics = result.stdout.subdata(in: separator.upperBound..<result.stdout.endIndex)
        guard metrics.count <= 8192 else {
            attempt.error = "WebSocket 指标超出上限；未验证握手"; return attempt
        }
        var httpSettings = settings; httpSettings.expectedStatusCodes = [101]
        var metadata = result; metadata.stdout = metrics
        attempt = ConnectivityProbe.interpret(metadata, expectedIP: expectedIP, settings: httpSettings)
        attempt.webSocket = .unavailable
        guard attempt.tcp == .passed, attempt.http == .passed,
              settings.scheme == .http || attempt.tls == .passed else { return attempt }
        if let expectedIP, attempt.connectedIP != canonicalObservedAddress(expectedIP) { return attempt }
        let response: WebSocketResponse
        do { response = try WebSocketResponse.parse(result.stdout.subdata(in: result.stdout.startIndex..<separator.lowerBound)) }
        catch {
            attempt.webSocket = .failed; attempt.health = .unexpectedStatus
            attempt.error = "WebSocket 响应头格式无效、不完整或超出上限；未验证升级"
            return attempt
        }
        guard response.status == attempt.statusCode else {
            attempt.webSocket = .failed; attempt.health = .unexpectedStatus
            attempt.error = "WebSocket 响应头与 HTTP 指标不一致；未验证升级"; return attempt
        }
        guard response.status == 101 else {
            attempt.webSocket = .failed
            if attempt.health == .healthy { attempt.health = .unexpectedStatus }
            if attempt.error == nil { attempt.error = "HTTP \(response.status)；服务没有完成 WebSocket 升级" }
            return attempt
        }
        guard response.validUpgrade(expectedAccept: expectedAccept(for: request.key)) else {
            attempt.webSocket = .failed; attempt.health = .unexpectedStatus
            attempt.error = "101 未通过 Upgrade/Connection/challenge 校验，或返回了未请求的协议/扩展；未验证 WebSocket 握手"
            return attempt
        }
        // Curl may wait for bytes after a valid upgrade. Its ordinary max-time exit (28)
        // is not a failed opening handshake. Unknown transport exits or our outer hard
        // deadline are still ineligible; no application payload is needed or retained.
        guard !result.timedOut, [0, 28, 63].contains(result.exitCode) else {
            if attempt.error == nil { attempt.error = "WebSocket 检测进程未完整结束；不把未知传输错误判为握手健康" }
            attempt.health = .unreachable; return attempt
        }
        attempt.webSocket = .passed; attempt.health = .healthy; attempt.error = nil
        return attempt
    }
}

private struct WebSocketResponse {
    var status: Int
    var fields: [String: [String]]
    private static let maxHeaderBytes = 16_384, maxBlocks = 8, maxFields = 128
    private static let optionalWhitespace = CharacterSet(charactersIn: " \t")
    static func parse(_ bytes: Data) throws -> Self {
        guard !bytes.isEmpty, bytes.count <= maxHeaderBytes,
              bytes.allSatisfy({ $0 == 9 || $0 == 10 || $0 == 13 || $0 >= 32 && $0 != 127 }),
              let text = String(data: bytes, encoding: .isoLatin1) else { throw EdgeSwitchError.invalid("headers") }
        var blocks = text.components(separatedBy: "\r\n\r\n")
        guard blocks.last == "", (2...maxBlocks + 1).contains(blocks.count) else { throw EdgeSwitchError.invalid("headers") }
        blocks.removeLast()
        var parsed: [Self] = [], totalFields = 0
        for block in blocks {
            let lines = block.components(separatedBy: "\r\n")
            let start = lines[0].split(separator: " ", omittingEmptySubsequences: false)
            guard start.count >= 2, start[0] == "HTTP/1.1", start[1].utf8.count == 3,
                  start[1].utf8.allSatisfy({ (48...57).contains($0) }), let status = Int(start[1]),
                  (100...599).contains(status), !lines[0].contains("\n"), !lines[0].contains("\r") else { throw EdgeSwitchError.invalid("headers") }
            var fields: [String: [String]] = [:]
            for line in lines.dropFirst() {
                totalFields += 1
                guard totalFields <= maxFields, let colon = line.firstIndex(of: ":") else { throw EdgeSwitchError.invalid("headers") }
                let name = String(line[..<colon])
                let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: optionalWhitespace)
                guard !name.isEmpty, name.utf8.allSatisfy(isTokenByte), !value.contains("\n"), !value.contains("\r") else { throw EdgeSwitchError.invalid("headers") }
                fields[name.lowercased(), default: []].append(value)
            }
            parsed.append(Self(status: status, fields: fields))
        }
        guard let final = parsed.last,
              parsed.dropLast().allSatisfy({ (100...199).contains($0.status) && $0.status != 101 }) else { throw EdgeSwitchError.invalid("headers") }
        return final
    }
    func validUpgrade(expectedAccept: String) -> Bool {
        guard status == 101, let upgrade = fields["upgrade"], upgrade.count == 1,
              upgrade[0].lowercased() == "websocket", let connection = fields["connection"],
              let accept = fields["sec-websocket-accept"], accept.count == 1, accept[0] == expectedAccept,
              fields["sec-websocket-protocol"] == nil, fields["sec-websocket-extensions"] == nil else { return false }
        let tokens = connection.flatMap { $0.components(separatedBy: ",") }.map { $0.trimmingCharacters(in: Self.optionalWhitespace) }
        return tokens.allSatisfy { !$0.isEmpty && $0.utf8.allSatisfy(Self.isTokenByte) }
            && tokens.contains { $0.lowercased() == "upgrade" }
    }
    private static func isTokenByte(_ byte: UInt8) -> Bool {
        (48...57).contains(byte) || (65...90).contains(byte) || (97...122).contains(byte)
            || Array("!#$%&'*+-.^_`|~".utf8).contains(byte)
    }
}
