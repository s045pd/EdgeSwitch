import XCTest
@testable import EdgeSwitchCore
final class HostsDocumentTests: XCTestCase {
    let rule = HostMapping(hostname: "example.com", ipv4: "1.1.1.1", ipv6: "2606:4700::1111")
    func testRoundTripEmptyCRLFNoFinalNewlineAndUntouchedOutside() throws {
        for source in ["", "# untouched\n127.0.0.1 localhost\n", "# windows\r\n127.0.0.1 localhost\r\n", "# no final newline", "# line\r\nlast line"] {
            let bytes = Data(source.utf8); let doc = try HostsDocument(data: bytes)
            let updated = try doc.replacing(with: [rule]); XCTAssertEqual(try HostsDocument(data: updated).mappings, [rule])
            XCTAssertEqual(try HostsDocument(data: updated).replacing(with: []), bytes)
        }
    }
    func testReplaceBothFamiliesAndPreserveExternalEdits() throws {
        let bytes = try HostsDocument(data: Data("127.0.0.1 localhost\n".utf8)).replacing(with: [rule]) + Data("9.9.9.9 other.example # user added\n".utf8)
        let changed = try HostsDocument(data: bytes).replacing(with: [HostMapping(hostname: "example.com", ipv4: "8.8.8.8")])
        XCTAssertEqual(try HostsDocument(data: changed).mappings.first?.ipv6, nil)
        XCTAssertTrue(String(decoding: changed, as: UTF8.self).hasSuffix("9.9.9.9 other.example # user added\n"))
        XCTAssertFalse(String(decoding: changed, as: UTF8.self).contains("2606:4700"))
    }
    func testConflictAliasesCaseTrailingDotAndExactMatch() throws {
        for line in ["8.8.8.8 example.com\n", "8.8.8.8 x.com EXAMPLE.COM. # note\n"] {
            XCTAssertThrowsError(try HostsDocument(data: Data(line.utf8)).replacing(with: [rule]))
        }
        XCTAssertNoThrow(try HostsDocument(data: Data("8.8.8.8 www.example.com\n".utf8)).replacing(with: [rule]))
    }
    func testRejectsDamagedDuplicateAndInjectedManagedContent() throws {
        let valid = try HostsDocument(data: Data()).replacing(with: [rule]); let s = String(decoding: valid, as: UTF8.self)
        for corrupt in [HostsDocument.begin, HostsDocument.end, s+s, s.replacingOccurrences(of: HostsDocument.end, with: "# END EdgeSwitch Managed Hosts v2"), s.replacingOccurrences(of: "# app=com.edgeswitch.app", with: "# unknown"), s.replacingOccurrences(of: "1.1.1.1\texample.com", with: "1.1.1.1\texample.com extra.com")] {
            XCTAssertThrowsError(try HostsDocument(data: Data(corrupt.utf8)), corrupt)
        }
    }
    func testPreviewCASDiffAndDuplicateRequests() throws {
        let d = try HostsDocument(data: Data()); let req = ChangeRequest(expectedDigest: d.state.digest, mappings: [rule])
        XCTAssertTrue(try d.preview(req).diff.contains("+ 1.1.1.1\texample.com"))
        XCTAssertThrowsError(try d.preview(ChangeRequest(expectedDigest: "old", mappings: [rule])))
        XCTAssertThrowsError(try d.replacing(with: [rule,rule]))
    }
}
extension HostsDocumentTests {
    func testExternalInsertedPrefixLineKeepsItsNewline() throws {
        let updated = try HostsDocument(data:Data("# original without newline".utf8)).replacing(with:[rule])
        let text = String(decoding:updated,as:UTF8.self).replacingOccurrences(of:HostsDocument.begin,with:"# external insertion\n"+HostsDocument.begin)
        let restored = try HostsDocument(data:Data(text.utf8)).replacing(with:[])
        XCTAssertEqual(String(decoding:restored,as:UTF8.self),"# original without newline\n# external insertion\n")
    }
}
