import XCTest
import Foundation
import Darwin
@testable import EdgeSwitchCore

final class DiscoveryTests: XCTestCase {
    private let date = Date(timeIntervalSince1970: 1_700_000_000)

    func testSelectionDefaultsToTwoExplicitPublicResolvers() {
        XCTAssertEqual(DiscoveryDNSSelection.automatic.resolvers, [.google, .cloudflare])
        XCTAssertEqual(DiscoveryDNSSelection.google.resolvers, [.google])
        XCTAssertEqual(DiscoveryDNSSelection.cloudflare.resolvers, [.cloudflare])
        XCTAssertEqual(DiscoveryDNSSelection.allCases.count, 3)
        XCTAssertFalse(DiscoveryDNSSelection.automatic.label.isEmpty)
    }

    func testMultiSourcePartialFamilyFailureKeepsPublicRecordsAndAllProvenance() async throws {
        let date = date, phases = DiscoveryPhaseRecorder()
        let service = CandidateDiscoveryService(queryFamily: { _, type, resolver, _ in
            if resolver == .cloudflare && type == "AAAA" { throw EdgeSwitchError.unavailable("fixture AAAA failure") }
            if type == "AAAA" {
                return [Candidate(ip: "2001:4860:4860:0:0:0:0:8888", source: .dns,
                    dns: DNSMetadata(resolver: resolver.label, queriedAt: date, recordType: type, ttl: 90))]
            }
            return [Candidate(ip: "8.8.8.8", source: .dns,
                dns: DNSMetadata(resolver: resolver.label, queriedAt: date, recordType: type, ttl: resolver == .google ? 60 : 120)),
                Candidate(ip: "127.0.0.1", source: .dns), Candidate(ip: "198.18.0.1", source: .dns)]
        }, catalog: { _ in try Self.directory(at: date) }, now: { date })
        let report = try await service.discover(hostname: "Example.COM.", selection: .automatic) { phases.record($0) }
        XCTAssertEqual(report.candidates.map(\.ip), ["8.8.8.8", "2001:4860:4860::8888"])
        XCTAssertEqual(report.candidates[0].dnsSources?.map(\.resolver), [DNSResolver.google.label, DNSResolver.cloudflare.label])
        XCTAssertEqual(report.candidates[0].dnsSources?.map(\.ttl), [60, 120])
        XCTAssertEqual(report.candidates[0].dns?.queriedAt, date)
        XCTAssertTrue(report.warnings.contains { $0.contains("Cloudflare") && $0.contains("AAAA") })
        XCTAssertFalse(report.cloudflareDetected)
        XCTAssertEqual(phases.values, [.dns, .catalog])
    }

    func testOneResolverFailureDoesNotDiscardSuccessfulOtherResolver() async throws {
        let date = date
        let service = CandidateDiscoveryService(queryFamily: { _, type, resolver, _ in
            if resolver == .google { throw EdgeSwitchError.unavailable("fixture resolver unavailable") }
            return type == "A" ? [Candidate(ip: "8.8.4.4", source: .dns)] : []
        }, catalog: { _ in try Self.directory(at: date) }, now: { date })
        let report = try await service.discover(hostname: "example.com", selection: .automatic) { _ in }
        XCTAssertEqual(report.candidates.map(\.ip), ["8.8.4.4"])
        XCTAssertEqual(report.warnings.filter { $0.contains("Google") }.count, 2)
    }

    func testAllFailureAndEmptyPublicDNSAreExplicitErrors() async {
        let date = date
        for empty in [false, true] {
            let service = CandidateDiscoveryService(queryFamily: { _, _, _, _ in
                if empty { return [] }
                throw EdgeSwitchError.unavailable("fixture transport failure")
            }, catalog: { _ in try Self.directory(at: date) }, now: { date })
            do { _ = try await service.discover(hostname: "example.com", selection: .automatic) { _ in }; XCTFail("Must not invent fallback IPs") }
            catch { XCTAssertFalse(error is CancellationError); XCTAssertTrue(error.localizedDescription.contains("DNS")) }
        }
    }

    func testDNSCapacityExceededEvenIfAnotherResolverSucceeded() async {
        let date = date
        let service = CandidateDiscoveryService(queryFamily: { _, type, resolver, _ in
            guard type == "A" else { return [] }
            return (1...(resolver == .google ? 65 : 1)).map { Candidate(ip: "8.8.8.\($0)", source: .dns) }
        }, catalog: { _ in try Self.directory(at: date) }, now: { date })
        do { _ = try await service.discover(hostname: "example.com", selection: .automatic) { _ in }; XCTFail("DNS overflow must not be silently clipped") }
        catch { XCTAssertTrue(error.localizedDescription.contains("64")) }
    }

    func testDNSBoundedConcurrencyAndCancellationDrainAllStartedChildren() async throws {
        let tracker = DiscoveryConcurrencyTracker(), date = date
        let service = CandidateDiscoveryService(queryFamily: { _, _, _, _ in
            try await tracker.wait(); return []
        }, catalog: { _ in try Self.directory(at: date) }, now: { date })
        let task = Task { try await service.discover(hostname: "example.com", selection: .automatic) { _ in } }
        for _ in 0..<100 {
            if await tracker.counts().started == 4 { break }
            try await Task.sleep(nanoseconds: 1_000_000)
        }
        task.cancel()
        do { _ = try await task.value; XCTFail("Cancellation was swallowed") }
        catch is CancellationError {} catch { XCTFail("Unexpected: \(error)") }
        let counts = await tracker.counts()
        XCTAssertEqual(counts.started, 4); XCTAssertEqual(counts.finished, 4)
        XCTAssertEqual(counts.active, 0); XCTAssertLessThanOrEqual(counts.peak, ProbeLimits.concurrency)
    }

    func testExplicitChildCancellationIsNotTurnedIntoPartialFailureWarning() async {
        let date = date
        let service = CandidateDiscoveryService(queryFamily: { _, _, _, _ in throw CancellationError() },
            catalog: { _ in try Self.directory(at: date) }, now: { date })
        do { _ = try await service.discover(hostname: "example.com", selection: .google) { _ in }; XCTFail("Expected cancellation") }
        catch is CancellationError {} catch { XCTFail("Unexpected: \(error)") }
    }

    func testFamilyQueryUsesExistingStrictFixedHTTPSChecks() async throws {
        let date = date
        let good = try Self.dnsResult(remote: "8.8.8.8", ip: "8.8.4.4")
        let dns = DNSQueryService(execute: { _ in good })
        let candidates = try await dns.queryFamily(hostname: "example.com", type: "A", resolver: .google, date: date)
        XCTAssertEqual(candidates.map(\.ip), ["8.8.4.4"])
        for (remote, status, verify, tls) in [("1.1.1.1", 200, 0, 0.1), ("8.8.8.8", 302, 0, 0.1),
                                            ("8.8.8.8", 200, 60, 0.1), ("8.8.8.8", 200, 0, 0.0)] {
            let bad = try Self.dnsResult(remote: remote, ip: "8.8.4.4", status: status, verify: verify, tls: tls)
            let rejected = DNSQueryService(execute: { _ in bad })
            do { _ = try await rejected.queryFamily(hostname: "example.com", type: "A", resolver: .google, date: date); XCTFail("Unverified DoH transport accepted") }
            catch { XCTAssertFalse(error is CancellationError) }
        }
    }

    func testCatalogValidatesSuccessArraysCountsFamiliesAndCanonicalPublicNetworks() throws {
        let valid = try Self.directory(at: date)
        XCTAssertEqual(valid.sourceURL, "https://api.cloudflare.com/client/v4/ips")
        XCTAssertEqual(valid.queriedAt, date)
        XCTAssertTrue(valid.contains("104.19.192.177")); XCTAssertTrue(valid.contains("2606:4700::1234"))
        XCTAssertFalse(valid.contains("8.8.8.8")); XCTAssertFalse(valid.contains("127.0.0.1"))
        let invalidBodies: [[String: Any]] = [
            ["success": false, "result": ["ipv4_cidrs": ["104.16.0.0/13"], "ipv6_cidrs": ["2606:4700::/32"]]],
            ["success": true, "result": ["ipv4_cidrs": "104.16.0.0/13", "ipv6_cidrs": ["2606:4700::/32"]]],
            ["success": true, "result": ["ipv4_cidrs": [], "ipv6_cidrs": ["2606:4700::/32"]]],
            ["success": true, "result": ["ipv4_cidrs": Array(repeating: "104.16.0.0/13", count: 65), "ipv6_cidrs": ["2606:4700::/32"]]]
        ]
        for payload in invalidBodies {
            XCTAssertThrowsError(try CloudflareDirectory.decode(JSONSerialization.data(withJSONObject: payload), queriedAt: date))
        }
        let invalidV4 = ["10.0.0.0/8", "127.0.0.0/8", "198.16.0.0/12", "104.16.0.1/13", "104.16.0.0/7", "104.16.0.0/33", "104.16.0.0/013", "2606:4700::/32", "104.16.0.0"]
        for cidr in invalidV4 { XCTAssertThrowsError(try Self.directory(v4: [cidr], at: date), cidr) }
        let invalidV6 = ["fc00::/7", "2001:db8::/32", "2001::/23", "2002::/16", "2606:4700::1/32", "2606:4700::/129", "2606:4700::/8", "2606:4700:0:0::/32", "104.16.0.0/13"]
        for cidr in invalidV6 { XCTAssertThrowsError(try Self.directory(v6: [cidr], at: date), cidr) }
        XCTAssertThrowsError(try Self.directory(v4: ["104.16.0.0/13", "104.16.0.0/13"], at: date))
        XCTAssertThrowsError(try CloudflareDirectory.decode(Data(repeating: 32, count: ProbeLimits.maxBodyBytes + 1), queriedAt: date))
    }

    func testCatalogSamplingIsPublicContainedBoundedAndHasRealDirectoryMetadata() throws {
        let directory = try Self.directory(at: date), excluded: Set<String> = ["104.16.0.1", "2606:4700::1"]
        let candidates = directory.sample(excluding: excluded, capacity: 64, seed: 42)
        XCTAssertEqual(candidates.filter { IPValidator.family($0.ip) == 4 }.count, 6)
        XCTAssertEqual(candidates.filter { IPValidator.family($0.ip) == 6 }.count, 2)
        XCTAssertEqual(Set(candidates.map(\.ip)).count, candidates.count)
        for candidate in candidates {
            XCTAssertTrue(directory.contains(candidate.ip)); XCTAssertFalse(excluded.contains(candidate.ip))
            XCTAssertEqual(try IPValidator.normalize(candidate.ip), candidate.ip)
            XCTAssertEqual(candidate.source, .cdn); XCTAssertNil(candidate.dns); XCTAssertNil(candidate.dnsSources); XCTAssertNil(candidate.result)
            XCTAssertEqual(candidate.cdn?.sourceURL, directory.sourceURL); XCTAssertEqual(candidate.cdn?.queriedAt, date)
            XCTAssertNotNil(candidate.cdn?.cidr)
        }
        XCTAssertEqual(directory.sample(excluding: [], capacity: 2, seed: 42).count, 2)
        XCTAssertTrue(directory.sample(excluding: [], capacity: 0, seed: 42).isEmpty)
        let small = try Self.directory(v4: ["104.16.0.0/30"], at: date)
        let smallV4 = small.sample(excluding: ["104.16.0.1"], capacity: 64, seed: 99).filter { IPValidator.family($0.ip) == 4 }
        XCTAssertEqual(smallV4.map(\.ip), ["104.16.0.2"])
        let start = Date()
        _ = directory.sample(excluding: [], capacity: 64, seed: 99)
        XCTAssertLessThan(Date().timeIntervalSince(start), 0.25, "Must not enumerate a /13 or /32")
    }

    func testOnlyOfficialProxyMembershipEnablesSupplementAndPoolCapacityIsExplicit() async throws {
        let date = date
        for (ips, expectedDetected, expectedCount) in [(["8.8.8.8"], false, 1), (["104.16.0.1"], true, 9),
            ((1...62).map { "104.16.0.\($0)" }, true, 64)] {
            let service = CandidateDiscoveryService(queryFamily: { _, type, _, _ in type == "A" ? ips.map { Candidate(ip: $0, source: .dns) } : [] },
                catalog: { _ in try Self.directory(at: date) }, now: { date })
            let report = try await service.discover(hostname: "example.com", selection: .google) { _ in }
            XCTAssertEqual(report.cloudflareDetected, expectedDetected); XCTAssertEqual(report.candidates.count, expectedCount)
            if ips.count == 62 { XCTAssertTrue(report.warnings.contains { $0.contains("64") && $0.contains("限制") }) }
            XCTAssertTrue(report.candidates.allSatisfy { $0.result == nil })
        }
    }

    func testCatalogFailureAndExpiredDirectoryFallBackToThisRoundsDNSOnly() async throws {
        let date = date
        for expired in [false, true] {
            let service = CandidateDiscoveryService(queryFamily: { _, type, _, _ in type == "A" ? [Candidate(ip: "104.16.0.1", source: .dns)] : [] },
                catalog: { _ in
                    if expired { return try Self.directory(at: date.addingTimeInterval(-86_401)) }
                    throw EdgeSwitchError.unavailable("fixture catalog transport failure")
                }, now: { date })
            let report = try await service.discover(hostname: "example.com", selection: .google) { _ in }
            XCTAssertEqual(report.candidates.map(\.ip), ["104.16.0.1"]); XCTAssertFalse(report.cloudflareDetected)
            XCTAssertTrue(report.warnings.contains { $0.contains("官方目录") })
        }
    }

    func testCatalogCommandIsFixedPinnedStrictHTTPSBoundedAndHasNoAmbientCredentials() throws {
        for ip in ["104.19.192.177", "2606:4700::1111"] {
            let command = try CloudflareCatalogService.command(ip: ip)
            XCTAssertEqual(command.executable, "/usr/bin/curl"); XCTAssertEqual(command.environment, ProcessCommand.restrictedEnvironment)
            XCTAssertEqual(command.arguments.first, "-q")
            for flag in ["--globoff", "--disallow-username-in-url", "--proxy", "--noproxy", "--max-redirs", "--max-time", "--connect-timeout", "--max-filesize"] {
                XCTAssertTrue(command.arguments.contains(flag))
            }
            XCTAssertEqual(Self.argument("--url", in: command), "https://api.cloudflare.com/client/v4/ips")
            XCTAssertEqual(Self.argument("--resolve", in: command), "api.cloudflare.com:443:\(IPValidator.family(ip) == 6 ? "[\(ip)]" : ip)")
            XCTAssertEqual(Self.argument("--max-time", in: command), "10"); XCTAssertEqual(Self.argument("--connect-timeout", in: command), "3")
            XCTAssertEqual(Self.argument("--max-filesize", in: command), "65536"); XCTAssertEqual(Self.argument("--max-redirs", in: command), "0")
            for unsafe in ["--insecure", "-k", "--location", "-L", "--netrc", "--user", "--config", "--cookie", "--proxy-user"] { XCTAssertFalse(command.arguments.contains(unsafe)) }
        }
        XCTAssertThrowsError(try CloudflareCatalogService.command(ip: "127.0.0.1"))
    }

    func testCatalogFetchUsesChosenDoHBootstrapOnlyTwoPublicPinnedAttemptsAndRejectsRedirects() async throws {
        let date = date, commands = DiscoveryCommandRecorder()
        let service = CloudflareCatalogService(bootstrap: { selection in
            XCTAssertEqual(selection, .cloudflare)
            return ["127.0.0.1", "104.19.192.177", "104.19.193.177", "8.8.8.8"]
        }, execute: { command in
            await commands.record(command)
            return try Self.catalogResult(remote: "104.19.192.177", status: 302, redirect: "https://evil.example/ips")
        }, cache: CloudflareCatalogCache(), now: { date })
        do { _ = try await service.directory(selection: .cloudflare); XCTFail("Redirect must not be followed or trusted") }
        catch { XCTAssertFalse(error is CancellationError) }
        let values = await commands.values
        XCTAssertEqual(values.count, 2)
        XCTAssertEqual(values.compactMap { Self.argument("--resolve", in: $0) }, ["api.cloudflare.com:443:104.19.192.177", "api.cloudflare.com:443:104.19.193.177"])
    }

    func testCatalogFetchRejectsWrongRemoteTLSMalformedOversizedAndTruncatedBodies() async throws {
        let date = date
        let responses = [try Self.catalogResult(remote: "8.8.8.8"), try Self.catalogResult(verify: 60), try Self.catalogResult(tls: 0),
            try Self.catalogResult(body: Data("not json".utf8)), try Self.catalogResult(body: Data(repeating: 32, count: 65_537)),
            try Self.catalogResult(stdoutTruncated: true)]
        for response in responses {
            let service = CloudflareCatalogService(bootstrap: { _ in ["104.19.192.177"] }, execute: { _ in response }, cache: CloudflareCatalogCache(), now: { date })
            do { _ = try await service.directory(selection: .google); XCTFail("Unverified catalog accepted") } catch {}
        }
        let valid = try Self.catalogResult()
        let service = CloudflareCatalogService(bootstrap: { _ in ["104.19.192.177"] }, execute: { _ in valid }, cache: CloudflareCatalogCache(), now: { date })
        let directory = try await service.directory(selection: .google)
        XCTAssertTrue(directory.contains("104.19.192.177")); XCTAssertEqual(directory.queriedAt, date)
    }

    func testCatalogCacheIsProcessMemoryOnlyAndNeverUsesExpiredOrFutureValue() async throws {
        let clock = DiscoveryClock(date), commands = DiscoveryCommandRecorder(), body = try Self.catalogResult()
        let cache = CloudflareCatalogCache()
        let service = CloudflareCatalogService(bootstrap: { _ in ["104.19.192.177"] }, execute: { command in await commands.record(command); return body },
            cache: cache, now: { clock.value })
        _ = try await service.directory(selection: .google)
        clock.set(date.addingTimeInterval(86_399))
        _ = try await service.directory(selection: .cloudflare)
        let cachedCount = await commands.values.count; XCTAssertEqual(cachedCount, 1)
        clock.set(date.addingTimeInterval(86_400))
        _ = try await service.directory(selection: .google)
        let expiredCount = await commands.values.count; XCTAssertEqual(expiredCount, 2)
        clock.set(date.addingTimeInterval(-1))
        _ = try await service.directory(selection: .google)
        let futureCount = await commands.values.count; XCTAssertEqual(futureCount, 3)
    }

    func testCatalogCancellationPropagatesAndWaitsForRunnerChildReap() async throws {
        let date = date, tracker = DiscoveryConcurrencyTracker()
        let service = CloudflareCatalogService(bootstrap: { _ in ["104.19.192.177"] }, execute: { _ in try await tracker.wait(); return try Self.catalogResult() },
            cache: CloudflareCatalogCache(), now: { date })
        let task = Task { try await service.directory(selection: .google) }
        for _ in 0..<100 { if await tracker.counts().started == 1 { break }; try await Task.sleep(nanoseconds: 1_000_000) }
        task.cancel()
        do { _ = try await task.value; XCTFail("Expected cancellation") } catch is CancellationError {} catch { XCTFail("Unexpected: \(error)") }
        let counts = await tracker.counts(); XCTAssertEqual(counts.started, 1); XCTAssertEqual(counts.finished, 1); XCTAssertEqual(counts.active, 0)
    }

    func testSnapshotReplacementPreservesIndependentCandidatesStableIdentityAndExpiresEveryOldResult() throws {
        let network = UUID(), fresh = DNSMetadata(resolver: "fixture fresh", queriedAt: date, recordType: "A", ttl: 60)
        var manual = Self.healthy("8.8.8.8", network: network); manual.source = .manual
        var imported = Self.healthy("8.8.4.4", network: network); imported.source = .imported
        var automatic = Self.healthy("104.16.0.1", network: network); automatic.source = .dns
        var obsolete = Self.healthy("104.16.0.2", network: network); obsolete.source = .cdn
        var domain = DomainRecord(hostname: "example.com"); domain.candidates = [manual, imported, automatic, obsolete]
        let incoming = [Candidate(ip: "8.8.8.8", source: .dns, dns: fresh, dnsSources: [fresh]),
            Candidate(ip: "104.16.0.1", source: .dns, dns: fresh, dnsSources: [fresh]),
            Candidate(ip: "104.16.0.3", source: .cdn, cdn: CDNMetadata(sourceURL: CloudflareDirectory.endpoint, cidr: "104.16.0.0/13", queriedAt: date))]
        let updated = try CandidateSetUpdater.replacingAutomatic(in: domain, with: incoming)
        XCTAssertEqual(updated.id, domain.id); XCTAssertEqual(updated.settings, domain.settings)
        XCTAssertEqual(updated.candidates.map(\.ip), [manual.ip, imported.ip, automatic.ip, "104.16.0.3"])
        XCTAssertEqual(updated.candidates[0].id, manual.id); XCTAssertEqual(updated.candidates[0].source, .manual)
        XCTAssertEqual(updated.candidates[0].addedAt, manual.addedAt); XCTAssertEqual(updated.candidates[0].dnsSources, [fresh])
        XCTAssertEqual(updated.candidates[1].id, imported.id); XCTAssertEqual(updated.candidates[1].source, .imported)
        XCTAssertEqual(updated.candidates[2].id, automatic.id); XCTAssertEqual(updated.candidates[2].dns?.ttl, 60)
        XCTAssertTrue(updated.candidates.prefix(3).allSatisfy { $0.result?.stale == true })
        XCTAssertNil(updated.candidates[3].result)
        XCTAssertEqual(domain.candidates, [manual, imported, automatic, obsolete], "Pure replacement must not mutate original")
        let repeated = try CandidateSetUpdater.replacingAutomatic(in: updated, with: [Candidate(ip: "104.16.0.4", source: .dns)])
        XCTAssertEqual(repeated.candidates.map(\.ip), [manual.ip, imported.ip, "104.16.0.4"], "Automatic history must not accumulate")
    }

    func testAppliedAddressDisappearingOnlyClearsDesiredAndDoesNotChangeActualUndoPending() throws {
        var domain = DomainRecord(hostname: "example.com")
        domain.candidates = [Candidate(ip: "104.16.0.1", source: .dns), Candidate(ip: "2606:4700::1", source: .dns)]
        domain.desiredIPv4 = "104.16.0.1"; domain.desiredIPv6 = "2606:4700::1"
        let actual = ManagedState(digest: "fixture-actual", mappings: [HostMapping(hostname: domain.hostname, ipv4: domain.desiredIPv4, ipv6: domain.desiredIPv6)], managedDigest: "fixture-managed")
        var snapshot = StoreSnapshot(); snapshot.domains = [domain]
        snapshot.undo = UndoRecord(before: [], afterManagedDigest: "fixture-managed", requestID: UUID())
        snapshot.pending = PendingConfiguration(request: ChangeRequest(expectedDigest: "fixture-digest", mappings: actual.mappings), domainsAfter: [domain], before: [], afterManagedDigest: "fixture-managed")
        let undo = snapshot.undo, pending = snapshot.pending, originalActual = actual
        snapshot.domains[0] = try CandidateSetUpdater.replacingAutomatic(in: domain, with: [Candidate(ip: "8.8.8.8", source: .dns)])
        XCTAssertNil(snapshot.domains[0].desiredIPv4); XCTAssertNil(snapshot.domains[0].desiredIPv6)
        XCTAssertEqual(snapshot.undo, undo); XCTAssertEqual(snapshot.pending, pending); XCTAssertEqual(actual, originalActual)
        XCTAssertEqual(actual.mappings.first?.ipv4, "104.16.0.1")
    }

    func testReplacementTotalCapacityFailsAtomicallyAndDNSCollisionDoesNotDoubleCount() throws {
        var domain = DomainRecord(hostname: "example.com")
        domain.candidates = (1...64).map { Candidate(ip: "8.8.8.\($0)", source: .manual) }
        let original = domain
        XCTAssertThrowsError(try CandidateSetUpdater.replacingAutomatic(in: domain, with: [Candidate(ip: "104.16.0.1", source: .dns)]))
        XCTAssertEqual(domain, original)
        let collision = try CandidateSetUpdater.replacingAutomatic(in: domain, with: [Candidate(ip: "8.8.8.1", source: .dns)])
        XCTAssertEqual(collision.candidates.count, 64); XCTAssertEqual(collision.candidates[0].id, domain.candidates[0].id)
        XCTAssertThrowsError(try CandidateSetUpdater.replacingAutomatic(in: domain, with: [Candidate(ip: "127.0.0.1", source: .dns)]))
    }

    func testNewOptionalCandidateFieldsDecodeOldJSONWithoutConfigurationMigration() throws {
        let original = Candidate(ip: "8.8.8.8", source: .dns, dns: DNSMetadata(resolver: "fixture old", queriedAt: date, recordType: "A", ttl: 120))
        var legacy = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(original)) as? [String: Any])
        legacy.removeValue(forKey: "dnsSources"); legacy.removeValue(forKey: "cdn")
        let decoded = try JSONDecoder().decode(Candidate.self, from: JSONSerialization.data(withJSONObject: legacy))
        XCTAssertEqual(decoded.id, original.id); XCTAssertEqual(decoded.dns, original.dns)
        XCTAssertNil(decoded.dnsSources); XCTAssertNil(decoded.cdn)
        let catalogCandidate = Candidate(ip: "104.16.0.1", source: .cdn, cdn: CDNMetadata(sourceURL: CloudflareDirectory.endpoint, cidr: "104.16.0.0/13", queriedAt: date))
        XCTAssertEqual(try JSONDecoder().decode(Candidate.self, from: JSONEncoder().encode(catalogCandidate)), catalogCandidate)
    }

    func testRankedRejectsUnmeasuredStaleUnhealthyTLSWrongIPAndIncorrectHTTPStatus() {
        let network = UUID(), good = Self.healthy("8.8.8.8", network: network)
        var bad: [Candidate] = [Candidate(ip: "8.8.4.4")]
        var stale = good; stale.result?.stale = true; bad.append(stale)
        var tls = good; tls.result?.attempts[0].tls = .failed; bad.append(tls)
        var wrong = good; wrong.result?.attempts[0].connectedIP = "1.1.1.1"; bad.append(wrong)
        var missingIP = good; missingIP.result?.attempts[0].connectedIP = nil; bad.append(missingIP)
        var deny = good; deny.result?.attempts[0].health = .denied; deny.result?.attempts[0].statusCode = 403; bad.append(deny)
        var wrongStatus = good; wrongStatus.result?.attempts[0].statusCode = 404; bad.append(wrongStatus)
        var expired = good; expired.result?.attempts[0].date = Date().addingTimeInterval(-301); bad.append(expired)
        XCTAssertTrue(CandidateRanker.ranked(from: bad, settings: ProbeSettings()).isEmpty)
        XCTAssertEqual(CandidateRanker.ranked(from: bad + [good], settings: ProbeSettings()).map(\.ip), [good.ip])
    }

    func testRankedWebSocketRequires101AndVerifiedChallengeNotTLSOrHTTPAlone() {
        let network = UUID()
        var settings = ProbeSettings(); settings.mode = .websocket
        let good = Self.healthy("8.8.8.8", network: network, websocket: true)
        var non101 = good; non101.result?.attempts[0].statusCode = 200
        var challenge = good; challenge.result?.attempts[0].webSocket = .failed
        var missing = good; missing.result?.attempts[0].webSocket = nil
        var tlsOnly = good; tlsOnly.result?.attempts[0].http = .unavailable
        XCTAssertEqual(CandidateRanker.ranked(from: [non101, challenge, missing, tlsOnly, good], settings: settings).map(\.ip), [good.ip])
    }

    func testRankedSortsReliabilityThenMedianFirstByteTCPAndCanonicalIPWithCompatibilityPreserved() {
        let network = UUID()
        let reliable = Self.healthy("8.8.8.8", network: network, latency: 100)
        let faster = Self.healthy("1.1.1.1", network: network, latency: 20)
        var lessReliable = Self.healthy("8.8.4.4", network: network, latency: 1)
        var failed = ProbeAttempt(); failed.health = .unreachable
        lessReliable.result?.attempts.append(failed)
        let tied = Self.healthy("1.0.0.1", network: network, latency: 20)
        XCTAssertEqual(CandidateRanker.ranked(from: [lessReliable, reliable, faster, tied], settings: ProbeSettings()).map(\.ip), [tied.ip, faster.ip, reliable.ip, lessReliable.ip])
        var http = ProbeSettings(); http.scheme = .http
        var httpCandidate = reliable; httpCandidate.result?.attempts[0].tls = .notApplicable
        XCTAssertEqual(CandidateRanker.ranked(from: [httpCandidate], settings: http).first?.ip, reliable.ip)
        XCTAssertNil(CandidateRanker.recommended(from: [httpCandidate], scheme: .https))
        XCTAssertEqual(CandidateRanker.recommended(from: [httpCandidate], scheme: .http)?.ip, reliable.ip)
    }

    func testOversizedDNSResponseCannotBeDowngradedToOtherResolversPartialSuccess() async throws {
        let date = date
        let answers = (1...129).map { ["name": "example.com", "type": 1, "TTL": 60, "data": "8.8.8.\($0)"] as [String: Any] }
        let body = try JSONSerialization.data(withJSONObject: ["Status": 0, "Answer": answers])
        let service = CandidateDiscoveryService(queryFamily: { hostname, type, resolver, queriedAt in
            guard type == "A" else { return [] }
            if resolver == .cloudflare { return [Candidate(ip: "8.8.4.4", source: .dns)] }
            return try DNSQueryService.decode(body, hostname: hostname, type: type, resolver: resolver, date: queriedAt)
        }, catalog: { _ in try Self.directory(at: date) }, now: { date })
        do { _ = try await service.discover(hostname: "example.com", selection: .automatic) { _ in }; XCTFail("Response capacity must fail the complete round, not silently keep a partial pool") }
        catch { XCTAssertTrue(error.localizedDescription.contains("64")) }
    }

    func testChosenCatalogBootstrapPreservesSelectedResolverAndFixedAPIHostname() async throws {
        let date = date, requested = DiscoveryDNSRequestRecorder()
        let service = CloudflareCatalogService(dns: DNSQueryService(execute: { command in
            let url = try XCTUnwrap(URLComponents(string: Self.argument("--url", in: command)!))
            await requested.record(hostname: url.queryItems!.first { $0.name == "name" }!.value!, resolverHost: url.host!)
            let type = url.queryItems!.first { $0.name == "type" }!.value!
            let response = try JSONSerialization.data(withJSONObject: ["Status": 0, "Answer": type == "A" ? [["name": "api.cloudflare.com", "type": 1, "TTL": 60, "data": "104.19.192.177"]] : []])
            let metrics = try JSONSerialization.data(withJSONObject: ["remote_ip": "8.8.8.8", "http_code": 200, "ssl_verify_result": 0, "time_appconnect": 0.1])
            var stderr = Data(DNSQueryService.metricsMarker.utf8); stderr.append(metrics)
            return ProcessResult(exitCode: 0, stdout: response, stderr: stderr)
        }), execute: { _ in try Self.catalogResult() }, cache: CloudflareCatalogCache(), now: { date })
        let directory = try await service.directory(selection: .google)
        XCTAssertTrue(directory.contains("104.19.192.177"))
        let requests = await requested.values
        XCTAssertEqual(requests.count, 2); XCTAssertTrue(requests.allSatisfy { $0.hostname == "api.cloudflare.com" && $0.resolverHost == "dns.google" })
    }

    func testDiscoveryCancellationBeforeAnyQueryDoesNotStartDependency() async {
        let date = date, tracker = DiscoveryConcurrencyTracker()
        let service = CandidateDiscoveryService(queryFamily: { _, _, _, _ in try await tracker.wait(); return [] }, catalog: { _ in try Self.directory(at: date) }, now: { date })
        let task = Task { withUnsafeCurrentTask { $0?.cancel() }; return try await service.discover(hostname: "example.com", selection: .automatic) { _ in } }
        do { _ = try await task.value; XCTFail("Already cancelled discovery succeeded") } catch is CancellationError {} catch { XCTFail("Unexpected: \(error)") }
        let counts = await tracker.counts(); XCTAssertEqual(counts.started, 0)
    }

    func testCatalogCancellationWaitsForActualOwnedChildToExit() async throws {
        let date = date
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("EdgeSwitch-discovery-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let pidFile = folder.appendingPathComponent("pid")
        let service = CloudflareCatalogService(bootstrap: { _ in ["104.19.192.177"] }, execute: { _ in
            // This shell is an isolated cancellation fixture only; production commands remain
            // fixed /usr/bin/curl and never invoke a shell or use user-controlled paths.
            try await BoundedProcess().run(ProcessCommand(executable: "/bin/sh", arguments: ["-c", "echo $$ > \"$1\"; exec /bin/sleep 20", "fixture", pidFile.path]),
                stdoutLimit: 1024, stderrLimit: 1024, deadline: 10)
        }, cache: CloudflareCatalogCache(), now: { date })
        let task = Task { try await service.directory(selection: .google) }
        for _ in 0..<100 { if FileManager.default.fileExists(atPath: pidFile.path) { break }; try await Task.sleep(nanoseconds: 2_000_000) }
        task.cancel()
        do { _ = try await task.value; XCTFail("Expected cancellation") } catch is CancellationError {} catch { XCTFail("Unexpected: \(error)") }
        let pid = try XCTUnwrap(Int32(String(contentsOf: pidFile).trimmingCharacters(in: .whitespacesAndNewlines)))
        XCTAssertEqual(kill(pid, 0), -1); XCTAssertEqual(errno, ESRCH)
    }

    func testRankedNeverPromotes403404EvenIfConfiguredAsExpectedOrHealthWasForged() {
        let network = UUID()
        for status in [403, 404] {
            var settings = ProbeSettings(); settings.expectedStatusCodes = [status]
            var forged = Self.healthy("8.8.8.8", network: network); forged.result?.attempts[0].statusCode = status
            XCTAssertTrue(CandidateRanker.ranked(from: [forged], settings: settings).isEmpty)
        }
    }

    private static func healthy(_ ip: String, network: UUID, latency: Double = 10, websocket: Bool = false) -> Candidate {
        var attempt = ProbeAttempt(); attempt.connectedIP = ip; attempt.tcp = .passed; attempt.tls = .passed; attempt.http = .passed
        attempt.statusCode = websocket ? 101 : 200; attempt.webSocket = websocket ? .passed : nil; attempt.health = .healthy
        attempt.firstByteMilliseconds = latency; attempt.tcpMilliseconds = latency / 2
        var candidate = Candidate(ip: ip); candidate.result = ProbeSummary(attempts: [attempt], networkID: network)
        return candidate
    }

    private static func directory(v4: [String] = ["104.16.0.0/13"], v6: [String] = ["2606:4700::/32"], at date: Date) throws -> CloudflareDirectory {
        try CloudflareDirectory.decode(JSONSerialization.data(withJSONObject: ["success": true, "result": ["ipv4_cidrs": v4, "ipv6_cidrs": v6]]), queriedAt: date)
    }
    private static func argument(_ flag: String, in command: ProcessCommand) -> String? {
        command.arguments.firstIndex(of: flag).map { command.arguments[$0 + 1] }
    }
    private static func catalogResult(remote: String = "104.19.192.177", status: Int = 200, verify: Int = 0, tls: Double = 0.1,
        redirect: String = "", body: Data? = nil, stdoutTruncated: Bool = false) throws -> ProcessResult {
        let metrics = try JSONSerialization.data(withJSONObject: ["remote_ip": remote, "http_code": status, "ssl_verify_result": verify, "time_appconnect": tls, "redirect_url": redirect])
        var stderr = Data(CloudflareCatalogService.metricsMarker.utf8); stderr.append(metrics)
        return ProcessResult(exitCode: 0, stdout: try body ?? catalogBody(), stderr: stderr, stdoutTruncated: stdoutTruncated)
    }

    private static func directory(at date: Date) throws -> CloudflareDirectory {
        try CloudflareDirectory.decode(catalogBody(), queriedAt: date)
    }
    private static func catalogBody() throws -> Data {
        try JSONSerialization.data(withJSONObject: ["success": true, "result": [
            "ipv4_cidrs": ["104.16.0.0/13", "172.64.0.0/13"], "ipv6_cidrs": ["2606:4700::/32"]]])
    }
    private static func dnsResult(remote: String, ip: String, status: Int = 200, verify: Int = 0, tls: Double = 0.1) throws -> ProcessResult {
        let body = try JSONSerialization.data(withJSONObject: ["Status": 0, "Answer": [["name": "example.com", "type": 1, "TTL": 60, "data": ip]]])
        let metrics = try JSONSerialization.data(withJSONObject: ["remote_ip": remote, "http_code": status, "ssl_verify_result": verify, "time_appconnect": tls])
        var stderr = Data(DNSQueryService.metricsMarker.utf8); stderr.append(metrics)
        return ProcessResult(exitCode: 0, stdout: body, stderr: stderr)
    }
}

private final class DiscoveryPhaseRecorder: @unchecked Sendable {
    private let lock = NSLock(); private var storage: [DiscoveryPhase] = []
    func record(_ value: DiscoveryPhase) { lock.lock(); storage.append(value); lock.unlock() }
    var values: [DiscoveryPhase] { lock.lock(); defer { lock.unlock() }; return storage }
}
private actor DiscoveryConcurrencyTracker {
    private var started = 0, finished = 0, active = 0, peak = 0
    func wait() async throws {
        started += 1; active += 1; peak = max(peak, active)
        defer { finished += 1; active -= 1 }
        try await Task.sleep(nanoseconds: 10_000_000_000)
    }
    func counts() -> (started: Int, finished: Int, active: Int, peak: Int) { (started, finished, active, peak) }
}

private actor DiscoveryCommandRecorder {
    var values: [ProcessCommand] = []
    func record(_ command: ProcessCommand) { values.append(command) }
}
private final class DiscoveryClock: @unchecked Sendable {
    private let lock = NSLock(); private var date: Date
    init(_ date: Date) { self.date = date }
    func set(_ date: Date) { lock.lock(); self.date = date; lock.unlock() }
    var value: Date { lock.lock(); defer { lock.unlock() }; return date }
}

private actor DiscoveryDNSRequestRecorder {
    var values: [(hostname: String, resolverHost: String)] = []
    func record(hostname: String, resolverHost: String) { values.append((hostname, resolverHost)) }
}
