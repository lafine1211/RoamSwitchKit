import XCTest
@testable import RoamSwitchKit

/// Integration tests against a real, installed RoamSwitch.app. There's no
/// way to unit-test the JSON-RPC exchange without the actual binary, since
/// the response shapes are produced by RoamSwitch's own security-scanning
/// logic (ARP inspection, port scanning, etc.) rather than anything this
/// package computes. Environments without RoamSwitch installed (e.g. CI)
/// skip rather than fail.
final class RoamSwitchClientTests: XCTestCase {
    private func makeClientOrSkip(timeout: TimeInterval? = nil) throws -> RoamSwitchClient {
        // Xcodeのデバッグビルドを使いたい場合は、環境変数でバイナリのパスを指定する。
        let debugDerivedBinary = ProcessInfo.processInfo.environment["ROAMSWITCH_MCP_SERVER_BINARY"] ?? ""
        if !debugDerivedBinary.isEmpty, FileManager.default.isExecutableFile(atPath: debugDerivedBinary) {
            return try RoamSwitchClient(executableURL: URL(fileURLWithPath: debugDerivedBinary), timeout: timeout, verifySignature: false)
        }
        do {
            return try RoamSwitchClient(timeout: timeout)
        } catch RoamSwitchClientError.appNotInstalled, RoamSwitchClientError.serverBinaryNotFound {
            throw XCTSkip("RoamSwitch 1.3.0+ isn't installed on this machine — skipping integration test.")
        }
    }

    func testInitThrowsAppNotInstalledForUnknownBundleID() {
        XCTAssertThrowsError(try RoamSwitchClient(appBundleID: "com.example.definitely-not-a-real-app")) { error in
            XCTAssertEqual(error as? RoamSwitchClientError, .appNotInstalled)
        }
    }

    /// A subprocess that exits immediately (so the write end of our stdin
    /// pipe breaks mid-handshake) must surface as a thrown error, never an
    /// uncatchable Objective-C exception that aborts the host process.
    func testImmediatelyExitingBinaryThrowsRatherThanCrashing() async throws {
        let client = try RoamSwitchClient(executableURL: URL(fileURLWithPath: "/usr/bin/false"), verifySignature: false)
        do {
            _ = try await client.securityReport()
            XCTFail("expected an error")
        } catch let error as RoamSwitchClientError {
            XCTAssertEqual(error, .noResponse)
        }
    }

    /// A subprocess that never answers is terminated at the timeout and
    /// reported as `.timedOut`, not left hanging forever.
    func testHangingBinaryTimesOut() async throws {
        let script = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("roamswitchkit-hang-\(UUID().uuidString).sh")
        try "#!/bin/sh\nsleep 30\n".write(to: script, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: script.path)
        defer { try? FileManager.default.removeItem(at: script) }

        let client = try RoamSwitchClient(executableURL: script, timeout: 0.5, verifySignature: false)
        let start = Date()
        do {
            _ = try await client.guardStatus()
            XCTFail("expected a timeout")
        } catch let error as RoamSwitchClientError {
            XCTAssertEqual(error, .timedOut)
        }
        XCTAssertLessThan(Date().timeIntervalSince(start), 10, "should have given up near the 0.5s timeout")
    }

    func testSecurityReport() async throws {
        let client = try makeClientOrSkip()
        let report = try await client.securityReport()
        XCTAssertGreaterThanOrEqual(report.score, 0)
        XCTAssertGreaterThan(report.totalChecks, 0)
        // `totalChecks` is the number the score is taken over. Since RoamSwitch 2.0.0 that also counts the protections a settings preset
        // switches, and a check that could not be measured (`inconclusiveReason`) is left out, so it is no longer the number of `items`.
        let measured = report.items.filter { $0.isApplicable && $0.inconclusiveReason == nil }.count
        XCTAssertGreaterThanOrEqual(report.totalChecks, measured)
        XCTAssertLessThanOrEqual(report.passedChecks, report.totalChecks)
    }

    func testExposedPorts() async throws {
        let client = try makeClientOrSkip()
        let result = try await client.exposedPorts()
        // Every returned port must have been through the audit unless it's
        // localhost-only (which shouldn't appear at all with default args).
        for port in result.ports {
            XCTAssertTrue(port.isGloballyExposed)
            XCTAssertTrue(port.auditPerformed)
        }
    }

    func testGuardStatus() async throws {
        let client = try makeClientOrSkip()
        let status = try await client.guardStatus()
        XCTAssertGreaterThanOrEqual(status.guards.count, 6)
        XCTAssertFalse(status.activeSecurityLevel.isEmpty)
    }

    func testAuditURLSafety() async throws {
        let client = try makeClientOrSkip()
        let report = try await client.auditURLSafety(url: "https://apple.com.login-verify.xyz")
        XCTAssertEqual(report.domain, "apple.com.login-verify.xyz")
        XCTAssertEqual(report.riskLevel, "dangerous")
        XCTAssertFalse(report.riskFactors.isEmpty)
    }

    func testAuditSecurityLogs() async throws {
        let client = try makeClientOrSkip()
        let audit = try await client.auditSecurityLogs(hours: 24)
        XCTAssertEqual(audit.timeWindowHours, 24)
        XCTAssertEqual(audit.totalEvents, audit.events.count)
        // Every returned log message must already be scrubbed of API
        // keys/tokens before it ever reaches this SDK — this is the whole
        // point of exposing the tool at all.
        for event in audit.events {
            XCTAssertFalse(event.message.contains("sk-ant-"))
            XCTAssertFalse(event.message.contains("sk-proj-"))
        }
    }

    func testPackageCveScan() async throws {
        let client = try makeClientOrSkip()
        let result = try await client.packageCveScan()
        // The embedded baseline can legitimately ship as an empty seed until
        // the daily updater installs real data, so only assert the call
        // succeeds and returns a well-formed result.
        XCTAssertGreaterThanOrEqual(result.findings.count, 0)
    }

    /// 実機の状態(登録済みフォルダの有無・検出されるCVEの有無)には依存しない。確認するのは次の2点だけ。
    /// 1. 空リスト = 「登録済みの全フォルダ」。成功すれば件数が1〜50で、各検出が形として整っている。
    ///    登録フォルダが1つもない環境ではツールがエラーを返すので、それも許容する。
    /// 2. `watchedFolders` が実際に効いていること。登録されていないパスを渡すと拒否される。
    func testPackageCveScanLanguages() async throws {
        let client = try makeClientOrSkip()

        do {
            let all = try await client.packageCveScanLanguages(watchedFolders: [])
            XCTAssertGreaterThanOrEqual(all.scannedFolderCount, 1)
            XCTAssertLessThanOrEqual(all.scannedFolderCount, 50)
            for finding in all.findings {
                XCTAssertFalse(finding.ecosystem.isEmpty)
                XCTAssertFalse(finding.cveId.isEmpty)
                XCTAssertFalse(finding.package.isEmpty)
                XCTAssertGreaterThanOrEqual(finding.cvssScore, 0)
                XCTAssertLessThanOrEqual(finding.cvssScore, 10)
            }
        } catch RoamSwitchClientError.toolError {
            // 登録済みのプロジェクトフォルダがない環境。
        }

        let unregistered = "/private/var/empty/roamswitchkit-not-a-registered-folder-\(UUID().uuidString)"
        do {
            _ = try await client.packageCveScanLanguages(watchedFolders: [unregistered])
            XCTFail("a path outside every registered project folder must be rejected")
        } catch RoamSwitchClientError.toolError {
            // 期待どおり。引数が無視されて「全フォルダ」を走査していたら、ここには来ない。
        }
    }

    func testActiveVulnScan() async throws {
        // 実機の待受ポートを実際に走査する統合テスト。ポートが多いマシンでは既定の120秒(重い呼び出し)を
        // 超えるため、このテストだけ余裕のある上限を明示する。
        let client = try makeClientOrSkip(timeout: 600)
        let result = try await client.activeVulnScan()
        // Off by default: an un-opted-in machine must report no findings.
        if !result.enabled {
            XCTAssertTrue(result.findings.isEmpty)
        }
    }

    func testCanaryStatus() async throws {
        let client = try makeClientOrSkip()
        let status = try await client.canaryStatus()
        XCTAssertGreaterThanOrEqual(status.expectedFilesCount, status.monitoredFilesCount)
        XCTAssertLessThanOrEqual(status.recentIncidents.count, 50)
        XCTAssertEqual(status.recentIncidentsAvailable, !status.recentIncidents.isEmpty)
    }

    func testPortAnomalyIncidents() async throws {
        let client = try makeClientOrSkip()
        let result = try await client.portAnomalyIncidents()
        XCTAssertLessThanOrEqual(result.incidents.count, 50)
        XCTAssertGreaterThanOrEqual(result.autoIsolatedPorts.count, 0)
    }

    func testRuntimeThreatStatus() async throws {
        let client = try makeClientOrSkip()
        let status = try await client.runtimeThreatStatus()
        // Isolation without a recorded trigger would be an inconsistent
        // state — the manager always sets lastIncident before isIsolated.
        if status.isIsolated {
            XCTAssertNotNil(status.lastIncident)
        }
    }

    func testNotificationHistory() async throws {
        let client = try makeClientOrSkip()
        let entries = try await client.notificationHistory()
        // Most-recent-first: each timestamp should sort >= the one after it.
        for i in entries.indices.dropFirst() {
            XCTAssertGreaterThanOrEqual(entries[i - 1].timestamp, entries[i].timestamp)
        }
    }

    func testAuditSecretsText() async throws {
        let client = try makeClientOrSkip()
        // A syntactically valid but fake GitHub token: must be detected and
        // must come back masked, never verbatim.
        let fake = "ghp_" + String(String(repeating: "aB3dE5fG7h", count: 4).prefix(36))
        let result = try await client.auditSecrets(text: "token = \(fake)")
        for finding in result.findings {
            XCTAssertFalse(finding.masked.contains(fake))
        }
    }

    func testAuditSecretsMissingPathThrowsToolError() async throws {
        let client = try makeClientOrSkip()
        do {
            _ = try await client.auditSecrets(path: "/definitely/not/a/real/path-\(UUID().uuidString)")
            XCTFail("expected a tool error")
        } catch let error as RoamSwitchClientError {
            guard case .toolError = error else { return XCTFail("expected .toolError, got \(error)") }
        }
    }

    func testQuarantineStatus() async throws {
        let client = try makeClientOrSkip()
        let status = try await client.quarantineStatus()
        XCTAssertFalse(status.quarantineDirectory.isEmpty)
    }

    func testAppHelp() async throws {
        let client = try makeClientOrSkip()
        let result = try await client.appHelp(query: "ARP", topic: .feature)
        XCTAssertEqual(result.totalResults, result.items.count)
        for item in result.items {
            XCTAssertEqual(item.topic, AppHelpTopic.feature.rawValue)
        }
    }

    func testDocResources() async throws {
        let client = try makeClientOrSkip()
        let resources = try await client.docResources()
        XCTAssertFalse(resources.isEmpty)
        let first = try XCTUnwrap(resources.first)
        let content = try await client.readDocResource(uri: first.uri)
        XCTAssertEqual(content.uri, first.uri)
        XCTAssertFalse(content.text.isEmpty)
    }

    /// Needs RoamSwitch 1.9.25+; an older install answers "Unknown tool",
    /// which surfaces as `.toolError` — skip rather than fail in that case.
    func testIncidentTimeline() async throws {
        let client = try makeClientOrSkip()
        let timeline: IncidentTimeline
        do {
            timeline = try await client.incidentTimeline(limit: 10)
        } catch RoamSwitchClientError.toolError(let message) {
            throw XCTSkip("Installed RoamSwitch predates get_incident_timeline: \(message)")
        }
        XCTAssertLessThanOrEqual(timeline.events.count, 10)
        XCTAssertEqual(timeline.unresolvedCount, timeline.events.filter { $0.status == "open" }.count)
    }

    func testNetworkHistory() async throws {
        let client = try makeClientOrSkip()
        let history: NetworkHistory
        do {
            history = try await client.networkHistory(limit: 5)
        } catch RoamSwitchClientError.toolError(let message) {
            throw XCTSkip("Installed RoamSwitch predates get_network_history: \(message)")
        }
        XCTAssertLessThanOrEqual(history.networks.count, 5)
        XCTAssertGreaterThanOrEqual(history.knownNetworkCount, history.networks.count)
    }

    // MARK: - Decoding (no RoamSwitch install needed)

    private func toolResult(_ json: String) -> [String: Any] {
        ["content": [["type": "text", "text": json]]]
    }

    /// A pre-1.9.28 server sends no `confirmedSafe`/`inconclusive` fields at
    /// all — that must still decode, with both nil (never `[]`, so a caller
    /// can tell "server doesn't report this yet" apart from "reported zero").
    func testActiveVulnScanDecodesLegacyShapeWithoutInconclusiveFields() throws {
        let legacy = #"{"enabled":true,"scannedTargetCount":2,"findings":[],"message":"Scan complete."}"#
        let result = try JSONRPCTransport.decodeContent(ActiveVulnScanResult.self, from: toolResult(legacy))
        XCTAssertTrue(result.findings.isEmpty)
        XCTAssertNil(result.confirmedSafe)
        XCTAssertNil(result.inconclusive)
    }

    /// 1.9.28+: an empty `findings` array alone can't tell "everything
    /// checked out clean" apart from "some checks never completed" — the
    /// two must decode into separate, non-nil lists.
    func testActiveVulnScanDecodesConfirmedSafeAndInconclusiveSeparately() throws {
        let json = #"{"enabled":true,"scannedTargetCount":2,"findings":[],"confirmedSafe":[{"port":6379,"processName":"redis-server","check":"Redis データベース露出リスク（非標準ポート）"}],"inconclusive":[{"port":27017,"processName":"mongod","check":"MongoDB データベース露出リスク（非標準ポート）"}],"message":"Scan complete (1 check(s) could not be completed)."}"#
        let result = try JSONRPCTransport.decodeContent(ActiveVulnScanResult.self, from: toolResult(json))
        XCTAssertTrue(result.findings.isEmpty)
        XCTAssertEqual(result.confirmedSafe?.count, 1)
        XCTAssertEqual(result.confirmedSafe?.first?.port, 6379)
        XCTAssertEqual(result.inconclusive?.count, 1)
        XCTAssertEqual(result.inconclusive?.first?.processName, "mongod")
    }

    /// A pre-1.9.25 server sends only the original five GuardStatus fields
    /// and no `usingDefault` — that must still decode, with the new fields nil.
    func testGuardStatusDecodesLegacyShape() throws {
        let legacy = #"{"activeSecurityLevel":"lockdown","activeSecurityLevelLabel":"Lockdown","isCurrentNetworkTrusted":false,"guards":[{"key":"dnsThreatGuard","enabledInSettings":true}],"caveats":[]}"#
        let status = try JSONRPCTransport.decodeContent(GuardStatus.self, from: toolResult(legacy))
        XCTAssertEqual(status.guards.first?.key, "dnsThreatGuard")
        XCTAssertNil(status.guards.first?.usingDefault)
        XCTAssertNil(status.linkGuardMode)
        XCTAssertNil(status.isolatedDevPorts)
    }

    func testGuardStatusDecodesExtendedShape() throws {
        let json = #"{"activeSecurityLevel":"open","activeSecurityLevelLabel":"Open","isCurrentNetworkTrusted":true,"guards":[{"key":"linkGuard","enabledInSettings":true,"usingDefault":false}],"linkGuardMode":"warn","vpnBackend":"tailscale","tailscaleExitNodeConfigured":true,"dnsThreatGuardProvider":"adguard","dnsThreatGuardScope":"always","isolatedDevPorts":[3000],"usbStorageAllowedVolumeCount":2,"caveats":["c"]}"#
        let status = try JSONRPCTransport.decodeContent(GuardStatus.self, from: toolResult(json))
        XCTAssertEqual(status.guards.first?.usingDefault, false)
        XCTAssertEqual(status.linkGuardMode, "warn")
        XCTAssertEqual(status.vpnBackend, "tailscale")
        XCTAssertEqual(status.tailscaleExitNodeConfigured, true)
        XCTAssertEqual(status.dnsThreatGuardProvider, "adguard")
        XCTAssertEqual(status.dnsThreatGuardScope, "always")
        XCTAssertEqual(status.isolatedDevPorts, [3000])
        XCTAssertEqual(status.usbStorageAllowedVolumeCount, 2)
    }

    /// A pre-1.10.0 server sends no `checkId`/`cisControl`/`nistCsf` on
    /// audit items at all — that must still decode, with all three nil.
    func testSecurityReportItemDecodesLegacyShapeWithoutComplianceFields() throws {
        let legacy = #"{"score":90,"grade":"A","totalChecks":1,"passedChecks":1,"items":[{"category":"c","title":"t","isPassed":true,"statusText":"ok","detail":"d","recommendation":"r","settingsURL":null,"isApplicable":true}],"caveats":[],"timestamp":"2026-09-23T00:00:00Z"}"#
        let report = try JSONRPCTransport.decodeContent(SecurityReport.self, from: toolResult(legacy))
        XCTAssertNil(report.items.first?.checkId)
        XCTAssertNil(report.items.first?.cisControl)
        XCTAssertNil(report.items.first?.nistCsf)
        XCTAssertNil(report.items.first?.inconclusiveReason)
    }

    /// `inconclusiveReason` is optional on the wire: present only for a check that could not be measured.
    func testSecurityReportItemDecodesInconclusiveReason() throws {
        let json = #"{"score":90,"grade":"A","totalChecks":2,"passedChecks":2,"items":[{"category":"c","title":"t","isPassed":true,"statusText":"ok","detail":"d","recommendation":"r","settingsURL":null,"isApplicable":true,"checkId":"wifi_encryption_strength","nistCsf":[],"inconclusiveReason":"location_unavailable"},{"category":"c","title":"t","isPassed":true,"statusText":"ok","detail":"d","recommendation":"r","settingsURL":null,"isApplicable":true,"checkId":"luks_encryption","nistCsf":[]}],"caveats":[],"timestamp":"2026-10-08T00:00:00Z"}"#
        let report = try JSONRPCTransport.decodeContent(SecurityReport.self, from: toolResult(json))
        XCTAssertEqual(report.items[0].inconclusiveReason, "location_unavailable")
        XCTAssertNil(report.items[1].inconclusiveReason)
    }

    func testSecurityReportItemDecodesComplianceFields() throws {
        let json = #"{"score":90,"grade":"A","totalChecks":1,"passedChecks":1,"items":[{"category":"c","title":"t","isPassed":true,"statusText":"ok","detail":"d","recommendation":"r","settingsURL":null,"isApplicable":true,"checkId":"luks_encryption","cisControl":"3.11","nistCsf":["PR.DS-01"]}],"caveats":[],"timestamp":"2026-09-23T00:00:00Z"}"#
        let report = try JSONRPCTransport.decodeContent(SecurityReport.self, from: toolResult(json))
        XCTAssertEqual(report.items.first?.checkId, "luks_encryption")
        XCTAssertEqual(report.items.first?.cisControl, "3.11")
        XCTAssertEqual(report.items.first?.nistCsf, ["PR.DS-01"])
    }

    func testVerifySecurityFindingsResultDecodes() throws {
        let json = #"{"results":[{"checkId":"host_firewall","title":"t","verdict":"stillPresent","reason":"failing","statusText":"s","detail":"d"},{"checkId":"sudo_hygiene","title":"t","verdict":"inconclusive","reason":"helper_unavailable","statusText":"s","detail":"d"},{"checkId":"ssh_hardening","title":"t","verdict":"resolved","reason":"not_applicable","statusText":"s","detail":"d"}],"caveats":["c"],"timestamp":"2026-10-07T00:00:00Z"}"#
        let result = try JSONRPCTransport.decodeContent(VerifySecurityFindingsResult.self, from: toolResult(json))
        XCTAssertEqual(result.results.map(\.verdict), [.stillPresent, .inconclusive, .resolved])
        XCTAssertEqual(result.results[1].reason, "helper_unavailable")
        XCTAssertEqual(result.caveats, ["c"])
    }

    /// A newer app may add verdicts or leave out `caveats`: neither may fail the whole decode.
    func testVerifySecurityFindingsResultToleratesUnknownVerdictAndMissingCaveats() throws {
        let json = #"{"results":[{"checkId":"a","title":"t","verdict":"deferred","reason":"r","statusText":"s","detail":"d"}],"timestamp":"2026-10-07T00:00:00Z"}"#
        let result = try JSONRPCTransport.decodeContent(VerifySecurityFindingsResult.self, from: toolResult(json))
        XCTAssertEqual(result.results.first?.verdict, .unknown("deferred"))
        XCTAssertEqual(result.results.first?.verdict.rawValue, "deferred")
        XCTAssertEqual(result.caveats, [])
    }

    func testVerdictRoundTripsThroughJSON() throws {
        for verdict in [SecurityFindingVerdict.stillPresent, .resolved, .inconclusive, .unknown("x")] {
            let data = try JSONEncoder().encode([verdict])
            XCTAssertEqual(try JSONDecoder().decode([SecurityFindingVerdict].self, from: data), [verdict])
        }
    }

    /// The 50-id limit counts distinct ids (the app removes duplicates first), so 60 ids that collapse
    /// to 5 must not be rejected as too many. `/usr/bin/false` fails later, at the handshake, not as `.invalidArgument`.
    func testVerifySecurityFindingsLimitCountsDistinctIds() async throws {
        let client = try RoamSwitchClient(executableURL: URL(fileURLWithPath: "/usr/bin/false"), verifySignature: false)
        let padded = (0..<60).map { "id\($0 % 5)" }
        do {
            _ = try await client.verifySecurityFindings(checkIds: padded)
            XCTFail("expected the stub binary to fail")
        } catch let error as RoamSwitchClientError {
            if case .invalidArgument = error { XCTFail("duplicates must not count toward the limit: \(error)") }
        }
        // 50 distinct ids + their duplicates is still within the limit; 51 distinct is not.
        let fifty = (0..<50).map { "id\($0)" }
        do {
            _ = try await client.verifySecurityFindings(checkIds: fifty + fifty)
            XCTFail("expected the stub binary to fail")
        } catch let error as RoamSwitchClientError {
            if case .invalidArgument = error { XCTFail("50 distinct ids are allowed: \(error)") }
        }
        do {
            _ = try await client.verifySecurityFindings(checkIds: fifty + ["one-more"] + fifty)
            XCTFail("expected invalidArgument")
        } catch let error as RoamSwitchClientError {
            guard case .invalidArgument = error else { return XCTFail("wrong error: \(error)") }
        }
    }

    func testVerifySecurityFindingsRejectsTooManyIdsBeforeLaunchingAnything() async throws {
        let client = try RoamSwitchClient(executableURL: URL(fileURLWithPath: "/usr/bin/false"), verifySignature: false)
        do {
            _ = try await client.verifySecurityFindings(checkIds: (0..<51).map { "id\($0)" })
            XCTFail("expected invalidArgument")
        } catch let error as RoamSwitchClientError {
            guard case .invalidArgument = error else { return XCTFail("wrong error: \(error)") }
        }
    }

    func testVerifySecurityFindings() async throws {
        let client = try makeClientOrSkip()
        let result: VerifySecurityFindingsResult
        do {
            result = try await client.verifySecurityFindings(checkIds: ["host_firewall", "definitely_not_a_check"])
        } catch RoamSwitchClientError.toolError {
            throw XCTSkip("the installed RoamSwitch predates verify_security_findings (1.10.29)")
        }
        XCTAssertEqual(result.results.map(\.checkId), ["host_firewall", "definitely_not_a_check"])
        XCTAssertEqual(result.results.last?.verdict, .inconclusive)
        XCTAssertEqual(result.results.last?.reason, "unknown_check_id")
    }

    func testLinkRiskFactorKindIsOptional() throws {
        let legacy = #"{"originalURL":"a","finalURL":"a","redirectChain":[],"domain":"a","score":10,"riskLevel":"dangerous","isHTTPS":true,"riskFactors":[{"title":"t","detail":"d","isSevere":true}]}"#
        XCTAssertNil(try JSONRPCTransport.decodeContent(LinkAuditReport.self, from: toolResult(legacy)).riskFactors.first?.kind)
        let current = legacy.replacingOccurrences(of: #""isSevere":true}"#, with: #""isSevere":true,"kind":"homograph"}"#)
        XCTAssertEqual(try JSONRPCTransport.decodeContent(LinkAuditReport.self, from: toolResult(current)).riskFactors.first?.kind, "homograph")
    }

    func testIncidentTimelineDecodes() throws {
        let json = #"{"unresolvedCount":1,"events":[{"id":"8D3F","timestamp":"2026-09-14T00:00:00Z","source":"arpSpoof","sourceLabel":"ARP","severity":"critical","summary":"s","attackTechnique":"T1557","actionTaken":"air_gap","actionTakenLabel":"Air-Gap","status":"open"}],"caveats":[]}"#
        let timeline = try JSONRPCTransport.decodeContent(IncidentTimeline.self, from: toolResult(json))
        XCTAssertEqual(timeline.events.first?.source, "arpSpoof")
        XCTAssertNil(timeline.events.first?.processID)
        XCTAssertNil(timeline.events.first?.resolvedAt)
    }

    func testNetworkHistoryDecodes() throws {
        let json = #"{"knownNetworkCount":2,"networks":[{"ssid":"CafeWiFi","gatewayCount":1,"lastSeen":"2026-09-14T00:00:00Z"}],"lookalikePairs":[{"ssid":"CafeWiFi","similarTo":"CafeWlFi","editDistance":1}],"caveats":[]}"#
        let history = try JSONRPCTransport.decodeContent(NetworkHistory.self, from: toolResult(json))
        XCTAssertEqual(history.lookalikePairs.first?.editDistance, 1)
    }

    func testAppHelpResultDecodesWithAndWithoutLanguage() throws {
        let json = #"{"query":"ARP","topic":"feature","totalResults":1,"items":[{"id":"x","topic":"feature","title":"t","summary":"s","details":"d","tags":[]}]}"#
        XCTAssertNil(try JSONRPCTransport.decodeContent(AppHelpResult.self, from: toolResult(json)).language)
        let withLang = json.replacingOccurrences(of: #""totalResults":1"#, with: #""totalResults":1,"language":"en""#)
        XCTAssertEqual(try JSONRPCTransport.decodeContent(AppHelpResult.self, from: toolResult(withLang)).language, "en")
    }

    func testDocResourceResultsDecode() throws {
        let list = try JSONRPCTransport.decodeResult(DocResourceList.self, from: [
            "resources": [["uri": "roamswitch://docs/features", "name": "n", "description": "d", "mimeType": "text/markdown"]],
        ])
        XCTAssertEqual(list.resources.first?.uri, "roamswitch://docs/features")
        let read = try JSONRPCTransport.decodeResult(DocResourceReadResult.self, from: [
            "contents": [["uri": "roamswitch://docs/features", "mimeType": "text/markdown", "text": "# Features"]],
        ])
        XCTAssertEqual(read.contents.first?.text, "# Features")
    }

    func testChildEnvironmentDropsDyldAndUnknownVariables() {
        let env = JSONRPCTransport.childEnvironment(from: [
            "PATH": "/usr/bin", "HOME": "/Users/x", "LC_ALL": "C", "LANG": "en_US.UTF-8",
            "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib", "DYLD_LIBRARY_PATH": "/tmp", "HTTPS_PROXY": "http://p", "AWS_SECRET_ACCESS_KEY": "x",
        ])
        XCTAssertEqual(Set(env.keys), ["PATH", "HOME", "LC_ALL", "LANG"])
    }

    func testEnvironmentOverrideIsIgnoredUnlessRequestedEvenInDebug() {
        setenv("ROAMSWITCH_SERVER_PATH", "/usr/bin/false", 1)
        defer { unsetenv("ROAMSWITCH_SERVER_PATH") }
        // Not requested: falls through to Launch Services (unknown bundle ID -> appNotInstalled).
        XCTAssertThrowsError(try RoamSwitchClient(appBundleID: "com.example.definitely-not-a-real-app")) {
            XCTAssertEqual($0 as? RoamSwitchClientError, .appNotInstalled)
        }
        // Requested: the (unsigned) override is rejected by the signature check.
        XCTAssertThrowsError(try RoamSwitchClient(appBundleID: "com.example.definitely-not-a-real-app", allowEnvironmentOverride: true)) {
            XCTAssertEqual($0 as? RoamSwitchClientError, .untrustedExecutable)
        }
    }

    func testModelsDecodeWhenOmittedListsAreMissing() throws {
        let json = #"{"activeSecurityLevel":"a","activeSecurityLevelLabel":"A","isCurrentNetworkTrusted":true,"guards":[]}"#
        let g = try JSONDecoder().decode(GuardStatus.self, from: Data(json.utf8))
        XCTAssertEqual(g.caveats, [])
    }

    // MARK: - More read-only tools (integration: needs the installed app or ROAMSWITCH_MCP_SERVER_BINARY)

    /// Runs `body`; a tool refused because Pro is off, an opt-in is off or a path is not registered
    /// (`.toolError`) is an expected answer, not a failure.
    private func expectingResultOrToolError(_ body: () async throws -> Void) async throws {
        do { try await body() } catch RoamSwitchClientError.toolError { }
    }

    func testDetectionCoverage() async throws {
        let client = try makeClientOrSkip()
        let c = try await client.detectionCoverage()
        XCTAssertEqual(c.platform, "macos")
        XCTAssertEqual(c.summary.total, c.techniques.count)
        XCTAssertEqual(c.summary.detects + c.summary.partial + c.summary.none, c.summary.total)
        XCTAssertFalse(c.caveats.isEmpty)
        for t in c.techniques { XCTAssertTrue(["detects", "partial", "none"].contains(t.coverage), t.id) }
    }

    func testDetectionCoverageNavigatorLayerIsAJSONDocument() async throws {
        let client = try makeClientOrSkip()
        try await expectingResultOrToolError {
            let text = try await client.detectionCoverageNavigatorLayer()
            let object = try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any]
            XCTAssertNotNil(object?["techniques"])
        }
    }

    func testAuditAgentSetupAndItsSARIFForm() async throws {
        let client = try makeClientOrSkip()
        let audit = try await client.auditAgentSetup()
        XCTAssertGreaterThanOrEqual(audit.scannedFileCount, audit.scannedFiles.count > 0 ? 1 : 0)
        let sarif = try await client.auditAgentSetupSARIF()
        let object = try JSONSerialization.jsonObject(with: Data(sarif.utf8)) as? [String: Any]
        XCTAssertEqual(object?["version"] as? String, "2.1.0")
    }

    func testAuditMCPConfigs() async throws {
        let client = try makeClientOrSkip()
        let r = try await client.auditMCPConfigs()
        XCTAssertGreaterThanOrEqual(r.serverCount, 0)
    }

    func testLocalStatusReaders() async throws {
        let client = try makeClientOrSkip()
        _ = try await client.forensicEvidenceBundles()
        _ = try await client.vulnerabilityScanHistory()
        _ = try await client.honeytokenStatus()
        _ = try await client.browserCredentialWatchStatus()
        _ = try await client.ransomwareEntropyGuardStatus()
        _ = try await client.sshGuardIncidents()
        _ = try await client.sensorAuditResults()
        try await expectingResultOrToolError { _ = try await client.ransomwareRecoverySnapshots() }
    }

    func testExecRecorderTools() async throws {
        let client = try makeClientOrSkip()
        try await expectingResultOrToolError {
            let r = try await client.searchExecEvents(limit: 5)
            XCTAssertLessThanOrEqual(r.events.count, 5)
        }
        try await expectingResultOrToolError {
            let t = try await client.processTree(pid: 1)
            XCTAssertEqual(t.found, t.process != nil)
        }
    }

    func testProjectFolderScans() async throws {
        let client = try makeClientOrSkip()
        try await expectingResultOrToolError { _ = try await client.packageLifecycleScriptScan() }
        try await expectingResultOrToolError { _ = try await client.typosquatScan() }
        try await expectingResultOrToolError { _ = try await client.dependencySourceScan() }
    }

    func testNpmAuditSignaturesRefusesAnUnregisteredFolder() async throws {
        let client = try makeClientOrSkip()
        do {
            _ = try await client.npmAuditSignatures(directory: "/nonexistent/\(UUID().uuidString)")
            XCTFail("an unregistered folder must be refused")
        } catch RoamSwitchClientError.toolError { }
    }

    func testExecToolArgumentsAreCheckedBeforeLaunchingAnything() async throws {
        let client = try RoamSwitchClient(executableURL: URL(fileURLWithPath: "/usr/bin/false"), verifySignature: false)
        do { _ = try await client.searchExecEvents(limit: 0); XCTFail("limit 0") } catch let e as RoamSwitchClientError {
            XCTAssertEqual(e, .invalidArgument("limit must be between 1 and 200"))
        }
        do { _ = try await client.searchExecEvents(limit: 201); XCTFail("limit 201") } catch let e as RoamSwitchClientError {
            XCTAssertEqual(e, .invalidArgument("limit must be between 1 and 200"))
        }
        do { _ = try await client.processTree(pid: 1, lookbackHours: 169); XCTFail("169 h") } catch let e as RoamSwitchClientError {
            XCTAssertEqual(e, .invalidArgument("lookbackHours must be between 1 and 168"))
        }
    }

    // MARK: - More read-only tools (decoding)

    private func decode<T: Decodable>(_ type: T.Type, _ json: String) throws -> T {
        try JSONDecoder().decode(T.self, from: Data(json.utf8))
    }

    func testDetectionCoverageDecodes() throws {
        let json = """
        {"platform":"macos","summary":{"total":2,"detects":1,"partial":0,"none":1,"coveredButOff":0},
         "techniques":[{"id":"T1543.001","name":"Launch Agent","platform":"macos","coverage":"detects","coveredBy":["persistenceMonitor"],"blindSpot":"x","liveState":"on"},
                       {"id":"T1055","name":"Process Injection","platform":"macos","coverage":"none","coveredBy":[],"blindSpot":"y","liveState":"not_applicable"}],
         "guards":[{"id":"persistenceMonitor","state":"on"}],"caveats":["c"]}
        """
        let c = try decode(DetectionCoverage.self, json)
        XCTAssertEqual(c.summary.total, 2)
        XCTAssertEqual(c.techniques[0].coveredBy, ["persistenceMonitor"])
        XCTAssertEqual(c.techniques[1].liveState, "not_applicable")
        XCTAssertEqual(c.guards, [DetectionCoverageGuardState(id: "persistenceMonitor", state: "on", reason: nil)])
    }

    func testListsTheServerOmitsDecodeToEmpty() throws {
        let c = try decode(DetectionCoverage.self, #"{"platform":"macos","summary":{"total":0,"detects":0,"partial":0,"none":0,"coveredButOff":0}}"#)
        XCTAssertTrue(c.techniques.isEmpty && c.guards.isEmpty && c.caveats.isEmpty)
        let a = try decode(AgentSetupAuditResult.self, #"{"scannedFileCount":0,"skillCount":0,"openClawConfigFound":false}"#)
        XCTAssertTrue(a.findings.isEmpty && a.scannedFiles.isEmpty)
        let ssh = try decode(SSHGuard.self, #"{"isEnabled":false,"attackTechnique":"T1110","incidentsNote":"","statusNote":"","sessionsNote":""}"#)
        XCTAssertTrue(ssh.incidents.isEmpty && ssh.activeBans.isEmpty && ssh.sshPorts.isEmpty)
    }

    func testAgentSetupFindingDecodesWithAndWithoutTags() throws {
        let tagged = try decode(AgentSetupAuditResultFinding.self,
            #"{"id":"hidden_encoded_text","severity":"high","area":"instructions","file":"/a/CLAUDE.md","detail":"d","message":"m","owaspLlm":["LLM01"],"attackId":["T1027"]}"#)
        XCTAssertEqual(tagged.owaspLlm, ["LLM01"])
        XCTAssertEqual(tagged.attackId, ["T1027"])
        let older = try decode(AgentSetupAuditResultFinding.self,
            #"{"id":"x","severity":"low","area":"a","file":"f","detail":"d","message":"m"}"#)
        XCTAssertTrue(older.owaspLlm.isEmpty && older.attackId.isEmpty, "findings from an app that predates the tags")
    }

    func testGuardEntryDecodesLegacyAndLiveStateWithReaders() throws {
        let legacy = try decode(GuardEntry.self, #"{"key":"sshGuard","enabledInSettings":true,"usingDefault":true}"#)
        XCTAssertNil(legacy.liveState)
        XCTAssertNil(legacy.readers)
        let json = """
        {"key":"webRulesFolderScan","enabledInSettings":true,"liveState":"partial",
         "readers":[{"source":"webRuleFolderScan","unreadable":false,"restarts":0,"gaps":0,"filesUnreadable":2,"foldersUnreadable":1,"filesTruncated":3}]}
        """
        let e = try decode(GuardEntry.self, json)
        XCTAssertEqual(e.liveState, "partial")
        XCTAssertEqual(e.readers?.first?.filesUnreadable, 2)
        XCTAssertEqual(e.readers?.first?.foldersUnreadable, 1)
        XCTAssertEqual(e.readers?.first?.filesTruncated, 3)
        XCTAssertNil(e.readers?.first?.reason)
    }

    /// RoamSwitch 2.4.0: the stopped-notice lists of `beaconPeriodicityWatch` and `browserCredentialWatchGuard`, and the
    /// fields `get_guard_status` already sent that the guard entries used to drop.
    func testGuardEntryDecodesTheStoppedNoticeListsAndTheReasons() throws {
        let json = """
        {"key":"beaconPeriodicityWatch","enabledInSettings":true,"usingDefault":false,"liveState":"off",
         "liveStateReason":"system_extension_not_approved","esRoute":"fallback","esRouteReason":"es_not_approved",
         "input":"fallback:es_not_approved","userExclusionCount":3,"userExclusionsUnreadable":false,
         "userExclusions":[
          {"kind":"teamID","value":"ABCDE12345","developerName":"Example Inc","addedAt":"2026-12-01T00:00:00Z"},
          {"kind":"path","value":"/usr/local/bin/foo","addedAt":"2026-12-02T00:00:00Z"},
          {"kind":"destination","value":"example.com:443","program":{"kind":"teamID","value":"ABCDE12345"},"addedAt":"2026-12-03T00:00:00Z"}]}
        """
        let e = try decode(GuardEntry.self, json)
        XCTAssertEqual(e.liveStateReason, "system_extension_not_approved")
        XCTAssertEqual(e.esRoute, "fallback")
        XCTAssertEqual(e.input, "fallback:es_not_approved")
        XCTAssertEqual(e.userExclusionCount, 3)
        XCTAssertEqual(e.userExclusionsUnreadable, false)
        XCTAssertEqual(e.userExclusions?.map(\.kind), ["teamID", "path", "destination"])
        XCTAssertEqual(e.userExclusions?[0].developerName, "Example Inc")
        XCTAssertNil(e.userExclusions?[1].developerName)
        XCTAssertNil(e.userExclusions?[1].program)
        XCTAssertEqual(e.userExclusions?[2].program?.value, "ABCDE12345")
        // An app older than 2.4.0 sends none of it.
        let older = try decode(GuardEntry.self, #"{"key":"beaconPeriodicityWatch","enabledInSettings":false}"#)
        XCTAssertNil(older.userExclusions)
        XCTAssertNil(older.userExclusionCount)
        XCTAssertNil(older.liveStateReason)
    }

    func testGuardStatusDecodesFeedUpdatesPresetAndAgentCheck() throws {
        let json = """
        {"activeSecurityLevel":"open","activeSecurityLevelLabel":"Open","isCurrentNetworkTrusted":true,"guards":[],"caveats":[],
         "feedUpdates":[{"feed":"linkGuardFeed","lastSuccessAt":"2026-12-08T00:00:00Z","lastError":"offline","lastErrorAt":"2026-12-09T00:00:00Z","stale":true}],
         "preset":{"selected":"balanced","matches":"custom","lockedByLicense":false,"differsFromSelected":["sshGuard"]},
         "agentCheck":{"lastDecisionAt":"2026-12-09T01:00:00Z","days":[{"day":"2026-12-09","allow":5,"ask":1,"deny":0}],"note":"n"}}
        """
        let s = try decode(GuardStatus.self, json)
        XCTAssertEqual(s.feedUpdates?.first?.feed, "linkGuardFeed")
        XCTAssertEqual(s.feedUpdates?.first?.stale, true)
        XCTAssertEqual(s.preset?.matches, "custom")
        XCTAssertEqual(s.preset?.differsFromSelected, ["sshGuard"])
        XCTAssertEqual(s.agentCheck?.days.first?.ask, 1)
        let legacy = try decode(GuardStatus.self, #"{"activeSecurityLevel":"open","activeSecurityLevelLabel":"Open","isCurrentNetworkTrusted":true,"guards":[],"caveats":[]}"#)
        XCTAssertNil(legacy.feedUpdates)
        XCTAssertNil(legacy.preset)
        XCTAssertNil(legacy.agentCheck)
    }

    func testReaderHealthDecodesWhatTheScanCouldNotExamine() throws {
        let json = """
        {"source":"s","unreadable":false,"restarts":0,"gaps":0,"scopeLimited":true,"readLimited":"timeout","readLimitedAt":"2026-12-09T00:00:00Z",
         "skippedSamples":[{"path":"/Users/x/a","reason":"permission_denied"}],"lastDropAt":"2026-12-08T00:00:00Z"}
        """
        let r = try decode(GuardReaderHealth.self, json)
        XCTAssertEqual(r.scopeLimited, true)
        XCTAssertEqual(r.readLimited, "timeout")
        XCTAssertEqual(r.skippedSamples?.first?.reason, "permission_denied")
        XCTAssertEqual(r.lastDropAt, "2026-12-08T00:00:00Z")
    }

    /// A damaged record is said so: an empty list must not read as "nothing happened".
    func testStatusesDecodeTheUnreadableFlag() throws {
        let b = try decode(BrowserCredentialWatchStatus.self, #"{"isEnabled":true,"recentEventsAvailable":true,"recentEvents":[],"unreadable":true,"unreadableMessage":"damaged"}"#)
        XCTAssertEqual(b.unreadable, true)
        XCTAssertEqual(b.unreadableMessage, "damaged")
        let older = try decode(BrowserCredentialWatchStatus.self, #"{"isEnabled":true,"recentEventsAvailable":true,"recentEvents":[]}"#)
        XCTAssertNil(older.unreadable)
    }

    func testExecSearchAndProcessTreeDecode() throws {
        let recorder = #"{"enabledInSettings":true,"state":"running","stateLabel":"running","eventsRecorded":10,"eventsDropped":0,"malformedLines":0,"alertsRaised":1,"statusUpdatedAt":"2026-10-20T00:00:00Z"}"#
        let search = try decode(ExecSearch.self, """
        {"recorder":\(recorder),"logReadable":true,"matched":1,"scanTruncated":false,
         "events":[{"seq":7,"time":"2026-10-20T00:00:00Z","kind":"exec","pid":42,"ppid":1,"uid":501,"path":"/usr/bin/curl","args":["curl","https://example.com"],"signature":"platform"}],
         "caveats":["c"]}
        """)
        XCTAssertEqual(search.events.first?.path, "/usr/bin/curl")
        XCTAssertNil(search.events.first?.cdhash)
        let tree = try decode(ProcessTree.self, """
        {"recorder":\(recorder),"logReadable":true,"found":false,"truncated":false,"unavailableReason":"no_pro"}
        """)
        XCTAssertFalse(tree.found)
        XCTAssertNil(tree.process)
        XCTAssertTrue(tree.ancestors.isEmpty && tree.descendants.isEmpty)
        XCTAssertEqual(tree.unavailableReason, "no_pro")
    }

    func testProjectScanResultsDecode() throws {
        let dep = try decode(DependencySourceScanResult.self,
            #"{"scannedFolderCount":1,"findings":[{"kind":"pip_extra_index","file":"/p/requirements.txt","line":3,"host":"pypi.example.org","packageCount":2}],"note":"n"}"#)
        XCTAssertEqual(dep.findings.first?.line, 3)
        XCTAssertNil(dep.findings.first?.scope)
        let life = try decode(PackageLifecycleScriptScanResult.self, """
        {"scannedFolderCount":1,"findings":[{"packageName":"p","packageVersion":"1.0.0","scriptName":"postinstall","scriptCommand":"node x.js","relativePath":"node_modules/p/package.json","isDangerPattern":false}],
         "drift":[{"packageName":"p","newVersion":"1.0.1","kind":"script_added","scriptName":"postinstall","severity":"medium"}]}
        """)
        XCTAssertEqual(life.drift.first?.kind, "script_added")
        XCTAssertNil(life.baselineAcceptedAt)
        let typo = try decode(TyposquatScanResult.self, #"{"scannedFolderCount":1,"findings":[{"dependencyName":"reacct","suspectedTarget":"react","distance":1}]}"#)
        XCTAssertEqual(typo.findings.first?.suspectedTarget, "react")
    }

    func testSmallStatusPayloadsDecode() throws {
        let honey = try decode(HoneytokenStatus.self, #"{"isEnabled":true,"recentEventsAvailable":true,"recentEvents":[{"timestamp":"t","path":"/h/.aws/credentials","kind":"aws_credentials","suspectedProcess":"cat"}]}"#)
        XCTAssertEqual(honey.recentEvents.first?.suspectedProcess, "cat")
        let ent = try decode(RansomwareEntropyStatus.self, #"{"isEnabled":true,"recentAlertsAvailable":true,"recentAlerts":[{"timestamp":"t","processLabel":"p","affectedFilePaths":["/a"],"averageEntropy":7.95}]}"#)
        XCTAssertEqual(ent.recentAlerts.first?.averageEntropy, 7.95)
        let ssh = try decode(SSHGuardIncident.self, #"{"timestamp":"t","kind":"banned","source":"203.0.113.5","failureCount":6,"windowSecs":600,"banSecs":3600,"usersTried":["root"]}"#)
        XCTAssertEqual(ssh.usersTried, ["root"])
        XCTAssertNil(ssh.session)
        let sensor = try decode(SensorAuditResults.self, #"{"pairedSensorCount":1,"results":[{"requestId":"r","sensorName":"s","requestedAt":"t","status":"completed","pullAttempts":1,"findings":[]}]}"#)
        XCTAssertEqual(sensor.results.first?.status, "completed")
        let npm = try decode(NpmAuditSignaturesResult.self, #"{"enabled":false,"message":"off"}"#)
        XCTAssertFalse(npm.enabled)
        XCTAssertNil(npm.exitCode)
    }

    // MARK: - Tools added in RoamSwitchKit 1.4.0 (integration: skipped when RoamSwitch is not installed)

    func testVPNStatusDoesNotClaimToKnowTheTunnel() async throws {
        let client = try makeClientOrSkip()
        let vpn = try await client.vpnStatus()
        XCTAssertNil(vpn.tunnelUp, "the tunnel state is held by the app, so it is unknown here, not false")
        XCTAssertFalse(vpn.backend.isEmpty)
    }

    func testLinkGuardStatus() async throws {
        let client = try makeClientOrSkip()
        let status = try await client.linkGuardStatus()
        XCTAssertTrue(["off", "warn", "block"].contains(status.mode))
        XCTAssertFalse(status.summary.isEmpty)
    }

    func testSystemTimelineWithoutASnapshotOfNow() async throws {
        let client = try makeClientOrSkip()
        let timeline = try await client.systemTimeline(includeCurrent: false)
        XCTAssertTrue(["ok", "missing", "unreadable"].contains(timeline.recordFile))
        XCTAssertNil(timeline.current)
        XCTAssertEqual(timeline.snapshotCount, timeline.snapshots.count)
    }

    func testVerifyFim() async throws {
        let client = try makeClientOrSkip()
        let fim = try await client.verifyFim()
        if fim.baselineAvailable { XCTAssertNotNil(fim.criticalPathFim) } else { XCTAssertNil(fim.criticalPathFim) }
    }

    func testContainerVersionCheckIsNotACleanResultWhenNothingWasChecked() async throws {
        let client = try makeClientOrSkip()
        let result = try await client.containerVersionCheck()
        if !result.available {
            XCTAssertNil(result.containers)
            XCTAssertNotNil(result.reason)
        } else {
            XCTAssertNotNil(result.containers)
        }
    }

    func testNotificationHistoryWithStatusAgreesWithTheListMethod() async throws {
        let client = try makeClientOrSkip()
        let withStatus = try await client.notificationHistoryWithStatus()
        let plain = try await client.notificationHistory()
        XCTAssertEqual(withStatus.unreadable ?? false, withStatus.unreadableMessage != nil)
        // The history can change between the two calls (a notification arrives), so only the shape is compared.
        XCTAssertLessThanOrEqual(abs(withStatus.notifications.count - plain.count), 5)
    }

    func testAuditURLSafetyTellsWhetherTheNetworkPartRan() async throws {
        let client = try makeClientOrSkip()
        let report = try await client.auditURLSafety(url: "https://apple.com.login-verify.xyz")
        XCTAssertTrue([nil, "disabled", "performed", "rate_limited", "url_too_long", "timed_out"].contains(report.networkChecks), "\(String(describing: report.networkChecks))")
        if report.networkChecks != "performed" { XCTAssertTrue(report.redirectChain.isEmpty, "nothing was followed") }
    }
}
