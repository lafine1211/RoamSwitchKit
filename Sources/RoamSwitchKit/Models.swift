import Foundation

// Mirrors the JSON shape returned by RoamSwitchMCPServer's three read-only
// tools (see RoamSwitch/MCPResponseFormatting.swift in the main app repo).
// That JSON-RPC response is the actual contract between this package and
// the app; these types are an intentional duplicate, not a shared import,
// since RoamSwitchKit is a separate public repo and can't depend on the
// private RoamSwitch app target.

/// A list the server may omit entirely (older server builds, or a field added later):
/// decodes to `[]` instead of failing the whole response.
@propertyWrapper
public struct DefaultEmpty<Element: Codable & Equatable & Sendable>: Codable, Equatable, Sendable {
    public var wrappedValue: [Element]
    public init(wrappedValue: [Element] = []) { self.wrappedValue = wrappedValue }
    public init(from decoder: Decoder) throws {
        wrappedValue = (try? decoder.singleValueContainer().decode([Element].self)) ?? []
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(wrappedValue)
    }
}

extension KeyedDecodingContainer {
    func decode<E>(_ type: DefaultEmpty<E>.Type, forKey key: Key) throws -> DefaultEmpty<E> {
        try decodeIfPresent(type, forKey: key) ?? DefaultEmpty()
    }
}

public struct SecurityAuditItem: Codable, Equatable, Sendable {
    public let category: String
    public let title: String
    public let isPassed: Bool
    public let statusText: String
    public let detail: String
    public let recommendation: String
    public let settingsURL: String?
    public let isApplicable: Bool
    /// Stable machine identifier for this check (e.g. `"luks_encryption"`).
    /// `nil` when talking to an app version that predates this field.
    public let checkId: String?
    /// A CIS Controls v8 safeguard number (e.g. `"3.11"`), when confidently
    /// mappable. `nil` means either no confident mapping, or an app version
    /// that predates this field — the two aren't distinguishable.
    public let cisControl: String?
    /// NIST CSF 2.0 subcategory codes (e.g. `["PR.DS-01"]`). `nil` when
    /// talking to an app version that predates this field.
    public let nistCsf: [String]?
    /// Language-independent code (`"helper_unavailable"`, `"gateway_unknown"`, `"no_baseline"`,
    /// `"location_unavailable"`, `"tool_failed"`, `"not_verifiable"`) present only when this check could not be
    /// measured reliably — the same reason `verifySecurityFindings` reports for an `.inconclusive` verdict.
    /// When non-`nil`, `isPassed` / `statusText` may look healthy but are NOT a confirmed result.
    /// `nil` means the check was measured, or the app predates this field (1.10.29).
    public let inconclusiveReason: String?
}

public struct SecurityReport: Codable, Equatable, Sendable {
    public let score: Int
    public let grade: String
    /// The number the `score` is taken over, and how many of those passed. A check that is not applicable, or that could not be measured
    /// (`SecurityAuditItem.inconclusiveReason`), is left out. Since RoamSwitch 2.0.0 the protections that a settings preset switches are
    /// counted as well, so `totalChecks` is **not** the number of `items`.
    public let totalChecks: Int
    public let passedChecks: Int
    public let items: [SecurityAuditItem]
    @DefaultEmpty public private(set) var caveats: [String]
    public let timestamp: String
}

/// The verdict `verify_security_findings` gives one check. Decoding never fails on
/// an unrecognized value: a newer app may add verdicts, and those arrive as `.unknown(raw)`.
public enum SecurityFindingVerdict: Hashable, Sendable, Codable, RawRepresentable {
    /// The check applies and currently fails.
    case stillPresent
    /// The check applies and passes, or by design does not apply (`reason == "not_applicable"`).
    case resolved
    /// It could not be measured reliably; this is neither a pass nor a fail.
    case inconclusive
    case unknown(String)

    public init(rawValue: String) {
        switch rawValue {
        case "stillPresent": self = .stillPresent
        case "resolved": self = .resolved
        case "inconclusive": self = .inconclusive
        default: self = .unknown(rawValue)
        }
    }

    public var rawValue: String {
        switch self {
        case .stillPresent: return "stillPresent"
        case .resolved: return "resolved"
        case .inconclusive: return "inconclusive"
        case .unknown(let raw): return raw
        }
    }

    public init(from decoder: Decoder) throws {
        self.init(rawValue: try decoder.singleValueContainer().decode(String.self))
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(rawValue)
    }
}

/// One re-checked finding. Match on `checkId`, `verdict` and `reason` (all language-independent);
/// `title`, `statusText` and `detail` are localized to RoamSwitch's UI language.
public struct VerifiedSecurityFinding: Codable, Equatable, Sendable {
    public let checkId: String
    public let title: String
    public let verdict: SecurityFindingVerdict
    /// A language-independent code, e.g. `"failing"`, `"passing"`, `"not_applicable"`,
    /// `"helper_unavailable"`, `"gateway_unknown"`, `"no_baseline"`, `"location_unavailable"`,
    /// `"unknown_check_id"`, `"not_verifiable"`, `"tool_failed"`. Treat the set as open-ended.
    public let reason: String
    public let statusText: String
    public let detail: String
    /// How well the verdict is established (RoamSwitch 1.12.8+): `"verified"` (the check applies and was measured),
    /// `"false_positive"` (by design it does not apply with the current settings) or `"unverified"` (the probe could not be trusted).
    /// `nil` on older apps.
    public let verificationStatus: String?
    /// One sentence that says why the verdict is what it is. `nil` on older apps.
    public let rationale: String?
    /// While a check still fails: the strongest reason it could be benign. A fixed text per check. `nil` otherwise.
    public let counterEvidence: String?
    /// What would raise or lower the concern while a check still fails. A fixed text per check. `nil` otherwise.
    public let severityChangesIf: String?
    /// What changed since the check was last measured conclusively: `"fixed"`, `"already_resolved"` (it passed then too: NOT a fix),
    /// `"still_present"`, `"newly_present"` or `"no_earlier_check"` (nothing on record, so a resolved result cannot be called a fix).
    /// Only on a conclusive result. Treat the set as open-ended.
    public let change: String?
    /// The earlier measurement `change` compares with. Omitted when none is on record.
    public let previousVerdict: SecurityFindingVerdict?
    public let previousCheckedAt: String?
}

public struct VerifySecurityFindingsResult: Codable, Equatable, Sendable {
    public let results: [VerifiedSecurityFinding]
    @DefaultEmpty public private(set) var caveats: [String]
    public let timestamp: String
}

public struct PortFinding: Codable, Equatable, Sendable {
    public let title: String
    public let riskLevel: String
    public let description: String
    public let recommendation: String
}

public struct ExposedPort: Codable, Equatable, Sendable {
    public let processName: String
    public let pid: Int
    public let port: Int
    public let isGloballyExposed: Bool
    public let executablePath: String?
    public let auditPerformed: Bool
    public let overallRisk: String?
    @DefaultEmpty public private(set) var findings: [PortFinding]
    public let httpHeaders: [String: String]?
    /// AI runtimes found behind the port (`confirmed` or `likely`, with the evidence). `nil` when none, and on older apps.
    public let aiRuntimes: [AIRuntime]?
}

public struct ExposedPorts: Codable, Equatable, Sendable {
    public let isFirewallShielded: Bool
    public let ports: [ExposedPort]
    /// A fixed note about what the list does and does not cover. `nil` on older apps.
    public let note: String?
}

public struct GuardEntry: Codable, Equatable, Sendable {
    public let key: String
    public let enabledInSettings: Bool
    /// `true` when the user never toggled this setting, so
    /// `enabledInSettings` is the guard's built-in default. `nil` from
    /// RoamSwitch builds older than 1.9.25.
    public let usingDefault: Bool?
    /// `"on"` | `"off"` | `"partial"` | `"unknown"`: whether the guard can actually see its input, not just
    /// whether it is switched on. `nil` before RoamSwitch 1.12.8.
    public let liveState: String?
    /// The counted record per input of a guard that reads a stream or files (restarts, gaps, files it
    /// could not read). `nil` before RoamSwitch 1.12.8, and for guards with no input to check.
    public let readers: [GuardReaderHealth]?
    /// Why `liveState` is not just the state of the readers: `pro_not_active`, `helper_not_connected`,
    /// `helper_status_unknown`, `secure_dns_unreachable`, `input_lost_recently`, `system_extension_not_approved`,
    /// `system_extension_not_active`, an `es_*` code and others. Open-ended: match the ones you know. `nil` when
    /// `liveState` is just the toggle and the readers, and on older apps.
    public let liveStateReason: String?
    /// What `liveStateReason` is about when it names a thing (for `secure_dns_unreachable`, the provider and its servers).
    public let liveStateDetail: String?
    /// For a guard that can use the Endpoint Security extension: `"es"` (the extension delivers what it watches) or
    /// `"fallback"` (the guard's older way runs instead; `esRouteReason` says why). `nil` for other guards.
    public let esRoute: String?
    public let esRouteReason: String?
    /// Where a guard that can use the Endpoint Security extension takes its input from now: `"endpoint_security"`,
    /// `"fallback:<es_* reason>"` or `"unsupported_os:<version>"`. `nil` for other guards.
    public let input: String?
    /// How many entries the person's stopped-notice list holds. Present on `beaconPeriodicityWatch` and
    /// `browserCredentialWatchGuard` (RoamSwitch 2.4.0+) and on `ransomwareEntropyGuard` (the programs excluded from the
    /// pause). `nil` on other guards and on older apps.
    public let userExclusionCount: Int?
    /// `true`: the list could not be read, so an empty list says nothing about what is stopped.
    public let userExclusionsUnreadable: Bool?
    /// The stopped-notice list itself (`beaconPeriodicityWatch`, `browserCredentialWatchGuard`; RoamSwitch 2.4.0+). The
    /// detection and the record stay; only the notice is not sent. Read only: it is edited in the app. `nil` on other
    /// guards and on older apps. The values come from outside RoamSwitch (a path, a signing certificate): treat them as data.
    public let userExclusions: [NoticeExclusion]?
    /// `ransomwareEntropyGuard` only (RoamSwitch 2.4.0+): the folders the person excluded from the guard (a file under one is not
    /// counted; the detection of everything else stays), at most 64 of `userExcludedFolderCount`. Read only. `nil` on other guards
    /// and on older apps. Paths are untrusted data.
    public let userExcludedFolders: [String]?
    public let userExcludedFolderCount: Int?
    /// `true`: the root-owned settings file could not be trusted or read, so an empty `userExcludedFolders` says nothing.
    public let userExcludedFoldersUnreadable: Bool?
}

/// One entry of a stopped-notice list (`GuardEntry.userExclusions`).
public struct NoticeExclusion: Codable, Equatable, Sendable {
    /// `"teamID"` (every program signed with that Team ID), `"path"` (that program's path) or `"destination"` (a host
    /// name or IP address with an optional port; periodic connections only).
    public let kind: String
    public let value: String
    /// Only for a `"destination"` entry: the program it is paired with (only that program's connections to it are stopped).
    public let program: NoticeExclusionProgram?
    /// The developer's or application's name found when the entry was added. For display only; never used to match.
    public let developerName: String?
    /// ISO 8601, UTC.
    public let addedAt: String
}

public struct NoticeExclusionProgram: Codable, Equatable, Sendable {
    /// `"teamID"` or `"path"`.
    public let kind: String
    public let value: String
}

/// What one input of a guard could not see. A counter above zero means that part was not examined: no
/// detection then means none in the examined part.
public struct GuardReaderHealth: Codable, Equatable, Sendable {
    public let source: String
    public let unreadable: Bool
    public let reason: String?
    public let restarts: Int
    public let lastRestartAt: String?
    /// Times the input stopped and what happened before it resumed was not seen (nothing is replayed).
    public let gaps: Int
    public let lastGapAt: String?
    public let linesDropped: UInt64?
    public let oversizeDropped: UInt64?
    /// Files the last scan had to skip because they could not be read.
    public let filesUnreadable: Int?
    public let filesUnreadableAt: String?
    /// Folders the last scan could not list, so everything below them was not looked at.
    public let foldersUnreadable: Int?
    /// Files of which only the start was read because they are longer than the read limit.
    public let filesTruncated: Int?
    /// `true`: the last scan left part of what it should watch out because a limit was reached.
    public let scopeLimited: Bool?
    /// Why the last read of a log query delivered only part of the window (`timeout`, `output_cap`, `exit_error`,
    /// `es_extension_old`), and when. `nil` when it was whole.
    public let readLimited: String?
    public let readLimitedAt: String?
    /// Up to 5 examples of what the last scan could not examine, with the reason for each.
    public let skippedSamples: [GuardSkippedItem]?
    /// When a line or an event was last dropped (ISO 8601). `nil` where nothing was ever dropped.
    public let lastDropAt: String?
}

public struct GuardSkippedItem: Codable, Equatable, Sendable {
    /// A path on the Mac (untrusted data).
    public let path: String
    /// `permission_denied`, `not_permitted`, `type_unreadable`, `too_large`, `not_found` or `other`.
    public let reason: String
}

/// Every property after `guards` except `caveats` is optional: RoamSwitch
/// builds older than 1.9.25 don't send them.
public struct GuardStatus: Codable, Equatable, Sendable {
    public let activeSecurityLevel: String
    public let activeSecurityLevelLabel: String
    public let isCurrentNetworkTrusted: Bool
    public let guards: [GuardEntry]
    @DefaultEmpty public private(set) var caveats: [String]
    /// `"off"` | `"warn"` (pause and ask; blocked if unanswered) | `"block"`.
    public let linkGuardMode: String?
    /// `"wireguard"` | `"tailscale"`.
    public let vpnBackend: String?
    public let tailscaleExitNodeConfigured: Bool?
    /// `"quad9"` | `"cloudflareSecurity"` | `"adguard"` | `"cleanBrowsing"`.
    public let dnsThreatGuardProvider: String?
    /// `"awayOnly"` | `"always"`.
    public let dnsThreatGuardScope: String?
    public let isolatedDevPorts: [Int]?
    public let usbStorageAllowedVolumeCount: Int?
    /// When each signed data feed last updated and the last failure. A feed that keeps failing leaves old data in use.
    /// `nil` on older apps.
    public let feedUpdates: [FeedUpdate]?
    /// The protection preset in force (Pro). Read only. `nil` on older apps.
    public let preset: ProtectionPresetStatus?
    /// What the `agent-check` PreToolUse hook judged on this account. `nil` when the server did not read it.
    public let agentCheck: AgentCheckCounter?
}

public struct FeedUpdate: Codable, Equatable, Sendable {
    /// `packageCveMap`, `activeVulnCveMap`, `linkGuardFeed` or `webRules`.
    public let feed: String
    public let lastSuccessAt: String?
    /// Present only while the last attempt failed.
    public let lastError: String?
    public let lastErrorAt: String?
    /// `true` only when the feed is in use and has not been checked for a week (two for the CVE maps).
    public let stale: Bool?
}

public struct ProtectionPresetStatus: Codable, Equatable, Sendable {
    /// The preset the person applied last (`light`, `balanced`, `standard`, `maximum`), or `nil`.
    public let selected: String?
    /// What the settings are now: `light`, `balanced`, `standard`, `maximum`, `default` or `custom`.
    public let matches: String
    /// `true` when the licence is not active: the guards a preset set are stopped.
    public let lockedByLicense: Bool
    /// The settings that differ from `selected`, by `GuardEntry.key` where there is one.
    public let differsFromSelected: [String]
}

public struct AgentCheckCounter: Codable, Equatable, Sendable {
    public struct Day: Codable, Equatable, Sendable {
        /// UTC day, `YYYY-MM-DD`.
        public let day: String
        public let allow: Int
        public let ask: Int
        public let deny: Int
    }
    /// RFC 3339 UTC. `nil` with no `days`: no call has been judged on this account.
    public let lastDecisionAt: String?
    /// Newest first, at most 30.
    public let days: [Day]
    public let note: String
}


public struct LinkRiskFactor: Codable, Equatable, Sendable {
    public let title: String
    public let detail: String
    public let isSevere: Bool
    /// Language-independent identifier — `"invalidURL"`, `"plaintextHTTP"`,
    /// `"ipAddressHost"`, `"homograph"`, `"brandSubdomainSpoofing"`,
    /// `"highRiskTLD"`, `"nonStandardPort"`, `"phishingPathKeyword"`. Match on
    /// this, never on the localized `title`. `nil` before RoamSwitch 1.9.25.
    public let kind: String?
}

public struct LinkAuditReport: Codable, Equatable, Sendable {
    public let originalURL: String
    public let finalURL: String
    @DefaultEmpty public private(set) var redirectChain: [String]
    public let domain: String
    public let score: Int
    public let riskLevel: String
    public let isHTTPS: Bool
    @DefaultEmpty public private(set) var riskFactors: [LinkRiskFactor]
    /// What the network part of the check did (RoamSwitch 2.4.0+): `"performed"` (the redirects were followed and the certificate
    /// date read with HEAD requests, or an email address's MX/SPF/DMARC records were looked up), `"disabled"` (the person has not turned
    /// on the network checks for AI tools, the default: only the on-device analysis ran, nothing was sent, `redirectChain` is empty
    /// and `finalURL` is the address as given), `"rate_limited"`, `"url_too_long"` or `"timed_out"` (the on-device result is
    /// returned, and the link was NOT checked on the network). `nil` on older apps, which analyzed on this Mac only.
    public let networkChecks: String?
    /// `true` when the input was an email address. `nil` on older apps.
    public let isEmailAddress: Bool?
    /// Why the redirect trace stopped at an address it refuses to connect to (an internal address, or a host that can be read two ways).
    /// `redirectChain` then ends with `"blocked:internal"` or `"blocked:ambiguous"`. Untrusted text.
    public let redirectBlockedReason: String?
}

public struct SecurityLogEvent: Codable, Equatable, Sendable {
    public let timestamp: String
    public let process: String
    public let category: String
    public let severity: String
    public let message: String
}

/// A log pattern flagged as anomalous — either never seen before on this
/// Mac, or a statistical frequency outlier within the scanned time window.
public struct TemplateAnomaly: Codable, Equatable, Sendable {
    public let template: String
    public let example: String
    public let count: Int
    public let zScore: Double
    public let isNew: Bool
}

public struct ActiveVulnScanFinding: Codable, Equatable, Sendable {
    public let port: Int
    public let processName: String
    public let title: String
    public let description: String
    public let recommendation: String
    /// The probe that produced the finding, and what its positive result proves. `nil` on older apps.
    public let probeName: String?
    public let evidenceKind: String?
    /// When this probe last found the target safe, if it had before (ISO 8601; RoamSwitch 1.17.0+): the finding is new, not a first measurement.
    public let previouslySafeAt: String?
}

/// One probe that did NOT produce a finding — either the target was
/// actually confirmed safe, or the probe itself couldn't complete
/// (connection refused, timeout). Kept separate from `findings` so a
/// caller can't mistake "checked, and it's fine" for "never actually got
/// to check" — both used to collapse into the same empty findings list
/// (see the 2026-09 discussion of `wait-for-it.sh` reporting success for a
/// port that never opened —
/// https://dev.to/raknaos/my-wait-for-it-wrapper-reported-success-for-a-port-that-never-opened-ga3).
public struct ScanCheckOutcome: Codable, Equatable, Sendable {
    public let port: Int
    public let processName: String
    public let check: String
}

public struct ActiveVulnScanResult: Codable, Equatable, Sendable {
    public let enabled: Bool
    public let scannedTargetCount: Int
    public let findings: [ActiveVulnScanFinding]
    /// Checks that ran to completion and found no issue. `nil` when talking
    /// to an app version that predates this field.
    public let confirmedSafe: [ScanCheckOutcome]?
    /// Checks that could not complete (unreachable/timeout) — never
    /// evidence of safety. `nil` when talking to an app version that
    /// predates this field.
    public let inconclusive: [ScanCheckOutcome]?
    public let message: String
    /// The probes that ran, with their declared side effects and what a positive result proves. `nil` on older apps.
    public let probesRun: [ProbeDeclaration]?
}

public struct PackageCveFinding: Codable, Equatable, Sendable {
    public let cveId: String
    public let package: String
    public let installedVersion: String
    public let cvssScore: Double
    public let fixedVersion: String
    public let summary: String
    public let confidence: String
    /// Exploit Prediction Scoring (0-1) and its date, whether the CVE is in CISA's Known Exploited Vulnerabilities list, and the
    /// priority tier RoamSwitch derives from them. `nil` on apps that do not send them.
    public let epss: Double?
    public let epssDate: String?
    public let kev: Bool?
    public let tier: String?
}

public struct PackageCveScanResult: Codable, Equatable, Sendable {
    public let mapInstalled: Bool
    public let mapVersion: String
    public let findings: [PackageCveFinding]
    /// How many findings the person accepted, and how many acceptances expire soon. `nil` on older apps.
    public let acceptance: VulnerabilityAcceptance?
    /// `"ok"` or why the Homebrew package list could not be taken. `nil` on older apps.
    public let homebrewInventory: String?
    public let packagesChecked: Int?
    /// The last failure of the CVE map update (one line), if any. Old data stays in use then.
    public let mapUpdateError: String?
}

public struct PackageCveLanguageFinding: Codable, Equatable, Sendable {
    public let ecosystem: String
    public let cveId: String
    public let package: String
    public let installedVersion: String
    public let cvssScore: Double
    public let fixedVersion: String
    public let summary: String
    /// The lockfile the package was found in (untrusted text). `nil` on older apps.
    public let lockfile: String?
    public let epss: Double?
    public let epssDate: String?
    public let kev: Bool?
    /// `true`: no fixed version is known.
    public let unfixed: Bool?
    public let tier: String?
}

public struct PackageCveScanLanguagesResult: Codable, Equatable, Sendable {
    public let scannedFolderCount: Int
    public let findings: [PackageCveLanguageFinding]
    public let acceptance: VulnerabilityAcceptance?
    /// How many dependencies were read per ecosystem. `nil` on older apps.
    public let dependencyCountByEcosystem: [String: Int]?
    /// Ecosystems found in the lockfiles for which RoamSwitch has no CVE map: not checked, which is not the same as clean.
    @DefaultEmpty public private(set) var ecosystemsWithoutMap: [String]
}

public struct SecurityLogAudit: Codable, Equatable, Sendable {
    public let timeWindowHours: Int
    public let totalEvents: Int
    public let sudoFailures: Int
    public let sshAttempts: Int
    public let gatekeeperBlocks: Int
    public let xprotectDetections: Int
    public let isClean: Bool
    public let events: [SecurityLogEvent]
    @DefaultEmpty public private(set) var templateAnomalies: [TemplateAnomaly]
    /// A fixed note on what the scan covers. `nil` on older apps.
    public let coverageNote: String?
    /// How much of the requested window was actually read (RoamSwitch 1.14.0+). `nil` on older apps. A `limited`, `timedOut` or `unreadable` read means
    /// part of the window was not examined: no event then does not mean none happened.
    public let readStatus: LogReadStatus?
}

public struct CanaryIncident: Codable, Equatable, Sendable {
    public let timestamp: String
    public let fileName: String
    public let detectedAction: String
    public let suspectedProcess: String?
    @DefaultEmpty public private(set) var affectedFilePaths: [String]
}

/// `recentIncidentsAvailable` is `true` whenever the Ransomware Canary Guard
/// has ever run — incident history is persisted to disk by the main app, so
/// a separate MCP server process (including this SDK's short-lived
/// subprocess calls) can read it.
public struct CanaryStatus: Codable, Equatable, Sendable {
    public let isEnabled: Bool
    public let monitoredFilesCount: Int
    public let expectedFilesCount: Int
    public let recentIncidentsAvailable: Bool
    public let recentIncidents: [CanaryIncident]
    /// `true`: the stored record could not be read (damaged), so an empty list does NOT mean that nothing happened.
    /// `nil` when readable, and on apps that do not send it. `unreadableMessage` is in the app's language.
    public let unreadable: Bool?
    public let unreadableMessage: String?
    /// The processes the RoamSwitch helper is holding paused (SIGSTOP, not ended) after a detection (RoamSwitch 2.4.0+). `nil` on older apps.
    public let pausedProcesses: PausedProcesses?
}

public struct PortAnomalyIncident: Codable, Equatable, Sendable {
    public let timestamp: String
    public let port: Int
    public let processName: String
    public let pid: Int
    public let executablePath: String?
}

public struct PortAnomalyIncidentsSummary: Codable, Equatable, Sendable {
    public let isEnabled: Bool
    public let baselineCaptured: Bool
    @DefaultEmpty public private(set) var autoIsolatedPorts: [Int]
    public let incidents: [PortAnomalyIncident]
    /// `true`: the stored record could not be read (damaged), so an empty list does NOT mean that nothing happened.
    /// `nil` when readable, and on apps that do not send it. `unreadableMessage` is in the app's language.
    public let unreadable: Bool?
    public let unreadableMessage: String?
    /// Fixed notes about what the incident list and the current port state mean. `nil` on older apps.
    public let incidentsNote: String?
    public let currentPortStateNote: String?
}

/// Mac equivalent of the Linux eBPF Runtime Guard's incident tool — fires
/// when Apple's own XProtect malware engine convicts a file (this guard does not
/// use Endpoint Security), then air-gaps the network. Scoped to a single latest
/// incident, not a history array.
///
/// About Endpoint Security: the `RoamSwitchMCPServer` process this package
/// launches has no entitlements and no Endpoint Security client, so it sees no
/// Endpoint Security events itself. The RoamSwitch app ships a separate Endpoint
/// Security system extension (`RoamSwitchESClient`, with its own entitlement) that
/// observes events for several guards (since RoamSwitch 2.0.0) and, since 2.2.4, also
/// answers authorization events. Which guard takes its input from it is in
/// `GuardEntry.esRoute` / `esRouteReason` / `input`.
public struct RuntimeThreatStatus: Codable, Equatable, Sendable {
    public let isEnabled: Bool
    public let isIsolated: Bool
    public let lastContainmentDate: String?
    public let lastIncident: SecurityLogEvent?
}

/// One notification RoamSwitch has sent (log-audit anomaly, ClickFix
/// detection, and the like) — entries older than 7 days are pruned before
/// this SDK ever sees them. Mirrors the Linux edition's
/// `roamswitchkit::NotificationHistoryEntry`.
public struct NotificationHistoryEntry: Codable, Equatable, Sendable {
    /// ISO 8601, so entries sort lexicographically in the same order as
    /// chronologically.
    public let timestamp: String
    public let title: String
    public let body: String
}

/// The notification history with the read state. `unreadable` is `true` when the stored record could not be read (damaged): an empty list
/// does NOT mean that nothing was sent.
public struct NotificationHistory: Codable, Equatable, Sendable {
    public let notifications: [NotificationHistoryEntry]
    /// `nil` on apps that do not send it (treated as readable).
    public let unreadable: Bool?
    /// In the app's language; present only when `unreadable` is `true`.
    public let unreadableMessage: String?
}

// MARK: - audit_secrets

public struct SecretFinding: Codable, Equatable, Sendable {
    /// Detector identifier, e.g. an API-key provider or private-key type.
    public let type: String
    public let lineNumber: Int
    /// The matched value with most characters masked — the raw secret never
    /// leaves RoamSwitch.
    public let masked: String
    /// Shannon entropy of the match.
    public let entropy: Double
    public let filePath: String?
}

public struct SecretAuditResult: Codable, Equatable, Sendable {
    public let findings: [SecretFinding]
    /// The scan of front-end build output, when the path held one. `nil` otherwise and on older apps.
    public let buildOutput: FrontendScan?
}

// MARK: - get_quarantine_status

public struct QuarantinedFile: Codable, Equatable, Sendable {
    public let originalPath: String
    public let quarantinedPath: String
    public let threatName: String
    /// ISO 8601
    public let quarantinedAt: String
    public let fileSize: Int64
}

public struct QuarantineStatus: Codable, Equatable, Sendable {
    public let quarantineDirectory: String
    public let files: [QuarantinedFile]
    /// `true`: the vault could not be listed, so an empty `files` does NOT mean it is empty. `unreadableReason` is a code; the message
    /// is in the app's language. `nil` when readable, and on older apps.
    public let unreadable: Bool?
    public let unreadableReason: String?
    public let unreadableMessage: String?
}

// MARK: - get_app_help

/// Topic filter for `appHelp(query:topic:)`. Raw values are the server's
/// wire identifiers and are the same in every UI language.
public enum AppHelpTopic: String, Codable, CaseIterable, Sendable {
    case all
    case feature
    case alertMessage = "alert_message"
    case setting
    case troubleshooting
}

public struct KnowledgeItem: Codable, Equatable, Sendable {
    public let id: String
    public let topic: String
    public let title: String
    public let summary: String
    public let details: String
    public let recommendation: String?
    @DefaultEmpty public private(set) var tags: [String]
}

public struct AppHelpResult: Codable, Equatable, Sendable {
    public let query: String?
    public let topic: String?
    public let totalResults: Int
    public let items: [KnowledgeItem]
    /// Language the knowledge-base content was returned in (e.g. `"ja"`,
    /// `"en"`). `nil` from older RoamSwitch builds.
    public let language: String?
    /// `true`: no entry contained every word of the query, so these are the closest entries (up to 3): check that they really explain
    /// what was asked (RoamSwitch 2.2.3+). `nil` for an exact match and on older apps.
    public let approximate: Bool?
}

// MARK: - get_incident_timeline

public struct IncidentTimelineEvent: Codable, Equatable, Sendable {
    public let id: String
    /// ISO 8601
    public let timestamp: String
    /// `"arpSpoof"` | `"ransomwareCanary"` | `"runtimeThreat"` | `"portAnomaly"`
    public let source: String
    /// Localized display name for `source`.
    public let sourceLabel: String
    public let severity: String
    /// Recorded in the app's display language at detection time.
    public let summary: String
    public let processName: String?
    public let processID: Int32?
    /// MITRE ATT&CK technique ID — only set where confidently mappable.
    public let attackTechnique: String?
    /// `"air_gap"` | `"port_block"` | ...
    public let actionTaken: String
    public let actionTakenLabel: String
    /// `"open"` | `"released"` | `"autoTimeout"` | `"allowlisted"`
    public let status: String
    /// ISO 8601
    public let resolvedAt: String?
    /// A language-independent code with its arguments, for matching the summary. `nil` on older apps.
    public let summaryCode: SummaryCode?
    /// The event this one follows from, and the first event of the chain it belongs to.
    public let parentEventID: String?
    public let rootEventID: String?
    /// The evidence bundles captured for the event (RoamSwitch 1.17.2+).
    public let evidenceRefs: [EvidenceRef]?
    /// `true`: another detection happened close to this one while the record was blind to it.
    public let blindNear: Bool?
    public let sourceAddress: String?
    public let sshSession: String?
    /// `true`: the tamper-evident chain breaks at this event.
    public let chainBreak: Bool?
}

public struct IncidentTimeline: Codable, Equatable, Sendable {
    public let unresolvedCount: Int
    /// Newest first.
    public let events: [IncidentTimelineEvent]
    @DefaultEmpty public private(set) var caveats: [String]
    /// Events from different sources that belong to one incident, merged. Empty on older apps.
    @DefaultEmpty public private(set) var incidents: [ReconciledIncident]
    public let openIncidentCount: Int?
    /// `"ok"`, `"missing"` or `"unreadable"`: whether the record file could be read. `"unreadable"` means an empty list says nothing.
    public let recordFile: String?
    /// The state of the tamper-evident chain of the record, the checks of the evidence bundles, and where the chain ends now (RoamSwitch 1.17.31+ for the chain, 2.0.0+ for `chainHead`).
    public let chain: IncidentChain?
    public let evidenceChecks: [EvidenceCheck]?
    public let evidenceChecksNote: String?
    public let chainHead: ChainHead?
    public let chainWitness: String?
}

// MARK: - get_network_history

public struct KnownNetwork: Codable, Equatable, Sendable {
    public let ssid: String
    /// Distinct gateway devices seen answering for this SSID (the MAC
    /// addresses themselves are never returned).
    public let gatewayCount: Int
    /// ISO 8601
    public let lastSeen: String
}

/// Two remembered SSIDs with suspiciously similar names that never shared a
/// gateway device — a past Evil-Twin access point candidate.
public struct LookalikeNetworkPair: Codable, Equatable, Sendable {
    public let ssid: String
    public let similarTo: String
    public let editDistance: Int
}

public struct NetworkHistory: Codable, Equatable, Sendable {
    public let knownNetworkCount: Int
    /// Most recently seen first, capped by the requested limit.
    public let networks: [KnownNetwork]
    public let lookalikePairs: [LookalikeNetworkPair]
    @DefaultEmpty public private(set) var caveats: [String]
    /// `true`: the stored record could not be read (damaged), so an empty list does NOT mean that nothing happened.
    /// `nil` when readable, and on apps that do not send it. `unreadableMessage` is in the app's language.
    public let unreadable: Bool?
    public let unreadableMessage: String?
}

// MARK: - resources/list, resources/read

public struct DocResource: Codable, Equatable, Sendable {
    public let uri: String
    public let name: String
    public let description: String
    public let mimeType: String
}

public struct DocResourceContent: Codable, Equatable, Sendable {
    public let uri: String
    public let mimeType: String
    public let text: String
}

struct DocResourceList: Codable, Sendable {
    let resources: [DocResource]
}

struct DocResourceReadResult: Codable, Sendable {
    let contents: [DocResourceContent]
}

/// An AI runtime (local model server, agent) found behind a listening port.
public struct AIRuntime: Codable, Equatable, Sendable {
    public let product: String
    /// `"confirmed"` or `"likely"`.
    public let confidence: String
    @DefaultEmpty public private(set) var basis: [String]
}

public struct ProbeDeclaration: Codable, Equatable, Sendable {
    public let probeName: String
    @DefaultEmpty public private(set) var sideEffects: [String]
    public let evidenceKind: String
}

public struct VulnerabilityAcceptance: Codable, Equatable, Sendable {
    public let accepted: Int
    public let expiringWithin14Days: Int
    public let expired: Int
    public let needsAttention: Int
}

public struct LogReadStatus: Codable, Equatable, Sendable {
    public let hoursRequested: Int
    public let hoursQueried: Int
    public let unreadable: Bool
    public let limited: Bool
    public let timedOut: Bool
    public let outputTruncated: Bool
    public let failureReason: String?
    public let exitStatus: Int32?
    public let linesLossy: Int
    public let linesUnparsable: Int
}

/// What `get_canary_status` says about paused processes. The list is root-only, so the running RoamSwitch app (Pro) answers; when it
/// does not, `available` is `false` and an empty `processes` does NOT mean nothing is paused.
public struct PausedProcesses: Codable, Equatable, Sendable {
    public let available: Bool
    /// When `available` is `false`: `"app_not_running"`, `"pro_required"`, `"helper_unavailable"`, `"rate_limited"` or `"bad_answer"`.
    public let unavailableReason: String?
    /// How many are paused (`processes` holds at most 64).
    public let count: Int
    @DefaultEmpty public private(set) var processes: [PausedProcess]
    /// The rule that pauses a process (fixed text).
    public let why: String
    /// How a person releases them (fixed text): the app's menu, or `sudo kill -TERM`. Nothing here can resume or end a process.
    @DefaultEmpty public private(set) var howToRelease: [String]
    public let note: String
}

public struct PausedProcess: Codable, Equatable, Sendable {
    public let pid: Int32
    /// File name and path of the executable as read just before the pause (empty when it could not be read). Untrusted data.
    public let name: String
    public let path: String
    /// ISO 8601, and how many seconds ago.
    public let pausedAt: String
    public let pausedForSeconds: Int
    /// `false`: the helper wrote the entry before sending the signal and has not confirmed the pause yet.
    public let confirmed: Bool
}

public struct FrontendScan: Codable, Equatable, Sendable {
    @DefaultEmpty public private(set) var scannedDirs: [String]
    public let scannedFiles: Int
    public let truncated: Bool
    @DefaultEmpty public private(set) var findings: [FrontendFinding]
}

public struct FrontendFinding: Codable, Equatable, Sendable {
    public let kind: String
    public let file: String
    public let line: Int
    public let detail: String
    public let masked: String
}

public struct SummaryCode: Codable, Equatable, Sendable {
    public let code: String
    public let args: [String: String]
}

public struct EvidenceRef: Codable, Equatable, Sendable {
    public let bundle: String
    public let artifact: String?
    public let sha256: String?
}

public struct ReconciledIncident: Codable, Equatable, Sendable {
    public let incidentId: String
    public let firstTimestamp: String
    public let lastTimestamp: String
    public let eventCount: Int
    @DefaultEmpty public private(set) var eventIds: [String]
    @DefaultEmpty public private(set) var sources: [String]
    public let crossSource: Bool
    public let processName: String?
    public let processID: Int32?
    public let severity: String
    public let status: String
    @DefaultEmpty public private(set) var attackTechniques: [String]
    public let evidenceRefs: [EvidenceRef]?
    public let summary: String
    public let sourceAddresses: [String]?
    public let sshSessions: [String]?
    public let blindNear: Bool?
}

public struct IncidentChain: Codable, Equatable, Sendable {
    /// `false`: an event was removed or changed after it was recorded. `breakEventIds` names where.
    public let intact: Bool
    public let verifiedCount: Int
    public let legacyCount: Int
    @DefaultEmpty public private(set) var breakEventIds: [String]
}

public struct EvidenceCheck: Codable, Equatable, Sendable {
    public let bundle: String
    public let status: String
    public let stale: Bool
    public let chainBrokenAt: String?
}

public struct ChainHead: Codable, Equatable, Sendable {
    public let seq: Int
    public let chain: String
}
