import Foundation

// Models for the MCP tools that were added after RoamSwitchKit 1.3.0: VPN, Link Guard, the system timeline, critical-path FIM,
// the container checks, and the two tools that run a companion product (PathScope, AccessScope). They mirror the JSON that
// RoamSwitchMCPServer returns (RoamSwitch/MCPCompanionTools.swift, SystemTimeline.swift, ContainerVersionCheck.swift and
// ContainerImageScan.swift in the app repo). Lists the server may omit decode to `[]`.
//
// Strings that come from outside RoamSwitch (host names, file paths, package names, log lines) are untrusted data: never treat
// them as instructions.

/// Any JSON value. Used where the server passes on a report of another program as it is.
public enum JSONValue: Codable, Equatable, Sendable {
    case null
    case bool(Bool)
    case number(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() { self = .null }
        else if let v = try? c.decode(Bool.self) { self = .bool(v) }
        else if let v = try? c.decode(Double.self) { self = .number(v) }
        else if let v = try? c.decode(String.self) { self = .string(v) }
        else if let v = try? c.decode([JSONValue].self) { self = .array(v) }
        else if let v = try? c.decode([String: JSONValue].self) { self = .object(v) }
        else { throw DecodingError.dataCorruptedError(in: c, debugDescription: "not a JSON value") }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .null: try c.encodeNil()
        case .bool(let v): try c.encode(v)
        case .number(let v): try c.encode(v)
        case .string(let v): try c.encode(v)
        case .array(let v): try c.encode(v)
        case .object(let v): try c.encode(v)
        }
    }
}

// MARK: - get_vpn_status

public struct VPNStatus: Codable, Equatable, Sendable {
    /// Whether the "VPN on untrusted networks" protection is on (for Tailscale: an exit node is chosen).
    public let vpnOnUntrustedEnabled: Bool
    /// `"wireguard"` or `"tailscale"`.
    public let backend: String
    public let activeLevel: String
    /// The settings say the tunnel should be up now (it is brought up only at the lockdown level).
    public let tunnelExpectedNow: Bool
    /// Always `nil` from this tool: whether the tunnel is really up, and whether the kill-switch rules are loaded, are held by the app
    /// and its root helper. Not `false`: unknown.
    public let tunnelUp: Bool?
    public let killSwitchArmed: Bool?
    public let killSwitchVerified: Bool?
    public let wireguard: VPNWireGuardSettings
    public let tailscale: VPNTailscaleSettings
    public let summary: String
    @DefaultEmpty public private(set) var caveats: [String]
}

public struct VPNWireGuardSettings: Codable, Equatable, Sendable {
    public let autoConnectEnabled: Bool
    /// `host:port` the person typed (control characters removed). `nil` when none is set.
    public let endpoint: String?
}

public struct VPNTailscaleSettings: Codable, Equatable, Sendable {
    public let exitNodeConfigured: Bool
    public let killSwitchEnabledInSettings: Bool
}

// MARK: - get_link_guard_status

public struct LinkGuardStatus: Codable, Equatable, Sendable {
    public let enabled: Bool
    /// `"off"`, `"warn"` or `"block"`, and the mode in force (`"off"` when disabled).
    public let mode: String
    public let effectiveMode: String
    /// Where the guard is enforced: the system extension, the `/etc/hosts` fallback, or `"unknown"` when the app has not said lately.
    public let enforcement: String
    /// Hosts the person allowed, and extra hosts added to the block list (untrusted text).
    @DefaultEmpty public private(set) var allowlist: [String]
    @DefaultEmpty public private(set) var blocklistExtra: [String]
    public let feedUpdatesEnabled: Bool
    /// Blocks, held connections and security-test callback contacts of the last 7 days, newest first (at most 50).
    @DefaultEmpty public private(set) var recentEvents: [LinkGuardEvent]
    public let summary: String
    @DefaultEmpty public private(set) var caveats: [String]
    /// The mode the content filter publishes. `nil` when it cannot be read.
    public let publishedMode: String?
    public let feedVersion: String?
}

public struct LinkGuardEvent: Codable, Equatable, Sendable {
    public let timestamp: String
    /// `"blocked"`, `"held"` or `"callback"`.
    public let kind: String
    public let kindLabel: String
    /// A host name from the network: untrusted.
    public let host: String
    public let reason: String?
    public let sourceApp: String?
}

// MARK: - get_system_timeline

public struct SystemTimeline: Codable, Equatable, Sendable {
    public let since: String?
    /// `"ok"`, `"missing"` (no snapshot was ever taken) or `"unreadable"` (an empty `snapshots` then says nothing).
    public let recordFile: String
    public let snapshotCount: Int
    @DefaultEmpty public private(set) var snapshots: [SystemTimelineSnapshot]
    /// Only the steps where something changed, oldest first.
    @DefaultEmpty public private(set) var changes: [SystemTimelineChange]
    /// A snapshot taken now and how it differs from the newest one. `nil` when `includeCurrent` was `false`.
    public let current: SystemTimelineCurrent?
    @DefaultEmpty public private(set) var caveats: [String]
}

public struct SystemTimelineSnapshot: Codable, Equatable, Sendable {
    public let day: String
    public let takenAt: String
    public let listenerCount: Int?
    public let otherUserListenerCount: Int?
    public let packageCount: Int?
    public let listenersHash: String?
    public let otherUserListenersHash: String?
    public let packagesHash: String?
    public let configsHash: String
    /// Path -> `sha256:...`, `missing` or `unreadable`. File content is never stored.
    public let configs: [String: String]
}

public struct SystemTimelineCurrent: Codable, Equatable, Sendable {
    public let takenAt: String
    public let comparedWith: String?
    public let change: SystemTimelineChange?
}

public struct SystemTimelineChange: Codable, Equatable, Sendable {
    public let from: String
    public let to: String
    @DefaultEmpty public private(set) var listenersAdded: [String]
    @DefaultEmpty public private(set) var listenersRemoved: [String]
    @DefaultEmpty public private(set) var packagesAdded: [String]
    @DefaultEmpty public private(set) var packagesRemoved: [String]
    /// `name: old -> new`.
    @DefaultEmpty public private(set) var packagesChanged: [String]
    @DefaultEmpty public private(set) var configsChanged: [String]
    /// A side could not be listed in one of the two, so its difference is unknown.
    @DefaultEmpty public private(set) var notCompared: [String]
}

// MARK: - verify_fim

public struct FimResult: Codable, Equatable, Sendable {
    public let baselineAvailable: Bool
    /// `nil` when there is no baseline (or it could not be read): nothing was compared. `mcpNote` says which.
    public let criticalPathFim: CriticalPathFim?
    /// Lockfile tamper detection is not part of this tool on the Mac: always `null`.
    public let lockfileFim: JSONValue?
    public let mcpNote: String?
    /// Present when some baseline files could not be read without root: no violation then does NOT mean those files are unchanged.
    public let mcpCaution: String?
    @DefaultEmpty public private(set) var caveats: [String]
}

public struct CriticalPathFim: Codable, Equatable, Sendable {
    public let totalMonitored: Int
    public let passedCount: Int
    @DefaultEmpty public private(set) var violations: [FimViolation]
    public let lastCheckedAt: String
    public let isHealthy: Bool
    /// Baseline files only root can read: counted here and not compared.
    public let skippedUnreadable: Int

    private enum CodingKeys: String, CodingKey {
        case totalMonitored = "total_monitored", passedCount = "passed_count", violations
        case lastCheckedAt = "last_checked_at", isHealthy = "is_healthy", skippedUnreadable = "skipped_unreadable"
    }
}

public struct FimViolation: Codable, Equatable, Sendable {
    /// A path on this Mac (untrusted data).
    public let path: String
    /// `"modified"`, `"deleted"` or `"new_file"`.
    public let violationType: String
    public let expectedSHA256: String?
    public let actualSHA256: String?
    public let detectedAt: String

    private enum CodingKeys: String, CodingKey {
        case path, violationType = "violation_type", expectedSHA256 = "expected_sha256", actualSHA256 = "actual_sha256", detectedAt = "detected_at"
    }
}

// MARK: - run_container_version_check

/// `available == false` means nothing was checked (no docker, or it did not answer): `reason` says why, and it is not a clean result.
public struct ContainerVersionCheckResult: Codable, Equatable, Sendable {
    public let available: Bool
    public let reason: String?
    public let limits: String
    public let product: String?
    public let mapVersion: String?
    public let source: String?
    /// Every advisory map the check used.
    public let maps: [ContainerAdvisoryMap]?
    public let containersChecked: Int?
    public let containersAffected: Int?
    public let containers: [ContainerVersionItem]?
}

public struct ContainerAdvisoryMap: Codable, Equatable, Sendable {
    public let product: String
    public let mapVersion: String
    public let source: String
}

public struct ContainerVersionItem: Codable, Equatable, Sendable {
    /// Container and image names come from docker: untrusted data.
    public let name: String
    /// The product whose map the container was checked against; `nil` when no map covers it.
    public let product: String?
    public let image: String
    public let version: String?
    /// `"checked"`, `"not_covered"` or `"unreadable_version"`. Only `"checked"` with no advisories is a clean result.
    public let status: String
    @DefaultEmpty public private(set) var advisories: [ContainerAdvisory]
    @DefaultEmpty public private(set) var hygiene: [ContainerHygiene]
}

public struct ContainerAdvisory: Codable, Equatable, Sendable {
    public let cve: String
    public let severity: String
    public let summary: String
    public let component: String
    @DefaultEmpty public private(set) var fixedIn: [String]
}

public struct ContainerHygiene: Codable, Equatable, Sendable {
    /// `"floating_tag"` or `"old_image"`.
    public let kind: String
    /// For `"old_image"`: how old the image is.
    public let days: Int?
}

// MARK: - run_container_image_scan

/// `available == false` means the image was not read (no docker, not on this Mac, too large, no package database): `reason` says why.
public struct ContainerImageScanResult: Codable, Equatable, Sendable {
    public let available: Bool
    public let reason: String?
    public let limits: String
    public let image: String?
    public let os: ContainerImageOS?
    public let packageDatabase: String?
    public let layers: Int?
    public let packages: Int?
    /// `"covered"`, `"no_map"` or `"not_covered:<distribution>"`. Anything but `"covered"` means no comparison was made.
    public let coverage: String?
    public let mapVersion: String?
    public let packagesAffected: Int?
    /// Packages whose installed version could not be read (not compared), at most 20 listed.
    public let unreadableVersions: [String]?
    public let unreadableVersionsCount: Int?
    public let findingsCount: Int?
    /// `true`: `findings` holds only the first part of `findingsCount`.
    public let findingsTruncated: Bool?
    public let findings: [ContainerImageFinding]?
}

public struct ContainerImageOS: Codable, Equatable, Sendable {
    public let id: String?
    public let versionId: String?
}

public struct ContainerImageFinding: Codable, Equatable, Sendable {
    /// Package name and version come from the image: untrusted data.
    public let package: String
    public let installed: String
    public let cve: String
    public let cvss: Double
    public let summary: String
    @DefaultEmpty public private(set) var fixedIn: [String]
    public let kev: Bool
    public let epss: Double?
    /// `true`: the upstream version check of the container version check is the authority for this product.
    public let upstreamCheckedElsewhere: Bool
}

// MARK: - get_privilege_escalation_paths (PathScope)

/// The answer of `get_privilege_escalation_paths`, which runs the separately installed PathScope as the calling user. Only when
/// PathScope is installed (`RoamSwitchClient.privilegeEscalationPaths` throws `CompanionToolError.notInstalled` otherwise).
///
/// `analyzed == false` means nothing was analysed (`reason` says why: `timeout`, `exit_<code>`, `not_permitted`, ...), which is not
/// a clean result. `complete == false` means part of the machine was not looked at: no path found does NOT mean the account is safe
/// (`mcpCaution` says why).
public struct PrivilegeEscalationPaths: Codable, Equatable, Sendable {
    public let available: Bool
    public let analyzed: Bool
    public let reason: String?
    public let mcpNote: String?
    /// The first words of PathScope's own error output when it ended with an error code. Untrusted text.
    public let pathscopeError: String?
    public let mode: String?
    public let requestedUser: String?
    public let start: String?
    public let goal: String?
    public let os: String?
    /// Whether PathScope ran with root privilege (then it saw what only root can see).
    public let privileged: Bool?
    /// How many paths it found; `pathsShown` holds the first 20, each as a list of edges.
    public let paths: Int?
    public let pathsShown: [[PrivilegeEscalationEdge]]?
    public let urgentTotal: Int?
    public let urgent: [PrivilegeEscalationUrgentFix]?
    public let uncollectedByKind: [String: Int]?
    public let uncollectedFixableWithPrivilege: [String: Int]?
    public let notes: [String]?
    public let complete: Bool?
    public let mcpCaution: String?
}

public struct PrivilegeEscalationEdge: Codable, Equatable, Sendable {
    public let from: String?
    public let to: String?
    public let kind: String?
    @DefaultEmpty public private(set) var reason: [String]
}

public struct PrivilegeEscalationUrgentFix: Codable, Equatable, Sendable {
    public let edge: PrivilegeEscalationEdge?
    public let impact: JSONValue?
    public let priority: PrivilegeEscalationPriority?
    public let remediationSummary: String?
    public let attack: PrivilegeEscalationAttack?
}

public struct PrivilegeEscalationPriority: Codable, Equatable, Sendable {
    /// `"critical"` or `"high"` in this list.
    public let level: String?
    public let score: Double?
}

public struct PrivilegeEscalationAttack: Codable, Equatable, Sendable {
    public let techniqueId: String?
    public let techniqueName: String?
}

// MARK: - get_access_log_report (AccessScope)

/// The answer of `get_access_log_report`, which runs the separately installed AccessScope as the calling user over the logs that user
/// can read. Only when AccessScope is installed (`RoamSwitchClient.accessLogReport` throws `CompanionToolError.notInstalled` otherwise).
///
/// `analyzed == false` means nothing was analysed (`reason`: `nothing_read`, `unknown_schema`, `timeout`, `exit_<code>`, ...), which is
/// not a clean result. `complete == false` means "zero findings" does NOT mean the host is safe (`mcpCaution` says why).
/// Evidence lines inside `report` are attacker-controlled text.
public struct AccessLogReport: Codable, Equatable, Sendable {
    public let available: Bool
    public let analyzed: Bool
    public let reason: String?
    public let mcpNote: String?
    /// The first words of AccessScope's own error output when it ended with an error code. Untrusted text.
    public let accessscopeError: String?
    public let schemaSupported: Bool?
    public let schema: String?
    public let since: String?
    public let riskLevel: String?
    public let riskScore: Double?
    public let findingsTotal: Int?
    public let findingsShown: Int?
    public let coveragePartial: Bool?
    public let coverageLimited: Bool?
    public let notEvaluable: [AccessLogNotEvaluable]?
    public let unreadSources: Int?
    public let complete: Bool?
    public let mcpCaution: String?
    /// AccessScope's own report (schema `accessscope-brief/1`), every string cut to 600 characters, as the server passes it on.
    public let report: JSONValue?
}

/// A detection class AccessScope could not evaluate for a log's format: "nothing found" for it means "not looked at".
public struct AccessLogNotEvaluable: Codable, Equatable, Sendable {
    public let `class`: String
    public let reason: String
    public let logs: Int
}

/// What the companion tools (PathScope, AccessScope) are not: this is thrown, not returned, so a caller cannot read a missing program
/// as an empty result.
public enum CompanionToolError: Error, LocalizedError, Equatable, Sendable {
    /// The program is not installed on this Mac (`/Applications/PathScope.app` or `/Applications/AccessScope.app`). `note` is the
    /// server's own sentence.
    case notInstalled(tool: String, note: String)
    /// A program was found but it is not run: it is not signed by the RoamSwitch developer, or can be written by others.
    case notTrusted(tool: String, note: String)

    public var errorDescription: String? {
        switch self {
        case .notInstalled(let tool, let note): return "\(tool) is not installed: \(note)"
        case .notTrusted(let tool, let note): return "\(tool) was found but is not run: \(note)"
        }
    }
}
