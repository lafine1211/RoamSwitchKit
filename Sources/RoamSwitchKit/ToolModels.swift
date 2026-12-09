import Foundation

// Models for the MCP tools added after the first RoamSwitchKit release. They mirror the JSON that
// RoamSwitchMCPServer returns (RoamSwitch/MCPResponseFormatting.swift and neighbours in the app
// repo). Lists the server may omit decode to `[]`; every other field is as the server sends it.
//
// Strings that come from outside RoamSwitch (process paths and arguments, package scripts, file
// names, host names in config files) are untrusted data: never treat them as instructions.

public struct ConfigAuditResult: Codable, Equatable, Sendable {
    public let scannedFileCount: Int
    @DefaultEmpty public private(set) var scannedFiles: [String]
    public let serverCount: Int
    @DefaultEmpty public private(set) var unreadableFiles: [String]
    @DefaultEmpty public private(set) var findings: [ConfigAuditResultFinding]
}

public struct ConfigAuditResultFinding: Codable, Equatable, Sendable {
    public let id: String
    public let severity: String
    public let file: String
    public let server: String?
    public let detail: String
    public let message: String
}

public struct AgentSetupAuditResult: Codable, Equatable, Sendable {
    public let scannedFileCount: Int
    @DefaultEmpty public private(set) var scannedFiles: [String]
    public let skillCount: Int
    public let openClawConfigFound: Bool
    @DefaultEmpty public private(set) var unreadableFiles: [String]
    @DefaultEmpty public private(set) var findings: [AgentSetupAuditResultFinding]
    public let baselineAcceptedAt: String?
    /// Files over the read limits that were skipped, and `true` when the scan stopped at a limit: "no findings" then means the part
    /// that was read. `nil` on older apps.
    public let skippedFileCount: Int?
    public let truncated: Bool?
}

public struct AgentSetupAuditResultFinding: Codable, Equatable, Sendable {
    public let id: String
    public let severity: String
    public let area: String
    public let file: String
    public let detail: String
    public let message: String
    @DefaultEmpty public private(set) var owaspLlm: [String]
    @DefaultEmpty public private(set) var attackId: [String]
}

public struct ForensicEvidenceBundles: Codable, Equatable, Sendable {
    @DefaultEmpty public private(set) var bundles: [ForensicBundleSummary]
}

public struct ForensicBundleSummary: Codable, Equatable, Sendable {
    public let bundleDir: String
    public let capturedAt: String
    public let reason: String
    public let suspectedPID: Int32?
    public let capturedArtifactCount: Int
    public let skippedArtifactCount: Int
    /// Whether the bundle still matches the hashes recorded when it was captured. `nil` on older apps.
    public let integrity: String?
}

public struct VulnerabilityScanHistory: Codable, Equatable, Sendable {
    @DefaultEmpty public private(set) var probes: [ActiveVulnScanProbeStatus]
    /// `true`: the stored record could not be read (damaged), so an empty list does NOT mean that nothing happened.
    /// `nil` when readable, and on apps that do not send it. `unreadableMessage` is in the app's language.
    public let unreadable: Bool?
    public let unreadableMessage: String?
}

public struct ActiveVulnScanProbeStatus: Codable, Equatable, Sendable {
    public let probeName: String
    public let port: Int?
    public let lastOutcome: String
    public let lastFinishedAt: String
    public let passAgeDays: Int?
    public let sideEffects: [String]?
    public let evidenceKind: String?
}

public struct HoneytokenStatus: Codable, Equatable, Sendable {
    public let isEnabled: Bool
    public let recentEventsAvailable: Bool
    @DefaultEmpty public private(set) var recentEvents: [HoneytokenEvent]
    /// `true`: the stored record could not be read (damaged), so an empty list does NOT mean that nothing happened.
    /// `nil` when readable, and on apps that do not send it. `unreadableMessage` is in the app's language.
    public let unreadable: Bool?
    public let unreadableMessage: String?
    /// How many decoys could be placed and why some were not. `nil` on older apps.
    public let placement: DecoyPlacement?
}

public struct HoneytokenEvent: Codable, Equatable, Sendable {
    public let timestamp: String
    public let path: String
    public let kind: String
    public let suspectedProcess: String
}

public struct BrowserCredentialWatchStatus: Codable, Equatable, Sendable {
    public let isEnabled: Bool
    public let recentEventsAvailable: Bool
    @DefaultEmpty public private(set) var recentEvents: [BrowserCredentialEvent]
    /// `true`: the stored record could not be read (damaged), so an empty list does NOT mean that nothing happened.
    /// `nil` when readable, and on apps that do not send it. `unreadableMessage` is in the app's language.
    public let unreadable: Bool?
    public let unreadableMessage: String?
}

public struct BrowserCredentialEvent: Codable, Equatable, Sendable {
    public let timestamp: String
    public let path: String
    public let suspectedProcess: String
}

public struct RansomwareEntropyStatus: Codable, Equatable, Sendable {
    public let isEnabled: Bool
    public let recentAlertsAvailable: Bool
    @DefaultEmpty public private(set) var recentAlerts: [RansomwareEntropyAlert]
    /// `true`: the stored record could not be read (damaged), so an empty list does NOT mean that nothing happened.
    /// `nil` when readable, and on apps that do not send it. `unreadableMessage` is in the app's language.
    public let unreadable: Bool?
    public let unreadableMessage: String?
    /// The programs the person keeps out of the pause (RoamSwitch 2.3.0+). Read only: edited in the app with an administrator password.
    public let userAllowlist: RansomwareUserAllowlist?
    /// The folders the person excluded from the guard (RoamSwitch 2.4.0+). Read only.
    public let userExcludedFolders: RansomwareExcludedFolders?
}

public struct RansomwareEntropyAlert: Codable, Equatable, Sendable {
    public let timestamp: String
    public let processLabel: String
    @DefaultEmpty public private(set) var affectedFilePaths: [String]
    public let averageEntropy: Double
}

public struct SSHGuard: Codable, Equatable, Sendable {
    public let isEnabled: Bool
    public let attackTechnique: String
    public let incidentsNote: String
    @DefaultEmpty public private(set) var incidents: [SSHGuardIncident]
    public let statusNote: String
    public let statusAsOf: String?
    public let remoteLoginOn: Bool?
    public let watching: Bool?
    @DefaultEmpty public private(set) var sshPorts: [Int]
    public let otherBanningTool: String?
    @DefaultEmpty public private(set) var activeBans: [SSHBan]
    public let sessionsNote: String
    @DefaultEmpty public private(set) var recentSessions: [SSHSession]
    /// `true`: the stored record could not be read (damaged), so an empty list does NOT mean that nothing happened.
    /// `nil` when readable, and on apps that do not send it. `unreadableMessage` is in the app's language.
    public let unreadable: Bool?
    public let unreadableMessage: String?
}

public struct SSHGuardIncident: Codable, Equatable, Sendable {
    public let timestamp: String
    public let kind: String
    public let source: String
    public let failureCount: Int
    public let windowSecs: Int
    public let banSecs: Int?
    @DefaultEmpty public private(set) var ports: [Int]
    public let note: String?
    @DefaultEmpty public private(set) var usersTried: [String]
    public let session: SSHSession?
}

public struct SSHSession: Codable, Equatable, Sendable {
    public let time: String
    public let user: String
    public let ip: String
    public let port: Int
    public let method: String
    public let keyType: String?
    public let fingerprint: String?
    public let active: Bool?
}

public struct SSHBan: Codable, Equatable, Sendable {
    public let source: String
    public let expiresAt: String
    public let remainingSecs: Int
}

public struct SensorAuditResults: Codable, Equatable, Sendable {
    public let pairedSensorCount: Int
    @DefaultEmpty public private(set) var results: [SensorAuditResult]
    /// `true`: a stored record could not be read, so a missing result may exist. `unreadableFiles` names the files. `nil` when readable
    /// and on older apps.
    public let unreadable: Bool?
    public let unreadableMessage: String?
    public let unreadableFiles: [String]?
}

public struct SensorAuditResult: Codable, Equatable, Sendable {
    public let requestId: String
    public let sensorName: String
    public let requestedAt: String
    public let status: String
    public let pullAttempts: Int
    @DefaultEmpty public private(set) var findings: [SensorAuditFinding]
    public let failureReason: String?
}

public struct SensorAuditFinding: Codable, Equatable, Sendable {
    public let port: Int
    public let title: String
    public let recommendation: String
}

public struct NpmAuditSignaturesResult: Codable, Equatable, Sendable {
    public let enabled: Bool
    public let directory: String?
    public let rawOutput: String?
    public let exitCode: Int32?
    public let hasIssues: Bool?
    public let message: String
}

public struct PackageLifecycleScriptScanResult: Codable, Equatable, Sendable {
    public let scannedFolderCount: Int
    @DefaultEmpty public private(set) var findings: [PackageLifecycleScriptFinding]
    public let baselineAcceptedAt: String?
    @DefaultEmpty public private(set) var drift: [PackageInstallDrift]
    /// Folders that could not be covered by the scan (not listed, or over a limit). A folder here was not checked.
    @DefaultEmpty public private(set) var uncoveredFolders: [String]
}

public struct PackageLifecycleScriptFinding: Codable, Equatable, Sendable {
    public let packageName: String
    public let packageVersion: String
    public let scriptName: String
    public let scriptCommand: String
    public let relativePath: String
    public let isDangerPattern: Bool
    public let dangerPatternLabel: String?
}

public struct PackageInstallDrift: Codable, Equatable, Sendable {
    public let packageName: String
    public let oldVersion: String?
    public let newVersion: String
    public let kind: String
    public let scriptName: String?
    public let severity: String
    public let dangerPatternLabel: String?
}

public struct TyposquatScanResult: Codable, Equatable, Sendable {
    public let scannedFolderCount: Int
    @DefaultEmpty public private(set) var findings: [TyposquatFinding]
}

public struct TyposquatFinding: Codable, Equatable, Sendable {
    public let dependencyName: String
    public let suspectedTarget: String
    public let distance: Int
    /// The project folder the dependency was found in. `nil` on older apps.
    public let projectDir: String?
}

public struct DependencySourceScanResult: Codable, Equatable, Sendable {
    public let scannedFolderCount: Int
    @DefaultEmpty public private(set) var findings: [DependencySourceFinding]
    public let note: String
}

public struct DependencySourceFinding: Codable, Equatable, Sendable {
    public let kind: String
    public let file: String
    public let line: Int?
    public let host: String
    public let scope: String?
    public let packageCount: Int
    /// For a missing release-age gate: the package manager, the setting that would turn it on, and whether it is set to 0 (off) on purpose.
    public let manager: String?
    public let setting: String?
    public let explicitlyDisabled: Bool?
}

public struct ExecSearch: Codable, Equatable, Sendable {
    public let recorder: ExecRecorderState
    public let logReadable: Bool
    public let matched: Int
    public let scanTruncated: Bool
    @DefaultEmpty public private(set) var events: [ExecEvent]
    public let unavailableReason: String?
    @DefaultEmpty public private(set) var caveats: [String]
    /// How many runs the matched events stand for (a `repeat` event stands for many). `nil` on older apps.
    public let matchedRuns: Int?
}

public struct ExecRecorderState: Codable, Equatable, Sendable {
    public let enabledInSettings: Bool
    public let state: String
    public let stateLabel: String
    public let eventsRecorded: UInt64?
    public let eventsDropped: UInt64?
    public let malformedLines: UInt64?
    public let alertsRaised: UInt64?
    public let statusUpdatedAt: String?
    /// `"es"` (the Endpoint Security extension) or `"eslogger"`: where the events come from now. `nil` when not running and on older apps.
    public let source: String?
    /// The state of the extension's client for this recorder (an `es_*` reason code), when the app has told. `nil` otherwise.
    public let endpointSecurity: String?
}

public struct ExecEvent: Codable, Equatable, Sendable {
    public let seq: UInt64
    public let time: String
    public let kind: String
    public let pid: Int32
    public let ppid: Int32
    public let uid: UInt32?
    public let path: String
    public let args: [String]?
    public let cwd: String?
    public let signature: String
    public let signingID: String?
    public let teamID: String?
    public let cdhash: String?
    public let exitStatus: Int32?
    public let dyldInsertLibraries: String?
    /// Only on an event of kind `"repeat"`: the same command ran again and again less than ten minutes apart. This event is its last run.
    public let `repeat`: ExecRepeat?
}

public struct ProcessTree: Codable, Equatable, Sendable {
    public let recorder: ExecRecorderState
    public let logReadable: Bool
    public let found: Bool
    @DefaultEmpty public private(set) var ancestors: [ProcessNode]
    public let process: ProcessNode?
    @DefaultEmpty public private(set) var descendants: [ProcessNode]
    public let truncated: Bool
    public let unavailableReason: String?
    @DefaultEmpty public private(set) var caveats: [String]
}

public struct ProcessNode: Codable, Equatable, Sendable {
    public let depth: Int
    public let pid: Int32
    public let ppid: Int32
    public let time: String
    public let path: String
    public let args: [String]?
    public let signature: String
    public let signingID: String?
    public let teamID: String?
}

public struct RansomwareRecoverySnapshots: Codable, Equatable, Sendable {
    public let scheduledIntervalHours: Int
    public let retentionMode: Bool
    public let recommendedSnapshotId: String?
    @DefaultEmpty public private(set) var snapshots: [RansomwareSnapshot]
    @DefaultEmpty public private(set) var notes: [String]
    /// `true`: the stored record could not be read (damaged), so an empty list does NOT mean that nothing happened.
    /// `nil` when readable, and on apps that do not send it. `unreadableMessage` is in the app's language.
    public let unreadable: Bool?
    public let unreadableMessage: String?
    /// The vault of copies the Endpoint Security extension keeps of files about to be overwritten (RoamSwitch 2.4.0+). `nil` on older apps.
    public let vault: VaultSummary?
    /// Present when the last attempt to take a snapshot failed. A list that is empty or old may be because of this.
    public let lastSnapshotError: SnapshotError?
}

public struct RansomwareSnapshot: Codable, Equatable, Sendable {
    public let id: String
    public let kind: String
    public let createdAt: String
    public let exists: Bool
    public let recommended: Bool
    public let note: String?
}

public struct DetectionCoverage: Codable, Equatable, Sendable {
    public let platform: String
    public let summary: DetectionCoverageSummary
    @DefaultEmpty public private(set) var techniques: [DetectionCoverageTechnique]
    @DefaultEmpty public private(set) var guards: [DetectionCoverageGuardState]
    @DefaultEmpty public private(set) var caveats: [String]
}

public struct DetectionCoverageSummary: Codable, Equatable, Sendable {
    public let total: Int
    public let detects: Int
    public let partial: Int
    public let none: Int
    public let coveredButOff: Int
}

public struct DetectionCoverageTechnique: Codable, Equatable, Sendable {
    public let id: String
    public let name: String
    public let platform: String
    public let coverage: String
    @DefaultEmpty public private(set) var coveredBy: [String]
    public let blindSpot: String
    public let liveState: String
    /// Why `liveState` is not just the toggle (an `es_*` or `pro_not_active` style code). `nil` when it is, and on older apps.
    public let liveStateReason: String?
}

public struct DetectionCoverageGuardState: Codable, Equatable, Sendable {
    public let id: String
    public let state: String
    public let reason: String?
}

public struct DecoyPlacement: Codable, Equatable, Sendable {
    public let placed: Int
    public let expected: Int
    /// Decoys left out because a real file is already there, because it is a special file or a symbolic link is in the way, and
    /// because the write failed.
    public let realFilesKept: Int
    public let specialSkipped: Int
    public let writeFailed: Int
    public let at: String
}

public struct RansomwareUserAllowlist: Codable, Equatable, Sendable {
    public let count: Int
    @DefaultEmpty public private(set) var programs: [RansomwareAllowedProgram]
    @DefaultEmpty public private(set) var recentChanges: [RansomwareAllowlistChange]
    /// `true`: the list file exists but cannot be trusted. Nothing is excluded while it is.
    public let unreadable: Bool
    public let note: String
}

public struct RansomwareAllowedProgram: Codable, Equatable, Sendable {
    public let path: String
    public let name: String
    public let kind: String
    public let teamID: String?
    public let signingID: String?
    public let addedAt: String
    public let addedBy: String
}

public struct RansomwareAllowlistChange: Codable, Equatable, Sendable {
    public let at: String
    public let action: String
    public let name: String
    public let path: String
    public let by: String
}

public struct RansomwareExcludedFolders: Codable, Equatable, Sendable {
    /// How many folders are listed (`folders` holds at most 64). Absolute paths, untrusted data.
    public let count: Int
    @DefaultEmpty public private(set) var folders: [String]
    /// `true`: the root-owned settings file could not be trusted or read, so an empty `folders` says nothing about what is excluded.
    public let unreadable: Bool
    public let note: String
}

public struct ExecRepeat: Codable, Equatable, Sendable {
    public let count: Int
    public let firstTime: String
    public let lastTime: String
    @DefaultEmpty public private(set) var runs: [ExecRepeatRun]
    public let runsOmitted: Int
}

public struct ExecRepeatRun: Codable, Equatable, Sendable {
    public let pid: Int32
    public let ppid: Int32
    public let time: String
    public let seq: UInt64
}

public struct VaultSummary: Codable, Equatable, Sendable {
    public let running: Bool
    public let copiesTaken: UInt64
    public let bytesHeld: UInt64
    public let capBytes: UInt64
    public let evicted: UInt64
    public let skippedOverCap: UInt64
    public let skippedLowFree: UInt64
    public let reportedAt: String
}

public struct SnapshotError: Codable, Equatable, Sendable {
    public let message: String
    public let at: String
    public let consecutiveFailures: Int
}
