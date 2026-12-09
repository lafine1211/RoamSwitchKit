# RoamSwitchKit

**English** | [日本語](README.ja.md)

A Swift client for [RoamSwitch](https://roamswitch.com)'s local Mac network security diagnostics. It has no API that changes settings.

[![Swift](https://img.shields.io/badge/Swift-5.9%2B-orange)](https://swift.org)
[![Platform](https://img.shields.io/badge/platform-macOS%2012%2B-lightgrey)](https://roamswitch.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## What is RoamSwitch?

[**RoamSwitch**](https://roamswitch.com) is a macOS menu bar app that automatically defends your Mac's network boundary — the moment you join a coffee-shop Wi-Fi, a conference network, or any network you haven't explicitly trusted, it can tighten your firewall, watch for ARP spoofing, and flag dev servers or databases you forgot are listening on `0.0.0.0`. It ships free with a Pro tier for automated, no-click responses (auto-block on new listening ports, auto-containment on detected ARP spoofing, USB storage/Bluetooth guards).

Concretely, RoamSwitch continuously computes:

- **Network trust** — is the current Wi-Fi/gateway one you've marked trusted, and what security level (Open / Balanced / Lockdown) is currently active
- **ARP spoofing** — gateway MAC fingerprint changes that indicate a man-in-the-middle attempt
- **Exposed ports** — every TCP port listening beyond `localhost`, cross-referenced against a database of commonly-misconfigured services (Redis, MongoDB, Elasticsearch, Docker, Memcached, dev servers like `next dev`/Vite/`python -m http.server`, and local AI inference servers like Ollama:11434, LM Studio:1234, Gradio:7860, vLLM:8000) and probed for risky HTTP responses
- **An 18-point local security posture score** — FileVault, SIP, Gatekeeper, auto-update, XProtect, firewall state, stealth mode, Wi-Fi encryption, ARP spoofing, gateway ARP pinning, SSH remote login, sudo `NOPASSWD` audit, exposed ports, Web/Mail download protection, DNS threat protection, phishing/link protection, USB & BadUSB guards, and macOS accessory protection

RoamSwitch already exposes this same data to AI assistants (Claude Desktop, Claude Code, and other [MCP](https://modelcontextprotocol.io)-compatible clients) via a bundled MCP server — see [roamswitch.com/mcp-setup](https://roamswitch.com/mcp-setup.html). **RoamSwitchKit is the same interface, wrapped for Swift code instead of an AI client**: it lets your own macOS app or script ask "is this Mac's network safe right now?" and get back the exact data RoamSwitch itself computed, without reimplementing ARP inspection, port scanning, or Wi-Fi security checks yourself.

Typical uses: a sync app pausing background transfers on an untrusted network, a password manager tightening auto-lock on Open Wi-Fi, a dev-tools app warning when it's about to bind a server on `0.0.0.0`, or a Shortcuts/automation workflow that reacts to network trust changes.

## Design principles

- **Never changes settings.** RoamSwitchKit can query RoamSwitch's current diagnostics. It has no API to change RoamSwitch's security level, toggle lockdown, isolate a port, or eject a device — that surface simply doesn't exist in this package. Only two methods write anything: `auditSecurityLogs(hours:)` and `activeVulnScan()` call tools that update RoamSwitch's own record files (the log baseline and notification history, and the scan history). Any app linking RoamSwitchKit has no way to alter another user's protection state; only RoamSwitch's own UI, driven by the user, can do that. This is a deliberate scope limit, not a v1 gap: giving third-party code write access to a security tool's protections would undermine the trust model for everyone.
- **Fully local, zero telemetry.** Every call launches RoamSwitch's bundled `RoamSwitchMCPServer` binary as a subprocess and talks to it over stdio. There are no network requests anywhere in this package's code, and none of the calls below contacts an external host. Two calls reach beyond this process on the Mac only: `activeVulnScan()` probes `127.0.0.1` (opt-in), and `securityReport()` / `verifySecurityFindings()` / `exposedPorts()` / `guardStatus()` may send one ICMP ping to the default gateway on the LAN to look up its MAC address.
- **No new attack surface.** RoamSwitchKit doesn't open a socket, register a service, or listen for anything. It spawns a process, writes a request to its stdin, reads one response from its stdout, and lets the process exit.

## Requirements

- macOS 12+
- Swift 5.9+ (Xcode 15+)
- [RoamSwitch](https://roamswitch.com) 1.3.0 or later installed on the machine your code runs on (RoamSwitchMCPServer, the binary this package talks to, first shipped in that release). Several methods need a newer release — see [Minimum RoamSwitch version per method](#minimum-roamswitch-version-per-method). Calling a method the installed app doesn't support throws `RoamSwitchClientError.toolError` (the server answers "Unknown tool").

## Installation

Add it to your `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/lafine1211/RoamSwitchKit.git", from: "1.0.0")
]
```

## Usage

```swift
import RoamSwitchKit

let client = try RoamSwitchClient()

// Full security audit (FileVault, SIP, Gatekeeper, firewall, Wi-Fi
// encryption, ARP spoofing, exposed ports — scored 0-100 with per-item
// recommendations for anything failing).
let report = try await client.securityReport()
print(report.score, report.grade)

// Every port listening beyond localhost, audited for known-dangerous
// services and risky HTTP responses.
let ports = try await client.exposedPorts()
for port in ports.ports where port.overallRisk == "high" {
    print("\(port.processName) on port \(port.port): \(port.findings.first?.recommendation ?? "")")
}

// Whether RoamSwitch's optional Pro auto-response guards are turned on,
// and whether the current network is in the user's trusted list.
let status = try await client.guardStatus()
print(status.activeSecurityLevelLabel, status.isCurrentNetworkTrusted)

// Inspect email links, shortened URLs, or suspicious web domains for
// phishing, Unicode homograph spoofing, and brand imitation (Zero Telemetry).
let urlReport = try await client.auditURLSafety(url: "https://apple.com.login-verify.xyz")
print(urlReport.score, urlReport.riskLevel) // e.g. 20, "dangerous"

// macOS Unified Log security events (sudo/SSH/Gatekeeper/XProtect) over the
// last N hours, plus any log-pattern anomalies (a pattern never seen before
// on this Mac, or one occurring far more often than usual this window).
// Every message is scanned for API keys/tokens/private-key headers and
// masked before it ever leaves RoamSwitch.
let logAudit = try await client.auditSecurityLogs(hours: 24)
for anomaly in logAudit.templateAnomalies where anomaly.isNew {
    print("New log pattern: \(anomaly.template)")
}

// Installed Homebrew formulae checked against a local, network-free CVE map.
let pkgCve = try await client.packageCveScan()
for finding in pkgCve.findings {
    print("\(finding.package) \(finding.installedVersion): \(finding.cveId) (CVSS \(finding.cvssScore))")
}

// Same idea for language-ecosystem lockfiles (npm/PyPI/crates.io/etc.).
let langCve = try await client.packageCveScanLanguages(watchedFolders: ["/Users/me/code/my-app"])
print(langCve.scannedFolderCount, langCve.findings.count)

// Real (opt-in) network probes confirming whether an exposed service
// actually responds unauthenticated, not just port-number inference.
let activeScan = try await client.activeVulnScan()
if activeScan.enabled {
    print(activeScan.findings.count, "confirmed finding(s)")
}

// Ransomware Canary Guard: decoy bait files + up to 50 most recent
// detected incidents. Reads only local state, so this also works during
// a network Air-Gap.
let canary = try await client.canaryStatus()
for incident in canary.recentIncidents {
    print(incident.timestamp, incident.fileName, incident.detectedAction)
}

// Port Anomaly Guard: previously-unseen executables that suddenly started
// listening on an externally-exposed port and were auto-blocked.
let portIncidents = try await client.portAnomalyIncidents()
print(portIncidents.autoIsolatedPorts)

// Runtime Threat Containment (Mac equivalent of Linux's eBPF Runtime
// Guard): fires when Apple's own XProtect malware engine convicts a file,
// then air-gaps the network. Query this first to understand an active
// Air-Gap's trigger, including from a local LLM during the cutoff itself.
let runtimeThreat = try await client.runtimeThreatStatus()
if runtimeThreat.isIsolated {
    print("Air-Gapped due to:", runtimeThreat.lastIncident?.message ?? "unknown")
}

// Notification history: every notification RoamSwitch has sent over the
// past 7 days (log-audit anomalies, ClickFix detections, etc), most
// recent first. Reads only local state, so this also works during a
// network Air-Gap.
let notifications = try await client.notificationHistory()
for entry in notifications {
    print(entry.timestamp, entry.title)
}

// Secret-leak scan of a snippet, a file, or a directory (matches are masked).
let secrets = try await client.auditSecrets(path: "/Users/me/code/my-app")
print(secrets.findings.map(\.type))

// Malware quarantine vault contents.
let vault = try await client.quarantineStatus()
print(vault.files.count, "quarantined file(s)")

// Bundled knowledge base. `topic` identifiers are language-independent;
// results come back in RoamSwitch's current UI language.
let help = try await client.appHelp(query: "Helper not connected", topic: .troubleshooting)
print(help.items.first?.recommendation ?? "")

// One chronological view across ARP-spoof, ransomware-canary, runtime-threat
// and port-anomaly containments — ARP containment is recorded only here.
// (RoamSwitch 1.9.25+)
let timeline = try await client.incidentTimeline(limit: 20)
for event in timeline.events where event.status == "open" {
    print(event.timestamp, event.source, event.summary)
}

// Remembered Wi-Fi networks and look-alike (Evil-Twin candidate) SSID pairs.
// Gateway MAC addresses are never returned. (RoamSwitch 1.9.25+)
let networks = try await client.networkHistory()
for pair in networks.lookalikePairs {
    print("\(pair.ssid) looks like \(pair.similarTo)")
}

// The bundled roamswitch://docs/* Markdown documents (MCP resources).
for doc in try await client.docResources() {
    print(doc.uri, doc.name)
}
```

All calls are `async throws` and can fail with `RoamSwitchClientError` — most commonly `.appNotInstalled` if RoamSwitch isn't present. Handle that case gracefully (e.g. hide the feature, or point the user to lafine.net) rather than treating it as fatal.

## How it works

`RoamSwitchClient` doesn't talk to a running RoamSwitch process directly. Each call:

1. Resolves RoamSwitch's install location via `NSWorkspace.urlForApplication(withBundleIdentifier:)` (default bundle ID `com.tetsuharu.RoamSwitch`) and locates `Contents/MacOS/RoamSwitchMCPServer` inside it.
2. Launches that binary as a fresh subprocess.
3. Sends the standard MCP handshake (`initialize`, `notifications/initialized`) followed by a `tools/call` request, as newline-delimited JSON-RPC 2.0 over the subprocess's stdin — the same protocol RoamSwitch speaks to Claude Desktop/Code and other MCP clients.
4. Reads the matching response line from stdout, decodes its JSON payload into a typed Swift struct, and lets the subprocess exit.

This is stateless by design: no persistent connection, no daemon, nothing left running between calls. Each `RoamSwitchClient` method call has its own subprocess lifetime, which also means calls have process-launch overhead (tens of milliseconds) plus whatever the diagnostic itself takes — `exposedPorts()` in particular can take a couple of seconds if there are several externally-exposed ports to audit, since each is probed individually.

`RoamSwitchClient` is a Swift `actor`, so calls on the same instance are serialized; create one instance and reuse it, or create one per call — both are safe.

## API reference

### `RoamSwitchClient`

```swift
public actor RoamSwitchClient {
    public init(appBundleID: String = "com.tetsuharu.RoamSwitch", timeout: TimeInterval? = nil) throws
    public init(executableURL: URL, timeout: TimeInterval? = nil) throws

    public func securityReport() async throws -> SecurityReport
    public func verifySecurityFindings(checkIds: [String]? = nil) async throws -> VerifySecurityFindingsResult
    public func exposedPorts(includeLocalOnly: Bool = false) async throws -> ExposedPorts
    public func guardStatus() async throws -> GuardStatus
    public func auditURLSafety(url: String) async throws -> LinkAuditReport
    public func auditSecurityLogs(hours: Int = 24) async throws -> SecurityLogAudit
    public func activeVulnScan() async throws -> ActiveVulnScanResult
    public func packageCveScan() async throws -> PackageCveScanResult
    public func packageCveScanLanguages(watchedFolders: [String] = []) async throws -> PackageCveScanLanguagesResult
    public func canaryStatus() async throws -> CanaryStatus
    public func portAnomalyIncidents() async throws -> PortAnomalyIncidentsSummary
    public func runtimeThreatStatus() async throws -> RuntimeThreatStatus
    public func notificationHistory() async throws -> [NotificationHistoryEntry]
    public func auditSecrets(text: String) async throws -> SecretAuditResult
    public func auditSecrets(path: String) async throws -> SecretAuditResult
    public func quarantineStatus() async throws -> QuarantineStatus
    public func appHelp(query: String? = nil, topic: AppHelpTopic? = nil) async throws -> AppHelpResult
    public func incidentTimeline(limit: Int = 50) async throws -> IncidentTimeline
    public func networkHistory(limit: Int = 50) async throws -> NetworkHistory
    public func docResources() async throws -> [DocResource]
    public func readDocResource(uri: String) async throws -> DocResourceContent
}
```

- `init(appBundleID:timeout:)` — resolves and validates the RoamSwitch install. Override `appBundleID` only for testing against a differently-identified build.
- `init(executableURL:timeout:)` — directly targets a specific `RoamSwitchMCPServer` binary (useful for debugging, testing, or non-standard install paths).
- `timeout` — per-call wall-clock ceiling (default 30s; heavy scans use at least 120s unless you pass your own value, which is then honored as given). On expiry the subprocess is terminated and the call throws `.timedOut`. The blocking exchange runs off the Swift Concurrency cooperative pool, so it won't stall other `async` work.
- `securityReport()` — runs RoamSwitch's full local Mac security audit.
- `verifySecurityFindings(checkIds:)` — re-checks right now whether findings from `securityReport()` are still present (read-only: changes nothing and contacts no external host; it may send one ICMP ping to the default gateway on the LAN to read its MAC address). Each result is `.stillPresent`, `.resolved` or `.inconclusive` (could not be measured reliably, e.g. the privileged helper is not connected) with a language-independent `reason` code; `nil` or an empty array verifies every item, duplicates are removed and at most 50 distinct ids are accepted, and an unknown id comes back `.inconclusive` / `"unknown_check_id"`. Never treat `.inconclusive` as "fixed". Items decided by RoamSwitch's own settings (`host_firewall`, `network_stealth_mode`, `gateway_arp_lock`, `malware_scanning`, `dns_threat_guard`, `usb_zero_trust`) reflect those in-app settings, not a re-measurement of the OS state: fixing something at the OS level does not change their verdict.
- `exposedPorts(includeLocalOnly:)` — lists listening TCP ports. Ports exposed beyond localhost are always fully audited; pass `includeLocalOnly: true` to also include localhost-only ports (returned without the slower per-port audit).
- `guardStatus()` — current active security level, trusted-network status, and each optional guard's on/off state. Each guard entry also says whether it can see its input (`liveState`, with `liveStateReason`), and, for the periodic-connection detection (`beaconPeriodicityWatch`) and the browser-credential watch (`browserCredentialWatchGuard`), the notices the person stopped (`userExclusions`: a Team ID, a program path or a destination; read only; RoamSwitch 2.4.0+). The status also carries the data-feed updates, the protection preset and the `agent-check` counter.
- `auditURLSafety(url:)` — analyzes an email link or web URL for phishing threats, Unicode homograph spoofing, brand subdomain deception, and high-risk TLDs (Zero Telemetry).
- `auditSecurityLogs(hours:)` — audits macOS Unified Log security events (sudo/SSH/Gatekeeper/XProtect) over the given window and flags log-pattern anomalies (new patterns / frequency spikes). Every message is masked for API keys/tokens/private-key headers before it leaves RoamSwitch.
- `activeVulnScan()` — runs real, non-destructive network probes against this Mac's own listening ports (127.0.0.1 only) to confirm whether a commonly-exposed service actually responds unauthenticated. Off by default (opt-in in RoamSwitch's Settings); returns `enabled: false` and no findings until enabled.
- `packageCveScan()` — audits installed Homebrew formulae against RoamSwitch's local, network-free CVE map (real NVD data for a hand-curated allowlist).
- `packageCveScanLanguages(watchedFolders:)` — audits language-ecosystem lockfiles (npm/PyPI/crates.io/etc.) under the given folders against the same local CVE map.
- `canaryStatus()` — Ransomware Canary Guard (Pro): decoy bait file counts plus up to the 50 most recent detected incidents. Reads only local state (works during a network Air-Gap).
- `portAnomalyIncidents()` — Port Anomaly Guard (Pro): baseline/auto-isolated-port state plus up to the 50 most recent incidents (previously-unseen executables that started listening on an externally-exposed port). Reads only local state (works during a network Air-Gap).
- `runtimeThreatStatus()` — Runtime Threat Containment (Pro): whether this Mac is currently Air-Gapped due to an Apple XProtect malware conviction, and the single most recent triggering incident. Reads only local state (works during a network Air-Gap) — check this first to understand an active Air-Gap's cause.
- `notificationHistory()` — every notification RoamSwitch has sent over the past 7 days (log-audit anomalies, ClickFix detections, and the like), most recent first. Reads only local state (works during a network Air-Gap).
- `auditSecrets(text:)` / `auditSecrets(path:)` — scans a snippet, or a file / directory (recursively) at an absolute path, for exposed API keys (OpenAI, Anthropic, GitHub, AWS, HuggingFace, Google AI/Gemini, Slack, Stripe) and SSH/RSA private keys. Matches are masked. A missing path throws `.toolError`. No network.
- `quarantineStatus()` — the malware quarantine vault: original path, ClamAV threat name, time and size per file. Files are moved there, never deleted. Reads only local state.
- `appHelp(query:topic:)` — searches the bundled knowledge base (features, alert messages, settings, troubleshooting). `query` can be in any language or be a fragment of an alert's text; `topic` (`AppHelpTopic`) uses language-independent identifiers. Content is returned in RoamSwitch's current UI language.
- `incidentTimeline(limit:)` — one chronological view (newest first, 1–200 events) across ARP spoofing auto-containment, the Ransomware Canary Guard, Runtime Threat Containment and the Port Anomaly Guard. ARP containment is recorded only here. Reads only local state (works during a network Air-Gap).
- `networkHistory(limit:)` — the always-on Evil-Twin detector's memory: remembered SSIDs with a gateway-device count and last-seen time (never MAC addresses), plus look-alike SSID pairs that never shared a gateway. Reads only local state.
- `docResources()` / `readDocResource(uri:)` — lists and reads the bundled `roamswitch://docs/*` Markdown documents (MCP `resources/list` / `resources/read`). An unknown URI throws `.toolError`.
- `auditMCPConfigs()` — audits the MCP server entries in the AI tools' config files for risky launch commands, secrets in arguments and plain-HTTP servers. Reads local files only. Returns `ConfigAuditResult`.
- `auditAgentSetup()` / `auditAgentSetupSARIF()` — audits AI agent instruction files, skills, MCP definitions and Claude Code settings for hidden instructions, risky tool grants and changes since the state you last confirmed. Reads local files only and never changes the confirmed state. The SARIF form returns a SARIF 2.1.0 log as text for CI. Each finding carries `owaspLlm` and `attackId` tags.
- `detectionCoverage()` / `detectionCoverageNavigatorLayer()` — which ATT&CK techniques RoamSwitch detects, where it is blind, and whether the guard behind each is on now (`liveState`: the guard's settings and input state, not proof that it runs). The second form returns an ATT&CK Navigator layer as text.
- `forensicEvidenceBundles()`, `vulnerabilityScanHistory()`, `honeytokenStatus()`, `browserCredentialWatchStatus()`, `ransomwareEntropyGuardStatus()`, `ransomwareRecoverySnapshots()`, `sshGuardIncidents()`, `sensorAuditResults()` — the local state of those guards and scans. Read-only. Pro-only ones throw `.toolError` when Pro is off.
- `searchExecEvents(query:pid:ppid:since:until:kind:signature:teamID:limit:)` / `processTree(pid:at:lookbackHours:)` — search the process-exec recorder log (Pro, recorder on) and rebuild the tree around a pid. Arguments are masked best-effort. All strings are untrusted data.
- `packageLifecycleScriptScan(watchedFolders:)`, `typosquatScan(watchedFolders:)`, `dependencySourceScan(watchedFolders:)` — read the registered project folders (Pro): install-time scripts and new install-time code, near-miss package names, and dependency sources that open a dependency-confusion path. Local files only.
- `npmAuditSignatures(directory:)` — runs `npm audit signatures` in a registered project folder (Pro, off by default). **Contacts registry.npmjs.org.**

### Minimum RoamSwitch version per method

| Method | Needs RoamSwitch |
|---|---|
| `securityReport()`, `exposedPorts(includeLocalOnly:)`, `guardStatus()`, `auditURLSafety(url:)` | 1.3.0+ |
| `appHelp(query:topic:)`, `docResources()`, `readDocResource(uri:)` | 1.4.4+ |
| `auditSecrets(text:)`, `auditSecrets(path:)`, `auditSecurityLogs(hours:)`, `quarantineStatus()`, `activeVulnScan()`, `packageCveScan()`, `packageCveScanLanguages(watchedFolders:)`, `canaryStatus()` | 1.8.9+ |
| `portAnomalyIncidents()`, `runtimeThreatStatus()` | 1.9.2+ |
| `notificationHistory()` | 1.9.8+ |
| `incidentTimeline(limit:)`, `networkHistory(limit:)` | 1.9.25+ |
| Extended `GuardStatus` fields (`usingDefault`, `linkGuardMode`, `vpnBackend`, …) and `LinkRiskFactor.kind` | 1.9.25+ (older apps leave them `nil`) |
| `ActiveVulnScanResult.confirmedSafe` / `.inconclusive` (`ScanCheckOutcome`) | 1.9.28+ (older apps leave them `nil`) |
| `SecurityAuditItem.checkId` / `.cisControl` / `.nistCsf` | 1.10.0+ (older apps leave them `nil`) |
| `verifySecurityFindings(checkIds:)`, `SecurityAuditItem.inconclusiveReason` | 1.10.29+ |
| `sensorAuditResults()` | 1.9.34+ |
| `packageLifecycleScriptScan(watchedFolders:)`, `npmAuditSignatures(directory:)` | 1.9.28+ |
| `typosquatScan(watchedFolders:)` | 1.9.30+ |
| `ransomwareRecoverySnapshots()` | 1.9.50+ |
| `searchExecEvents(...)`, `processTree(pid:...)` | 1.9.52+ |
| `forensicEvidenceBundles()`, `vulnerabilityScanHistory()`, `honeytokenStatus()`, `browserCredentialWatchStatus()`, `ransomwareEntropyGuardStatus()` | 1.10.0+ |
| `auditMCPConfigs()` | 1.11.0+ |
| `auditAgentSetup()` | 1.11.13+ |
| `sshGuardIncidents()` | 1.12.0+ |
| `detectionCoverage()`, `auditAgentSetupSARIF()`, `GuardEntry.liveState` / `.readers`, `AgentSetupAuditResultFinding.owaspLlm` / `.attackId` | 1.12.8+ (older apps leave them `nil` / empty) |
| `detectionCoverageNavigatorLayer()`, `dependencySourceScan(watchedFolders:)`, `PackageLifecycleScriptScanResult.drift` | 1.13.0+ |

### `SecurityReport`

| Field | Type | Description |
|---|---|---|
| `score` | `Int` | 0–100 overall score |
| `grade` | `String` | Letter grade derived from `score` |
| `totalChecks` | `Int` | Number of audit items |
| `passedChecks` | `Int` | Number of items that passed |
| `items` | `[SecurityAuditItem]` | One entry per check |
| `caveats` | `[String]` | Notes on anything this tool couldn't fully verify (e.g. Wi-Fi SSID unreadable without Location Services permission, which a bare CLI process can't hold) |

`SecurityAuditItem`: `category`, `title`, `isPassed: Bool`, `statusText`, `detail`, `recommendation`, `settingsURL: String?`, `isApplicable: Bool`, `checkId: String?` (stable machine identifier, e.g. `"luks_encryption"`; `nil` before 1.10.0), `cisControl: String?` (a CIS Controls v8 safeguard number when confidently mappable; `nil` also just means "no confident mapping"), `nistCsf: [String]?` (NIST CSF 2.0 subcategory codes, e.g. `["PR.DS-01"]`; same "confident or omit" policy), `inconclusiveReason: String?` (1.10.29+; a language-independent code such as `"no_baseline"` or `"location_unavailable"`, present only when the check could not be measured reliably. Then `isPassed` / `statusText` can look healthy but are not a confirmed result, exactly like an `.inconclusive` verdict from `verifySecurityFindings`; `nil` = measured, or an older app).

### `ExposedPorts`

| Field | Type | Description |
|---|---|---|
| `isFirewallShielded` | `Bool` | Whether the active security level currently blocks all inbound connections |
| `ports` | `[ExposedPort]` | One entry per listening TCP port |

`ExposedPort`: `processName`, `pid: Int`, `port: Int`, `isGloballyExposed: Bool`, `executablePath: String?`, `auditPerformed: Bool`, `overallRisk: String?` (`"low"` / `"medium"` / `"high"` / `"critical"`, present only when `auditPerformed`), `findings: [PortFinding]`, `httpHeaders: [String: String]?`.

`PortFinding`: `title`, `riskLevel: String`, `description`, `recommendation`.

### `GuardStatus`

| Field | Type | Description |
|---|---|---|
| `activeSecurityLevel` | `String` | Raw level identifier (`"open"` / `"balanced"` / `"lockdown"`) |
| `activeSecurityLevelLabel` | `String` | Localized display name |
| `isCurrentNetworkTrusted` | `Bool` | Whether the current gateway matches a saved trusted network |
| `guards` | `[GuardEntry]` | One entry per guard setting. Since 1.9.25 (22 entries): `portAnomalyGuard`, `arpSpoofAutoContainment`, `usbKeyboardGuard`, `usbStorageGuard`, `bluetoothGuard`, `webMailDownloadGuard`, `dnsThreatGuard`, `runtimeThreatContainment`, `ransomwareCanaryGuard`, `clickFixGuard`, `dockerEventGuard`, `criticalPathFim`, `persistenceMonitor`, `gatewayARPLock`, `scheduledLogAudit`, `secretLeakClipboardAuditor`, `airGapAutoWiFiKill`, `wireGuardVPN`, `tailscaleKillSwitch`, `linkGuard`, `linkGuardFeedUpdates`, `activeVulnScan`. Older apps return only the first eight. Treat the list as open-ended |
| `caveats` | `[String]` | Notes: `enabledInSettings` reflects the Settings toggle only (actual behavior also depends on Pro license state, which a separate process can't verify); some guards switch on automatically, once, at Pro activation; live VPN tunnel / kill-switch state isn't readable |
| `linkGuardMode` | `String?` | `"off"` / `"warn"` (pause the connection and ask; blocked if unanswered) / `"block"`. 1.9.25+ |
| `vpnBackend` | `String?` | `"wireguard"` / `"tailscale"`. 1.9.25+ |
| `tailscaleExitNodeConfigured` | `Bool?` | Whether a Tailscale exit node is chosen. 1.9.25+ |
| `dnsThreatGuardProvider` | `String?` | `"quad9"` / `"cloudflareSecurity"` / `"adguard"` / `"cleanBrowsing"`. 1.9.25+ |
| `dnsThreatGuardScope` | `String?` | `"awayOnly"` / `"always"`. 1.9.25+ |
| `isolatedDevPorts` | `[Int]?` | Dev-server ports the user isolated from the LAN, ascending. 1.9.25+ |
| `usbStorageAllowedVolumeCount` | `Int?` | Size of the USB storage allowlist. 1.9.25+ |

`GuardEntry`: `key: String`, `enabledInSettings: Bool`, `usingDefault: Bool?` (`true` = the user never toggled it, so the value is the guard's built-in default; `nil` before 1.9.25). `liveState: String?` (`"on"` / `"off"` / `"partial"` / `"unknown"`: whether the guard can see its input, not only whether it is switched on; 1.12.8+) and `readers: [GuardReaderHealth]?` (per input: `restarts`, `gaps`, `filesUnreadable`, `foldersUnreadable`, `filesTruncated`, …; a counter above zero means that part was not examined, so no detection means none in the examined part).

### `LinkAuditReport`

| Field | Type | Description |
|---|---|---|
| `originalURL` | `String` | The URL as passed in |
| `finalURL` | `String` | The URL after following any redirects |
| `redirectChain` | `[String]` | Every URL hop between `originalURL` and `finalURL` |
| `domain` | `String` | The final destination's domain |
| `score` | `Int` | 0–100 (100 = safe, below 50 = dangerous) |
| `riskLevel` | `String` | `"safe"` / `"caution"` / `"dangerous"` |
| `isHTTPS` | `Bool` | Whether the final URL uses HTTPS |
| `riskFactors` | `[LinkRiskFactor]` | Specific findings — Unicode homograph spoofing, brand-name subdomain deception, high-risk TLDs, plaintext HTTP, etc. |

`LinkRiskFactor`: `title`, `detail`, `isSevere: Bool`, `kind: String?` — a language-independent identifier (`"invalidURL"`, `"plaintextHTTP"`, `"ipAddressHost"`, `"homograph"`, `"brandSubdomainSpoofing"`, `"highRiskTLD"`, `"nonStandardPort"`, `"phishingPathKeyword"`; `nil` before 1.9.25). `title`/`detail` are localized to RoamSwitch's UI language, so match on `kind`, never on `title`.

### `SecurityLogAudit`

| Field | Type | Description |
|---|---|---|
| `timeWindowHours` | `Int` | The requested window, echoed back |
| `totalEvents` | `Int` | `events.count` |
| `sudoFailures` | `Int` | Sudo authentication failures in the window |
| `sshAttempts` | `Int` | SSH connection attempts in the window |
| `gatekeeperBlocks` | `Int` | Gatekeeper blocks in the window |
| `xprotectDetections` | `Int` | XProtect malware detections in the window |
| `isClean` | `Bool` | No sudo failures, Gatekeeper blocks, or XProtect detections |
| `events` | `[SecurityLogEvent]` | Individual matched log events, newest first |
| `templateAnomalies` | `[TemplateAnomaly]` | Log patterns flagged as new or a frequency outlier — see below |

`SecurityLogEvent`: `timestamp: String` (ISO 8601), `process`, `category: String` (`"sudo"` / `"ssh"` / `"gatekeeper"` / `"xprotect"` / `"auth"`), `severity: String` (`"info"` / `"warning"` / `"critical"`), `message` (already scanned and masked for API keys/tokens/private-key headers).

`TemplateAnomaly`: a log pattern never seen before on this Mac, or one occurring far more often than usual within the requested window (a statistical outlier, not a fixed threshold) — `template` (the message with variable parts like IPs/hex/numbers masked to `<IP>`/`<HEX>`/`<NUM>`), `example` (one real, masked message matching this template), `count: Int`, `zScore: Double` (0 when `isNew`; >3.0 is what triggers a frequency-spike flag), `isNew: Bool`.

### `ActiveVulnScanResult`

| Field | Type | Description |
|---|---|---|
| `enabled` | `Bool` | Whether the user has opted in to this feature in Settings |
| `scannedTargetCount` | `Int` | Number of listening ports probed |
| `findings` | `[ActiveVulnScanFinding]` | Confirmed, non-destructive findings — empty when `enabled` is `false` |
| `confirmedSafe` | `[ScanCheckOutcome]?` | Checks that ran to completion and found no issue. `nil` before 1.9.28 |
| `inconclusive` | `[ScanCheckOutcome]?` | Checks that could not complete (unreachable/timeout) — never evidence of safety. `nil` before 1.9.28 |
| `message` | `String` | Human-readable summary |

`ActiveVulnScanFinding`: `port: Int`, `processName`, `title`, `description`, `recommendation`.

`ScanCheckOutcome` (1.9.28+): `port: Int`, `processName`, `check: String` (the same title a finding for this exact probe would carry). An empty `findings` array alone can't tell "every target was checked and is safe" apart from "some checks never completed" — check `inconclusive` before treating a scan as clean.

### `PackageCveScanResult`

| Field | Type | Description |
|---|---|---|
| `mapInstalled` | `Bool` | Whether a real (non-empty) local CVE map is installed — `false` means "no data yet", not "nothing found" |
| `mapVersion` | `String` | Version identifier of the installed CVE map |
| `findings` | `[PackageCveFinding]` | One entry per installed package matching a known CVE |

`PackageCveFinding`: `cveId`, `package`, `installedVersion`, `cvssScore: Double`, `fixedVersion`, `summary`, `confidence: String` (`"confirmed"` = hand-verified formula→CPE mapping, `"gray"` = exact-keyword match never hand-verified — treat as a possible false positive).

### `PackageCveScanLanguagesResult`

| Field | Type | Description |
|---|---|---|
| `scannedFolderCount` | `Int` | Number of folders passed in `watchedFolders` |
| `findings` | `[PackageCveLanguageFinding]` | One entry per lockfile dependency matching a known CVE |

`PackageCveLanguageFinding`: `ecosystem` (e.g. `"npm"`, `"PyPI"`, `"crates.io"`), `cveId`, `package`, `installedVersion`, `cvssScore: Double`, `fixedVersion`, `summary`.

### `CanaryStatus`

| Field | Type | Description |
|---|---|---|
| `isEnabled` | `Bool` | Whether the Ransomware Canary Guard is on in Settings |
| `monitoredFilesCount` | `Int` | How many of the expected decoy bait files currently exist on disk |
| `expectedFilesCount` | `Int` | The full expected bait file set size |
| `recentIncidentsAvailable` | `Bool` | `true` once the guard has ever run — incident history is persisted to disk by the main app, so this separate process can read it |
| `recentIncidents` | `[CanaryIncident]` | Up to the 50 most recent detected incidents, newest first |

`CanaryIncident`: `timestamp: String` (ISO 8601), `fileName`, `detectedAction` (e.g. deletion, rename, tampering), `suspectedProcess: String?`, `affectedFilePaths: [String]` (best-effort list of real user files that may also have been touched).

### `PortAnomalyIncidentsSummary`

| Field | Type | Description |
|---|---|---|
| `isEnabled` | `Bool` | Whether the Port Anomaly Guard is on in Settings |
| `baselineCaptured` | `Bool` | Whether the guard has finished capturing its baseline of known listening executables |
| `autoIsolatedPorts` | `[Int]` | Ports currently auto-isolated from the LAN by this guard |
| `incidents` | `[PortAnomalyIncident]` | Up to the 50 most recent detected incidents, newest first |

`PortAnomalyIncident`: `timestamp: String` (ISO 8601), `port: Int`, `processName`, `pid: Int`, `executablePath: String?`.

### `RuntimeThreatStatus`

Mac equivalent of the Linux client's eBPF Runtime Guard — fires when Apple's own XProtect malware engine convicts a file (this app has no EndpointSecurity entitlement for raw exec interception), then air-gaps the network. Scoped to a single latest incident, not a history array.

| Field | Type | Description |
|---|---|---|
| `isEnabled` | `Bool` | Whether Runtime Threat Containment is on in Settings |
| `isIsolated` | `Bool` | Whether this Mac is currently network-isolated (Air-Gapped) because of it |
| `lastContainmentDate` | `String?` | ISO 8601 timestamp of the most recent containment |
| `lastIncident` | `SecurityLogEvent?` | The triggering XProtect detection |

### `NotificationHistoryEntry`

| Field | Type | Description |
|---|---|---|
| `timestamp` | `String` | ISO 8601 — entries sort lexicographically in the same order as chronologically |
| `title` | `String` | The notification's title |
| `body` | `String` | The notification's body text |

### `SecretAuditResult`

| Field | Type | Description |
|---|---|---|
| `findings` | `[SecretFinding]` | One entry per detected secret |

`SecretFinding`: `type` (detector identifier), `lineNumber: Int`, `masked` (the match with most characters masked — the raw secret never leaves RoamSwitch), `entropy: Double` (Shannon entropy), `filePath: String?` (set when scanning a path).

### `QuarantineStatus`

| Field | Type | Description |
|---|---|---|
| `quarantineDirectory` | `String` | Absolute path of the vault |
| `files` | `[QuarantinedFile]` | Everything currently quarantined |

`QuarantinedFile`: `originalPath`, `quarantinedPath`, `threatName` (as reported by ClamAV), `quarantinedAt: String` (ISO 8601), `fileSize: Int64`.

### `AppHelpResult`

| Field | Type | Description |
|---|---|---|
| `query` | `String?` | The query, echoed back |
| `topic` | `String?` | The topic filter, echoed back |
| `totalResults` | `Int` | `items.count` |
| `items` | `[KnowledgeItem]` | Matching entries, best match first |
| `language` | `String?` | Language the content was returned in (e.g. `"en"`); `nil` from older apps |

`KnowledgeItem`: `id`, `topic` (`"feature"` / `"alert_message"` / `"setting"` / `"troubleshooting"`), `title`, `summary`, `details`, `recommendation: String?`, `tags: [String]`.

`AppHelpTopic`: `.all`, `.feature`, `.alertMessage` (`"alert_message"`), `.setting`, `.troubleshooting`.

### `IncidentTimeline`

| Field | Type | Description |
|---|---|---|
| `unresolvedCount` | `Int` | Events in `events` whose `status` is `"open"` |
| `events` | `[IncidentTimelineEvent]` | Newest first |
| `caveats` | `[String]` | E.g. `summary` is stored in the display language active at detection time |

`IncidentTimelineEvent`: `id`, `timestamp: String` (ISO 8601), `source` (`"arpSpoof"` / `"ransomwareCanary"` / `"runtimeThreat"` / `"portAnomaly"`), `sourceLabel` (localized), `severity`, `summary`, `processName: String?`, `processID: Int32?`, `attackTechnique: String?` (MITRE ATT&CK ID, only where confidently mappable), `actionTaken` (`"air_gap"` / `"port_block"` / …), `actionTakenLabel` (localized), `status` (`"open"` / `"released"` / `"autoTimeout"` / `"allowlisted"`), `resolvedAt: String?` (ISO 8601).

### `NetworkHistory`

| Field | Type | Description |
|---|---|---|
| `knownNetworkCount` | `Int` | All remembered SSIDs (not capped by `limit`) |
| `networks` | `[KnownNetwork]` | Most recently seen first, capped by `limit` |
| `lookalikePairs` | `[LookalikeNetworkPair]` | Always complete |
| `caveats` | `[String]` | Notes on what is (not) returned |

`KnownNetwork`: `ssid`, `gatewayCount: Int` (distinct gateway devices — MAC addresses are never returned), `lastSeen: String` (ISO 8601).

`LookalikeNetworkPair`: `ssid`, `similarTo`, `editDistance: Int` — two remembered SSIDs with suspiciously similar names that never shared a gateway device (a past Evil-Twin candidate).

### `DocResource` / `DocResourceContent`

`DocResource`: `uri` (e.g. `roamswitch://docs/features`), `name`, `description`, `mimeType`.

`DocResourceContent`: `uri`, `mimeType` (`"text/markdown"`), `text`.

### `RoamSwitchClientError`

| Case | Meaning |
|---|---|
| `.appNotInstalled` | No app with the given bundle ID is registered with Launch Services |
| `.serverBinaryNotFound` | RoamSwitch is installed but predates 1.3.0 (no `RoamSwitchMCPServer` in the bundle) |
| `.processLaunchFailed(underlying:)` | The subprocess itself failed to launch |
| `.noResponse` | The subprocess's stdout closed before a response arrived |
| `.timedOut` | The subprocess didn't respond within `timeout` and was terminated |
| `.invalidResponse(raw:)` | A response was received but wasn't valid/expected JSON-RPC |
| `.toolError(message:)` | The server returned a JSON-RPC error or a tool result with `isError: true` — including "Unknown tool" when the installed RoamSwitch predates the method (see the version table) |

All cases conform to `LocalizedError`, so `error.localizedDescription` gives a human-readable message.

## Compatibility note

The JSON returned by RoamSwitch's diagnostic tools is the actual contract between this package and the app. `Sources/RoamSwitchKit/Models.swift` mirrors that shape independently — RoamSwitchKit is a separate, public repository from the private RoamSwitch app repo, so it can't share Swift types directly. If a future RoamSwitch release changes the response shape, this package's models are updated to match in lockstep; pin a version if that matters to you.

## For AI coding assistants

[AGENTS.md](AGENTS.md) has the exact API surface in a compact, machine-oriented format — point Claude Code, Cursor, Copilot, etc. at it when integrating this package to avoid hallucinated method/field names.

This is picked up automatically only if your assistant is working directly inside this repository. If you've added RoamSwitchKit as a dependency in a different project, your assistant won't discover it on its own — paste this URL when asking it to integrate the package: `https://github.com/lafine1211/RoamSwitchKit/blob/main/AGENTS.md`.

## License

MIT — see [LICENSE](LICENSE).
