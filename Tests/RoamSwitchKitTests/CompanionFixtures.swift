// Hand-written from the code that builds these answers in the app (RoamSwitch/MCPCompanionTools.swift, SystemTimeline.swift,
// Shared/ContainerVersionCheck.swift, RoamSwitch/ContainerImageScan.swift): every key is present with a sample value. Not captured
// from a running app.
enum CompanionFixtures {
    static let vpnStatus = #"""
    {"vpnOnUntrustedEnabled":true,"backend":"wireguard","activeLevel":"lockdown","tunnelExpectedNow":true,"tunnelUp":null,"killSwitchArmed":null,"killSwitchVerified":null,
     "wireguard":{"autoConnectEnabled":true,"endpoint":"vpn.example:51820"},"tailscale":{"exitNodeConfigured":false,"killSwitchEnabledInSettings":false},
     "summary":"VPN on untrusted networks: on (wireguard)","caveats":["Settings only."]}
    """#

    static let linkGuardStatus = #"""
    {"enabled":true,"mode":"block","effectiveMode":"block","enforcement":"system_extension","allowlist":["ok.example"],"blocklistExtra":["bad.example"],"feedUpdatesEnabled":true,
     "recentEvents":[{"timestamp":"2026-12-09T10:00:00Z","kind":"blocked","kindLabel":"Blocked","host":"evil.example","reason":"feed","sourceApp":"/Applications/Safari.app"}],
     "summary":"Link Guard: block (last 7 days: 1 blocked / 0 held / 0 callback notices)","caveats":["Events come from the content filter's event log."],
     "publishedMode":"block","feedVersion":"2026.12.09"}
    """#

    static let systemTimeline = #"""
    {"since":"2026-12-01","recordFile":"ok","snapshotCount":1,
     "snapshots":[{"day":"2026-12-08","takenAt":"2026-12-08T03:00:00Z","listenerCount":3,"otherUserListenerCount":1,"packageCount":120,"listenersHash":"a","otherUserListenersHash":"b","packagesHash":"c","configsHash":"d","configs":{"/etc/hosts":"sha256:00"}}],
     "changes":[{"from":"2026-12-07","to":"2026-12-08","listenersAdded":["tcp:8080"],"listenersRemoved":[],"packagesAdded":["jq"],"packagesRemoved":[],"packagesChanged":["git: 2.40 -> 2.41"],"configsChanged":["/etc/hosts: sha256:00 -> sha256:11"],"notCompared":[]}],
     "current":{"takenAt":"2026-12-09T10:00:00Z","comparedWith":"2026-12-08","change":{"from":"2026-12-08","to":"now","listenersAdded":[],"listenersRemoved":[],"packagesAdded":[],"packagesRemoved":[],"packagesChanged":[],"configsChanged":[],"notCompared":["otherUserListeners"]}},
     "caveats":["A snapshot is taken by the app once a day."]}
    """#

    static let fim = #"""
    {"lockfileFim":null,"baselineAvailable":true,
     "criticalPathFim":{"total_monitored":6,"passed_count":4,"violations":[{"path":"/etc/hosts","violation_type":"modified","expected_sha256":"aa","actual_sha256":"bb","detected_at":"2026-12-09T10:00:00Z"},{"path":"/etc/sudoers.d/x","violation_type":"new_file","expected_sha256":null,"actual_sha256":"cc","detected_at":"2026-12-09T10:00:00Z"}],"last_checked_at":"2026-12-09T10:00:00Z","is_healthy":false,"skipped_unreadable":1},
     "mcpCaution":"1 of 6 baseline files could not be read without root.","mcpNote":"note","caveats":["Critical Path FIM checks a fixed set of system files."]}
    """#

    static let fimNoBaseline = #"""
    {"lockfileFim":null,"baselineAvailable":false,"criticalPathFim":null,"mcpNote":"No baseline is saved, so nothing was compared.","caveats":[]}
    """#

    static let containerVersionCheck = #"""
    {"product":"nginx","mapVersion":"2026-12-01","source":"nginx.org","maps":[{"product":"nginx","mapVersion":"2026-12-01","source":"nginx.org"},{"product":"postgresql","mapVersion":"2026-11-20","source":"postgresql.org"}],
     "containersChecked":1,"containersAffected":1,"available":true,
     "containers":[{"name":"web","product":"nginx","image":"nginx:1.25.2","version":"1.25.2","status":"checked","advisories":[{"cve":"CVE-2024-0001","severity":"high","summary":"s","component":"http2","fixedIn":["1.25.4"]}],"hygiene":[{"kind":"floating_tag"},{"kind":"old_image","days":400}]},
                  {"name":"cache","product":null,"image":"redis:latest","version":null,"status":"not_covered","advisories":[],"hygiene":[{"kind":"floating_tag"}]}],
     "limits":"Only the version the image's own environment states is checked."}
    """#

    static let containerVersionCheckUnavailable = #"""
    {"available":false,"reason":"docker is not installed, so the containers could not be checked","limits":"This does not mean the containers are safe: nothing was checked."}
    """#

    static let containerImageScan = #"""
    {"available":true,"image":"alpine:3.19","os":{"id":"alpine","versionId":"3.19"},"packageDatabase":"apk","layers":1,"packages":15,"coverage":"covered","mapVersion":"2026-12-01","packagesAffected":1,
     "unreadableVersions":["weird 1"],"unreadableVersionsCount":1,"findingsCount":1,"findingsTruncated":false,
     "findings":[{"package":"openssl","installed":"3.1.0-r0","cve":"CVE-2024-0002","cvss":7.5,"summary":"s","fixedIn":["3.1.5-r0"],"kev":false,"epss":0.2,"upstreamCheckedElsewhere":false}],
     "limits":"Only the packages the image's own package database lists are compared."}
    """#

    static let containerImageScanUnavailable = #"""
    {"available":false,"reason":"docker is not installed, so the image could not be read","limits":"This does not mean the image is safe: nothing was checked."}
    """#

    static let privilegeEscalationPaths = #"""
    {"available":true,"analyzed":true,"mode":"single","requestedUser":"alice","start":"alice","goal":"root","os":"macos","privileged":false,"paths":2,
     "pathsShown":[[{"from":"alice","to":"admin","kind":"group_member","reason":["member of admin"]}]],
     "urgentTotal":1,"urgent":[{"edge":{"from":"admin","to":"root","kind":"sudo","reason":["sudo without password"]},"impact":3,"priority":{"level":"high","score":7.5},"remediationSummary":"Remove the rule","attack":{"techniqueId":"T1548","techniqueName":"Abuse Elevation Control"}}],
     "uncollectedByKind":{"root_files":4},"uncollectedFixableWithPrivilege":{"root_files":4},"notes":["n"],"complete":false,"mcpCaution":"No path was found, but that does NOT mean the account is safe."}
    """#

    static let privilegeEscalationPathsNotInstalled = #"""
    {"available":false,"analyzed":false,"reason":"not_installed","mcpNote":"PathScope is not installed on this Mac (no /Applications/PathScope.app/Contents/MacOS/pathscope), so nothing was analysed."}
    """#

    static let privilegeEscalationPathsNotTrusted = #"""
    {"available":false,"analyzed":false,"reason":"not_trusted","mcpNote":"A PathScope program was found but is not run: it does not carry the signature of this developer."}
    """#

    static let privilegeEscalationPathsTimeout = #"""
    {"available":true,"analyzed":false,"reason":"timeout","mcpNote":"PathScope did not finish in time and was stopped, so no result is available."}
    """#

    static let accessLogReport = #"""
    {"available":true,"analyzed":true,"schemaSupported":true,"schema":"accessscope-brief/1","since":"24h","riskLevel":"high","riskScore":72,"findingsTotal":3,"findingsShown":3,
     "coveragePartial":false,"coverageLimited":true,"notEvaluable":[{"class":"sqli","reason":"no_query","logs":2}],"unreadSources":1,"complete":false,
     "mcpNote":"Only the logs the calling user can read were analysed.","mcpCaution":"Zero findings does NOT mean the host is safe.",
     "report":{"schema":"accessscope-brief/1","findings":[{"id":"f1","evidence":"GET /?q=1"}],"coverage":{"partial":false,"limited":true}}}
    """#

    static let accessLogReportNotInstalled = #"""
    {"available":false,"analyzed":false,"reason":"not_installed","mcpNote":"AccessScope is not installed on this Mac (no /Applications/AccessScope.app/Contents/MacOS/accessscope), so nothing was analysed."}
    """#

    static let accessLogReportNothingRead = #"""
    {"available":true,"analyzed":false,"reason":"nothing_read","mcpNote":"AccessScope could not read any log."}
    """#
}
