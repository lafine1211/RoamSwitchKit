// Generated from the field lists of the app's MCP payload types (RoamSwitch/MCPResponseFormatting.swift and neighbours): every field, optional ones included,
// is present with a sample value, so a test can tell which field a model drops. Written by hand from the response format, not captured from a running app.
enum Fixtures {
    static let securityReport = #"""
{
  "caveats": [
    "sample"
  ],
  "grade": "sample",
  "items": [
    {
      "category": "sample",
      "checkId": "sample",
      "cisControl": "sample",
      "detail": "sample",
      "inconclusiveReason": "sample",
      "isApplicable": true,
      "isPassed": true,
      "nistCsf": [
        "sample"
      ],
      "recommendation": "sample",
      "settingsURL": "sample",
      "statusText": "sample",
      "title": "sample"
    }
  ],
  "passedChecks": 1,
  "score": 1,
  "timestamp": "sample",
  "totalChecks": 1
}
"""#
    static let verifySecurityFindings = #"""
{
  "caveats": [
    "sample"
  ],
  "results": [
    {
      "change": "sample",
      "checkId": "sample",
      "counterEvidence": "sample",
      "detail": "sample",
      "previousCheckedAt": "sample",
      "previousVerdict": "stillPresent",
      "rationale": "sample",
      "reason": "sample",
      "severityChangesIf": "sample",
      "statusText": "sample",
      "title": "sample",
      "verdict": "stillPresent",
      "verificationStatus": "sample"
    }
  ],
  "timestamp": "sample"
}
"""#
    static let exposedPorts = #"""
{
  "isFirewallShielded": true,
  "note": "sample",
  "ports": [
    {
      "aiRuntimes": [
        {
          "basis": [
            "sample"
          ],
          "confidence": "sample",
          "product": "sample"
        }
      ],
      "auditPerformed": true,
      "executablePath": "sample",
      "findings": [
        {
          "description": "sample",
          "recommendation": "sample",
          "riskLevel": "sample",
          "title": "sample"
        }
      ],
      "httpHeaders": {
        "k": "sample"
      },
      "isGloballyExposed": true,
      "overallRisk": "sample",
      "pid": 1,
      "port": 1,
      "processName": "sample"
    }
  ]
}
"""#
    static let guardStatus = #"""
{
  "activeSecurityLevel": "sample",
  "activeSecurityLevelLabel": "sample",
  "agentCheck": {
    "days": [
      {
        "allow": 1,
        "ask": 1,
        "day": "sample",
        "deny": 1
      }
    ],
    "lastDecisionAt": "sample",
    "note": "sample"
  },
  "caveats": [
    "sample"
  ],
  "dnsThreatGuardProvider": "sample",
  "dnsThreatGuardScope": "sample",
  "feedUpdates": [
    {
      "feed": "sample",
      "lastError": "sample",
      "lastErrorAt": "sample",
      "lastSuccessAt": "sample",
      "stale": true
    }
  ],
  "guards": [
    {
      "enabledInSettings": true,
      "esRoute": "sample",
      "esRouteReason": "sample",
      "input": "sample",
      "key": "sample",
      "liveState": "sample",
      "liveStateDetail": "sample",
      "liveStateReason": "sample",
      "readers": [
        {
          "filesTruncated": 1,
          "filesUnreadable": 1,
          "filesUnreadableAt": "sample",
          "foldersUnreadable": 1,
          "gaps": 1,
          "lastDropAt": "sample",
          "lastGapAt": "sample",
          "lastRestartAt": "sample",
          "linesDropped": 1,
          "oversizeDropped": 1,
          "readLimited": "sample",
          "readLimitedAt": "sample",
          "reason": "sample",
          "restarts": 1,
          "scopeLimited": true,
          "skippedSamples": [
            {
              "path": "sample",
              "reason": "sample"
            }
          ],
          "source": "sample",
          "unreadable": true
        }
      ],
      "userExcludedFolderCount": 1,
      "userExcludedFolders": [
        "sample"
      ],
      "userExcludedFoldersUnreadable": true,
      "userExclusionCount": 1,
      "userExclusions": [
        {
          "addedAt": "sample",
          "developerName": "sample",
          "kind": "sample",
          "program": {
            "kind": "sample",
            "value": "sample"
          },
          "value": "sample"
        }
      ],
      "userExclusionsUnreadable": true,
      "usingDefault": true
    }
  ],
  "isCurrentNetworkTrusted": true,
  "isolatedDevPorts": [
    1
  ],
  "linkGuardMode": "sample",
  "preset": {
    "differsFromSelected": [
      "sample"
    ],
    "lockedByLicense": true,
    "matches": "sample",
    "selected": "sample"
  },
  "tailscaleExitNodeConfigured": true,
  "usbStorageAllowedVolumeCount": 1,
  "vpnBackend": "sample"
}
"""#
    static let linkAudit = #"""
{
  "domain": "sample",
  "finalURL": "sample",
  "isEmailAddress": true,
  "isHTTPS": true,
  "networkChecks": "sample",
  "originalURL": "sample",
  "redirectBlockedReason": "sample",
  "redirectChain": [
    "sample"
  ],
  "riskFactors": [
    {
      "detail": "sample",
      "isSevere": true,
      "kind": "sample",
      "title": "sample"
    }
  ],
  "riskLevel": "sample",
  "score": 1
}
"""#
    static let securityLogAudit = #"""
{
  "coverageNote": "sample",
  "events": [
    {
      "category": "sample",
      "message": "sample",
      "process": "sample",
      "severity": "sample",
      "timestamp": "sample"
    }
  ],
  "gatekeeperBlocks": 1,
  "isClean": true,
  "readStatus": {
    "exitStatus": 1,
    "failureReason": "sample",
    "hoursQueried": 1,
    "hoursRequested": 1,
    "limited": true,
    "linesLossy": 1,
    "linesUnparsable": 1,
    "outputTruncated": true,
    "timedOut": true,
    "unreadable": true
  },
  "sshAttempts": 1,
  "sudoFailures": 1,
  "templateAnomalies": [
    {
      "count": 1,
      "example": "sample",
      "isNew": true,
      "template": "sample",
      "zScore": 0.5
    }
  ],
  "timeWindowHours": 1,
  "totalEvents": 1,
  "xprotectDetections": 1
}
"""#
    static let activeVulnScan = #"""
{
  "confirmedSafe": [
    {
      "check": "sample",
      "port": 1,
      "processName": "sample"
    }
  ],
  "enabled": true,
  "findings": [
    {
      "description": "sample",
      "evidenceKind": "sample",
      "port": 1,
      "previouslySafeAt": "sample",
      "probeName": "sample",
      "processName": "sample",
      "recommendation": "sample",
      "title": "sample"
    }
  ],
  "inconclusive": [
    {
      "check": "sample",
      "port": 1,
      "processName": "sample"
    }
  ],
  "message": "sample",
  "probesRun": [
    {
      "evidenceKind": "sample",
      "probeName": "sample",
      "sideEffects": [
        "sample"
      ]
    }
  ],
  "scannedTargetCount": 1
}
"""#
    static let packageCveScan = #"""
{
  "acceptance": {
    "accepted": 1,
    "expired": 1,
    "expiringWithin14Days": 1,
    "needsAttention": 1
  },
  "findings": [
    {
      "confidence": "sample",
      "cveId": "sample",
      "cvssScore": 0.5,
      "epss": 0.5,
      "epssDate": "sample",
      "fixedVersion": "sample",
      "installedVersion": "sample",
      "kev": true,
      "package": "sample",
      "summary": "sample",
      "tier": "sample"
    }
  ],
  "homebrewInventory": "sample",
  "mapInstalled": true,
  "mapUpdateError": "sample",
  "mapVersion": "sample",
  "packagesChecked": 1
}
"""#
    static let packageCveScanLanguages = #"""
{
  "acceptance": {
    "accepted": 1,
    "expired": 1,
    "expiringWithin14Days": 1,
    "needsAttention": 1
  },
  "dependencyCountByEcosystem": {
    "k": 1
  },
  "ecosystemsWithoutMap": [
    "sample"
  ],
  "findings": [
    {
      "cveId": "sample",
      "cvssScore": 0.5,
      "ecosystem": "sample",
      "epss": 0.5,
      "epssDate": "sample",
      "fixedVersion": "sample",
      "installedVersion": "sample",
      "kev": true,
      "lockfile": "sample",
      "package": "sample",
      "summary": "sample",
      "tier": "sample",
      "unfixed": true
    }
  ],
  "scannedFolderCount": 1
}
"""#
    static let canaryStatus = #"""
{
  "expectedFilesCount": 1,
  "isEnabled": true,
  "monitoredFilesCount": 1,
  "pausedProcesses": {
    "available": true,
    "count": 1,
    "howToRelease": [
      "sample"
    ],
    "note": "sample",
    "processes": [
      {
        "confirmed": true,
        "name": "sample",
        "path": "sample",
        "pausedAt": "sample",
        "pausedForSeconds": 1,
        "pid": 1
      }
    ],
    "unavailableReason": "sample",
    "why": "sample"
  },
  "recentIncidents": [
    {
      "affectedFilePaths": [
        "sample"
      ],
      "detectedAction": "sample",
      "fileName": "sample",
      "suspectedProcess": "sample",
      "timestamp": "sample"
    }
  ],
  "recentIncidentsAvailable": true,
  "unreadable": true,
  "unreadableMessage": "sample"
}
"""#
    static let portAnomaly = #"""
{
  "autoIsolatedPorts": [
    1
  ],
  "baselineCaptured": true,
  "currentPortStateNote": "sample",
  "incidents": [
    {
      "executablePath": "sample",
      "pid": 1,
      "port": 1,
      "processName": "sample",
      "timestamp": "sample"
    }
  ],
  "incidentsNote": "sample",
  "isEnabled": true,
  "unreadable": true,
  "unreadableMessage": "sample"
}
"""#
    static let runtimeThreat = #"""
{
  "isEnabled": true,
  "isIsolated": true,
  "lastContainmentDate": "sample",
  "lastIncident": {
    "category": "sample",
    "message": "sample",
    "process": "sample",
    "severity": "sample",
    "timestamp": "sample"
  }
}
"""#
    static let notificationHistory = #"""
{
  "notifications": [
    {
      "body": "sample",
      "timestamp": "sample",
      "title": "sample"
    }
  ],
  "unreadable": true,
  "unreadableMessage": "sample"
}
"""#
    static let secretAudit = #"""
{
  "buildOutput": {
    "findings": [
      {
        "detail": "sample",
        "file": "sample",
        "kind": "sample",
        "line": 1,
        "masked": "sample"
      }
    ],
    "scannedDirs": [
      "sample"
    ],
    "scannedFiles": 1,
    "truncated": true
  },
  "findings": [
    {
      "entropy": 0.5,
      "filePath": "sample",
      "lineNumber": 1,
      "masked": "sample",
      "type": "sample"
    }
  ]
}
"""#
    static let quarantine = #"""
{
  "files": [
    {
      "fileSize": 1,
      "originalPath": "sample",
      "quarantinedAt": "sample",
      "quarantinedPath": "sample",
      "threatName": "sample"
    }
  ],
  "quarantineDirectory": "sample",
  "unreadable": true,
  "unreadableMessage": "sample",
  "unreadableReason": "sample"
}
"""#
    static let appHelp = #"""
{
  "approximate": true,
  "items": [
    {
      "details": "sample",
      "id": "sample",
      "recommendation": "sample",
      "summary": "sample",
      "tags": [
        "sample"
      ],
      "title": "sample",
      "topic": "sample"
    }
  ],
  "language": "sample",
  "query": "sample",
  "topic": "sample",
  "totalResults": 1
}
"""#
    static let incidentTimeline = #"""
{
  "caveats": [
    "sample"
  ],
  "chain": {
    "breakEventIds": [
      "sample"
    ],
    "intact": true,
    "legacyCount": 1,
    "verifiedCount": 1
  },
  "chainHead": {
    "chain": "sample",
    "seq": 1
  },
  "chainWitness": "sample",
  "events": [
    {
      "actionTaken": "sample",
      "actionTakenLabel": "sample",
      "attackTechnique": "sample",
      "blindNear": true,
      "chainBreak": true,
      "evidenceRefs": [
        {
          "artifact": "sample",
          "bundle": "sample",
          "sha256": "sample"
        }
      ],
      "id": "sample",
      "parentEventID": "sample",
      "processID": 1,
      "processName": "sample",
      "resolvedAt": "sample",
      "rootEventID": "sample",
      "severity": "sample",
      "source": "sample",
      "sourceAddress": "sample",
      "sourceLabel": "sample",
      "sshSession": "sample",
      "status": "sample",
      "summary": "sample",
      "summaryCode": {
        "args": {
          "k": "sample"
        },
        "code": "sample"
      },
      "timestamp": "sample"
    }
  ],
  "evidenceChecks": [
    {
      "bundle": "sample",
      "chainBrokenAt": "sample",
      "stale": true,
      "status": "sample"
    }
  ],
  "evidenceChecksNote": "sample",
  "incidents": [
    {
      "attackTechniques": [
        "sample"
      ],
      "blindNear": true,
      "crossSource": true,
      "eventCount": 1,
      "eventIds": [
        "sample"
      ],
      "evidenceRefs": [
        {
          "artifact": "sample",
          "bundle": "sample",
          "sha256": "sample"
        }
      ],
      "firstTimestamp": "sample",
      "incidentId": "sample",
      "lastTimestamp": "sample",
      "processID": 1,
      "processName": "sample",
      "severity": "sample",
      "sourceAddresses": [
        "sample"
      ],
      "sources": [
        "sample"
      ],
      "sshSessions": [
        "sample"
      ],
      "status": "sample",
      "summary": "sample"
    }
  ],
  "openIncidentCount": 1,
  "recordFile": "sample",
  "unresolvedCount": 1
}
"""#
    static let networkHistory = #"""
{
  "caveats": [
    "sample"
  ],
  "knownNetworkCount": 1,
  "lookalikePairs": [
    {
      "editDistance": 1,
      "similarTo": "sample",
      "ssid": "sample"
    }
  ],
  "networks": [
    {
      "gatewayCount": 1,
      "lastSeen": "sample",
      "ssid": "sample"
    }
  ],
  "unreadable": true,
  "unreadableMessage": "sample"
}
"""#
    static let configAudit = #"""
{
  "findings": [
    {
      "detail": "sample",
      "file": "sample",
      "id": "sample",
      "message": "sample",
      "server": "sample",
      "severity": "sample"
    }
  ],
  "scannedFileCount": 1,
  "scannedFiles": [
    "sample"
  ],
  "serverCount": 1,
  "unreadableFiles": [
    "sample"
  ]
}
"""#
    static let agentSetupAudit = #"""
{
  "baselineAcceptedAt": "sample",
  "findings": [
    {
      "area": "sample",
      "attackId": [
        "sample"
      ],
      "detail": "sample",
      "file": "sample",
      "id": "sample",
      "message": "sample",
      "owaspLlm": [
        "sample"
      ],
      "severity": "sample"
    }
  ],
  "openClawConfigFound": true,
  "scannedFileCount": 1,
  "scannedFiles": [
    "sample"
  ],
  "skillCount": 1,
  "skippedFileCount": 1,
  "truncated": true,
  "unreadableFiles": [
    "sample"
  ]
}
"""#
    static let forensicBundles = #"""
{
  "bundles": [
    {
      "bundleDir": "sample",
      "capturedArtifactCount": 1,
      "capturedAt": "sample",
      "integrity": "sample",
      "reason": "sample",
      "skippedArtifactCount": 1,
      "suspectedPID": 1
    }
  ]
}
"""#
    static let vulnerabilityScanHistory = #"""
{
  "probes": [
    {
      "evidenceKind": "sample",
      "lastFinishedAt": "sample",
      "lastOutcome": "sample",
      "passAgeDays": 1,
      "port": 1,
      "probeName": "sample",
      "sideEffects": [
        "sample"
      ]
    }
  ],
  "unreadable": true,
  "unreadableMessage": "sample"
}
"""#
    static let honeytoken = #"""
{
  "isEnabled": true,
  "placement": {
    "at": "sample",
    "expected": 1,
    "placed": 1,
    "realFilesKept": 1,
    "specialSkipped": 1,
    "writeFailed": 1
  },
  "recentEvents": [
    {
      "kind": "sample",
      "path": "sample",
      "suspectedProcess": "sample",
      "timestamp": "sample"
    }
  ],
  "recentEventsAvailable": true,
  "unreadable": true,
  "unreadableMessage": "sample"
}
"""#
    static let browserCredential = #"""
{
  "isEnabled": true,
  "recentEvents": [
    {
      "path": "sample",
      "suspectedProcess": "sample",
      "timestamp": "sample"
    }
  ],
  "recentEventsAvailable": true,
  "unreadable": true,
  "unreadableMessage": "sample"
}
"""#
    static let ransomwareEntropy = #"""
{
  "isEnabled": true,
  "recentAlerts": [
    {
      "affectedFilePaths": [
        "sample"
      ],
      "averageEntropy": 0.5,
      "processLabel": "sample",
      "timestamp": "sample"
    }
  ],
  "recentAlertsAvailable": true,
  "unreadable": true,
  "unreadableMessage": "sample",
  "userAllowlist": {
    "count": 1,
    "note": "sample",
    "programs": [
      {
        "addedAt": "sample",
        "addedBy": "sample",
        "kind": "sample",
        "name": "sample",
        "path": "sample",
        "signingID": "sample",
        "teamID": "sample"
      }
    ],
    "recentChanges": [
      {
        "action": "sample",
        "at": "sample",
        "by": "sample",
        "name": "sample",
        "path": "sample"
      }
    ],
    "unreadable": true
  },
  "userExcludedFolders": {
    "count": 1,
    "folders": [
      "sample"
    ],
    "note": "sample",
    "unreadable": true
  }
}
"""#
    static let sshGuard = #"""
{
  "activeBans": [
    {
      "expiresAt": "sample",
      "remainingSecs": 1,
      "source": "sample"
    }
  ],
  "attackTechnique": "sample",
  "incidents": [
    {
      "banSecs": 1,
      "failureCount": 1,
      "kind": "sample",
      "note": "sample",
      "ports": [
        1
      ],
      "session": {
        "active": true,
        "fingerprint": "sample",
        "ip": "sample",
        "keyType": "sample",
        "method": "sample",
        "port": 1,
        "time": "sample",
        "user": "sample"
      },
      "source": "sample",
      "timestamp": "sample",
      "usersTried": [
        "sample"
      ],
      "windowSecs": 1
    }
  ],
  "incidentsNote": "sample",
  "isEnabled": true,
  "otherBanningTool": "sample",
  "recentSessions": [
    {
      "active": true,
      "fingerprint": "sample",
      "ip": "sample",
      "keyType": "sample",
      "method": "sample",
      "port": 1,
      "time": "sample",
      "user": "sample"
    }
  ],
  "remoteLoginOn": true,
  "sessionsNote": "sample",
  "sshPorts": [
    1
  ],
  "statusAsOf": "sample",
  "statusNote": "sample",
  "unreadable": true,
  "unreadableMessage": "sample",
  "watching": true
}
"""#
    static let sensorAudit = #"""
{
  "pairedSensorCount": 1,
  "results": [
    {
      "failureReason": "sample",
      "findings": [
        {
          "port": 1,
          "recommendation": "sample",
          "title": "sample"
        }
      ],
      "pullAttempts": 1,
      "requestId": "sample",
      "requestedAt": "sample",
      "sensorName": "sample",
      "status": "sample"
    }
  ],
  "unreadable": true,
  "unreadableFiles": [
    "sample"
  ],
  "unreadableMessage": "sample"
}
"""#
    static let npmAuditSignatures = #"""
{
  "directory": "sample",
  "enabled": true,
  "exitCode": 1,
  "hasIssues": true,
  "message": "sample",
  "rawOutput": "sample"
}
"""#
    static let lifecycleScan = #"""
{
  "baselineAcceptedAt": "sample",
  "drift": [
    {
      "dangerPatternLabel": "sample",
      "kind": "sample",
      "newVersion": "sample",
      "oldVersion": "sample",
      "packageName": "sample",
      "scriptName": "sample",
      "severity": "sample"
    }
  ],
  "findings": [
    {
      "dangerPatternLabel": "sample",
      "isDangerPattern": true,
      "packageName": "sample",
      "packageVersion": "sample",
      "relativePath": "sample",
      "scriptCommand": "sample",
      "scriptName": "sample"
    }
  ],
  "scannedFolderCount": 1,
  "uncoveredFolders": [
    "sample"
  ]
}
"""#
    static let typosquat = #"""
{
  "findings": [
    {
      "dependencyName": "sample",
      "distance": 1,
      "projectDir": "sample",
      "suspectedTarget": "sample"
    }
  ],
  "scannedFolderCount": 1
}
"""#
    static let dependencySource = #"""
{
  "findings": [
    {
      "explicitlyDisabled": true,
      "file": "sample",
      "host": "sample",
      "kind": "sample",
      "line": 1,
      "manager": "sample",
      "packageCount": 1,
      "scope": "sample",
      "setting": "sample"
    }
  ],
  "note": "sample",
  "scannedFolderCount": 1
}
"""#
    static let execSearch = #"""
{
  "caveats": [
    "sample"
  ],
  "events": [
    {
      "args": [
        "sample"
      ],
      "cdhash": "sample",
      "cwd": "sample",
      "dyldInsertLibraries": "sample",
      "exitStatus": 1,
      "kind": "sample",
      "path": "sample",
      "pid": 1,
      "ppid": 1,
      "repeat": {
        "count": 1,
        "firstTime": "sample",
        "lastTime": "sample",
        "runs": [
          {
            "pid": 1,
            "ppid": 1,
            "seq": 1,
            "time": "sample"
          }
        ],
        "runsOmitted": 1
      },
      "seq": 1,
      "signature": "sample",
      "signingID": "sample",
      "teamID": "sample",
      "time": "sample",
      "uid": 1
    }
  ],
  "logReadable": true,
  "matched": 1,
  "matchedRuns": 1,
  "recorder": {
    "alertsRaised": 1,
    "enabledInSettings": true,
    "endpointSecurity": "sample",
    "eventsDropped": 1,
    "eventsRecorded": 1,
    "malformedLines": 1,
    "source": "sample",
    "state": "sample",
    "stateLabel": "sample",
    "statusUpdatedAt": "sample"
  },
  "scanTruncated": true,
  "unavailableReason": "sample"
}
"""#
    static let processTree = #"""
{
  "ancestors": [
    {
      "args": [
        "sample"
      ],
      "depth": 1,
      "path": "sample",
      "pid": 1,
      "ppid": 1,
      "signature": "sample",
      "signingID": "sample",
      "teamID": "sample",
      "time": "sample"
    }
  ],
  "caveats": [
    "sample"
  ],
  "descendants": [
    {
      "args": [
        "sample"
      ],
      "depth": 1,
      "path": "sample",
      "pid": 1,
      "ppid": 1,
      "signature": "sample",
      "signingID": "sample",
      "teamID": "sample",
      "time": "sample"
    }
  ],
  "found": true,
  "logReadable": true,
  "process": {
    "args": [
      "sample"
    ],
    "depth": 1,
    "path": "sample",
    "pid": 1,
    "ppid": 1,
    "signature": "sample",
    "signingID": "sample",
    "teamID": "sample",
    "time": "sample"
  },
  "recorder": {
    "alertsRaised": 1,
    "enabledInSettings": true,
    "endpointSecurity": "sample",
    "eventsDropped": 1,
    "eventsRecorded": 1,
    "malformedLines": 1,
    "source": "sample",
    "state": "sample",
    "stateLabel": "sample",
    "statusUpdatedAt": "sample"
  },
  "truncated": true,
  "unavailableReason": "sample"
}
"""#
    static let recoverySnapshots = #"""
{
  "lastSnapshotError": {
    "at": "sample",
    "consecutiveFailures": 1,
    "message": "sample"
  },
  "notes": [
    "sample"
  ],
  "recommendedSnapshotId": "sample",
  "retentionMode": true,
  "scheduledIntervalHours": 1,
  "snapshots": [
    {
      "createdAt": "sample",
      "exists": true,
      "id": "sample",
      "kind": "sample",
      "note": "sample",
      "recommended": true
    }
  ],
  "unreadable": true,
  "unreadableMessage": "sample",
  "vault": {
    "bytesHeld": 1,
    "capBytes": 1,
    "copiesTaken": 1,
    "evicted": 1,
    "reportedAt": "sample",
    "running": true,
    "skippedLowFree": 1,
    "skippedOverCap": 1
  }
}
"""#
    static let detectionCoverage = #"""
{
  "caveats": [
    "sample"
  ],
  "guards": [
    {
      "id": "sample",
      "reason": "sample",
      "state": "sample"
    }
  ],
  "platform": "sample",
  "summary": {
    "coveredButOff": 1,
    "detects": 1,
    "none": 1,
    "partial": 1,
    "total": 1
  },
  "techniques": [
    {
      "blindSpot": "sample",
      "coverage": "sample",
      "coveredBy": [
        "sample"
      ],
      "id": "sample",
      "liveState": "sample",
      "liveStateReason": "sample",
      "name": "sample",
      "platform": "sample"
    }
  ]
}
"""#
}
