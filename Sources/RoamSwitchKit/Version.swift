/// The package's own version, reported to RoamSwitchMCPServer in the
/// JSON-RPC `initialize` handshake as `clientInfo.version`. Keep this in
/// step with the git tag cut for a release (tag `v1.4.0` for "1.4.0"; `VersionTests` checks it).
enum RoamSwitchKitVersion {
    static let current = "1.4.0"
}
