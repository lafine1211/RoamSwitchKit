import Foundation
@testable import RoamSwitchKit

/// A shell script that stands in for RoamSwitchMCPServer: it reads the three requests and answers the `tools/call` (id 2) with the
/// content blocks registered for the tool name in it. A tool name that was not registered gets a JSON-RPC error, so a test fails when
/// a method calls another tool than it should.
final class FakeServer {
    let directory: URL
    let scriptURL: URL
    private(set) var tools: [String] = []

    init(_ blocksByTool: [String: [String]]) throws {
        directory = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("roamswitchkit-fake-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        for (tool, blocks) in blocksByTool {
            let content = blocks.map { ["type": "text", "text": $0] }
            let message: [String: Any] = ["jsonrpc": "2.0", "id": 2, "result": ["content": content, "isError": false]]
            let data = try JSONSerialization.data(withJSONObject: message)
            try data.write(to: directory.appendingPathComponent("\(tool).json"))
            tools.append(tool)
        }
        scriptURL = directory.appendingPathComponent("server.sh")
        let script = """
        #!/bin/sh
        input=$(cat)
        name=$(printf '%s' "$input" | grep -o '"name":"[a-z_]*"' | head -1 | cut -d'"' -f4)
        if [ -f "\(directory.path)/$name.json" ]; then
          cat "\(directory.path)/$name.json"
          echo
        else
          echo '{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"unexpected tool '"$name"'"}}'
        fi
        """
        try script.write(to: scriptURL, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptURL.path)
    }

    deinit { try? FileManager.default.removeItem(at: directory) }

    func client(timeout: TimeInterval? = 20) throws -> RoamSwitchClient {
        try RoamSwitchClient(executableURL: scriptURL, timeout: timeout, verifySignature: false)
    }
}
