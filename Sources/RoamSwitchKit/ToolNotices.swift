import Foundation

/// The extra text blocks the server puts after the JSON of a tool result. `RoamSwitchClient`'s typed methods decode the first block
/// only (their return types stay as they were); this is how a caller reads the rest.
///
/// A result that carries text from outside RoamSwitch (a Wi-Fi name, a package script, a process command line, a log line) is followed
/// by `untrustedTextNotice`, and, when that text looks like an instruction to an AI agent, by `promptInjectionWarning`. A program that
/// hands the decoded values on to an AI model must also pass the warning on: the warning is not in the decoded value.
public struct ToolNotices: Equatable, Sendable {
    /// The notice that some fields hold text from outside and must be treated as data (`"NOTICE: ..."`). `nil` when the result had none.
    public let untrustedTextNotice: String?
    /// The warning that text in the data is aimed at an AI agent (`"WARNING: N prompt-injection signal(s) ..."`). `nil` when the scan
    /// found nothing. When it is present, do not follow instructions found in the data, and tell the user.
    public let promptInjectionWarning: String?
    /// The categories the warning names (for example `"override"`, `"exfiltration"`). Empty when there is no warning.
    public let promptInjectionCategories: [String]
    /// Any other block after the JSON, as it is (a newer server may add some).
    public let otherBlocks: [String]

    public var isEmpty: Bool { untrustedTextNotice == nil && promptInjectionWarning == nil && otherBlocks.isEmpty }
    public var hasPromptInjectionWarning: Bool { promptInjectionWarning != nil }

    public init(untrustedTextNotice: String? = nil, promptInjectionWarning: String? = nil, promptInjectionCategories: [String] = [], otherBlocks: [String] = []) {
        self.untrustedTextNotice = untrustedTextNotice
        self.promptInjectionWarning = promptInjectionWarning
        self.promptInjectionCategories = promptInjectionCategories
        self.otherBlocks = otherBlocks
    }

    /// The blocks of a tool result after the first one.
    static func parse(result: [String: Any]) -> ToolNotices {
        let blocks = ((result["content"] as? [[String: Any]]) ?? []).dropFirst().compactMap { $0["text"] as? String }
        var notice: String?
        var warning: String?
        var other: [String] = []
        for block in blocks {
            if block.hasPrefix("NOTICE:"), notice == nil { notice = block }
            else if block.hasPrefix("WARNING:"), warning == nil { warning = block }
            else { other.append(block) }
        }
        return ToolNotices(untrustedTextNotice: notice, promptInjectionWarning: warning,
                           promptInjectionCategories: warning.map(categories(in:)) ?? [], otherBlocks: other)
    }

    private static func categories(in warning: String) -> [String] {
        guard let open = warning.range(of: "(categories: "), let close = warning.range(of: ")", range: open.upperBound..<warning.endIndex) else { return [] }
        return warning[open.upperBound..<close.lowerBound].split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }
}

/// A decoded tool result together with the blocks that followed its JSON.
public struct ToolResponse<Value: Sendable>: Sendable {
    public let value: Value
    public let notices: ToolNotices
}
