# RoamSwitchKit

[English](README.md) | **日本語**

[RoamSwitch](https://roamswitch.com) がローカルで計算した Mac のネットワークセキュリティ診断結果を
読み取るための Swift クライアントです。設定を変える API はありません。

[![Swift](https://img.shields.io/badge/Swift-5.9%2B-orange)](https://swift.org)
[![Platform](https://img.shields.io/badge/platform-macOS%2012%2B-lightgrey)](https://roamswitch.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## RoamSwitch とは

[**RoamSwitch**](https://roamswitch.com) は、Mac のネットワーク境界を自動で防衛する macOS 用
メニューバーアプリです。カフェの Wi-Fi、カンファレンス会場のネットワーク、あるいは明示的に
信頼登録していないネットワークに接続した瞬間に、ファイアウォールを締め、ARP スプーフィングを
監視し、`0.0.0.0` で待ち受けたままの開発サーバーやデータベースを検出して警告します。
無料で利用でき、Pro 版ではワンクリック不要の自動対応（新規リスニングポートの自動遮断、ARP
スプーフィング検知時の自動隔離、USB ストレージ／Bluetooth ガード）が加わります。

具体的に、RoamSwitch は次を常時計算しています。

- **ネットワーク信頼度** — 現在の Wi-Fi / ゲートウェイが信頼登録済みか、また現在どの保護レベル
  （Open / Balanced / Lockdown）が適用されているか
- **ARP スプーフィング** — 中間者攻撃の兆候となるゲートウェイ MAC フィンガープリントの変化
- **外部公開ポート** — `localhost` を超えて待ち受けている全 TCP ポート。設定ミスが多い既知
  サービス（Redis、MongoDB、Elasticsearch、Docker、Memcached、`next dev` / Vite /
  `python -m http.server` などの開発サーバー、Ollama:11434 / LM Studio:1234 / Gradio:7860 /
  vLLM:8000 といったローカル AI 推論サーバー）と突き合わせ、危険な HTTP レスポンスも確認します
- **18 項目のローカルセキュリティ診断スコア** — FileVault、SIP、Gatekeeper、自動アップデート、
  XProtect、ファイアウォール、ステルスモード、Wi-Fi 暗号化強度、ARP スプーフィング、
  ゲートウェイ ARP 固定、SSH リモートログイン、sudo の `NOPASSWD` 監査、外部公開ポート、
  Web・メールダウンロード保護、DNS 脅威保護、フィッシング・リンク保護、USB / BadUSB ガード、
  macOS アクセサリ接続保護

RoamSwitch はこれと同じデータを、同梱の MCP サーバー経由で AI アシスタント
（Claude Desktop、Claude Code、その他 [MCP](https://modelcontextprotocol.io) 対応クライアント）
にも提供しています（設定方法は [roamswitch.com/mcp-setup](https://roamswitch.com/mcp-setup.html)）。
**RoamSwitchKit は、その同じインターフェースを AI クライアントではなく Swift コードから
使えるようにしたもの**です。ARP 解析やポートスキャン、Wi-Fi 暗号化判定を自前で再実装すること
なく、「今このMacのネットワークは安全か？」を RoamSwitch が算出したそのままのデータで
取得できます。

想定用途: 未信頼ネットワークではバックグラウンド同期を止める同期アプリ、Open Wi-Fi では
自動ロックを短くするパスワードマネージャー、`0.0.0.0` バインド直前に警告する開発者ツール、
ネットワーク信頼度の変化に反応する Shortcuts / 自動化ワークフローなど。

## 設計方針

- **設定を変えません。** RoamSwitchKit は現在の診断結果を照会します。保護レベルの変更、
  ロックダウン切替、ポート隔離、デバイス取り出しを行う API は、このパッケージに一切存在しません。書き込みを伴うのは、`auditSecurityLogs(hours:)`、`activeVulnScan()`、`npmAuditSignatures(directory:)` の3つだけです。
  前の2つは、RoamSwitch が自分の記録ファイル（ログの基準値と通知履歴、診断履歴）を更新するツールを呼び出します。
  `npmAuditSignatures(directory:)` は npm を実行し、npm が自分のキャッシュとログを書きます。
  RoamSwitchKit をリンクしたアプリが他人の保護状態を変更する手段はなく、それができるのは
  ユーザー自身が操作する RoamSwitch 本体の UI だけです。これは v1 の未実装ではなく意図的な
  スコープ制限です。サードパーティのコードにセキュリティツールの保護設定への書き込み権を
  与えることは、全ユーザーの信頼モデルを損なうためです。
- **完全ローカル・ゼロテレメトリ。** 各呼び出しは RoamSwitch 同梱の `RoamSwitchMCPServer`
  バイナリをサブプロセスとして起動し、stdio で通信します。このパッケージのコードには
  ネットワークリクエストが 1 つもありません。サーバーが外部のホストへ通信しうる呼び出しは 2 つで、
  どちらも、利用者が RoamSwitch でオンにするまで通信しません。`npmAuditSignatures(directory:)`（npm レジストリ。Pro）と、
  RoamSwitch 2.4.0 以降で、リンク確認の画面の「AIツールにも、転送先とメールのDNSを調べさせる」をオンにしたときの `auditURLSafety(url:)` です
  （リンクの転送先をたどる HEAD リクエストと、メールアドレスの DNS の問い合わせ。内部のアドレスへは接続しません。
  通信したかどうかは `LinkAuditReport.networkChecks` で分かります）。それ以外の呼び出しは外部のホストへ通信しません。
  この Mac の中で外へ出るのは、`activeVulnScan()`（`127.0.0.1` へのプローブ。オプトイン）と、
  デフォルトゲートウェイの MAC アドレスを調べるために LAN 内のゲートウェイへ ICMP ping を 1 発
  送ることがある `securityReport()` / `verifySecurityFindings()` / `exposedPorts()` /
  `guardStatus()` だけです。
- **新たな攻撃面を作らない。** RoamSwitchKit はソケットを開かず、サービスを登録せず、何も
  待ち受けません。プロセスを起動し、stdin にリクエストを書き、stdout から 1 件のレスポンスを
  読み、プロセスを終了させるだけです。

## 動作要件

- macOS 12 以降
- Swift 5.9 以降（Xcode 15 以降）
- コードを実行するマシンに [RoamSwitch](https://roamswitch.com) 1.3.0 以降がインストール済みで
  あること（本パッケージが通信する `RoamSwitchMCPServer` バイナリは、このリリースから同梱）。
  より新しいリリースが必要なメソッドもあります（[メソッドごとの必要バージョン](#メソッドごとの必要バージョン)
  参照）。インストール済みアプリが未対応のメソッドを呼ぶと、サーバーが "Unknown tool" を返し
  `RoamSwitchClientError.toolError` になります。
- `privilegeEscalationPaths(start:)` と `accessLogReport(since:)` だけは、RoamSwitch.app のほかに、別にインストールした **PathScope** と **AccessScope**（`/Applications/PathScope.app`、`/Applications/AccessScope.app`。RoamSwitch の開発者の署名つき）が要ります。無いときは `CompanionToolError.notInstalled` を投げます（[PathScope と AccessScope が要るメソッド](#pathscope-と-accessscope-が要るメソッド)参照）。ほかのメソッドは RoamSwitch.app だけで動きます。

## インストール

`Package.swift` に追加します。

```swift
dependencies: [
    .package(url: "https://github.com/lafine1211/RoamSwitchKit.git", from: "1.0.0")
]
```

## 使い方

```swift
import RoamSwitchKit

let client = try RoamSwitchClient()

// 総合セキュリティ診断（FileVault、SIP、Gatekeeper、ファイアウォール、
// Wi-Fi 暗号化強度、ARP スプーフィング、外部公開ポート — 0〜100 でスコア化し、
// 不合格項目には改善アドバイスが付きます）。
let report = try await client.securityReport()
print(report.score, report.grade)

// localhost を超えて待ち受けている全ポート。既知の危険サービスや
// 危険な HTTP レスポンスの観点で監査済みです。
let ports = try await client.exposedPorts()
for port in ports.ports where port.overallRisk == "high" {
    print("\(port.processName) on port \(port.port): \(port.findings.first?.recommendation ?? "")")
}

// RoamSwitch の Pro 自動対応ガードが有効かどうか、および現在の
// ネットワークがユーザーの信頼リストに含まれるかどうか。
let status = try await client.guardStatus()
print(status.activeSecurityLevelLabel, status.isCurrentNetworkTrusted)

// メール中のリンク、短縮 URL、不審なドメインをフィッシング・Unicode
// ホモグラフ偽装・ブランド偽装の観点で診断します。既定ではこの Mac の中だけで解析します
// （結果の `networkChecks` と、`auditURLSafety` の説明を参照）。
let urlReport = try await client.auditURLSafety(url: "https://apple.com.login-verify.xyz")
print(urlReport.score, urlReport.riskLevel) // 例: 20, "dangerous"

// 直近 N 時間の macOS 統合ログのセキュリティ事象（sudo / SSH / Gatekeeper /
// XProtect）と、ログパターン異常（この Mac で初めて観測されたパターン、
// またはこの期間だけ異常に多発しているパターン）。メッセージは RoamSwitch を
// 出る前に API キー・トークン・秘密鍵ヘッダーが検査・マスクされます。
let logAudit = try await client.auditSecurityLogs(hours: 24)
for anomaly in logAudit.templateAnomalies where anomaly.isNew {
    print("New log pattern: \(anomaly.template)")
}

// インストール済み Homebrew formula を、ネットワーク非依存のローカル
// CVE マップと照合します。
let pkgCve = try await client.packageCveScan()
for finding in pkgCve.findings {
    print("\(finding.package) \(finding.installedVersion): \(finding.cveId) (CVSS \(finding.cvssScore))")
}

// 同じ仕組みを言語エコシステムのロックファイル（npm / PyPI / crates.io 等）にも。
let langCve = try await client.packageCveScanLanguages(watchedFolders: ["/Users/me/code/my-app"])
print(langCve.scannedFolderCount, langCve.findings.count)

// ポート番号からの推測ではなく、公開中のサービスが実際に無認証で
// 応答するかを確認する実証型プローブ（オプトイン）。
let activeScan = try await client.activeVulnScan()
if activeScan.enabled {
    print(activeScan.findings.count, "confirmed finding(s)")
}

// ランサムウェア・カナリアガード: おとりファイルの状況と、直近 50 件までの
// 検知インシデント。ローカル状態のみを読むため、ネットワークが Air-Gap 中でも
// 動作します。
let canary = try await client.canaryStatus()
for incident in canary.recentIncidents {
    print(incident.timestamp, incident.fileName, incident.detectedAction)
}

// ポート異常ガード: 外部公開ポートで突然待ち受けを始めた未知の実行ファイルと、
// 自動遮断された履歴。
let portIncidents = try await client.portAnomalyIncidents()
print(portIncidents.autoIsolatedPorts)

// ランタイム脅威封じ込め（Linux 版の eBPF ランタイムガードに相当）:
// Apple 自身の XProtect がマルウェアを検知した時点で発火し、ネットワークを
// Air-Gap 隔離します。Air-Gap の発動理由を調べるにはまずこれを照会してください。
// 遮断中でもローカル LLM から参照できます。
let runtimeThreat = try await client.runtimeThreatStatus()
if runtimeThreat.isIsolated {
    print("Air-Gapped due to:", runtimeThreat.lastIncident?.message ?? "unknown")
}

// 通知履歴: 直近 7 日間に RoamSwitch が送信した通知（ログ監査の異常、
// ClickFix 検知など）を新しい順に返します。ローカル状態のみを読むため、
// ネットワークが Air-Gap 中でも動作します。
let notifications = try await client.notificationHistory()
for entry in notifications {
    print(entry.timestamp, entry.title)
}

// テキスト・ファイル・ディレクトリの機密情報漏洩スキャン（検出値はマスク済み）。
let secrets = try await client.auditSecrets(path: "/Users/me/code/my-app")
print(secrets.findings.map(\.type))

// マルウェア隔離 Vault の中身。
let vault = try await client.quarantineStatus()
print(vault.files.count, "quarantined file(s)")

// 同梱ナレッジベースの検索。`topic` の識別子は言語非依存で、結果は RoamSwitch の
// 現在の表示言語で返ります。
let help = try await client.appHelp(query: "Helper not connected", topic: .troubleshooting)
print(help.items.first?.recommendation ?? "")

// ARP スプーフィング・ランサムウェア・カナリア・ランタイム脅威・ポート異常の封じ込めを
// 1 本の時系列で。ARP 封じ込めの記録はここにしかありません。（RoamSwitch 1.9.25 以降）
let timeline = try await client.incidentTimeline(limit: 20)
for event in timeline.events where event.status == "open" {
    print(event.timestamp, event.source, event.summary)
}

// 過去に接続した Wi-Fi と、名前が酷似した Evil Twin 候補の SSID の組。
// ゲートウェイの MAC アドレスは返しません。（RoamSwitch 1.9.25 以降）
let networks = try await client.networkHistory()
for pair in networks.lookalikePairs {
    print("\(pair.ssid) looks like \(pair.similarTo)")
}

// 同梱の roamswitch:// リソース(docs/*、skills/*、threat-briefs/*。MCP リソース)。
for doc in try await client.docResources() {
    print(doc.uri, doc.name)
}
```

すべての呼び出しは `async throws` で、`RoamSwitchClientError` を投げる可能性があります。
最も多いのは RoamSwitch が未インストールの場合の `.appNotInstalled` です。致命的エラーとして
扱うのではなく、機能を隠す・lafine.net を案内するなど、穏当に処理してください。

## 動作の仕組み

`RoamSwitchClient` は稼働中の RoamSwitch プロセスと直接通信するわけではありません。
各呼び出しは次の流れで動きます。

1. `NSWorkspace.urlForApplication(withBundleIdentifier:)`（既定のバンドル ID は
   `com.tetsuharu.RoamSwitch`）で RoamSwitch のインストール場所を解決し、その中の
   `Contents/MacOS/RoamSwitchMCPServer` を特定します。
2. そのバイナリを新規サブプロセスとして起動します。
3. 標準的な MCP ハンドシェイク（`initialize`、`notifications/initialized`）に続けて
   `tools/call` リクエストを、改行区切りの JSON-RPC 2.0 としてサブプロセスの stdin へ
   書き込みます。これは RoamSwitch が Claude Desktop / Code などの MCP クライアントと
   話すのと同じプロトコルです。
4. stdout から対応するレスポンス行を読み、JSON ペイロードを型付き Swift 構造体へデコードし、
   サブプロセスを終了させます。

これは意図的にステートレスな設計です。永続接続もデーモンも無く、呼び出し間に何も残りません。
そのため各呼び出しにはプロセス起動のオーバーヘッド（数十ミリ秒）と診断自体の所要時間が
かかります。特に `exposedPorts()` は、外部公開ポートが複数ある場合それぞれを個別にプローブ
するため数秒かかることがあります。

`RoamSwitchClient` は Swift の `actor` なので、同一インスタンスへの呼び出しは直列化されます。
1 つ作って使い回しても、呼び出しごとに作っても、どちらも安全です。

## API リファレンス

### `RoamSwitchClient`

```swift
public actor RoamSwitchClient {
    public init(appBundleID: String = "com.tetsuharu.RoamSwitch", timeout: TimeInterval = 30) throws
    public init(executableURL: URL, timeout: TimeInterval = 30) throws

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
    public func notificationHistoryWithStatus() async throws -> NotificationHistory
    public func auditSecrets(text: String) async throws -> SecretAuditResult
    public func auditSecrets(path: String) async throws -> SecretAuditResult
    public func quarantineStatus() async throws -> QuarantineStatus
    public func appHelp(query: String? = nil, topic: AppHelpTopic? = nil, language: String? = nil) async throws -> AppHelpResult
    public func incidentTimeline(limit: Int = 50) async throws -> IncidentTimeline
    public func networkHistory(limit: Int = 50) async throws -> NetworkHistory
    public func docResources() async throws -> [DocResource]
    public func readDocResource(uri: String) async throws -> DocResourceContent
    // 読み取り専用のツールの追加分。Pro 限定のものは Pro がオフのとき `.toolError` になります。
    public func auditMCPConfigs() async throws -> ConfigAuditResult
    public func auditAgentSetup() async throws -> AgentSetupAuditResult
    public func auditAgentSetupSARIF() async throws -> String
    public func detectionCoverage() async throws -> DetectionCoverage
    public func detectionCoverageNavigatorLayer() async throws -> String
    public func forensicEvidenceBundles() async throws -> ForensicEvidenceBundles
    public func vulnerabilityScanHistory() async throws -> VulnerabilityScanHistory
    public func honeytokenStatus() async throws -> HoneytokenStatus
    public func browserCredentialWatchStatus() async throws -> BrowserCredentialWatchStatus
    public func ransomwareEntropyGuardStatus() async throws -> RansomwareEntropyStatus
    public func ransomwareRecoverySnapshots() async throws -> RansomwareRecoverySnapshots
    public func sshGuardIncidents() async throws -> SSHGuard
    public func sensorAuditResults() async throws -> SensorAuditResults
    public func searchExecEvents(query: String? = nil, pid: Int? = nil, ppid: Int? = nil, since: String? = nil, until: String? = nil, kind: String? = nil, signature: String? = nil, teamID: String? = nil, limit: Int? = nil) async throws -> ExecSearch
    public func processTree(pid: Int, at: String? = nil, lookbackHours: Int? = nil) async throws -> ProcessTree
    public func packageLifecycleScriptScan(watchedFolders: [String] = []) async throws -> PackageLifecycleScriptScanResult
    public func typosquatScan(watchedFolders: [String] = []) async throws -> TyposquatScanResult
    public func dependencySourceScan(watchedFolders: [String] = []) async throws -> DependencySourceScanResult
    public func npmAuditSignatures(directory: String) async throws -> NpmAuditSignaturesResult
    // RoamSwitch 1.17.31 以降
    public func vpnStatus() async throws -> VPNStatus
    public func linkGuardStatus() async throws -> LinkGuardStatus
    public func systemTimeline(since: String? = nil, includeCurrent: Bool = true) async throws -> SystemTimeline
    public func verifyFim() async throws -> FimResult
    // RoamSwitch 2.3.0 以降
    public func containerVersionCheck() async throws -> ContainerVersionCheckResult
    public func containerImageScan(image: String) async throws -> ContainerImageScanResult
    // PathScope / AccessScope が要る（無いと CompanionToolError.notInstalled）
    public func privilegeEscalationPaths(start: String? = nil) async throws -> PrivilegeEscalationPaths
    public func accessLogReport(since: String? = nil) async throws -> AccessLogReport
    // 答えの JSON のあとに付く文を読む（「JSON のあとの文」参照）
    public func setNoticeHandler(_ handler: (@Sendable (_ tool: String, _ notices: ToolNotices) -> Void)?)
    public func toolResponse<T: Decodable & Sendable>(_ name: String, arguments: [String: Any] = [:], as type: T.Type) async throws -> ToolResponse<T>
}
```

- `init(appBundleID:timeout:)` — RoamSwitch のインストールを解決・検証します。`appBundleID` を
  上書きするのは、別 ID のビルドに対してテストする場合だけにしてください。
- `init(executableURL:timeout:)` — 特定の `RoamSwitchMCPServer` バイナリを直接指定します
  （デバッグ、テスト、非標準インストールパス向け）。
- `timeout` — 1 呼び出しあたりの実時間上限（既定 30 秒）。超過するとサブプロセスを終了させ、
  `.timedOut` を投げます。ブロッキングするやり取りは Swift Concurrency の協調プールの外で
  実行されるため、他の `async` 処理を止めません。
- `securityReport()` — Mac のローカルセキュリティ総合診断（18 項目）を実行します。
- `verifySecurityFindings(checkIds:)` — `securityReport()` の指摘が今も残っているかを、その場で再確認します（読み取り専用。設定は変えず、外部のホストにも出ません。デフォルトゲートウェイの MAC アドレスを調べるため、LAN 内のゲートウェイに ICMP ping を 1 発送ることがあります）。各結果は `.stillPresent`、`.resolved`、`.inconclusive`（特権ヘルパー未接続など、確実には測れなかった）のいずれかで、言語に依存しない `reason` コードが付きます。`nil` または空配列なら全項目、重複は除いたうえで指定は最大 50 件（重複除去後の件数）で、未知の id は `.inconclusive` / `"unknown_check_id"` で返ります。`.inconclusive` を「修正済み」と扱わないでください。設定値ベースの項目（`host_firewall`、`network_stealth_mode`、`gateway_arp_lock`、`malware_scanning`、`dns_threat_guard`、`usb_zero_trust`）はアプリ内設定の反映であり、OS の実状態の再測定ではありません。OS 側を直しても判定は変わりません。
- `exposedPorts(includeLocalOnly:)` — 待ち受け中の TCP ポートを列挙します。localhost を超えて
  公開されているものは常に完全監査されます。`includeLocalOnly: true` を渡すと localhost 限定
  ポートも含めます（こちらは時間のかかる個別監査なしで返ります）。
- `guardStatus()` — 現在の保護レベル、信頼ネットワーク判定、各オプションガードの ON/OFF。
  各ガードは、入力を読めているか(`liveState`と、その理由の`liveStateReason`)も返します。周期的な通信の検知(`beaconPeriodicityWatch`)とブラウザ認証情報アクセス監視(`browserCredentialWatchGuard`)には、利用者が通知を止めたもの(`userExclusions`。チーム ID、プログラムのパス、通信先。読み取り専用。RoamSwitch 2.4.0 以降)も付きます。データフィードの更新、保護プリセット、`agent-check` の回数も返します。
- `auditURLSafety(url:)` — メールリンクや Web URL を、フィッシング、Unicode ホモグラフ偽装、
  ブランド偽装サブドメイン、高リスク TLD の観点で解析します。既定では、この Mac の中だけで解析し、何も送りません
  （`networkChecks == "disabled"`。`redirectChain` は空で、`finalURL` は渡したアドレスのままです）。
  RoamSwitch 2.4.0 以降は、利用者がリンク確認の画面で、AI ツール向けのネットワーク確認をオンにできます。
  オンのとき、この呼び出しは、その画面と同じく**外部のホストへ通信します**: リンクの転送先をたどる HEAD
  リクエスト(最大 5 回、接続 3 秒と転送 3 秒ずつ、本文は取らず、Cookie も Referer もプロキシも使いません)、TLS 証明書の発行日、
  メールアドレスの MX・SPF・DMARC の問い合わせです。ループバック、プライベート、リンクローカル、CGNAT、ユニークローカル、
  クラウドのメタデータのアドレスには、最初の URL も含めて接続しません(転送先がそうなら追跡を止め、`redirectBlockedReason` に理由を書き、
  `redirectChain` の末尾は `blocked:internal` になります)。1 分に 10 回まで、2048 文字を超える URL は取りに行かず、1 回は 30 秒で打ち切ります。
  そのとき `networkChecks` は `rate_limited`、`url_too_long`、`timed_out` になり、この Mac の中の結果が返ります。
  アドレスは呼び出し側のコードが決めるため、URL そのものが宛先のホストへ届きます。秘密を含む URL は渡さないでください。
- `auditSecurityLogs(hours:)` — 指定期間の macOS 統合ログのセキュリティ事象（sudo / SSH /
  Gatekeeper / XProtect）を監査し、ログパターン異常（新規パターン・頻度スパイク）を検出します。
  各メッセージは RoamSwitch を出る前に API キー・トークン・秘密鍵ヘッダーがマスクされます。
- `activeVulnScan()` — この Mac 自身の待ち受けポート（127.0.0.1 限定）に対して、実際に非破壊の
  プローブを送り、公開サービスが本当に無認証で応答するかを確認します。既定で無効
  （RoamSwitch の設定でオプトイン）。有効化するまでは `enabled: false` と空の結果を返します。
- `packageCveScan()` — インストール済み Homebrew formula を、RoamSwitch のネットワーク非依存
  ローカル CVE マップ（厳選した許可リストに対する実際の NVD データ）と照合します。
- `packageCveScanLanguages(watchedFolders:)` — 指定フォルダ配下の言語エコシステムの
  ロックファイル（npm / PyPI / crates.io など）を、同じローカル CVE マップと照合します。
- `canaryStatus()` — ランサムウェア・カナリアガード（Pro）。おとりファイル数と、直近 50 件
  までの検知インシデント。ローカル状態のみを読みます（Air-Gap 中も動作）。
- `portAnomalyIncidents()` — ポート異常ガード（Pro）。ベースライン／自動隔離中ポートの状態と、
  直近 50 件までのインシデント（外部公開ポートで待ち受けを始めた未知の実行ファイル）。
  ローカル状態のみを読みます（Air-Gap 中も動作）。
- `runtimeThreatStatus()` — ランタイム脅威封じ込め（Pro）。Apple の XProtect によるマルウェア
  検知が原因で現在 Air-Gap 隔離されているかどうかと、その発動元となった直近 1 件のインシデント。
  ローカル状態のみを読みます（Air-Gap 中も動作）。発動中の Air-Gap の原因を調べるなら、
  まずこれを照会してください。
- `notificationHistory()` / `notificationHistoryWithStatus()` — 直近 7 日間に RoamSwitch が送信した通知（ログ監査の異常、
  ClickFix 検知など）を新しい順に返します。ローカル状態のみを読みます（Air-Gap 中も動作）。`notificationHistory()` は、保存した履歴を読めなかったことを伝えられず、空の配列を返します。
  「送っていない」と「読めなかった」を区別するときは、`unreadable` と `unreadableMessage` を持つ `NotificationHistory` を返す `notificationHistoryWithStatus()` を使ってください。
- `auditSecrets(text:)` / `auditSecrets(path:)` — テキスト、または絶対パスのファイル /
  ディレクトリ（再帰）から、露出した API キー（OpenAI、Anthropic、GitHub、AWS、HuggingFace、
  Google AI/Gemini、Slack、Stripe）と SSH/RSA 秘密鍵を検出します。検出値はマスクされます。
  存在しないパスは `.toolError` になります。ネットワーク通信なし。
- `quarantineStatus()` — マルウェア隔離 Vault の中身（元パス、ClamAV の脅威名、隔離日時、サイズ）。
  ファイルは移動されるだけで削除されません。ローカル状態のみを読みます。
- `appHelp(query:topic:language:)` — 同梱ナレッジベース（機能・アラート文言・設定・トラブルシューティング）
  を検索します。`query` はどの言語でも、アラート文言の一部でも構いません。`topic`
  （`AppHelpTopic`）は言語非依存の識別子です。内容は RoamSwitch の現在の表示言語で返ります。`language`（`ja`、`en`、`zh-Hans`、`zh-Hant`、`ko`、`de`、`fr`、`es`、`it`、`pt-PT`。2.2.3 以降）を渡すと、その言語です。どの項目も、問い合わせの語を全部含まないときは、近い項目（最大 3 件）が `approximate == true` で返ります。聞いたことの答えになっているか確かめてください。
- `incidentTimeline(limit:)` — ARP スプーフィング自動封じ込め、ランサムウェア・カナリアガード、
  ランタイム脅威封じ込め、ポート異常ガードを横断した時系列（新しい順、1〜200 件）。ARP 封じ込めの
  記録はここにしかありません。ローカル状態のみを読みます（Air-Gap 中も動作）。
- `networkHistory(limit:)` — 常時稼働の Evil Twin 検知が記憶しているネットワーク履歴。SSID ごとの
  ゲートウェイ機器数と最終接続日時（MAC アドレスは返しません）と、共通のゲートウェイを持たないのに
  名前が酷似した SSID の組。ローカル状態のみを読みます。
- `vpnStatus()` — 「信頼しないネットワークでの VPN」の設定(WireGuard か Tailscale)と、トンネルが上がっているはずか。実際に上がっているか、キルスイッチが読み込まれているかは、アプリとヘルパーが持つため、`tunnelUp`・`killSwitchArmed`・`killSwitchVerified` は `nil` です(`false` ではなく、不明)。ローカルの設定だけを読みます。
- `linkGuardStatus()` — リンク保護のモード、どこで効いているか(システム拡張か `/etc/hosts` の代替か)、許可と追加の遮断の一覧、直近 7 日の遮断。ホスト名は信頼できない文字列です。ローカルの状態だけを読みます。
- `systemTimeline(since:includeCurrent:)` — 待ち受け、Homebrew のパッケージ、主な設定ファイルのハッシュの、1 日 1 回の記録(最大 90 日)と、その間の変化、いまとの比較。`recordFile == "unreadable"` のときの空の `snapshots` は何も言いません。ファイルの中身は保存しません。
- `verifyFim()` — この利用者が読める重要なシステムファイルのハッシュを取り直し、アプリが保存した基準と比べます。root しか読めないファイルは `skippedUnreadable` に数え、比べません(`mcpCaution` が言います)。基準は更新しません。
- `containerVersionCheck()` / `containerImageScan(image:)` — 動いているコンテナの上流の版(nginx、PostgreSQL)を、プロジェクトの公表した勧告と照合し、ローカルの 1 つのイメージ(Alpine、Debian、Ubuntu。`docker save` から読み、取得も実行もしません)のパッケージを、そのディストリビューションと版の CVE の地図と照合します。`available == false` は何も確かめていないこと、`coverage` が `"covered"` でないイメージは比べていないことで、どちらも異常なしの結果ではありません。イメージの検査は、最大 2 分かかります。
- `privilegeEscalationPaths(start:)` / `accessLogReport(since:)` — PathScope / AccessScope が要ります([PathScope と AccessScope が要るメソッド](#pathscope-と-accessscope-が要るメソッド)参照)。
- `setNoticeHandler(_:)` / `toolResponse(_:arguments:as:)` — 答えの JSON のあとの文を読みます([JSON のあとの文](#json-のあとの文)参照)。
- `docResources()` / `readDocResource(uri:)` — サーバーが出すリソースを一覧・取得します（MCP の `resources/list` / `resources/read`）。RoamSwitch 2.4.0 では 40 件で、Markdown のドキュメント 4 件(`roamswitch://docs/*`)、スキル 5 件(`roamswitch://skills/<名前>`)、脅威ブリーフ 31 件(`roamswitch://threat-briefs/<組織名>`。`text/yaml`)です。存在しない URI は `.toolError` になります。
- `auditMCPConfigs()` — AI ツールの設定ファイルにある MCP サーバーの定義を調べ、危険な起動コマンド、
  引数の中の秘密情報、平文 HTTP のサーバーを指摘します。ローカルのファイルだけを読みます。`ConfigAuditResult` を返します。
- `auditAgentSetup()` / `auditAgentSetupSARIF()` — AI エージェントの指示ファイル、スキル、MCP の定義、
  Claude Code の設定を調べ、隠れた命令、危険なツールの許可、最後に確認した状態からの変更を指摘します。
  ローカルのファイルだけを読み、確認済みの状態は変えません。SARIF 版は、CI 向けに SARIF 2.1.0 のログをテキストで返します。
  各指摘に `owaspLlm` と `attackId` のタグが付きます。
- `detectionCoverage()` / `detectionCoverageNavigatorLayer()` — RoamSwitch が検知できる ATT&CK の手法、見えない部分、
  担当するガードがいま動いているか(`liveState`。設定と入力の状態で、動作の証明ではありません)を返します。
  後者は ATT&CK Navigator のレイヤーをテキストで返します。
- `forensicEvidenceBundles()`、`vulnerabilityScanHistory()`、`honeytokenStatus()`、`browserCredentialWatchStatus()`、
  `ransomwareEntropyGuardStatus()`、`ransomwareRecoverySnapshots()`、`sshGuardIncidents()`、`sensorAuditResults()` —
  各ガードと診断のローカルな状態です。読み取り専用で、Pro 限定のものは Pro がオフのとき `.toolError` になります。
- `searchExecEvents(query:pid:ppid:since:until:kind:signature:teamID:limit:)` / `processTree(pid:at:lookbackHours:)` —
  プロセス実行の記録(Pro、記録がオン)を検索し、pid を中心にプロセスの木を組み立てます。引数は可能な範囲で伏せ字にします。
  文字列はすべて信頼できないデータです。
- `packageLifecycleScriptScan(watchedFolders:)`、`typosquatScan(watchedFolders:)`、`dependencySourceScan(watchedFolders:)` —
  登録済みのプロジェクトフォルダを読みます(Pro)。インストール時のスクリプトと増えたコード、名前が酷似したパッケージ、
  取り違え攻撃につながる依存関係の取得元を調べます。ローカルのファイルだけです。
- `npmAuditSignatures(directory:)` — 登録済みのプロジェクトフォルダで `npm audit signatures` を実行します(Pro、既定はオフ)。
  **registry.npmjs.org に接続します。**

### メソッドごとの必要バージョン

| メソッド | 必要な RoamSwitch |
|---|---|
| `securityReport()`、`exposedPorts(includeLocalOnly:)`、`guardStatus()`、`auditURLSafety(url:)` | 1.3.0 以降 |
| `appHelp(query:topic:)`、`docResources()`、`readDocResource(uri:)` | 1.4.4 以降 |
| `auditSecrets(text:)`、`auditSecrets(path:)`、`auditSecurityLogs(hours:)`、`quarantineStatus()`、`activeVulnScan()`、`packageCveScan()`、`packageCveScanLanguages(watchedFolders:)`、`canaryStatus()` | 1.8.9 以降 |
| `portAnomalyIncidents()`、`runtimeThreatStatus()` | 1.9.2 以降 |
| `notificationHistory()` | 1.9.8 以降 |
| `incidentTimeline(limit:)`、`networkHistory(limit:)` | 1.9.25 以降 |
| `GuardStatus` の拡張フィールド（`usingDefault`、`linkGuardMode`、`vpnBackend` など）と `LinkRiskFactor.kind` | 1.9.25 以降（それより前のアプリでは `nil`） |
| `ActiveVulnScanResult.confirmedSafe` / `.inconclusive`（`ScanCheckOutcome`） | 1.9.28 以降（それより前のアプリでは `nil`） |
| `SecurityAuditItem.checkId` / `.cisControl` / `.nistCsf` | 1.10.0 以降（それより前のアプリでは `nil`） |
| `verifySecurityFindings(checkIds:)`、`SecurityAuditItem.inconclusiveReason` | 1.10.29 以降 |
| `sensorAuditResults()` | 1.9.34 以降 |
| `packageLifecycleScriptScan(watchedFolders:)`、`npmAuditSignatures(directory:)` | 1.9.28 以降 |
| `typosquatScan(watchedFolders:)` | 1.9.30 以降 |
| `ransomwareRecoverySnapshots()` | 1.9.50 以降 |
| `searchExecEvents(...)`、`processTree(pid:...)` | 1.9.52 以降 |
| `forensicEvidenceBundles()`、`vulnerabilityScanHistory()`、`honeytokenStatus()`、`browserCredentialWatchStatus()`、`ransomwareEntropyGuardStatus()` | 1.10.0 以降 |
| `auditMCPConfigs()` | 1.11.0 以降 |
| `auditAgentSetup()` | 1.11.13 以降 |
| `sshGuardIncidents()` | 1.12.0 以降 |
| `detectionCoverage()`、`auditAgentSetupSARIF()`、`GuardEntry.liveState` / `.readers`、`AgentSetupAuditResultFinding.owaspLlm` / `.attackId` | 1.12.8 以降(旧バージョンでは `nil` または空) |
| `detectionCoverageNavigatorLayer()`、`dependencySourceScan(watchedFolders:)`、`PackageLifecycleScriptScanResult.drift` | 1.13.0 以降 |
| `vpnStatus()`、`linkGuardStatus()`、`systemTimeline(since:includeCurrent:)`、`verifyFim()`、`privilegeEscalationPaths(start:)`、`accessLogReport(since:)`(最後の 2 つは PathScope / AccessScope も要る) | 1.17.31 以降 |
| `containerVersionCheck()`、`containerImageScan(image:)` | 2.3.0 以降 |
| `appHelp(query:topic:language:)` の `language`、`AppHelpResult.approximate` | 2.2.3 以降 |
| `LinkAuditReport.networkChecks` / `.isEmailAddress` / `.redirectBlockedReason`、`CanaryStatus.pausedProcesses`、`GuardEntry.userExcludedFolders`、`RansomwareEntropyStatus.userExcludedFolders`、`RansomwareRecoverySnapshots.vault` | 2.4.0 以降(それより前のアプリでは `nil`) |

### `SecurityReport`

| フィールド | 型 | 説明 |
|---|---|---|
| `score` | `Int` | 0〜100 の総合スコア |
| `grade` | `String` | `score` から算出したランク |
| `totalChecks` | `Int` | `score` の分母にした数。測れた適用項目に、RoamSwitch 2.0.0 以降は、設定のプリセットで切り替わる保護を足した数です。`items` の数では**ありません** |
| `passedChecks` | `Int` | そのうち、合格した数 |
| `items` | `[SecurityAuditItem]` | 項目ごとの結果 |
| `caveats` | `[String]` | このツールで完全には確認できなかった点の注記（例: 位置情報の権限を持てない単体 CLI プロセスでは Wi-Fi の SSID を読めない） |

`SecurityAuditItem`: `category`、`title`、`isPassed: Bool`、`statusText`、`detail`、`recommendation`、`settingsURL: String?`、`isApplicable: Bool`、`checkId: String?`（安定した機械可読識別子。例: `"luks_encryption"`。1.10.0 より前は `nil`）、`cisControl: String?`（確信を持ってマッピングできる場合の CIS Controls v8 セーフガード番号。`nil` は「マッピング無し」または旧バージョンのいずれか）、`nistCsf: [String]?`（NIST CSF 2.0 サブカテゴリコード。例: `["PR.DS-01"]`。同じ「確信があるものだけ・不明なら省略」方針）、`inconclusiveReason: String?`（1.10.29 以降。`"no_baseline"` や `"location_unavailable"` のような言語非依存コード。確実には測れなかった項目にだけ付きます。付いているとき `isPassed` / `statusText` は正常に見えても確認済みではなく、`verifySecurityFindings` の `.inconclusive` と同じ扱いです。`nil` は測定できている、または旧バージョン）。

### `ExposedPorts`

| フィールド | 型 | 説明 |
|---|---|---|
| `isFirewallShielded` | `Bool` | 現在の保護レベルがすべての受信接続を遮断しているか |
| `ports` | `[ExposedPort]` | 待ち受け中の TCP ポートごとのエントリ |

`ExposedPort`: `processName`、`pid: Int`、`port: Int`、`isGloballyExposed: Bool`、`executablePath: String?`、`auditPerformed: Bool`、`overallRisk: String?`（`"low"` / `"medium"` / `"high"` / `"critical"`。`auditPerformed` のときのみ）、`findings: [PortFinding]`、`httpHeaders: [String: String]?`。

`PortFinding`: `title`、`riskLevel: String`、`description`、`recommendation`。

### `GuardStatus`

| フィールド | 型 | 説明 |
|---|---|---|
| `activeSecurityLevel` | `String` | 保護レベルの識別子（`"open"` / `"balanced"` / `"lockdown"`） |
| `activeSecurityLevelLabel` | `String` | ローカライズ済みの表示名 |
| `isCurrentNetworkTrusted` | `Bool` | 現在のゲートウェイが保存済みの信頼ネットワークと一致するか |
| `guards` | `[GuardEntry]` | ガード設定ごとのエントリ。RoamSwitch 2.4.0 では 46 件で、この順です: `portAnomalyGuard`、`portScanGuard`、`outboundScanWatch`、`beaconPeriodicityWatch`、`sshGuard`、`arpSpoofAutoContainment`、`usbKeyboardGuard`、`usbStorageGuard`、`bluetoothGuard`、`webMailDownloadGuard`、`dnsThreatGuard`、`runtimeThreatContainment`、`ransomwareCanaryGuard`、`ransomwareEntropyGuard`、`credentialHoneytokenGuard`、`browserCredentialWatchGuard`、`credentialFileWatchGuard`、`logTamperWatchGuard`、`reverseShellWatch`、`preExecBlock`、`esAccountWatch`、`esInjectionWatch`、`esQuarantineWatch`、`networkSettingsWatch`、`clickFixGuard`、`execRecorder`、`dockerEventGuard`、`criticalPathFim`、`lockfileTamperGuard`、`npmSupplyWatch`、`dependencyWatch`、`configRegressionNotice`、`persistenceMonitor`、`gatewayARPLock`、`scheduledLogAudit`、`secretLeakClipboardAuditor`、`airGapAutoWiFiKill`、`wireGuardVPN`、`tailscaleKillSwitch`、`linkGuard`、`linkGuardFeedUpdates`、`signedUpdates`、`activeVulnScan`、`webRulesFolderScan`、`webWorkerCrashWatch`、`agentSetupWatch`。それより前のアプリは件数がもっと少なくなります(1.9.24 以前は先頭 8 件)。今後も増える前提で扱い、知っている鍵だけを見て、ほかは無視してください |
| `caveats` | `[String]` | 注記: `enabledInSettings` は設定のトグル状態のみ（実際の動作は Pro ライセンス状態にも依存し、別プロセスからは確認不可）、一部のガードは Pro 有効化時に一度だけ自動でオンになる、VPN トンネル / キルスイッチの実際の状態は読めない、など |
| `linkGuardMode` | `String?` | `"off"` / `"warn"`（接続を一時停止して確認。応答がなければ遮断） / `"block"`。1.9.25 以降 |
| `vpnBackend` | `String?` | `"wireguard"` / `"tailscale"`。1.9.25 以降 |
| `tailscaleExitNodeConfigured` | `Bool?` | Tailscale の Exit Node が選択済みか。1.9.25 以降 |
| `dnsThreatGuardProvider` | `String?` | `"quad9"` / `"cloudflareSecurity"` / `"adguard"` / `"cleanBrowsing"`。1.9.25 以降 |
| `dnsThreatGuardScope` | `String?` | `"awayOnly"` / `"always"`。1.9.25 以降 |
| `isolatedDevPorts` | `[Int]?` | ユーザーが LAN から隔離した開発サーバーのポート（昇順）。1.9.25 以降 |
| `usbStorageAllowedVolumeCount` | `Int?` | USB ストレージ許可リストの件数。1.9.25 以降 |

`GuardEntry`: `key: String`、`enabledInSettings: Bool`、`usingDefault: Bool?`（`true` = ユーザーが一度も切り替えておらず、値はそのガードの既定値。1.9.25 より前は `nil`）。`liveState: String?`（`"on"` / `"off"` / `"partial"` / `"unknown"`。スイッチが入っているかだけでなく、ガードが入力を読めているか。1.12.8 以降）と `readers: [GuardReaderHealth]?`（入力ごとに `restarts`、`gaps`、`filesUnreadable`、`foldersUnreadable`、`filesTruncated` など。0 より大きいときは、その部分を調べておらず、検知なしは調べた範囲に見つからなかったという意味です）。

### `LinkAuditReport`

| フィールド | 型 | 説明 |
|---|---|---|
| `originalURL` | `String` | 渡された URL |
| `finalURL` | `String` | リンクの行き先。`networkChecks` が `"performed"` でないときは、渡されたアドレス(defang された表記は元に戻したもの)のまま。転送をたどったときは、たどった最後の URL |
| `redirectChain` | `[String]` | 転送をたどった(`networkChecks == "performed"`)うえで、リンクが転送されるときだけ入ります。そのときは、渡したアドレスを先頭に、URL を順に並べます。たどるのを断ったときは末尾が `blocked:internal` か `blocked:ambiguous` です。`networkChecks` が `"disabled"` のときの空は、「転送がない」という意味では**ありません** |
| `networkChecks` | `String?` | `"performed"`、`"disabled"`(既定。何も送っていません)、`"rate_limited"`、`"url_too_long"`、`"timed_out"`。2.4.0 より前のアプリは、この Mac の中だけで解析するため `nil`。`"performed"` 以外は、ネットワークでは**確かめていません** |
| `isEmailAddress` | `Bool?` | 入力がメールアドレスだったか(そのときのネットワーク確認は、MX・SPF・DMARC の問い合わせ) |
| `redirectBlockedReason` | `String?` | 接続を断るアドレスに行き当たって、追跡を止めた理由 |
| `domain` | `String` | 最終到達先のドメイン |
| `score` | `Int` | 0〜100（100 = 安全、50 未満 = 危険） |
| `riskLevel` | `String` | `"safe"` / `"caution"` / `"dangerous"` |
| `isHTTPS` | `Bool` | 最終 URL が HTTPS か |
| `riskFactors` | `[LinkRiskFactor]` | 個別の検出内容（Unicode ホモグラフ偽装、ブランド名サブドメイン偽装、高リスク TLD、平文 HTTP など） |

`LinkRiskFactor`: `title`、`detail`、`isSevere: Bool`、`kind: String?` — 言語非依存の識別子（`"invalidURL"`、`"plaintextHTTP"`、`"ipAddressHost"`、`"homograph"`、`"brandSubdomainSpoofing"`、`"highRiskTLD"`、`"nonStandardPort"`、`"phishingPathKeyword"`。1.9.25 より前は `nil`）。`title` / `detail` は RoamSwitch の表示言語でローカライズされるため、判定には `title` ではなく `kind` を使ってください。

### `SecurityLogAudit`

| フィールド | 型 | 説明 |
|---|---|---|
| `timeWindowHours` | `Int` | 指定した期間（そのまま返却） |
| `totalEvents` | `Int` | `events.count` |
| `sudoFailures` | `Int` | 期間内の sudo 認証失敗数 |
| `sshAttempts` | `Int` | 期間内の SSH 接続試行数 |
| `gatekeeperBlocks` | `Int` | 期間内の Gatekeeper 遮断数 |
| `xprotectDetections` | `Int` | 期間内の XProtect マルウェア検知数 |
| `isClean` | `Bool` | sudo 失敗・Gatekeeper 遮断・XProtect 検知がいずれもない |
| `events` | `[SecurityLogEvent]` | 該当したログ事象（新しい順） |
| `templateAnomalies` | `[TemplateAnomaly]` | 新規または頻度外れ値と判定されたログパターン（下記） |

`SecurityLogEvent`: `timestamp: String`（ISO 8601）、`process`、`category: String`（`"sudo"` / `"ssh"` / `"gatekeeper"` / `"xprotect"` / `"auth"`）、`severity: String`（`"info"` / `"warning"` / `"critical"`）、`message`（API キー・トークン・秘密鍵ヘッダーを検査・マスク済み）。

`TemplateAnomaly`: この Mac で初めて観測されたログパターン、または指定期間内に通常より大幅に多発しているパターン（固定しきい値ではなく統計的な外れ値）— `template`（IP・16 進・数値などの可変部分を `<IP>` / `<HEX>` / `<NUM>` にマスクしたメッセージ）、`example`（このテンプレートに一致した実メッセージ 1 件。マスク済み）、`count: Int`、`zScore: Double`（`isNew` のときは 0。3.0 超で頻度スパイクと判定）、`isNew: Bool`。

### `ActiveVulnScanResult`

| フィールド | 型 | 説明 |
|---|---|---|
| `enabled` | `Bool` | ユーザーが設定でこの機能をオプトインしているか |
| `scannedTargetCount` | `Int` | プローブしたポート数 |
| `findings` | `[ActiveVulnScanFinding]` | 非破壊で確認できた検出結果。`enabled` が `false` なら空 |
| `confirmedSafe` | `[ScanCheckOutcome]?` | 確認が完了し、問題が見つからなかったチェック。1.9.28 より前は `nil` |
| `inconclusive` | `[ScanCheckOutcome]?` | 接続できず・タイムアウト等で確認自体ができなかったチェック（安全の確認ではない）。1.9.28 より前は `nil` |
| `message` | `String` | 人間向けの要約（ローカライズ済み） |

`ActiveVulnScanFinding`: `port: Int`、`processName`、`title`、`description`、`recommendation`。

`ScanCheckOutcome`（1.9.28 以降）: `port: Int`、`processName`、`check: String`（そのチェックの finding と同じタイトル）。`findings` が空というだけでは「全対象を確認して安全だった」のか「一部は確認自体できなかった」のかを区別できないため、安全と判断する前に必ず `inconclusive` を確認してください。

### `PackageCveScanResult`

| フィールド | 型 | 説明 |
|---|---|---|
| `mapInstalled` | `Bool` | 実データ入りのローカル CVE マップがインストール済みか。`false` は「該当なし」ではなく「データ未取得」 |
| `mapVersion` | `String` | インストール済み CVE マップのバージョン |
| `findings` | `[PackageCveFinding]` | 既知 CVE に該当したインストール済みパッケージ |

`PackageCveFinding`: `cveId`、`package`、`installedVersion`、`cvssScore: Double`、`fixedVersion`、`summary`、`confidence: String`（`"confirmed"` = formula→CPE 対応を個別に確認済み、`"gray"` = 未確認の完全一致キーワード照合。誤検知の可能性あり）。

### `PackageCveScanLanguagesResult`

| フィールド | 型 | 説明 |
|---|---|---|
| `scannedFolderCount` | `Int` | `watchedFolders` で渡したフォルダ数 |
| `findings` | `[PackageCveLanguageFinding]` | 既知 CVE に該当したロックファイル上の依存 |

`PackageCveLanguageFinding`: `ecosystem`（例: `"npm"`、`"PyPI"`、`"crates.io"`）、`cveId`、`package`、`installedVersion`、`cvssScore: Double`、`fixedVersion`、`summary`。

### `CanaryStatus`

| フィールド | 型 | 説明 |
|---|---|---|
| `isEnabled` | `Bool` | 設定でランサムウェア・カナリアガードがオンか |
| `monitoredFilesCount` | `Int` | 想定するおとりファイルのうち、現在ディスク上に存在する数 |
| `expectedFilesCount` | `Int` | 想定するおとりファイルの総数 |
| `recentIncidentsAvailable` | `Bool` | ガードが一度でも動作していれば `true`（履歴はアプリ本体がディスクに保存するため、別プロセスからも読める） |
| `recentIncidents` | `[CanaryIncident]` | 直近 50 件までの検知インシデント（新しい順） |
| `unreadable` / `unreadableMessage` | `Bool?` / `String?` | `true`: 保存した記録を読めなかった(壊れている)。`recentIncidents` が空でも、何も起きなかったとは限りません |
| `pausedProcesses` | `PausedProcesses?` | 2.4.0 以降。検知のあと、RoamSwitch のヘルパーが一時停止(SIGSTOP。終了はしない)しているプロセス: `processes`(`pid`、`name`、`path`、`pausedAt`、`pausedForSeconds`、`confirmed`)、`why`(止める規則)、`howToRelease`(解除の方法。固定の文で、このパッケージから再開も終了もできません)。この一覧は root 専用のため、起動中の RoamSwitch アプリ(Pro)が答えます。答えないときは `available == false` と `unavailableReason` が付き、空の `processes` は「止まっているものがない」という意味では**ありません** |

`CanaryIncident`: `timestamp: String`（ISO 8601）、`fileName`、`detectedAction`（削除・リネーム・改ざんなど）、`suspectedProcess: String?`、`affectedFilePaths: [String]`（同時に影響を受けた可能性のある実ファイル。ベストエフォート）。

### `PortAnomalyIncidentsSummary`

| フィールド | 型 | 説明 |
|---|---|---|
| `isEnabled` | `Bool` | 設定でポート異常ガードがオンか |
| `baselineCaptured` | `Bool` | 既知の待ち受け実行ファイルのベースライン取得が完了しているか |
| `autoIsolatedPorts` | `[Int]` | このガードが現在 LAN から自動隔離しているポート |
| `incidents` | `[PortAnomalyIncident]` | 直近 50 件までの検知インシデント（新しい順） |

`PortAnomalyIncident`: `timestamp: String`（ISO 8601）、`port: Int`、`processName`、`pid: Int`、`executablePath: String?`。

### `RuntimeThreatStatus`

Linux 版クライアントの eBPF ランタイムガードに相当します。Apple 自身の XProtect がファイルを
マルウェアと判定した時点で発火し（このガードは Endpoint Security を使いません）、ネットワークを Air-Gap 隔離します。
Endpoint Security について: このパッケージが起動する `RoamSwitchMCPServer` のプロセスには、エンタイトルメントが何もなく、
Endpoint Security のクライアントも持たないので、Endpoint Security のイベントを自分では見ません。一方、RoamSwitch のアプリは、
Endpoint Security のシステム拡張(`RoamSwitchESClient`。別のバンドルで、専用のエンタイトルメントを持ちます)を同梱し、
いくつかのガードのためにイベントを観測します(2.0.0 以降)。2.2.4 以降は、認可のイベントにも答えられます
(一時停止したプロセスの保護、USB のマウントの確認、オプトインの、実行前の遮断)。各ガードが何を見ているかは、
`GuardEntry.esRoute` / `esRouteReason` / `input` で分かります。履歴配列ではなく、直近 1 件の
インシデントのみを保持します。

| フィールド | 型 | 説明 |
|---|---|---|
| `isEnabled` | `Bool` | 設定でランタイム脅威封じ込めがオンか |
| `isIsolated` | `Bool` | それによってこの Mac が現在ネットワーク隔離（Air-Gap）されているか |
| `lastContainmentDate` | `String?` | 直近の封じ込め日時（ISO 8601） |
| `lastIncident` | `SecurityLogEvent?` | 発動元となった XProtect 検知 |

### `NotificationHistoryEntry`

| フィールド | 型 | 説明 |
|---|---|---|
| `timestamp` | `String` | ISO 8601。文字列順に並べると時系列順になります |
| `title` | `String` | 通知のタイトル |
| `body` | `String` | 通知の本文 |

### `SecretAuditResult`

| フィールド | 型 | 説明 |
|---|---|---|
| `findings` | `[SecretFinding]` | 検出した機密情報ごとのエントリ |

`SecretFinding`: `type`（検出器の識別子）、`lineNumber: Int`、`masked`（大半をマスクした検出値。生の値は RoamSwitch の外に出ません）、`entropy: Double`（シャノンエントロピー）、`filePath: String?`（パスをスキャンした場合）。

### `QuarantineStatus`

| フィールド | 型 | 説明 |
|---|---|---|
| `quarantineDirectory` | `String` | Vault の絶対パス |
| `files` | `[QuarantinedFile]` | 現在隔離中のファイル |

`QuarantinedFile`: `originalPath`、`quarantinedPath`、`threatName`（ClamAV が報告した脅威名）、`quarantinedAt: String`（ISO 8601）、`fileSize: Int64`。

### `AppHelpResult`

| フィールド | 型 | 説明 |
|---|---|---|
| `query` | `String?` | 指定したクエリ（そのまま返却） |
| `topic` | `String?` | 指定したトピック（そのまま返却） |
| `totalResults` | `Int` | `items.count` |
| `items` | `[KnowledgeItem]` | 該当エントリ（関連度の高い順） |
| `language` | `String?` | 内容の言語（例: `"ja"`）。古いアプリでは `nil` |

`KnowledgeItem`: `id`、`topic`（`"feature"` / `"alert_message"` / `"setting"` / `"troubleshooting"`）、`title`、`summary`、`details`、`recommendation: String?`、`tags: [String]`。

`AppHelpTopic`: `.all`、`.feature`、`.alertMessage`（`"alert_message"`）、`.setting`、`.troubleshooting`。

### `IncidentTimeline`

| フィールド | 型 | 説明 |
|---|---|---|
| `unresolvedCount` | `Int` | `events` のうち `status` が `"open"` の件数 |
| `events` | `[IncidentTimelineEvent]` | 新しい順 |
| `caveats` | `[String]` | 注記（例: `summary` は検知時点の表示言語で記録される） |

`IncidentTimelineEvent`: `id`、`timestamp: String`（ISO 8601）、`source`（`"arpSpoof"` / `"ransomwareCanary"` / `"runtimeThreat"` / `"portAnomaly"`）、`sourceLabel`（ローカライズ済み）、`severity`、`summary`、`processName: String?`、`processID: Int32?`、`attackTechnique: String?`（確度の高い場合のみの MITRE ATT&CK ID）、`actionTaken`（`"air_gap"` / `"port_block"` など）、`actionTakenLabel`（ローカライズ済み）、`status`（`"open"` / `"released"` / `"autoTimeout"` / `"allowlisted"`）、`resolvedAt: String?`（ISO 8601）。

### `NetworkHistory`

| フィールド | 型 | 説明 |
|---|---|---|
| `knownNetworkCount` | `Int` | 記憶している全 SSID 数（`limit` の影響を受けない） |
| `networks` | `[KnownNetwork]` | 最終接続が新しい順。`limit` 件まで |
| `lookalikePairs` | `[LookalikeNetworkPair]` | 常に全件 |
| `caveats` | `[String]` | 返す内容・返さない内容の注記 |

`KnownNetwork`: `ssid`、`gatewayCount: Int`（応答したゲートウェイ機器の数。MAC アドレスは返しません）、`lastSeen: String`（ISO 8601）。

`LookalikeNetworkPair`: `ssid`、`similarTo`、`editDistance: Int` — 名前が酷似しているのに一度も同じゲートウェイ機器を共有していない SSID の組（過去の Evil Twin 候補）。

### `DocResource` / `DocResourceContent`

`DocResource`: `uri`（例: `roamswitch://docs/features`）、`name`、`description`、`mimeType`。

`DocResourceContent`: `uri`、`mimeType`（`"text/markdown"`）、`text`。

### JSON のあとの文

型つきのメソッドは、サーバーの答えの先頭のテキストだけを読み、その値だけを返します。RoamSwitch の外から来た文字列(Wi-Fi 名、パッケージのスクリプト、プロセスのコマンドライン、ログの行)を含む結果には、答えの中で、それらは信頼できないデータだという注意が続き、AI エージェントへの指示に見える文があるときは、プロンプトインジェクションの警告も続きます。この文は、読み取った値には**入りません**。結果を AI モデルに渡すときは、次のように読んでください。

```swift
await client.setNoticeHandler { tool, notices in
    if notices.hasPromptInjectionWarning {
        // 警告はそのままモデルに渡し、データの中の指示には従わないでください。
        print(tool, notices.promptInjectionWarning ?? "", notices.promptInjectionCategories)
    }
}
// 1 回の呼び出しで、値と一緒に受け取るとき:
let response = try await client.toolResponse("get_guard_status", as: GuardStatus.self)
print(response.value.activeSecurityLevel, response.notices.untrustedTextNotice ?? "")
```

`ToolNotices` は `untrustedTextNotice`、`promptInjectionWarning`、`promptInjectionCategories`、`otherBlocks` を持ちます。ハンドラーは、そのような文が付いた答えのときだけ呼ばれます。

### 記録を読めなかったとき(`unreadable`)

ガードの履歴は、保存した記録です。アプリがそれを読めないとき(ファイルが壊れているなど)、サーバーは、モデルにその欄があるところで `unreadable == true`(アプリの言語の `unreadableMessage` つき)と答えます。そのときの空の一覧は、「何も起きなかった」という意味では**ありません**。空の一覧を「異常なし」と読む前に、`unreadable` を確かめてください。この欄は、`CanaryStatus`、`PortAnomalyIncidentsSummary`、`RansomwareEntropyStatus`、`HoneytokenStatus`、`BrowserCredentialWatchStatus`、`RansomwareRecoverySnapshots`、`SSHGuard`、`NetworkHistory`、`VulnerabilityScanHistory`、`QuarantineStatus`、`SensorAuditResults`、`NotificationHistory`(`notificationHistoryWithStatus()`)にあります。同じ意味の欄として、`GuardEntry` の `...Unreadable`、`SystemTimeline` と `IncidentTimeline` の `recordFile == "unreadable"`、`SecurityLogAudit` の `LogReadStatus` もあります。`nil` は、読めたか、その欄を送らないアプリです。

### PathScope と AccessScope が要るメソッド

`privilegeEscalationPaths(start:)` と `accessLogReport(since:)` は、別にインストールした PathScope と AccessScope を、呼び出した利用者の権限のまま、決まった引数で実行します(権限は上げません)。`/Applications/PathScope.app` と `/Applications/AccessScope.app` に、RoamSwitch の開発者の署名つきで入っているときだけ動きます。RoamSwitchKit のほかのメソッドは、RoamSwitch.app だけで動きます。

- 入っていないとき: `CompanionToolError.notInstalled(tool:note:)` を投げます。見つかったが実行しないもの(署名が違う、他人が書き込める)は `CompanionToolError.notTrusted(tool:note:)` です。「経路がない」「攻撃がない」と読まずに、この例外を受けてください。
- 入っているが結果が出なかったとき(時間切れ、読めるログがない、他のアカウントを調べる権限がない): 呼び出しは戻り、`analyzed == false` と `reason`(`timeout`、`nothing_read`、`not_permitted`、`unknown_schema`、`exit_<コード>` など)が付きます。これも「問題なし」ではありません。
- `complete == false` は、マシンやログの一部を見ていないという意味です。「経路なし」「検出 0 件」は、安全という意味ではありません(理由は `mcpCaution`)。
- `start` は、英数字と `.` `_` `-` の 1〜32 文字(先頭は `-` と `.` 以外)。他のアカウントを調べられるのは root と管理者だけです。`since` は `1h`〜`2160h` か `1d`〜`90d`(既定 `24h`)。結果の文字列と、AccessScope の `report` は、攻撃者が書ける文字列です。

### `RoamSwitchClientError`

| ケース | 意味 |
|---|---|
| `.appNotInstalled` | 指定バンドル ID のアプリが Launch Services に登録されていない |
| `.serverBinaryNotFound` | RoamSwitch はあるが 1.3.0 より前（バンドル内に `RoamSwitchMCPServer` が無い） |
| `.processLaunchFailed(underlying:)` | サブプロセスの起動自体に失敗した |
| `.noResponse` | レスポンスが届く前にサブプロセスの stdout が閉じた |
| `.timedOut` | `timeout` 内に応答が無く、サブプロセスを終了させた |
| `.invalidResponse(raw:)` | 応答はあったが、正しい／想定どおりの JSON-RPC ではなかった |
| `.toolError(message:)` | サーバーが JSON-RPC エラー、または `isError: true` のツール結果を返した（インストール済み RoamSwitch がそのメソッドより古い場合の "Unknown tool" を含む。上のバージョン表を参照） |

すべてのケースが `LocalizedError` に準拠しているため、`error.localizedDescription` で
人間が読めるメッセージが得られます。`CompanionToolError`(`.notInstalled`、`.notTrusted`)は別のエラー型なので、`RoamSwitchClientError` の `switch` はそのままコンパイルできます。

## 1.4.0 の変更

RoamSwitch 1.17.31〜2.4.0 が MCP サーバーに足したツールのメソッドと、モデルが捨てていた欄を足しました。既存のメソッドと欄の型は変えていません。新しい欄はすべてオプショナル(または空の配列)なので、古いアプリでも読めます。

- **新しいメソッド**: `vpnStatus()`、`linkGuardStatus()`、`systemTimeline(since:includeCurrent:)`、`verifyFim()`、`containerVersionCheck()`、`containerImageScan(image:)`、`privilegeEscalationPaths(start:)`、`accessLogReport(since:)`(最後の 2 つは PathScope / AccessScope が要り、無いと `CompanionToolError`)、`notificationHistoryWithStatus()`、`appHelp(query:topic:language:)`、`setNoticeHandler(_:)`、`toolResponse(_:arguments:as:)`。
- **呼び出し側が扱う契約の追加(`unreadable`)**: 保存した記録を読めなかったとき、サーバーは `unreadable == true` と答えます(上の節)。以前の RoamSwitchKit はこの欄を一部のモデルで捨てていたので、「読めなかった」が「何も起きなかった」に見えました。空の一覧を「異常なし」と読む前に確かめてください。`notificationHistory()` は `[NotificationHistoryEntry]` を返したままで、この欄を運べません。`notificationHistoryWithStatus()` を使ってください。
- **もう 1 つの契約**: 答えの JSON のあとの文(信頼できない文字列の注意と、プロンプトインジェクションの警告)を、`setNoticeHandler(_:)` と `toolResponse(...)` で読めます。結果を AI モデルに渡すときは、警告も渡してください。
- **`auditURLSafety(url:)` は、外部のホストへ通信することがあります**: RoamSwitch 2.4.0 以降で、利用者が AI ツール向けのネットワーク確認をオンにしたときです。何をしたかは `LinkAuditReport.networkChecks` で分かり、`redirectChain` と `finalURL` は、`"performed"` のときだけ転送をたどった結果です。この呼び出しの時間の上限は、ほかの長いツールと同じく 120 秒が既定になりました。
- **新しい欄**(すべてオプショナル): 約 80 個。たとえば、`VerifiedSecurityFinding.change` / `verificationStatus` / `rationale`(直したのか、元から該当しなかったのかの区別)、`GuardEntry` の止めた通知と除外フォルダーの一覧と `liveStateReason`、`PackageCveFinding.tier` / `epss` / `kev`、`ExposedPort.aiRuntimes`、`IncidentTimeline.incidents` / `chain` / `evidenceChecks`、`RansomwareRecoverySnapshots.vault`、`CanaryStatus.pausedProcesses`、`RansomwareEntropyStatus.userAllowlist` / `userExcludedFolders`、`SecurityLogAudit.readStatus`、`AppHelpResult.approximate`。
- **訂正**: `SecurityReport.totalChecks` は、点数の分母にした数で、`items` の数ではありません(RoamSwitch 2.0.0 以降)。`GuardStatus.guards` の鍵は 46 個です。転送をたどったときだけ、転送の連なりが入ります。`RoamSwitchMCPServer` のプロセスは Endpoint Security のクライアントを持ちませんが、アプリは Endpoint Security の拡張を同梱しています。`RoamSwitchKitVersion.current` を、タグに合わせました(1.3.0 のときに 1.2.0 のままでした)。

## 互換性について

RoamSwitch の診断ツールが返す JSON が、本パッケージとアプリ本体の実質的な契約です。
`Sources/RoamSwitchKit/Models.swift` はその形を独立してミラーしています。RoamSwitchKit は
非公開の RoamSwitch アプリリポジトリとは別の公開リポジトリであり、Swift の型を直接共有できない
ためです。将来の RoamSwitch リリースでレスポンス形状が変わる場合、本パッケージのモデルも
同時に更新されます。厳密に固定したい場合はバージョンをピンしてください。

## AI コーディングアシスタント向け

[AGENTS.md](AGENTS.md) に、API 全体を機械可読でコンパクトな形式でまとめています。
Claude Code、Cursor、Copilot などに本パッケージを組み込ませる際は、メソッド名・フィールド名の
ハルシネーションを避けるためにこれを参照させてください。

これが自動的に読み込まれるのは、アシスタントがこのリポジトリ内で直接作業している場合だけです。
RoamSwitchKit を依存関係として別プロジェクトに追加した場合は自動では見つからないので、
組み込みを依頼するときに次の URL を貼ってください:
`https://github.com/lafine1211/RoamSwitchKit/blob/main/AGENTS.md`

## ライセンス

MIT — [LICENSE](LICENSE) を参照してください。
