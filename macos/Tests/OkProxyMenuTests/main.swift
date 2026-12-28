import Darwin
import Foundation
import OkProxyMenuCore

// Standalone headless test suite for OkProxyMenuCore (no XCTest / Xcode / GUI
// session required — runs cleanly under Command Line Tools alone).

struct TestFailure: Error, CustomStringConvertible {
    let message: String
    let file: StaticString
    let line: UInt
    var description: String { "\(file):\(line): \(message)" }
}

func expect(_ condition: Bool, _ message: String = "assertion failed", file: StaticString = #filePath, line: UInt = #line) throws {
    if !condition {
        throw TestFailure(message: message, file: file, line: line)
    }
}

func expectEqual<T: Equatable>(_ actual: T, _ expected: T, _ message: String = "", file: StaticString = #filePath, line: UInt = #line) throws {
    if actual != expected {
        let suffix = message.isEmpty ? "" : " (\(message))"
        throw TestFailure(message: "got \(actual), expected \(expected)\(suffix)", file: file, line: line)
    }
}

func expectNil<T>(_ value: T?, _ message: String = "", file: StaticString = #filePath, line: UInt = #line) throws {
    if let value {
        let suffix = message.isEmpty ? "" : " (\(message))"
        throw TestFailure(message: "expected nil, got \(value)\(suffix)", file: file, line: line)
    }
}

func expectNotNil<T>(_ value: T?, _ message: String = "expected non-nil", file: StaticString = #filePath, line: UInt = #line) throws -> T {
    guard let value else {
        throw TestFailure(message: message, file: file, line: line)
    }
    return value
}

func makeTempDir() throws -> URL {
    let dir = FileManager.default.temporaryDirectory
        .appendingPathComponent("okproxy-macos-test-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    return dir
}

func fakeBackendURL() throws -> URL {
    if let envPath = ProcessInfo.processInfo.environment["OKPROXY_FAKE_BACKEND"],
       FileManager.default.isExecutableFile(atPath: envPath) {
        return URL(fileURLWithPath: envPath)
    }
    let testFile = URL(fileURLWithPath: #filePath)
    let candidate = testFile
        .deletingLastPathComponent() // OkProxyMenuTests
        .deletingLastPathComponent() // Tests
        .deletingLastPathComponent() // macos
        .appendingPathComponent("scripts/fake_backend.py")
    guard FileManager.default.isExecutableFile(atPath: candidate.path) else {
        throw TestFailure(message: "fake_backend.py not executable at \(candidate.path)", file: #filePath, line: #line)
    }
    return candidate
}

func readRecordedEvents(_ url: URL) -> [[String: Any]] {
    guard let text = try? String(contentsOf: url, encoding: .utf8) else { return [] }
    return text
        .split(separator: "\n")
        .compactMap { line in
            guard let data = line.data(using: .utf8),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                return nil
            }
            return obj
        }
}

@MainActor
func waitUntil(timeout: TimeInterval = 5.0, _ condition: @escaping @MainActor () -> Bool) async -> Bool {
    let deadline = Date().addingTimeInterval(timeout)
    while Date() < deadline {
        if condition() { return true }
        try? await Task.sleep(nanoseconds: 20_000_000)
    }
    return condition()
}

// MARK: - Pipe Protocol Tests

@MainActor
func testLoopbackURLValidation() async throws {
    try expectEqual(
        MenuProtocol.validatedLoopbackURL("http://127.0.0.1:4781/"),
        URL(string: "http://127.0.0.1:4781/")
    )
    try expectEqual(
        MenuProtocol.validatedLoopbackURL("http://127.0.0.1:4782/"),
        URL(string: "http://127.0.0.1:4782/")
    )
    try expectNil(MenuProtocol.validatedLoopbackURL("https://127.0.0.1:4781/"))
    try expectNil(MenuProtocol.validatedLoopbackURL("http://localhost:4781/"))
    try expectNil(MenuProtocol.validatedLoopbackURL("http://192.168.1.5:4781/"))
    try expectNil(MenuProtocol.validatedLoopbackURL("http://127.0.0.1/"))
    try expectNil(MenuProtocol.validatedLoopbackURL("file:///etc/passwd"))
    try expectNil(MenuProtocol.validatedLoopbackURL("javascript:alert(1)"))
}

@MainActor
func testRFC3339FractionalTimestampParsing() async throws {
    _ = try expectNotNil(MenuProtocol.parseRFC3339("2026-12-28T18:30:00Z"))
    _ = try expectNotNil(MenuProtocol.parseRFC3339("2026-12-28T18:30:00.5Z"))
    _ = try expectNotNil(MenuProtocol.parseRFC3339("2026-12-28T18:30:00.123Z"))
    _ = try expectNotNil(MenuProtocol.parseRFC3339("2026-12-28T18:30:00.123456789Z"))
    _ = try expectNotNil(MenuProtocol.parseRFC3339("2026-12-28T18:30:00.987654321+05:30"))
    _ = try expectNotNil(MenuProtocol.parseRFC3339("0001-01-01T00:00:00Z"))
    try expectNil(MenuProtocol.parseRFC3339("not-a-timestamp"))
}

@MainActor
func testDecodeStatusAndEvents() async throws {
    let urlEvent = try MenuProtocol.decodeEvent(from: Data(#"{"url":"http://127.0.0.1:4782/"}"#.utf8))
    try expectEqual(urlEvent.url, "http://127.0.0.1:4782/")
    try expectNil(urlEvent.status)

    let statusLine = Data("""
    {"status":{"v":1,"state":"connected","since":"2026-12-28T18:30:00.123456789Z","reconnects":2,"server":"t.example.com:9443","target":"localhost:3000","name":"macbook","domains":["a.example.com","b.example.com"],"certExpires":"2027-12-28T18:30:00+05:30","lanes":[{"name":"default#1","state":"connected","since":"2026-12-28T18:30:00.5Z","rttMs":14.2},{"name":"default#2","state":"connected","since":"2026-12-28T18:30:00.123456Z","rttMs":19.8}],"activeStreams":3,"bytesIn":1024,"bytesOut":2048},"autostart":true}
    """.utf8)
    let statusEvent = try MenuProtocol.decodeEvent(from: statusLine)
    try expectEqual(statusEvent.autostart, true)
    try expectEqual(statusEvent.status?.tunnelState, .connected)
    try expectEqual(statusEvent.status?.hasIdentity, true)
    try expectEqual(statusEvent.status?.connectedLaneCount, 2)
    try expectEqual(statusEvent.status?.domains, ["a.example.com", "b.example.com"])

    let errEvent = try MenuProtocol.decodeEvent(from: Data(#"{"error":"Import an identity file first."}"#.utf8))
    try expectEqual(errEvent.error, "Import an identity file first.")

    let futureEvent = try MenuProtocol.decodeEvent(from: Data(#"{"status":{"v":1,"state":"draining","name":"macbook"},"autostart":false}"#.utf8))
    try expectEqual(futureEvent.status?.tunnelState, .unknown("draining"))
}

@MainActor
func testEncodeCommandsAndSizeLimit() async throws {
    try expectEqual(String(decoding: try MenuProtocol.encodeCommand(.start), as: UTF8.self), "{\"cmd\":\"start\"}\n")
    try expectEqual(String(decoding: try MenuProtocol.encodeCommand(.stop), as: UTF8.self), "{\"cmd\":\"stop\"}\n")
    try expectEqual(String(decoding: try MenuProtocol.encodeCommand(.autostart(true)), as: UTF8.self), "{\"cmd\":\"autostart\",\"value\":true}\n")

    let importCmd = MenuCommand.importLegacy(LegacyImportSettings(
        server: "t.example.com:9443",
        target: "localhost:3000",
        domains: ["a.example.com"],
        preserveHost: true,
        multipath: false,
        autostart: true
    ))
    let importData = try MenuProtocol.encodeCommand(importCmd)
    try expectEqual(importData.last, 0x0A)
    let parsed = try expectNotNil(JSONSerialization.jsonObject(with: importData.dropLast()) as? [String: Any])
    try expectEqual(parsed["cmd"] as? String, "import-legacy")
    let settings = try expectNotNil(parsed["settings"] as? [String: Any])
    try expectEqual(settings["server"] as? String, "t.example.com:9443")
    try expectEqual(settings["target"] as? String, "localhost:3000")
    try expectEqual(settings["domains"] as? [String], ["a.example.com"])
    try expectEqual(settings["preserveHost"] as? Bool, true)
    try expectEqual(settings["multipath"] as? Bool, false)
    try expectEqual(settings["autostart"] as? Bool, true)

    let huge = LegacyImportSettings(domains: [String(repeating: "a", count: 70_000)])
    var threwSizeError = false
    do {
        _ = try MenuProtocol.encodeCommand(.importLegacy(huge))
    } catch MenuProtocolError.commandTooLarge {
        threwSizeError = true
    }
    try expect(threwSizeError, "expected commandTooLarge error for >64 KiB command")
}

@MainActor
func testPlainWordsPresentationAcrossStates() async throws {
    let url = URL(string: "http://127.0.0.1:4782/")!

    let starting = MenuPresentation.from(ShellSnapshot(isBackendRunning: true, url: nil, status: nil), appName: "OkProxy Client Dev")
    try expectEqual(starting.statusLine, "Starting…")
    try expectEqual(starting.iconState, .starting)
    try expect(!starting.canToggle)

    let noId = MenuPresentation.from(
        ShellSnapshot(isBackendRunning: true, url: url, status: TunnelStatus(state: "stopped", name: "")),
        appName: "OkProxy Client Dev"
    )
    try expectEqual(noId.statusLine, "Not set up")
    try expectEqual(noId.iconState, .stopped)
    try expect(!noId.canToggle)
    try expect(noId.canOpen)

    let stopped = MenuPresentation.from(
        ShellSnapshot(isBackendRunning: true, url: url, status: TunnelStatus(state: "stopped", name: "macbook")),
        appName: "OkProxy Client Dev"
    )
    try expectEqual(stopped.statusLine, "Stopped")
    try expectEqual(stopped.toggleTitle, "Start")
    try expect(stopped.canToggle)

    let connecting = MenuPresentation.from(
        ShellSnapshot(isBackendRunning: true, url: url, status: TunnelStatus(state: "connecting", name: "macbook")),
        appName: "OkProxy Client Dev"
    )
    try expectEqual(connecting.statusLine, "Connecting…")
    try expectEqual(connecting.iconState, .connecting)
    try expectEqual(connecting.toggleTitle, "Stop")

    let reconnecting = MenuPresentation.from(
        ShellSnapshot(isBackendRunning: true, url: url, status: TunnelStatus(state: "reconnecting", name: "macbook")),
        appName: "OkProxy Client Dev"
    )
    try expectEqual(reconnecting.statusLine, "Reconnecting…")
    try expectEqual(reconnecting.iconState, .connecting)

    let connectedTwoLanes = MenuPresentation.from(
        ShellSnapshot(
            isBackendRunning: true,
            url: url,
            status: TunnelStatus(
                state: "connected",
                name: "macbook",
                lanes: [
                    TunnelLane(name: "default#1", state: "connected"),
                    TunnelLane(name: "default#2", state: "connected"),
                ]
            ),
            autostart: true
        ),
        appName: "OkProxy Client Dev"
    )
    try expectEqual(connectedTwoLanes.statusLine, "Connected (2 lanes)")
    try expectEqual(connectedTwoLanes.iconState, .connected)
    try expectEqual(connectedTwoLanes.toggleTitle, "Stop")
    try expect(connectedTwoLanes.autostartChecked)

    let failed = MenuPresentation.from(
        ShellSnapshot(
            isBackendRunning: true,
            url: url,
            status: TunnelStatus(state: "failed", error: "Identity revoked", name: "macbook")
        ),
        appName: "OkProxy Client Dev"
    )
    try expectEqual(failed.statusLine, "Connection failed")
    try expectEqual(failed.noticeLine, "Identity revoked")
    try expectEqual(failed.iconState, .failed)

    let locked = MenuPresentation.from(
        ShellSnapshot(isBackendRunning: false, errorMessage: "app.lock held", lockedByAnotherInstance: true),
        appName: "OkProxy Go"
    )
    try expectEqual(locked.headerTitle, "OkProxy Go")
    try expectEqual(locked.statusLine, "Already running")
    try expectEqual(locked.openTitle, "Retry OkProxy Go")
    try expectEqual(locked.quitTitle, "Quit OkProxy Go")
    try expect(locked.canOpen)
    try expect(!locked.canToggle)

    let prodConnected = MenuPresentation.from(
        ShellSnapshot(isBackendRunning: true, url: url, status: TunnelStatus(state: "connected", name: "macbook")),
        appName: "OkProxy Go"
    )
    try expectEqual(prodConnected.headerTitle, "OkProxy Go")
    try expectEqual(prodConnected.openTitle, "Open OkProxy Go")
    try expectEqual(prodConnected.quitTitle, "Quit OkProxy Go")
}

// MARK: - Fresh Side-by-Side Launch Plan Tests

@MainActor
func testFreshLaunchPlanProdAndDevIsolation() async throws {
    let fakeHome = URL(fileURLWithPath: "/tmp/fake-home-user", isDirectory: true)
    var defaultPrefsReadCount = 0
    let sentinelRead: () -> LegacyImportSettings? = {
        defaultPrefsReadCount += 1
        return LegacyImportSettings(server: "old.example.com:9443", target: "old:3000")
    }

    // Load the real checked-in Info.plist and Info-Dev.plist to verify their exact keys.
    let macosDir = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent() // OkProxyMenuTests
        .deletingLastPathComponent() // Tests
        .deletingLastPathComponent() // macos
    let prodPlistData = try Data(contentsOf: macosDir.appendingPathComponent("Info.plist"))
    let prodDict = try expectNotNil(
        PropertyListSerialization.propertyList(from: prodPlistData, format: nil) as? [String: Any]
    )
    let devPlistData = try Data(contentsOf: macosDir.appendingPathComponent("Info-Dev.plist"))
    let devDict = try expectNotNil(
        PropertyListSerialization.propertyList(from: devPlistData, format: nil) as? [String: Any]
    )

    let prodPlan = LaunchPlan.build(
        infoDictionary: prodDict,
        homeDirectory: fakeHome,
        arguments: ["-psn_0_12345", "--open-ui"],
        readDefaultLegacyPreferences: sentinelRead
    )
    try expectEqual(prodPlan.metadata.appName, "OkProxy Go")
    try expectEqual(prodPlan.metadata.isDev, false)
    try expectEqual(prodPlan.metadata.stateDirectoryName, ".okproxy-go")
    try expectEqual(prodPlan.metadata.defaultPort, 4781)
    try expectEqual(prodPlan.metadata.importLegacy, false)
    try expectEqual(prodPlan.openUI, true)
    try expectNil(prodPlan.legacySettings)
    try expectEqual(defaultPrefsReadCount, 0, "fresh prod must never read legacy UserDefaults")
    try expectEqual(prodPlan.childArguments, [
        "app", "--menu",
        "--state-dir", "/tmp/fake-home-user/.okproxy-go",
        "--port", "4781",
    ])

    let devPlan = LaunchPlan.build(
        infoDictionary: devDict,
        homeDirectory: fakeHome,
        arguments: ["--print-url"],
        readDefaultLegacyPreferences: sentinelRead
    )
    try expectEqual(devPlan.metadata.appName, "OkProxy Go Dev")
    try expectEqual(devPlan.metadata.isDev, true)
    try expectEqual(devPlan.metadata.stateDirectoryName, ".okproxy-go-dev")
    try expectEqual(devPlan.metadata.defaultPort, 4782)
    try expectEqual(devPlan.metadata.importLegacy, false)
    try expectEqual(devPlan.printURL, true)
    try expectNil(devPlan.legacySettings)
    try expectEqual(defaultPrefsReadCount, 0, "fresh dev must never read legacy UserDefaults")
    try expectEqual(devPlan.childArguments, [
        "app", "--menu", "--dev",
        "--state-dir", "/tmp/fake-home-user/.okproxy-go-dev",
        "--port", "4782",
    ])

    // Explicit CLI --state-dir / --port overrides Info.plist defaults without duplicating flags.
    let overridden = LaunchPlan.build(
        infoDictionary: prodDict,
        homeDirectory: fakeHome,
        arguments: ["--state-dir", "/tmp/custom-state", "--port=18999", "--backend", "/tmp/ignored-in-prod"],
        readDefaultLegacyPreferences: sentinelRead
    )
    try expectNil(overridden.backendOverrideURL, "--backend must be ignored in prod")
    try expectEqual(overridden.childArguments, [
        "app", "--menu",
        "--state-dir", "/tmp/custom-state",
        "--port=18999",
    ])

    // Omitting AppImportLegacy fails closed to false.
    let omitted = LaunchPlan.build(
        infoDictionary: ["AppEnvironment": "prod"],
        homeDirectory: fakeHome,
        arguments: [],
        readDefaultLegacyPreferences: sentinelRead
    )
    try expectEqual(omitted.metadata.importLegacy, false)
    try expectNil(omitted.legacySettings)
    try expectEqual(defaultPrefsReadCount, 0)

    // resolveHomeDirectory honors $HOME first (matching Go's os.UserHomeDir).
    try expectEqual(
        LaunchPlan.resolveHomeDirectory(environment: ["HOME": "/tmp/custom-home"], fallback: fakeHome).path,
        "/tmp/custom-home"
    )
    try expectEqual(
        LaunchPlan.resolveHomeDirectory(environment: ["HOME": ""], fallback: fakeHome).path,
        fakeHome.path
    )
}

// MARK: - Legacy Preferences Import Tests

@MainActor
func testLegacyPreferencesMissingAndCorruptReturnNil() async throws {
    let suiteName = "hq.okbrain.okproxy.test.\(UUID().uuidString)"
    let defaults = try expectNotNil(UserDefaults(suiteName: suiteName))
    defer { defaults.removePersistentDomain(forName: suiteName) }

    try expectNil(LegacyPreferences.load(from: defaults))

    defaults.set(Data("not json".utf8), forKey: LegacyPreferences.defaultsKey)
    try expectNil(LegacyPreferences.load(from: defaults))
}

@MainActor
func testLegacyPreferencesDecodeAndReadOnlyPlist() async throws {
    let dir = try makeTempDir()
    defer { try? FileManager.default.removeItem(at: dir) }
    let plistURL = dir.appendingPathComponent("legacy.plist")

    let legacyJSON = """
    {
      "branchName": "main",
      "server": "  d0.example.com:9443  ",
      "target": "devbox.local:3000",
      "clientKeyPath": "/should/not/be/sent",
      "multipath": true,
      "preserveHost": true,
      "domainsText": "  a.example.com \\n\\n b.example.com\\r\\n   \\nc.example.com  ",
      "startClientAutomatically": true
    }
    """
    let plistDict: [String: Any] = [
        LegacyPreferences.defaultsKey: Data(legacyJSON.utf8)
    ]
    let plistData = try PropertyListSerialization.data(fromPropertyList: plistDict, format: .xml, options: 0)
    try plistData.write(to: plistURL)
    let beforeData = try Data(contentsOf: plistURL)

    // By default, legacy server is NEVER imported so fresh Go identities own the server endpoint.
    let imported = LegacyPreferences.load(fromPlistURL: plistURL)
    try expectNil(imported?.server)
    try expectEqual(imported?.target, "devbox.local:3000")
    try expectEqual(imported?.domains, ["a.example.com", "b.example.com", "c.example.com"])
    try expectEqual(imported?.preserveHost, true)
    try expectEqual(imported?.multipath, true)
    try expectEqual(imported?.autostart, true)

    let withServer = LegacyPreferences.load(fromPlistURL: plistURL, includeServer: true)
    try expectEqual(withServer?.server, "d0.example.com:9443")
    try expectEqual(withServer?.target, "devbox.local:3000")

    // Strictly read-only: plist bytes on disk must remain untouched.
    let afterData = try Data(contentsOf: plistURL)
    try expectEqual(beforeData, afterData)
}

@MainActor
func testLegacyPreferencesTolerantPerKeyDecoding() async throws {
    let partialJSON = Data("""
    {
      "server": "edge.example.com:9443",
      "target": "127.0.0.1:8080",
      "multipath": "yes-wrong-type",
      "preserveHost": false,
      "domainsText": "one.example.com",
      "startClientAutomatically": true
    }
    """.utf8)
    let imported = LegacyPreferences.decode(from: partialJSON)
    try expectNil(imported?.server)
    try expectEqual(imported?.target, "127.0.0.1:8080")
    try expectNil(imported?.multipath)
    try expectEqual(imported?.preserveHost, false)
    try expectEqual(imported?.domains, ["one.example.com"])
    try expectEqual(imported?.autostart, true)
}

// MARK: - Child Lifecycle & Pipe Integration Tests

@MainActor
func testNormalLifecycleLegacyImportAndCleanShutdown() async throws {
    let dir = try makeTempDir()
    defer { try? FileManager.default.removeItem(at: dir) }
    let stateDir = dir.appendingPathComponent("state")
    let recordFile = dir.appendingPathComponent("record.jsonl")
    let fake = try fakeBackendURL()

    let legacy = LegacyImportSettings(
        server: "t.example.com:9443",
        target: "localhost:3000",
        domains: ["app.example.com"],
        preserveHost: true,
        multipath: true,
        autostart: false
    )

    let supervisor = ChildSupervisor(
        config: ChildConfiguration(
            executableURL: fake,
            arguments: ["app", "--menu", "--dev", "--state-dir", stateDir.path, "--record-file", recordFile.path],
            legacySettings: legacy,
            restartPolicy: RestartPolicy(maxRestarts: 2, backoffDelays: [0.05], shutdownGraceSeconds: 2.0)
        )
    )

    supervisor.start()

    try expect(await waitUntil { supervisor.snapshot.url != nil && supervisor.snapshot.status != nil },
               "backend did not emit url and initial status")
    try expectEqual(supervisor.snapshot.url?.absoluteString, "http://127.0.0.1:4782/")
    try expectEqual(supervisor.snapshot.status?.tunnelState, .stopped)

    let settingsFile = stateDir.appendingPathComponent("settings.json")
    try expect(await waitUntil { FileManager.default.fileExists(atPath: settingsFile.path) },
               "import-legacy did not create settings.json")

    try expect(supervisor.send(.start))
    try expect(await waitUntil { supervisor.snapshot.status?.tunnelState == .connected },
               "tunnel did not reach connected state")

    try expect(supervisor.send(.autostart(true)))
    try expect(await waitUntil { supervisor.snapshot.autostart },
               "autostart did not update to true")

    try expect(supervisor.send(.stop))
    try expect(await waitUntil { supervisor.snapshot.status?.tunnelState == .stopped },
               "tunnel did not return to stopped state")

    let pid = try expectNotNil(supervisor.childPID)
    await supervisor.stop()
    try expect(!supervisor.isRunning)
    try expect(Darwin.kill(pid, 0) != 0, "child process should have exited")

    let events = readRecordedEvents(recordFile)
    try expect(events.contains { ($0["event"] as? String) == "import-legacy-applied" })
    try expect(events.contains { ($0["event"] as? String) == "stdin-eof" })
}

@MainActor
func testNoLegacyImportWhenNoOldPreferencesExist() async throws {
    let dir = try makeTempDir()
    defer { try? FileManager.default.removeItem(at: dir) }
    let stateDir = dir.appendingPathComponent("state")
    let recordFile = dir.appendingPathComponent("record.jsonl")
    let fake = try fakeBackendURL()

    let supervisor = ChildSupervisor(
        config: ChildConfiguration(
            executableURL: fake,
            arguments: ["app", "--menu", "--dev", "--state-dir", stateDir.path, "--record-file", recordFile.path],
            legacySettings: nil,
            restartPolicy: RestartPolicy(maxRestarts: 1, backoffDelays: [0.05], shutdownGraceSeconds: 2.0)
        )
    )

    supervisor.start()
    try expect(await waitUntil { supervisor.snapshot.status != nil })
    try? await Task.sleep(nanoseconds: 100_000_000)
    await supervisor.stop()

    let settingsFile = stateDir.appendingPathComponent("settings.json")
    try expect(!FileManager.default.fileExists(atPath: settingsFile.path),
               "must not create settings.json when no legacy prefs exist")
    let events = readRecordedEvents(recordFile)
    try expect(!events.contains { ($0["event"] as? String) == "import-legacy-applied" })
}

@MainActor
func testPreexistingSettingsIgnoresLegacyImport() async throws {
    let dir = try makeTempDir()
    defer { try? FileManager.default.removeItem(at: dir) }
    let stateDir = dir.appendingPathComponent("state")
    let recordFile = dir.appendingPathComponent("record.jsonl")
    let fake = try fakeBackendURL()

    try FileManager.default.createDirectory(at: stateDir, withIntermediateDirectories: true)
    let settingsFile = stateDir.appendingPathComponent("settings.json")
    let existing = Data(#"{"target":"127.0.0.1:9000","autostart":true}"#.utf8)
    try existing.write(to: settingsFile)

    let supervisor = ChildSupervisor(
        config: ChildConfiguration(
            executableURL: fake,
            arguments: ["app", "--menu", "--dev", "--state-dir", stateDir.path, "--record-file", recordFile.path],
            legacySettings: LegacyImportSettings(target: "localhost:3000", autostart: false),
            restartPolicy: RestartPolicy(maxRestarts: 1, backoffDelays: [0.05], shutdownGraceSeconds: 2.0)
        )
    )

    supervisor.start()
    try expect(await waitUntil { supervisor.snapshot.status?.tunnelState == .connected },
               "pre-seeded autostart=true should auto-connect")
    try expect(await waitUntil {
        readRecordedEvents(recordFile).contains { ($0["event"] as? String) == "import-legacy-ignored" }
    })
    await supervisor.stop()

    try expectEqual(try Data(contentsOf: settingsFile), existing, "existing settings.json must not be overwritten")
}

@MainActor
func testNoIdentityAutostartErrorAndMalformedLineResilience() async throws {
    let dir = try makeTempDir()
    defer { try? FileManager.default.removeItem(at: dir) }
    let stateDir = dir.appendingPathComponent("state")
    let fake = try fakeBackendURL()

    let supervisor = ChildSupervisor(
        config: ChildConfiguration(
            executableURL: fake,
            arguments: ["app", "--menu", "--dev", "--state-dir", stateDir.path, "--script-mode", "no-identity"],
            legacySettings: nil
        )
    )
    supervisor.start()
    try expect(await waitUntil { supervisor.snapshot.status != nil })
    try expectEqual(supervisor.snapshot.status?.hasIdentity, false)

    try expect(supervisor.send(.autostart(true)))
    try expect(await waitUntil {
        supervisor.snapshot.errorMessage == "Import an identity file before you switch this on."
    })
    try expect(!supervisor.snapshot.autostart)
    await supervisor.stop()

    let resilient = ChildSupervisor(
        config: ChildConfiguration(
            executableURL: fake,
            arguments: ["app", "--menu", "--dev", "--state-dir", stateDir.path, "--script-mode", "bad-json-then-ok"],
            legacySettings: nil
        )
    )
    resilient.start()
    try expect(await waitUntil { resilient.snapshot.url != nil && resilient.snapshot.status != nil },
               "malformed JSON line should not break subsequent events")
    await resilient.stop()
}

@MainActor
func testCrashRecoveryRestartsAndAppliesLegacyImportOnce() async throws {
    let dir = try makeTempDir()
    defer { try? FileManager.default.removeItem(at: dir) }
    let stateDir = dir.appendingPathComponent("state")
    let recordFile = dir.appendingPathComponent("record.jsonl")
    let fake = try fakeBackendURL()

    let supervisor = ChildSupervisor(
        config: ChildConfiguration(
            executableURL: fake,
            arguments: ["app", "--menu", "--dev", "--state-dir", stateDir.path,
                        "--script-mode", "crash-once", "--record-file", recordFile.path],
            legacySettings: LegacyImportSettings(target: "localhost:3000"),
            restartPolicy: RestartPolicy(maxRestarts: 3, backoffDelays: [0.05, 0.05], shutdownGraceSeconds: 2.0)
        )
    )

    supervisor.start()

    try expect(await waitUntil(timeout: 5.0) {
        let starts = readRecordedEvents(recordFile).filter { ($0["event"] as? String) == "started" }.count
        return starts >= 2 && supervisor.snapshot.url != nil && supervisor.snapshot.status != nil
    }, "supervisor did not recover after a single crash")

    let settingsFile = stateDir.appendingPathComponent("settings.json")
    try expect(await waitUntil { FileManager.default.fileExists(atPath: settingsFile.path) },
               "legacy settings should still be imported after an early crash")

    try expect(supervisor.send(.start))
    try expect(await waitUntil { supervisor.snapshot.status?.tunnelState == .connected })

    await supervisor.stop()

    let events = readRecordedEvents(recordFile)
    let applied = events.filter { ($0["event"] as? String) == "import-legacy-applied" }
    try expectEqual(applied.count, 1, "import-legacy should be applied exactly once")
}

@MainActor
func testCrashRestartLimitStopsAndManualRetryResets() async throws {
    let dir = try makeTempDir()
    defer { try? FileManager.default.removeItem(at: dir) }
    let stateDir = dir.appendingPathComponent("state")
    let recordFile = dir.appendingPathComponent("record.jsonl")
    let fake = try fakeBackendURL()

    let supervisor = ChildSupervisor(
        config: ChildConfiguration(
            executableURL: fake,
            arguments: ["app", "--menu", "--dev", "--state-dir", stateDir.path,
                        "--script-mode", "crash-always", "--record-file", recordFile.path],
            legacySettings: nil,
            restartPolicy: RestartPolicy(maxRestarts: 2, backoffDelays: [0.03, 0.03], shutdownGraceSeconds: 2.0)
        )
    )

    supervisor.start()

    try expect(await waitUntil(timeout: 5.0) {
        supervisor.snapshot.restartLimitReached && !supervisor.isRunning
    }, "supervisor did not stop after maxRestarts")
    try expectEqual(supervisor.snapshot.errorMessage, "Simulated fatal backend crash.")

    let startsBeforeRetry = readRecordedEvents(recordFile).filter { ($0["event"] as? String) == "started" }.count
    try expectEqual(startsBeforeRetry, 3, "1 initial + 2 restarts")

    supervisor.retry()
    try expect(await waitUntil(timeout: 5.0) {
        let starts = readRecordedEvents(recordFile).filter { ($0["event"] as? String) == "started" }.count
        return starts == 6 && supervisor.snapshot.restartLimitReached
    })
    await supervisor.stop()
}

@MainActor
func testLockConflictAndBadArgsDoNotRestart() async throws {
    let dir = try makeTempDir()
    defer { try? FileManager.default.removeItem(at: dir) }
    let fake = try fakeBackendURL()

    let lockRecord = dir.appendingPathComponent("lock.jsonl")
    let lockSup = ChildSupervisor(
        config: ChildConfiguration(
            executableURL: fake,
            arguments: ["app", "--menu", "--script-mode", "exit-lock", "--record-file", lockRecord.path],
            restartPolicy: RestartPolicy(maxRestarts: 3, backoffDelays: [0.02])
        )
    )
    lockSup.start()
    try expect(await waitUntil { lockSup.snapshot.lockedByAnotherInstance && !lockSup.isRunning })
    try? await Task.sleep(nanoseconds: 100_000_000)
    try expectEqual(readRecordedEvents(lockRecord).filter { ($0["event"] as? String) == "started" }.count, 1)
    await lockSup.stop()

    let argsRecord = dir.appendingPathComponent("args.jsonl")
    let argsSup = ChildSupervisor(
        config: ChildConfiguration(
            executableURL: fake,
            arguments: ["app", "--menu", "--script-mode", "exit-bad-args", "--record-file", argsRecord.path],
            restartPolicy: RestartPolicy(maxRestarts: 3, backoffDelays: [0.02])
        )
    )
    argsSup.start()
    try expect(await waitUntil {
        !argsSup.isRunning && (argsSup.snapshot.errorMessage?.contains("invalid flag") == true)
    })
    try? await Task.sleep(nanoseconds: 100_000_000)
    try expectEqual(readRecordedEvents(argsRecord).filter { ($0["event"] as? String) == "started" }.count, 1)
    await argsSup.stop()
}

@MainActor
func testHungChildIsForceKilledAfterGracePeriod() async throws {
    let dir = try makeTempDir()
    defer { try? FileManager.default.removeItem(at: dir) }
    let recordFile = dir.appendingPathComponent("hang.jsonl")
    let fake = try fakeBackendURL()

    let supervisor = ChildSupervisor(
        config: ChildConfiguration(
            executableURL: fake,
            arguments: ["app", "--menu", "--script-mode", "hang-on-eof", "--record-file", recordFile.path],
            restartPolicy: RestartPolicy(maxRestarts: 0, backoffDelays: [0.02], shutdownGraceSeconds: 0.25)
        )
    )
    supervisor.start()
    try expect(await waitUntil { supervisor.snapshot.url != nil })

    let pid = try expectNotNil(supervisor.childPID)
    let startedStop = Date()
    await supervisor.stop()
    let elapsed = Date().timeIntervalSince(startedStop)

    try expect(!supervisor.isRunning)
    try expect(elapsed < 2.0, "SIGKILL fallback should bound shutdown time (elapsed=\(elapsed))")
    try expect(Darwin.kill(pid, 0) != 0, "hung child should be killed after grace period")
    try expect(readRecordedEvents(recordFile).contains { ($0["event"] as? String) == "stdin-eof" })
}

@MainActor
func testChildExitsOnParentSIGKILL() async throws {
    // Re-exec ourselves in helper mode: the helper starts ChildSupervisor with
    // fake_backend.py, prints the grandchild PID, and sleeps. We SIGKILL the
    // helper and verify the grandchild exits on stdin EOF (no orphan).
    let dir = try makeTempDir()
    defer { try? FileManager.default.removeItem(at: dir) }
    let recordFile = dir.appendingPathComponent("orphan.jsonl")
    let fake = try fakeBackendURL()

    let selfExecutable = URL(fileURLWithPath: CommandLine.arguments[0])
    let helper = Process()
    let pipe = Pipe()
    helper.executableURL = selfExecutable
    helper.arguments = ["--orphan-helper", fake.path, recordFile.path]
    helper.standardOutput = pipe
    try helper.run()
    try? pipe.fileHandleForWriting.close()

    let readFD = pipe.fileHandleForReading.fileDescriptor
    var pidLine = Data()
    var buf = [UInt8](repeating: 0, count: 256)
    while true {
        let n = Darwin.read(readFD, &buf, buf.count)
        if n > 0 {
            pidLine.append(contentsOf: buf[0..<n])
            if pidLine.contains(0x0A) { break }
        } else if n < 0 && errno == EINTR {
            continue
        } else {
            break
        }
    }
    try? pipe.fileHandleForReading.close()

    let pidString = String(decoding: pidLine, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    let childPID = try expectNotNil(Int32(pidString), "helper did not report child pid (got '\(pidString)')")
    try expect(Darwin.kill(childPID, 0) == 0, "grandchild should be running before parent SIGKILL")

    // Abruptly kill the helper (simulating shell crash / SIGKILL).
    Darwin.kill(helper.processIdentifier, SIGKILL)
    helper.waitUntilExit()

    // Grandchild must observe stdin EOF and exit on its own.
    let childExited = await waitUntil(timeout: 3.0) {
        Darwin.kill(childPID, 0) != 0
    }
    try expect(childExited, "grandchild pid \(childPID) survived parent SIGKILL")
    let events = readRecordedEvents(recordFile)
    try expect(events.contains { ($0["event"] as? String) == "stdin-eof" },
               "grandchild did not observe stdin-eof on parent SIGKILL")
}

// MARK: - Entry Point

@main
struct TestRunner {
    @MainActor
    static func main() async {
        // Internal helper mode for testChildExitsOnParentSIGKILL.
        if CommandLine.arguments.count >= 4 && CommandLine.arguments[1] == "--orphan-helper" {
            let fake = URL(fileURLWithPath: CommandLine.arguments[2])
            let recordPath = CommandLine.arguments[3]
            let sup = ChildSupervisor(
                config: ChildConfiguration(
                    executableURL: fake,
                    arguments: ["app", "--menu", "--record-file", recordPath]
                )
            )
            sup.start()
            _ = await waitUntil(timeout: 5.0) { sup.snapshot.url != nil }
            if let pid = sup.childPID {
                FileHandle.standardOutput.write(Data("\(pid)\n".utf8))
            }
            // Wait forever until parent sends SIGKILL.
            try? await Task.sleep(nanoseconds: 60_000_000_000)
            exit(0)
        }

        let tests: [(String, @MainActor () async throws -> Void)] = [
            ("testLoopbackURLValidation", testLoopbackURLValidation),
            ("testRFC3339FractionalTimestampParsing", testRFC3339FractionalTimestampParsing),
            ("testDecodeStatusAndEvents", testDecodeStatusAndEvents),
            ("testEncodeCommandsAndSizeLimit", testEncodeCommandsAndSizeLimit),
            ("testPlainWordsPresentationAcrossStates", testPlainWordsPresentationAcrossStates),
            ("testFreshLaunchPlanProdAndDevIsolation", testFreshLaunchPlanProdAndDevIsolation),
            ("testLegacyPreferencesMissingAndCorruptReturnNil", testLegacyPreferencesMissingAndCorruptReturnNil),
            ("testLegacyPreferencesDecodeAndReadOnlyPlist", testLegacyPreferencesDecodeAndReadOnlyPlist),
            ("testLegacyPreferencesTolerantPerKeyDecoding", testLegacyPreferencesTolerantPerKeyDecoding),
            ("testNormalLifecycleLegacyImportAndCleanShutdown", testNormalLifecycleLegacyImportAndCleanShutdown),
            ("testNoLegacyImportWhenNoOldPreferencesExist", testNoLegacyImportWhenNoOldPreferencesExist),
            ("testPreexistingSettingsIgnoresLegacyImport", testPreexistingSettingsIgnoresLegacyImport),
            ("testNoIdentityAutostartErrorAndMalformedLineResilience", testNoIdentityAutostartErrorAndMalformedLineResilience),
            ("testCrashRecoveryRestartsAndAppliesLegacyImportOnce", testCrashRecoveryRestartsAndAppliesLegacyImportOnce),
            ("testCrashRestartLimitStopsAndManualRetryResets", testCrashRestartLimitStopsAndManualRetryResets),
            ("testLockConflictAndBadArgsDoNotRestart", testLockConflictAndBadArgsDoNotRestart),
            ("testHungChildIsForceKilledAfterGracePeriod", testHungChildIsForceKilledAfterGracePeriod),
            ("testChildExitsOnParentSIGKILL", testChildExitsOnParentSIGKILL),
        ]

        var passed = 0
        var failed = 0
        for (name, body) in tests {
            do {
                try await body()
                print("PASS \(name)")
                passed += 1
            } catch {
                fputs("FAIL \(name): \(error)\n", stderr)
                failed += 1
            }
        }
        print("Ran \(passed + failed) tests: \(passed) passed, \(failed) failed")
        exit(failed == 0 ? 0 : 1)
    }
}
