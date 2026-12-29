import Darwin
import Foundation

/// Policy governing automatic restarts when the Go child crashes unexpectedly.
public struct RestartPolicy: Equatable, Sendable {
    /// Maximum automatic restarts within `windowSeconds` before stopping.
    public var maxRestarts: Int
    /// Delays before each consecutive restart attempt.
    public var backoffDelays: [TimeInterval]
    /// If the child ran cleanly for at least this duration, crash history resets.
    public var healthyUptimeSeconds: TimeInterval
    /// Time to wait after closing stdin before sending SIGKILL on shutdown.
    public var shutdownGraceSeconds: TimeInterval

    public init(
        maxRestarts: Int = 3,
        backoffDelays: [TimeInterval] = [0.5, 1.5, 3.0],
        healthyUptimeSeconds: TimeInterval = 30.0,
        shutdownGraceSeconds: TimeInterval = 15.0
    ) {
        self.maxRestarts = maxRestarts
        self.backoffDelays = backoffDelays
        self.healthyUptimeSeconds = healthyUptimeSeconds
        self.shutdownGraceSeconds = shutdownGraceSeconds
    }

    public func delay(forAttempt attempt: Int) -> TimeInterval {
        guard !backoffDelays.isEmpty else { return 0.5 }
        let idx = min(max(attempt - 1, 0), backoffDelays.count - 1)
        return backoffDelays[idx]
    }
}

/// Configuration for launching the `okproxy app --menu` child process.
public struct ChildConfiguration: Equatable, Sendable {
    public var executableURL: URL
    public var arguments: [String]
    public var environment: [String: String]?
    public var legacySettings: LegacyImportSettings?
    public var restartPolicy: RestartPolicy
    public var maxStatusLineBytes: Int

    public init(
        executableURL: URL,
        arguments: [String],
        environment: [String: String]? = nil,
        legacySettings: LegacyImportSettings? = nil,
        restartPolicy: RestartPolicy = RestartPolicy(),
        maxStatusLineBytes: Int = MenuProtocol.maxStatusLineBytes
    ) {
        self.executableURL = executableURL
        self.arguments = arguments
        self.environment = environment
        self.legacySettings = legacySettings
        self.restartPolicy = restartPolicy
        self.maxStatusLineBytes = maxStatusLineBytes
    }
}

/// Supervises the `okproxy app --menu` child process over stdin/stdout JSON lines.
///
/// - Closes stdin on shutdown so the child exits cleanly on EOF; falls back to
///   SIGKILL after `shutdownGraceSeconds` (default 15 s).
/// - Restarts crashed children with bounded backoff, but never loops on clean
///   exits (0), bad arguments (2), or lock conflicts (3).
/// - Sends `import-legacy` at most once per shell launch after the first child
///   reports its loopback `url`, and only if legacy preferences existed.
@MainActor
public final class ChildSupervisor {
    public private(set) var snapshot = ShellSnapshot()
    public var onSnapshotChange: ((ShellSnapshot) -> Void)?
    public var onReadyURL: ((URL) -> Void)?
    public var onBackendError: ((String) -> Void)?

    private let config: ChildConfiguration
    private var process: Process?
    private var stdinHandle: FileHandle?
    private var readTask: Task<Void, Never>?
    private var restartTask: Task<Void, Never>?

    private var isStopping = false
    private var consecutiveRestarts = 0
    private var stopWaiters: [CheckedContinuation<Void, Never>] = []

    public init(config: ChildConfiguration) {
        signal(SIGPIPE, SIG_IGN)
        self.config = config
    }

    public var isRunning: Bool {
        process != nil
    }

    public var childPID: Int32? {
        process?.processIdentifier
    }

    /// Starts the child if not already running or stopping.
    public func start() {
        guard !isStopping, process == nil else { return }
        restartTask?.cancel()
        restartTask = nil
        spawnChild()
    }

    /// Resets the crash counter and starts again after a user-initiated retry.
    public func retry() {
        guard !isStopping else { return }
        restartTask?.cancel()
        restartTask = nil
        consecutiveRestarts = 0
        snapshot.errorMessage = nil
        snapshot.protocolError = nil
        snapshot.lockedByAnotherInstance = false
        snapshot.restartLimitReached = false
        emitSnapshot()
        if process == nil {
            spawnChild()
        }
    }

    /// Sends a JSON-line command to the running child.
    @discardableResult
    public func send(_ command: MenuCommand) -> Bool {
        if case .success = sendCommand(command) {
            return true
        }
        return false
    }

    /// Sends a JSON-line command to the running child, returning the failure reason.
    public func sendCommand(_ command: MenuCommand) -> Result<Void, Error> {
        guard let handle = stdinHandle, !isStopping else {
            return .failure(MenuProtocolError.backendNotRunning)
        }
        do {
            let payload = try MenuProtocol.encodeCommand(command)
            try handle.write(contentsOf: payload)
            return .success(())
        } catch {
            return .failure(error)
        }
    }

    /// Shuts down the child cleanly (EOF on stdin) and awaits process exit,
    /// escalating to SIGKILL after `shutdownGraceSeconds` if needed.
    public func stop() async {
        isStopping = true
        restartTask?.cancel()
        restartTask = nil

        guard let proc = process else {
            snapshot.isBackendRunning = false
            snapshot.isRestarting = false
            emitSnapshot()
            return
        }

        // Closing stdin signals `okproxy app --menu` to shut down cleanly.
        closeStdin()

        let grace = config.restartPolicy.shutdownGraceSeconds
        let killer = Task { [weak proc] in
            if grace > 0 {
                try? await Task.sleep(nanoseconds: UInt64(grace * 1_000_000_000))
            }
            guard !Task.isCancelled, let proc, proc.isRunning else { return }
            Darwin.kill(proc.processIdentifier, SIGKILL)
        }

        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            if self.process == nil {
                continuation.resume()
            } else {
                self.stopWaiters.append(continuation)
            }
        }
        killer.cancel()
    }

    /// Synchronous last-resort sweep for `applicationWillTerminate`.
    public func terminateImmediatelyIfRunning() {
        isStopping = true
        restartTask?.cancel()
        restartTask = nil
        closeStdin()
        if let proc = process, proc.isRunning {
            Darwin.kill(proc.processIdentifier, SIGKILL)
            proc.waitUntilExit()
        }
    }

    // MARK: - Spawn & I/O

    private func spawnChild() {
        let proc = Process()
        let stdinPipe = Pipe()
        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()

        proc.executableURL = config.executableURL
        proc.arguments = config.arguments
        if let environment = config.environment {
            proc.environment = environment
        }
        proc.standardInput = stdinPipe
        proc.standardOutput = stdoutPipe
        proc.standardError = stderrPipe

        do {
            try proc.run()
        } catch {
            try? stdinPipe.fileHandleForReading.close()
            try? stdinPipe.fileHandleForWriting.close()
            try? stdoutPipe.fileHandleForReading.close()
            try? stdoutPipe.fileHandleForWriting.close()
            try? stderrPipe.fileHandleForReading.close()
            try? stderrPipe.fileHandleForWriting.close()

            snapshot.isBackendRunning = false
            snapshot.isRestarting = false
            snapshot.errorMessage = "Could not start okproxy: \(error.localizedDescription)"
            emitSnapshot()
            return
        }

        // Close the child-owned pipe ends in the parent immediately so stdout/
        // stderr EOF arrives as soon as the child exits and no extra write FDs leak.
        try? stdinPipe.fileHandleForReading.close()
        try? stdoutPipe.fileHandleForWriting.close()
        try? stderrPipe.fileHandleForWriting.close()

        let startedAt = Date()
        process = proc
        stdinHandle = stdinPipe.fileHandleForWriting

        snapshot.isBackendRunning = true
        snapshot.isRestarting = false
        snapshot.url = nil
        snapshot.status = nil
        snapshot.identities = []
        snapshot.lockedByAnotherInstance = false
        snapshot.restartLimitReached = false
        snapshot.errorMessage = nil
        snapshot.protocolError = nil
        emitSnapshot()

        let stdoutReader = stdoutPipe.fileHandleForReading
        let stderrReader = stderrPipe.fileHandleForReading
        let maxLineBytes = config.maxStatusLineBytes

        // Drain stderr on a GCD thread (never blocking Swift's cooperative pool)
        // using raw POSIX read(2) so bytes arrive without Foundation's upToCount buffering.
        let stderrCapture = Task<String, Never> {
            await withCheckedContinuation { continuation in
                DispatchQueue.global(qos: .utility).async {
                    defer { try? stderrReader.close() }
                    let fd = stderrReader.fileDescriptor
                    let maxBytes = 8192
                    var collected = Data()
                    var chunk = [UInt8](repeating: 0, count: 4096)
                    while true {
                        let n = Darwin.read(fd, &chunk, chunk.count)
                        if n > 0 {
                            if collected.count < maxBytes {
                                collected.append(contentsOf: chunk[0..<min(n, maxBytes - collected.count)])
                            }
                        } else if n == 0 {
                            break
                        } else if errno == EINTR {
                            continue
                        } else {
                            break
                        }
                    }
                    let text = String(decoding: collected, as: UTF8.self)
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                    continuation.resume(returning: text)
                }
            }
        }

        readTask = Task { [weak self] in
            // Read newline-delimited JSON lines using POSIX read(2) on a GCD
            // thread so each line is delivered immediately and lines up to
            // maxLineBytes (default 2 MiB) are framed in O(N) time.
            let lineStream = AsyncStream<FramedLine> { continuation in
                DispatchQueue.global(qos: .userInitiated).async {
                    defer {
                        try? stdoutReader.close()
                        continuation.finish()
                    }
                    let fd = stdoutReader.fileDescriptor
                    var framer = LineFramer(maxLineBytes: maxLineBytes)
                    var chunk = [UInt8](repeating: 0, count: 65536)
                    while true {
                        let n = Darwin.read(fd, &chunk, chunk.count)
                        if n > 0 {
                            let frames = framer.append(Data(chunk[0..<n]))
                            for frame in frames {
                                continuation.yield(frame)
                            }
                        } else if n == 0 {
                            break
                        } else if errno == EINTR {
                            continue
                        } else {
                            break
                        }
                    }
                    for frame in framer.finish() {
                        continuation.yield(frame)
                    }
                }
            }

            var receivedURL = false
            var lastJSONError: String?

            for await framed in lineStream {
                guard let self, self.process === proc else { break }
                switch framed {
                case .line(let line):
                    self.handleLine(line, receivedURL: &receivedURL, lastJSONError: &lastJSONError)
                case .tooLarge(let limit):
                    self.handleOversizedLine(limit: limit)
                }
            }

            // Reap the child on a GCD thread so Swift's cooperative pool never blocks.
            let (reason, exitCode) = await withCheckedContinuation { (continuation: CheckedContinuation<(Process.TerminationReason, Int32), Never>) in
                DispatchQueue.global(qos: .utility).async {
                    proc.waitUntilExit()
                    continuation.resume(returning: (proc.terminationReason, proc.terminationStatus))
                }
            }
            let stderrText = await stderrCapture.value

            guard let self, self.process === proc else { return }
            self.handleExit(
                startedAt: startedAt,
                receivedURL: receivedURL,
                lastJSONError: lastJSONError,
                stderrText: stderrText,
                reason: reason,
                exitCode: exitCode
            )
        }
    }

    private func handleOversizedLine(limit: Int) {
        guard !isStopping else { return }
        let message = MenuProtocol.oversizedStatusMessage(limitBytes: limit)
        snapshot.protocolError = message
        snapshot.errorMessage = message
        emitSnapshot()
    }

    private func handleLine(_ line: Data, receivedURL: inout Bool, lastJSONError: inout String?) {
        guard !isStopping else { return }
        guard let event = try? MenuProtocol.decodeEvent(from: line) else {
            return
        }

        var changed = false
        var backendError: String?

        if let rawURL = event.url, let validURL = MenuProtocol.validatedLoopbackURL(rawURL) {
            receivedURL = true
            snapshot.url = validURL
            snapshot.errorMessage = nil
            changed = true

            // Send legacy preferences right after the child confirms startup
            // and before any user autostart toggle. okproxy app ignores
            // import-legacy silently once settings.json exists, so sending it
            // per launch is safe and survives a crash before the first write.
            if let legacy = config.legacySettings {
                _ = send(.importLegacy(legacy))
            }
            onReadyURL?(validURL)
        }

        if let status = event.status {
            snapshot.status = status
            if let autostart = event.autostart {
                snapshot.autostart = autostart
            }
            snapshot.identities = event.identities ?? []
            snapshot.protocolError = nil
            // Fresh status replaces any prior transient command error; failed
            // tunnel errors live on status.error itself.
            snapshot.errorMessage = nil
            changed = true
        }

        if let error = event.error, !error.isEmpty {
            lastJSONError = error
            snapshot.errorMessage = error
            backendError = error
            changed = true
        }

        if changed {
            emitSnapshot()
        }
        if let backendError {
            onBackendError?(backendError)
        }
    }

    private func handleExit(
        startedAt: Date,
        receivedURL: Bool,
        lastJSONError: String?,
        stderrText: String,
        reason: Process.TerminationReason,
        exitCode: Int32
    ) {
        closeStdin()
        process = nil
        readTask = nil
        snapshot.isBackendRunning = false
        snapshot.url = nil
        snapshot.identities = []
        snapshot.protocolError = nil

        if isStopping {
            snapshot.isRestarting = false
            emitSnapshot()
            let waiters = stopWaiters
            stopWaiters.removeAll()
            for waiter in waiters {
                waiter.resume()
            }
            return
        }

        let uptime = Date().timeIntervalSince(startedAt)
        if receivedURL && uptime >= config.restartPolicy.healthyUptimeSeconds {
            consecutiveRestarts = 0
        }

        let detail = lastJSONError ?? (stderrText.isEmpty ? nil : stderrText)

        // Exit code 3: app.lock held by another OkProxy instance. Do not restart.
        if reason == .exit && exitCode == 3 {
            snapshot.lockedByAnotherInstance = true
            snapshot.isRestarting = false
            snapshot.errorMessage = detail ?? "Another OkProxy instance is already running."
            emitSnapshot()
            return
        }

        // Exit code 2: invalid arguments. Retrying identical args will never succeed.
        if reason == .exit && exitCode == 2 {
            snapshot.isRestarting = false
            snapshot.errorMessage = detail ?? "Invalid okproxy startup arguments."
            emitSnapshot()
            return
        }

        // Exit code 0: clean exit.
        if reason == .exit && exitCode == 0 {
            snapshot.isRestarting = false
            snapshot.errorMessage = detail ?? "Background service stopped."
            emitSnapshot()
            return
        }

        // Unexpected crash or non-zero exit: restart up to the configured limit.
        if consecutiveRestarts < config.restartPolicy.maxRestarts {
            consecutiveRestarts += 1
            let delay = config.restartPolicy.delay(forAttempt: consecutiveRestarts)
            snapshot.isRestarting = true
            snapshot.errorMessage = detail
            emitSnapshot()

            restartTask = Task { [weak self] in
                if delay > 0 {
                    try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
                }
                guard let self, !Task.isCancelled, !self.isStopping, self.process == nil else { return }
                self.spawnChild()
            }
            return
        }

        snapshot.isRestarting = false
        snapshot.restartLimitReached = true
        snapshot.errorMessage = detail ?? "Background service crashed repeatedly. Click Retry OkProxy to restart."
        emitSnapshot()
    }

    private func closeStdin() {
        if let handle = stdinHandle {
            try? handle.close()
            stdinHandle = nil
        }
    }

    private func emitSnapshot() {
        onSnapshotChange?(snapshot)
    }
}
