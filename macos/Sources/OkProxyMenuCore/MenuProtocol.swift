import Foundation

/// Wire protocol and presentation state for `okproxy app --menu`.
public enum MenuProtocol {
    /// Maximum line length accepted on `okproxy app --menu` stdin (64 KiB).
    public static let maxCommandLineBytes = 64 * 1024

    /// Maximum status line length accepted from `okproxy app --menu` stdout (2 MiB,
    /// sized to accommodate up to 64 registered client keys with full metadata).
    public static let maxStatusLineBytes = 2 * 1024 * 1024

    /// Plain-words message shown when a stdout status line exceeds `maxStatusLineBytes`.
    public static func oversizedStatusMessage(limitBytes: Int = maxStatusLineBytes) -> String {
        let sizeText: String
        if limitBytes >= 1024 * 1024 && limitBytes % (1024 * 1024) == 0 {
            sizeText = "\(limitBytes / (1024 * 1024)) MiB"
        } else if limitBytes >= 1024 && limitBytes % 1024 == 0 {
            sizeText = "\(limitBytes / 1024) KiB"
        } else {
            sizeText = "\(limitBytes) bytes"
        }
        return "Status update from OkProxy is too large for the menu (over \(sizeText)). Open settings to manage keys."
    }

    /// Returns true when a backend error indicates a missing local target or
    /// directs the user to open the settings page.
    public static func errorNeedsSettings(_ message: String, pendingUseHadNoTarget: Bool = false) -> Bool {
        let low = message.lowercased()
        if low.contains("open settings") || low.contains("local target") {
            return true
        }
        if pendingUseHadNoTarget && low.contains("target") {
            return true
        }
        return false
    }

    /// Returns the preferred starting directory for the native key file picker:
    /// `~/.okproxy-keys` if it exists as a directory, otherwise `homeDirectory`.
    /// Never probes Downloads, Desktop, or Documents so macOS does not raise a
    /// folder permission prompt.
    public static func defaultKeyPickerDirectory(
        homeDirectory: URL,
        fileManager: FileManager = .default
    ) -> URL {
        let keysDir = homeDirectory.appendingPathComponent(".okproxy-keys", isDirectory: true)
        var isDir: ObjCBool = false
        if fileManager.fileExists(atPath: keysDir.path, isDirectory: &isDir), isDir.boolValue {
            return keysDir
        }
        return homeDirectory
    }

    /// Validates that a URL emitted by the Go child is an HTTP loopback URL.
    public static func validatedLoopbackURL(_ raw: String) -> URL? {
        guard let url = URL(string: raw),
              url.scheme == "http",
              url.host == "127.0.0.1",
              let port = url.port,
              port > 0 else {
            return nil
        }
        return url
    }

    /// Parses Go's RFC 3339 timestamps, which may carry 0..9 fractional digits
    /// and either `Z` or a numeric timezone offset (`+05:30`).
    public static func parseRFC3339(_ value: String) -> Date? {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        // ISO8601DateFormatter only accepts up to 3 fractional digits cleanly on
        // some Darwin versions, so normalize >3 fractional digits to milliseconds.
        let normalized = normalizeFractionalSeconds(trimmed)

        let withFraction = ISO8601DateFormatter()
        withFraction.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = withFraction.date(from: normalized) {
            return date
        }

        let plain = ISO8601DateFormatter()
        plain.formatOptions = [.withInternetDateTime]
        return plain.date(from: trimmed)
    }

    private static func normalizeFractionalSeconds(_ raw: String) -> String {
        guard let dot = raw.firstIndex(of: ".") else { return raw }
        let afterDot = raw.index(after: dot)
        var endFrac = afterDot
        while endFrac < raw.endIndex, raw[endFrac].isNumber {
            endFrac = raw.index(after: endFrac)
        }
        let frac = raw[afterDot..<endFrac]
        guard !frac.isEmpty else { return raw }
        let ms: String
        if frac.count >= 3 {
            ms = String(frac.prefix(3))
        } else {
            ms = String(frac) + String(repeating: "0", count: 3 - frac.count)
        }
        return "\(raw[..<dot]).\(ms)\(raw[endFrac...])"
    }

    /// Encodes a command as a single newline-terminated UTF-8 JSON line.
    public static func encodeCommand(_ command: MenuCommand) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        var data = try encoder.encode(command)
        data.append(0x0A)
        guard data.count <= maxCommandLineBytes else {
            throw MenuProtocolError.commandTooLarge(data.count)
        }
        return data
    }

    /// Decodes a single stdout JSON line from `okproxy app --menu`.
    public static func decodeEvent(from line: Data) throws -> BackendEvent {
        try JSONDecoder().decode(BackendEvent.self, from: line)
    }
}

public enum MenuProtocolError: Error, Equatable {
    case commandTooLarge(Int)
    case backendNotRunning
}

/// Framed result emitted by `LineFramer` for newline-delimited stdout streams.
public enum FramedLine: Equatable, Sendable {
    case line(Data)
    case tooLarge(limit: Int)
}

/// Streaming O(N) newline framer bounded to `maxLineBytes` per line.
/// Lines up to `maxLineBytes` bytes (excluding `\n`) are delivered intact;
/// lines exceeding the limit are discarded until the next newline and reported
/// once via `.tooLarge`, after which normal framing resumes.
public struct LineFramer: Sendable {
    public let maxLineBytes: Int
    private var buffer = Data()
    private var discardingOverlong = false

    public init(maxLineBytes: Int = MenuProtocol.maxStatusLineBytes) {
        self.maxLineBytes = maxLineBytes
    }

    public mutating func append(_ chunk: Data) -> [FramedLine] {
        var results: [FramedLine] = []
        var cursor = chunk.startIndex

        while cursor < chunk.endIndex {
            let nl = chunk[cursor...].firstIndex(of: 0x0A)

            if discardingOverlong {
                if let nl {
                    discardingOverlong = false
                    cursor = chunk.index(after: nl)
                } else {
                    break
                }
                continue
            }

            if let nl {
                let segment = chunk[cursor..<nl]
                let totalCount = buffer.count + segment.count
                if totalCount > maxLineBytes {
                    buffer = Data()
                    results.append(.tooLarge(limit: maxLineBytes))
                } else if buffer.isEmpty {
                    if !segment.isEmpty {
                        results.append(.line(Data(segment)))
                    }
                } else {
                    buffer.append(segment)
                    results.append(.line(buffer))
                    buffer = Data()
                }
                cursor = chunk.index(after: nl)
            } else {
                let segment = chunk[cursor...]
                if buffer.count + segment.count > maxLineBytes {
                    buffer = Data()
                    discardingOverlong = true
                    results.append(.tooLarge(limit: maxLineBytes))
                } else {
                    buffer.append(segment)
                }
                break
            }
        }
        return results
    }

    public mutating func finish() -> [FramedLine] {
        guard !discardingOverlong, !buffer.isEmpty else {
            buffer = Data()
            discardingOverlong = false
            return []
        }
        let trailing = buffer
        buffer = Data()
        return [.line(trailing)]
    }
}

public struct TunnelLane: Codable, Equatable, Sendable {
    public let name: String
    public let state: String
    public let since: String?
    public let rttMs: Double?

    public init(name: String, state: String, since: String? = nil, rttMs: Double? = nil) {
        self.name = name
        self.state = state
        self.since = since
        self.rttMs = rttMs
    }
}

public enum TunnelState: Equatable, Sendable {
    case connecting
    case connected
    case reconnecting
    case stopped
    case failed
    case unknown(String)

    public init(raw: String) {
        switch raw {
        case "connecting": self = .connecting
        case "connected": self = .connected
        case "reconnecting": self = .reconnecting
        case "stopped": self = .stopped
        case "failed": self = .failed
        default: self = .unknown(raw)
        }
    }
}

public struct TunnelStatus: Codable, Equatable, Sendable {
    public let v: Int?
    public let state: String
    public let error: String?
    public let since: String?
    public let reconnects: Int?
    public let server: String?
    public let target: String?
    public let name: String?
    public let domains: [String]?
    public let certExpires: String?
    public let lanes: [TunnelLane]?
    public let activeStreams: Int?
    public let bytesIn: UInt64?
    public let bytesOut: UInt64?

    public init(
        v: Int? = 1,
        state: String,
        error: String? = nil,
        since: String? = nil,
        reconnects: Int? = 0,
        server: String? = nil,
        target: String? = nil,
        name: String? = nil,
        domains: [String]? = nil,
        certExpires: String? = nil,
        lanes: [TunnelLane]? = nil,
        activeStreams: Int? = nil,
        bytesIn: UInt64? = nil,
        bytesOut: UInt64? = nil
    ) {
        self.v = v
        self.state = state
        self.error = error
        self.since = since
        self.reconnects = reconnects
        self.server = server
        self.target = target
        self.name = name
        self.domains = domains
        self.certExpires = certExpires
        self.lanes = lanes
        self.activeStreams = activeStreams
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
    }

    public var tunnelState: TunnelState {
        TunnelState(raw: state)
    }

    /// `okproxy app` does not send a separate `hasIdentity` flag; an empty
    /// `name` while stopped or failed means no usable identity is installed.
    public var hasIdentity: Bool {
        !(name ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    public var connectedLaneCount: Int {
        (lanes ?? []).filter { $0.state == "connected" }.count
    }

    public var isTunnelActive: Bool {
        switch tunnelState {
        case .connecting, .connected, .reconnecting:
            return true
        case .stopped, .failed, .unknown:
            return false
        }
    }
}

public struct IdentityKey: Codable, Equatable, Sendable {
    public let algorithm: String
    public let fingerprint: String

    public init(algorithm: String, fingerprint: String) {
        self.algorithm = algorithm
        self.fingerprint = fingerprint
    }

    private enum CodingKeys: String, CodingKey {
        case algorithm
        case fingerprint
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.algorithm = try c.decodeIfPresent(String.self, forKey: .algorithm) ?? ""
        self.fingerprint = try c.decodeIfPresent(String.self, forKey: .fingerprint) ?? ""
    }
}

public struct IdentityEntry: Codable, Equatable, Sendable {
    public let id: String
    public let path: String
    public let managed: Bool
    public let active: Bool
    public let state: String
    public let error: String
    public let name: String
    public let server: String
    public let target: String
    public let domains: [String]
    public let expires: String
    public let serial: String
    public let keys: [IdentityKey]
    public let serverState: String

    public init(
        id: String,
        path: String = "",
        managed: Bool = false,
        active: Bool = false,
        state: String = "ok",
        error: String = "",
        name: String = "",
        server: String = "",
        target: String = "",
        domains: [String] = [],
        expires: String = "",
        serial: String = "",
        keys: [IdentityKey] = [],
        serverState: String = "unchecked"
    ) {
        self.id = id
        self.path = path
        self.managed = managed
        self.active = active
        self.state = state
        self.error = error
        self.name = name
        self.server = server
        self.target = target
        self.domains = domains
        self.expires = expires
        self.serial = serial
        self.keys = keys
        self.serverState = serverState
    }

    private enum CodingKeys: String, CodingKey {
        case id
        case path
        case managed
        case active
        case state
        case error
        case name
        case server
        case target
        case domains
        case expires
        case serial
        case keys
        case serverState
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decodeIfPresent(String.self, forKey: .id) ?? ""
        self.path = try c.decodeIfPresent(String.self, forKey: .path) ?? ""
        self.managed = try c.decodeIfPresent(Bool.self, forKey: .managed) ?? false
        self.active = try c.decodeIfPresent(Bool.self, forKey: .active) ?? false
        self.state = try c.decodeIfPresent(String.self, forKey: .state) ?? "ok"
        self.error = try c.decodeIfPresent(String.self, forKey: .error) ?? ""
        self.name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        self.server = try c.decodeIfPresent(String.self, forKey: .server) ?? ""
        self.target = try c.decodeIfPresent(String.self, forKey: .target) ?? ""
        self.domains = try c.decodeIfPresent([String].self, forKey: .domains) ?? []
        self.expires = try c.decodeIfPresent(String.self, forKey: .expires) ?? ""
        self.serial = try c.decodeIfPresent(String.self, forKey: .serial) ?? ""
        self.keys = try c.decodeIfPresent([IdentityKey].self, forKey: .keys) ?? []
        self.serverState = try c.decodeIfPresent(String.self, forKey: .serverState) ?? "unchecked"
    }

    public var displayName: String {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedName.isEmpty {
            return trimmedName
        }
        let trimmedPath = path.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedPath.isEmpty {
            let base = URL(fileURLWithPath: trimmedPath).lastPathComponent
            if !base.isEmpty {
                return base
            }
        }
        let trimmedID = id.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedID.isEmpty {
            return trimmedID
        }
        return "Client key"
    }

    public var isUsable: Bool {
        state == "ok" && !id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    public var hasTarget: Bool {
        !target.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    /// Short plain-words reason why this key cannot be selected in the menu.
    public var unusableShortReason: String? {
        if isUsable {
            return nil
        }
        if id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return "unusable"
        }
        let lowErr = error.lowercased()
        switch state {
        case "missing":
            return "file not found"
        case "expired":
            return "expired"
        case "insecure":
            if lowErr.contains("symbolic link") {
                return "symlink not allowed"
            }
            if lowErr.contains("permission denied") {
                return "permission denied"
            }
            if lowErr.contains("chmod 600") || lowErr.contains("group or others") {
                return "permissions too open"
            }
            if lowErr.contains("not owned") {
                return "wrong owner"
            }
            return "insecure permissions"
        case "invalid":
            if lowErr.contains("server identity") {
                return "server key, not client"
            }
            if lowErr.contains("too large") {
                return "file too large"
            }
            if lowErr.contains("not a regular file") {
                return "not a regular file"
            }
            if lowErr.contains("different certificate authority") || lowErr.contains("now contains client") {
                return "wrong client file"
            }
            return "invalid file"
        default:
            let trimmed = state.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? "unusable" : trimmed
        }
    }
}

public struct BackendEvent: Decodable, Equatable, Sendable {
    public let url: String?
    public let status: TunnelStatus?
    public let autostart: Bool?
    public let identities: [IdentityEntry]?
    public let error: String?

    public init(
        url: String? = nil,
        status: TunnelStatus? = nil,
        autostart: Bool? = nil,
        identities: [IdentityEntry]? = nil,
        error: String? = nil
    ) {
        self.url = url
        self.status = status
        self.autostart = autostart
        self.identities = identities
        self.error = error
    }
}

public struct LegacyImportSettings: Codable, Equatable, Sendable {
    public var server: String?
    public var target: String?
    public var domains: [String]?
    public var preserveHost: Bool?
    public var multipath: Bool?
    public var autostart: Bool?

    public init(
        server: String? = nil,
        target: String? = nil,
        domains: [String]? = nil,
        preserveHost: Bool? = nil,
        multipath: Bool? = nil,
        autostart: Bool? = nil
    ) {
        self.server = server
        self.target = target
        self.domains = domains
        self.preserveHost = preserveHost
        self.multipath = multipath
        self.autostart = autostart
    }
}

public enum MenuCommand: Equatable, Sendable, Encodable {
    case start
    case stop
    case autostart(Bool)
    case importLegacy(LegacyImportSettings)
    case addIdentity(path: String)
    case useIdentity(id: String, target: String? = nil)
    case removeIdentity(id: String)

    private enum CodingKeys: String, CodingKey {
        case cmd
        case value
        case settings
        case path
        case id
        case target
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .start:
            try container.encode("start", forKey: .cmd)
        case .stop:
            try container.encode("stop", forKey: .cmd)
        case .autostart(let enabled):
            try container.encode("autostart", forKey: .cmd)
            try container.encode(enabled, forKey: .value)
        case .importLegacy(let settings):
            try container.encode("import-legacy", forKey: .cmd)
            try container.encode(settings, forKey: .settings)
        case .addIdentity(let path):
            try container.encode("add-identity", forKey: .cmd)
            try container.encode(path, forKey: .path)
        case .useIdentity(let id, let target):
            try container.encode("use-identity", forKey: .cmd)
            try container.encode(id, forKey: .id)
            if let target, !target.isEmpty {
                try container.encode(target, forKey: .target)
            }
        case .removeIdentity(let id):
            try container.encode("remove-identity", forKey: .cmd)
            try container.encode(id, forKey: .id)
        }
    }
}

/// Visual state for the menu bar icon.
public enum MenuIconState: Equatable, Sendable {
    case starting
    case connected
    case connecting
    case stopped
    case failed
}

/// One rendered row in the "Client Key" submenu.
public struct ClientKeyMenuItem: Equatable, Sendable {
    public let id: String
    public let title: String
    public let toolTip: String?
    public let isChecked: Bool
    public let isEnabled: Bool
    public let isActive: Bool
    public let hasTarget: Bool

    public init(
        id: String,
        title: String,
        toolTip: String? = nil,
        isChecked: Bool,
        isEnabled: Bool,
        isActive: Bool,
        hasTarget: Bool
    ) {
        self.id = id
        self.title = title
        self.toolTip = toolTip
        self.isChecked = isChecked
        self.isEnabled = isEnabled
        self.isActive = isActive
        self.hasTarget = hasTarget
    }
}

/// Pending menu-initiated client key command awaiting either a status update
/// or a backend error line.
public enum PendingKeyAction: Equatable, Sendable {
    case addIdentity(path: String)
    case useIdentity(id: String, hadNoTarget: Bool)
}

/// Plain-words alert presentation for client key menu errors.
public struct KeyErrorAlert: Equatable, Sendable {
    public let title: String
    public let message: String
    public let offerOpenSettings: Bool

    public init(title: String, message: String, offerOpenSettings: Bool) {
        self.title = title
        self.message = message
        self.offerOpenSettings = offerOpenSettings
    }
}

/// Tracks pending `add-identity` / `use-identity` menu actions so backend error
/// lines trigger clear plain-words alerts (and an "Open Settings" offer when a
/// switch is refused because the key has no local target).
public struct KeyActionTracker: Equatable, Sendable {
    public private(set) var pending: PendingKeyAction?

    public init() {}

    public mutating func beginAddIdentity(path: String) {
        pending = .addIdentity(path: normalizePath(path))
    }

    public mutating func beginUseIdentity(id: String, hadNoTarget: Bool) {
        pending = .useIdentity(id: id, hadNoTarget: hadNoTarget)
    }

    public mutating func reset() {
        pending = nil
    }

    public mutating func handleStatusUpdate(identities: [IdentityEntry]) {
        guard let pending else { return }
        switch pending {
        case .addIdentity(let expectedPath):
            if identities.contains(where: { normalizePath($0.path) == expectedPath }) {
                self.pending = nil
            }
        case .useIdentity(let expectedID, _):
            if identities.contains(where: { $0.id == expectedID && $0.active }) {
                self.pending = nil
            }
        }
    }

    public mutating func handleBackendError(_ rawMessage: String, hasSettingsURL: Bool) -> KeyErrorAlert? {
        let message = rawMessage.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !message.isEmpty else { return nil }

        if let current = pending {
            pending = nil
            switch current {
            case .addIdentity:
                let needsSettings = MenuProtocol.errorNeedsSettings(message)
                return KeyErrorAlert(
                    title: "Could not add key file",
                    message: message,
                    offerOpenSettings: needsSettings && hasSettingsURL
                )
            case .useIdentity(_, let hadNoTarget):
                let needsSettings = MenuProtocol.errorNeedsSettings(message, pendingUseHadNoTarget: hadNoTarget)
                return KeyErrorAlert(
                    title: needsSettings ? "Set a local target first" : "Could not switch client key",
                    message: message,
                    offerOpenSettings: needsSettings && hasSettingsURL
                )
            }
        }

        if MenuProtocol.errorNeedsSettings(message) {
            return KeyErrorAlert(
                title: "Set a local target first",
                message: message,
                offerOpenSettings: hasSettingsURL
            )
        }
        return nil
    }

    public mutating func handleSendFailure(for action: PendingKeyAction, error: Error?) -> KeyErrorAlert {
        pending = nil
        let title: String
        switch action {
        case .addIdentity:
            title = "Could not add key file"
        case .useIdentity:
            title = "Could not switch client key"
        }
        let message: String
        if let protoErr = error as? MenuProtocolError, case .commandTooLarge = protoErr {
            message = "The selected file path is too long to send to OkProxy."
        } else {
            message = "OkProxy background service is not running. Try again once it has started."
        }
        return KeyErrorAlert(title: title, message: message, offerOpenSettings: false)
    }

    private func normalizePath(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        return URL(fileURLWithPath: trimmed).standardizedFileURL.path
    }
}

/// Snapshot of the backend supervisor exposed to the AppKit menu bar layer.
public struct ShellSnapshot: Equatable, Sendable {
    public var isBackendRunning: Bool
    public var isRestarting: Bool
    public var url: URL?
    public var status: TunnelStatus?
    public var autostart: Bool
    /// Registered client keys from the latest status line (empty if omitted).
    public var identities: [IdentityEntry]
    /// Last transient error line from the child or fatal supervisor error.
    public var errorMessage: String?
    /// Non-nil when the latest stdout status line exceeded `maxStatusLineBytes`.
    public var protocolError: String?
    /// True when the child exited with code 3 (`app.lock` held).
    public var lockedByAnotherInstance: Bool
    /// True when crash-restart limit was exhausted and user retry is required.
    public var restartLimitReached: Bool

    public init(
        isBackendRunning: Bool = false,
        isRestarting: Bool = false,
        url: URL? = nil,
        status: TunnelStatus? = nil,
        autostart: Bool = false,
        identities: [IdentityEntry] = [],
        errorMessage: String? = nil,
        protocolError: String? = nil,
        lockedByAnotherInstance: Bool = false,
        restartLimitReached: Bool = false
    ) {
        self.isBackendRunning = isBackendRunning
        self.isRestarting = isRestarting
        self.url = url
        self.status = status
        self.autostart = autostart
        self.identities = identities
        self.errorMessage = errorMessage
        self.protocolError = protocolError
        self.lockedByAnotherInstance = lockedByAnotherInstance
        self.restartLimitReached = restartLimitReached
    }
}

/// Derived plain-words presentation for the menu bar icon and menu items.
public struct MenuPresentation: Equatable, Sendable {
    public let headerTitle: String
    public let iconState: MenuIconState
    public let statusLine: String
    public let noticeLine: String?
    public let accessibilityLabel: String
    public let openTitle: String
    public let canOpen: Bool
    public let toggleTitle: String
    public let canToggle: Bool
    public let isTunnelActive: Bool
    public let autostartChecked: Bool
    public let canToggleAutostart: Bool
    public let canOpenClientKeyMenu: Bool
    public let canAddKeyFile: Bool
    public let clientKeyItems: [ClientKeyMenuItem]
    public let clientKeyEmptyTitle: String
    public let quitTitle: String

    public static func from(_ snapshot: ShellSnapshot, appName: String) -> MenuPresentation {
        let openActionTitle = "Open \(appName)"
        let retryActionTitle = "Retry \(appName)"
        let quitActionTitle = "Quit \(appName)"

        if snapshot.lockedByAnotherInstance {
            let detail = cleanSingleLine(snapshot.errorMessage) ?? "Another \(appName) instance is already running."
            return MenuPresentation(
                headerTitle: appName,
                iconState: .failed,
                statusLine: "Already running",
                noticeLine: detail,
                accessibilityLabel: "\(appName): Already running",
                openTitle: retryActionTitle,
                canOpen: true,
                toggleTitle: "Start",
                canToggle: false,
                isTunnelActive: false,
                autostartChecked: false,
                canToggleAutostart: false,
                canOpenClientKeyMenu: false,
                canAddKeyFile: false,
                clientKeyItems: [],
                clientKeyEmptyTitle: "Unavailable",
                quitTitle: quitActionTitle
            )
        }

        if !snapshot.isBackendRunning {
            if snapshot.isRestarting {
                return MenuPresentation(
                    headerTitle: appName,
                    iconState: .connecting,
                    statusLine: "Restarting…",
                    noticeLine: cleanSingleLine(snapshot.errorMessage),
                    accessibilityLabel: "\(appName): Restarting",
                    openTitle: openActionTitle,
                    canOpen: false,
                    toggleTitle: "Start",
                    canToggle: false,
                    isTunnelActive: false,
                    autostartChecked: snapshot.autostart,
                    canToggleAutostart: false,
                    canOpenClientKeyMenu: false,
                    canAddKeyFile: false,
                    clientKeyItems: [],
                    clientKeyEmptyTitle: "Unavailable",
                    quitTitle: quitActionTitle
                )
            }
            if snapshot.errorMessage != nil || snapshot.restartLimitReached {
                let detail = cleanSingleLine(snapshot.errorMessage)
                    ?? "Background service stopped."
                return MenuPresentation(
                    headerTitle: appName,
                    iconState: .failed,
                    statusLine: "Service stopped",
                    noticeLine: detail,
                    accessibilityLabel: "\(appName): Service stopped",
                    openTitle: retryActionTitle,
                    canOpen: true,
                    toggleTitle: "Start",
                    canToggle: false,
                    isTunnelActive: false,
                    autostartChecked: false,
                    canToggleAutostart: false,
                    canOpenClientKeyMenu: false,
                    canAddKeyFile: false,
                    clientKeyItems: [],
                    clientKeyEmptyTitle: "Unavailable",
                    quitTitle: quitActionTitle
                )
            }
            return MenuPresentation(
                headerTitle: appName,
                iconState: .starting,
                statusLine: "Starting…",
                noticeLine: nil,
                accessibilityLabel: "\(appName): Starting",
                openTitle: openActionTitle,
                canOpen: false,
                toggleTitle: "Start",
                canToggle: false,
                isTunnelActive: false,
                autostartChecked: false,
                canToggleAutostart: false,
                canOpenClientKeyMenu: false,
                canAddKeyFile: false,
                clientKeyItems: [],
                clientKeyEmptyTitle: "Starting…",
                quitTitle: quitActionTitle
            )
        }

        if let protoErr = cleanSingleLine(snapshot.protocolError) {
            return MenuPresentation(
                headerTitle: appName,
                iconState: .failed,
                statusLine: "Status update too large",
                noticeLine: protoErr,
                accessibilityLabel: "\(appName): Status update too large",
                openTitle: openActionTitle,
                canOpen: snapshot.url != nil,
                toggleTitle: "Start",
                canToggle: false,
                isTunnelActive: false,
                autostartChecked: snapshot.autostart,
                canToggleAutostart: false,
                canOpenClientKeyMenu: true,
                canAddKeyFile: false,
                clientKeyItems: [],
                clientKeyEmptyTitle: "Open settings to manage keys",
                quitTitle: quitActionTitle
            )
        }

        guard let status = snapshot.status else {
            return MenuPresentation(
                headerTitle: appName,
                iconState: .starting,
                statusLine: "Starting…",
                noticeLine: cleanSingleLine(snapshot.errorMessage),
                accessibilityLabel: "\(appName): Starting",
                openTitle: openActionTitle,
                canOpen: snapshot.url != nil,
                toggleTitle: "Start",
                canToggle: false,
                isTunnelActive: false,
                autostartChecked: snapshot.autostart,
                canToggleAutostart: false,
                canOpenClientKeyMenu: false,
                canAddKeyFile: false,
                clientKeyItems: [],
                clientKeyEmptyTitle: "Starting…",
                quitTitle: quitActionTitle
            )
        }

        let iconState: MenuIconState
        let statusLine: String
        var noticeLine = cleanSingleLine(snapshot.errorMessage)
        let isActive = status.isTunnelActive
        let hasUsableIdentity = status.hasIdentity
            || snapshot.identities.contains { $0.active && $0.isUsable }
        let canToggle: Bool

        switch status.tunnelState {
        case .connected:
            iconState = .connected
            let lanes = status.connectedLaneCount
            if lanes > 1 {
                statusLine = "Connected (\(lanes) lanes)"
            } else {
                statusLine = "Connected"
            }
            canToggle = true
        case .connecting:
            iconState = .connecting
            statusLine = "Connecting…"
            canToggle = true
        case .reconnecting:
            iconState = .connecting
            statusLine = "Reconnecting…"
            canToggle = true
        case .stopped:
            iconState = .stopped
            if hasUsableIdentity {
                statusLine = "Stopped"
                canToggle = true
            } else {
                statusLine = "Not set up"
                canToggle = false
            }
        case .failed:
            iconState = .failed
            let errText = cleanSingleLine(status.error)
            if let errText {
                statusLine = "Connection failed"
                if noticeLine == nil {
                    noticeLine = errText
                }
            } else {
                statusLine = "Connection failed"
            }
            canToggle = hasUsableIdentity
        case .unknown(let raw):
            iconState = .stopped
            statusLine = raw.isEmpty ? "Unknown state" : raw.capitalized
            canToggle = hasUsableIdentity
        }

        let keyItems = buildClientKeyMenuItems(snapshot.identities)

        return MenuPresentation(
            headerTitle: appName,
            iconState: iconState,
            statusLine: statusLine,
            noticeLine: noticeLine,
            accessibilityLabel: "\(appName): \(statusLine)",
            openTitle: openActionTitle,
            canOpen: snapshot.url != nil,
            toggleTitle: isActive ? "Stop" : "Start",
            canToggle: canToggle,
            isTunnelActive: isActive,
            autostartChecked: snapshot.autostart,
            canToggleAutostart: true,
            canOpenClientKeyMenu: true,
            canAddKeyFile: true,
            clientKeyItems: keyItems,
            clientKeyEmptyTitle: "No key files registered",
            quitTitle: quitActionTitle
        )
    }

    private static func buildClientKeyMenuItems(_ entries: [IdentityEntry]) -> [ClientKeyMenuItem] {
        guard !entries.isEmpty else { return [] }

        var nameCounts: [String: Int] = [:]
        for entry in entries {
            nameCounts[entry.displayName, default: 0] += 1
        }

        return entries.map { entry in
            var label = entry.displayName
            if (nameCounts[label] ?? 0) > 1 {
                if entry.managed {
                    label += " (imported)"
                } else if !entry.path.isEmpty {
                    let base = URL(fileURLWithPath: entry.path).lastPathComponent
                    if !base.isEmpty && base != label {
                        label += " (\(base))"
                    }
                }
            }

            let usable = entry.isUsable
            let title: String
            if let reason = entry.unusableShortReason {
                title = "\(label) — \(reason)"
            } else if entry.hasTarget {
                title = "\(label) — \(entry.target.trimmingCharacters(in: .whitespacesAndNewlines))"
            } else {
                title = label
            }

            var tipParts: [String] = []
            if !entry.path.isEmpty {
                tipParts.append(entry.managed ? "\(entry.path) (imported copy)" : entry.path)
            } else if entry.managed {
                tipParts.append("Imported copy")
            }
            if entry.hasTarget {
                tipParts.append("Local target: \(entry.target.trimmingCharacters(in: .whitespacesAndNewlines))")
            } else {
                tipParts.append("Local target: not set")
            }
            if entry.serverState == "refused" {
                tipParts.append("Server refused this key")
            }
            if !entry.error.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                tipParts.append(entry.error.trimmingCharacters(in: .whitespacesAndNewlines))
            }

            return ClientKeyMenuItem(
                id: entry.id,
                title: title,
                toolTip: tipParts.isEmpty ? nil : tipParts.joined(separator: "\n"),
                isChecked: entry.active,
                isEnabled: usable,
                isActive: entry.active,
                hasTarget: entry.hasTarget
            )
        }
    }

    private static func cleanSingleLine(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let squashed = raw
            .replacingOccurrences(of: "\r\n", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !squashed.isEmpty else { return nil }
        if squashed.count > 120 {
            return String(squashed.prefix(119)) + "…"
        }
        return squashed
    }
}
