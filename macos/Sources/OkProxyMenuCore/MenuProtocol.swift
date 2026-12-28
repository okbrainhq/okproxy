import Foundation

/// Wire protocol and presentation state for `okproxy app --menu`.
public enum MenuProtocol {
    /// Maximum line length accepted on `okproxy app --menu` stdin (64 KiB).
    public static let maxCommandLineBytes = 64 * 1024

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

public struct BackendEvent: Decodable, Equatable, Sendable {
    public let url: String?
    public let status: TunnelStatus?
    public let autostart: Bool?
    public let error: String?

    public init(
        url: String? = nil,
        status: TunnelStatus? = nil,
        autostart: Bool? = nil,
        error: String? = nil
    ) {
        self.url = url
        self.status = status
        self.autostart = autostart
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

    private enum CodingKeys: String, CodingKey {
        case cmd
        case value
        case settings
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

/// Snapshot of the backend supervisor exposed to the AppKit menu bar layer.
public struct ShellSnapshot: Equatable, Sendable {
    public var isBackendRunning: Bool
    public var isRestarting: Bool
    public var url: URL?
    public var status: TunnelStatus?
    public var autostart: Bool
    /// Last transient error line from the child or fatal supervisor error.
    public var errorMessage: String?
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
        errorMessage: String? = nil,
        lockedByAnotherInstance: Bool = false,
        restartLimitReached: Bool = false
    ) {
        self.isBackendRunning = isBackendRunning
        self.isRestarting = isRestarting
        self.url = url
        self.status = status
        self.autostart = autostart
        self.errorMessage = errorMessage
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
                quitTitle: quitActionTitle
            )
        }

        let iconState: MenuIconState
        let statusLine: String
        var noticeLine = cleanSingleLine(snapshot.errorMessage)
        let isActive = status.isTunnelActive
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
            if status.hasIdentity {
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
            canToggle = status.hasIdentity
        case .unknown(let raw):
            iconState = .stopped
            statusLine = raw.isEmpty ? "Unknown state" : raw.capitalized
            canToggle = status.hasIdentity
        }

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
            quitTitle: quitActionTitle
        )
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
