import Foundation

/// Read-only importer for preferences saved by the legacy `macos-client` app.
///
/// Never modifies or deletes `UserDefaults`. Returns `nil` when no legacy entry
/// exists so the Go backend's one-time `import-legacy` slot is not consumed by
/// an empty payload.
public enum LegacyPreferences {
    /// Key used by `macos-client/Sources/OkProxyClient/Core/AppSettings.swift`.
    public static let defaultsKey = "OkProxyClient.settings.v1"

    /// Never import the legacy `server` address by default so a fresh Go
    /// installation always uses the server embedded in its new `.okproxy`
    /// identity file rather than targeting an old server.
    public static let includeServerByDefault = false

    /// Tolerant representation of the old `AppSettings` JSON blob.
    private struct RawLegacySettings: Decodable {
        var server: String?
        var target: String?
        var multipath: Bool?
        var preserveHost: Bool?
        var domainsText: String?
        var startClientAutomatically: Bool?

        private enum CodingKeys: String, CodingKey {
            case server, target, multipath, preserveHost, domainsText, startClientAutomatically
        }

        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            server = try? container.decodeIfPresent(String.self, forKey: .server)
            target = try? container.decodeIfPresent(String.self, forKey: .target)
            multipath = try? container.decodeIfPresent(Bool.self, forKey: .multipath)
            preserveHost = try? container.decodeIfPresent(Bool.self, forKey: .preserveHost)
            domainsText = try? container.decodeIfPresent(String.self, forKey: .domainsText)
            startClientAutomatically = try? container.decodeIfPresent(Bool.self, forKey: .startClientAutomatically)
        }
    }

    /// Reads legacy preferences from `UserDefaults` without modifying it.
    /// Returns `nil` if the legacy key is absent or cannot be decoded as JSON.
    public static func load(
        from defaults: UserDefaults = .standard,
        includeServer: Bool = includeServerByDefault
    ) -> LegacyImportSettings? {
        guard let data = defaults.data(forKey: defaultsKey) else {
            return nil
        }
        return decode(from: data, includeServer: includeServer)
    }

    /// Reads legacy preferences directly from a plist file on disk, read-only.
    public static func load(
        fromPlistURL url: URL,
        includeServer: Bool = includeServerByDefault
    ) -> LegacyImportSettings? {
        guard let plistData = try? Data(contentsOf: url),
              let object = try? PropertyListSerialization.propertyList(from: plistData, format: nil),
              let dict = object as? [String: Any],
              let data = dict[defaultsKey] as? Data else {
            return nil
        }
        return decode(from: data, includeServer: includeServer)
    }

    /// Decodes the raw JSON blob stored under `OkProxyClient.settings.v1`.
    public static func decode(
        from data: Data,
        includeServer: Bool = includeServerByDefault
    ) -> LegacyImportSettings? {
        guard let raw = try? JSONDecoder().decode(RawLegacySettings.self, from: data) else {
            return nil
        }

        var settings = LegacyImportSettings()
        if includeServer, let server = trimmedNonEmpty(raw.server) {
            settings.server = server
        }
        if let target = trimmedNonEmpty(raw.target) {
            settings.target = target
        }
        let domains = parseDomains(raw.domainsText)
        if !domains.isEmpty {
            settings.domains = domains
        }
        if let preserveHost = raw.preserveHost {
            settings.preserveHost = preserveHost
        }
        if let multipath = raw.multipath {
            settings.multipath = multipath
        }
        if let autostart = raw.startClientAutomatically {
            settings.autostart = autostart
        }

        // Do not emit an all-empty payload if the blob had no recognizable keys.
        if settings == LegacyImportSettings() {
            return nil
        }
        return settings
    }

    /// Splits the old multiline `domainsText` field the same way `macos-client` did.
    public static func parseDomains(_ text: String?) -> [String] {
        guard let text else { return [] }
        return text
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    private static func trimmedNonEmpty(_ value: String?) -> String? {
        guard let value else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
}
