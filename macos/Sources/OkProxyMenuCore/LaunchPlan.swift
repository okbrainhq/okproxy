import Foundation

/// Parsed Info.plist metadata describing how a built macOS bundle runs its
/// embedded `okproxy app --menu` child cleanly alongside any legacy app.
public struct AppBundleMetadata: Equatable, Sendable {
    public let appName: String
    public let isDev: Bool
    public let stateDirectoryName: String
    public let defaultPort: Int
    public let importLegacy: Bool

    public init(
        appName: String,
        isDev: Bool,
        stateDirectoryName: String,
        defaultPort: Int,
        importLegacy: Bool
    ) {
        self.appName = appName
        self.isDev = isDev
        self.stateDirectoryName = stateDirectoryName
        self.defaultPort = defaultPort
        self.importLegacy = importLegacy
    }

    public static func from(infoDictionary: [String: Any]) -> AppBundleMetadata {
        let env = (infoDictionary["AppEnvironment"] as? String) ?? "dev"
        let isDev = (env == "dev")

        let defaultName = isDev ? "OkProxy Go Dev" : "OkProxy Go"
        let appName = nonEmptyString(infoDictionary["CFBundleDisplayName"])
            ?? nonEmptyString(infoDictionary["CFBundleName"])
            ?? defaultName

        let defaultStateDir = isDev ? ".okproxy-go-dev" : ".okproxy-go"
        let rawStateDir = nonEmptyString(infoDictionary["AppStateDirectoryName"])
        let stateDirectoryName: String
        if let rawStateDir,
           !rawStateDir.contains("/"),
           !rawStateDir.contains("\\"),
           rawStateDir != ".",
           rawStateDir != ".." {
            stateDirectoryName = rawStateDir
        } else {
            stateDirectoryName = defaultStateDir
        }

        let defaultPortFallback = isDev ? 4782 : 4781
        let parsedPort: Int?
        if let intPort = infoDictionary["AppPort"] as? Int {
            parsedPort = intPort
        } else if let numPort = infoDictionary["AppPort"] as? NSNumber {
            parsedPort = numPort.intValue
        } else if let strPort = infoDictionary["AppPort"] as? String {
            parsedPort = Int(strPort)
        } else {
            parsedPort = nil
        }
        let defaultPort = (parsedPort.map { (1...65535).contains($0) ? $0 : defaultPortFallback })
            ?? defaultPortFallback

        // Fail closed: unless Info.plist explicitly sets AppImportLegacy=true,
        // never read legacy UserDefaults or send import-legacy.
        let importLegacy: Bool
        if let boolVal = infoDictionary["AppImportLegacy"] as? Bool {
            importLegacy = boolVal
        } else {
            importLegacy = false
        }

        return AppBundleMetadata(
            appName: appName,
            isDev: isDev,
            stateDirectoryName: stateDirectoryName,
            defaultPort: defaultPort,
            importLegacy: importLegacy
        )
    }

    private static func nonEmptyString(_ raw: Any?) -> String? {
        guard let str = raw as? String else { return nil }
        let trimmed = str.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
}

/// Complete resolved launch plan for the AppKit shell and its Go child.
public struct LaunchPlan: Equatable, Sendable {
    public let metadata: AppBundleMetadata
    public let openUI: Bool
    public let printURL: Bool
    public let backendOverrideURL: URL?
    public let childArguments: [String]
    public let legacySettings: LegacyImportSettings?

    /// Resolves the effective home directory matching Go's `os.UserHomeDir()`:
    /// honors a non-empty `HOME` environment variable first, falling back to
    /// `FileManager.default.homeDirectoryForCurrentUser`.
    public static func resolveHomeDirectory(
        environment: [String: String] = ProcessInfo.processInfo.environment,
        fallback: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> URL {
        if let raw = environment["HOME"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !raw.isEmpty {
            return URL(fileURLWithPath: raw, isDirectory: true)
        }
        return fallback
    }

    public static func build(
        infoDictionary: [String: Any],
        homeDirectory: URL,
        arguments: [String],
        readDefaultLegacyPreferences: () -> LegacyImportSettings? = { LegacyPreferences.load(from: .standard) },
        readLegacyPlist: (URL) -> LegacyImportSettings? = { LegacyPreferences.load(fromPlistURL: $0) }
    ) -> LaunchPlan {
        let metadata = AppBundleMetadata.from(infoDictionary: infoDictionary)
        let isDev = metadata.isDev

        var openUI = false
        var printURL = false
        var disableLegacyImport = false
        var backendOverrideURL: URL?
        var legacyPlistOverrideURL: URL?
        var backendArgs: [String] = []

        var index = 0
        while index < arguments.count {
            let arg = arguments[index]
            // LaunchServices passes a process serial number argument on Finder/open launches.
            if arg.hasPrefix("-psn_") {
                index += 1
                continue
            }
            switch arg {
            case "--open-ui":
                openUI = true
            case "--print-url":
                printURL = true
            case "--no-legacy-import":
                disableLegacyImport = true
            case "--backend":
                if index + 1 < arguments.count {
                    if isDev {
                        backendOverrideURL = URL(fileURLWithPath: arguments[index + 1])
                    }
                    index += 1
                }
            case "--legacy-prefs-plist":
                if index + 1 < arguments.count {
                    if isDev {
                        legacyPlistOverrideURL = URL(fileURLWithPath: arguments[index + 1])
                    }
                    index += 1
                }
            default:
                backendArgs.append(arg)
            }
            index += 1
        }

        var childArgs = ["app", "--menu"]
        if isDev && !hasFlag(named: "--dev", in: backendArgs) {
            childArgs.append("--dev")
        }
        if !hasValueFlag(named: "--state-dir", in: backendArgs) {
            let statePath = homeDirectory.appendingPathComponent(metadata.stateDirectoryName, isDirectory: true).path
            childArgs.append(contentsOf: ["--state-dir", statePath])
        }
        if !hasValueFlag(named: "--port", in: backendArgs) {
            childArgs.append(contentsOf: ["--port", String(metadata.defaultPort)])
        }
        childArgs.append(contentsOf: backendArgs)

        let legacySettings: LegacyImportSettings?
        if disableLegacyImport {
            legacySettings = nil
        } else if let plistURL = legacyPlistOverrideURL {
            legacySettings = readLegacyPlist(plistURL)
        } else if metadata.importLegacy {
            legacySettings = readDefaultLegacyPreferences()
        } else {
            legacySettings = nil
        }

        return LaunchPlan(
            metadata: metadata,
            openUI: openUI,
            printURL: printURL,
            backendOverrideURL: backendOverrideURL,
            childArguments: childArgs,
            legacySettings: legacySettings
        )
    }

    private static func hasFlag(named flag: String, in args: [String]) -> Bool {
        let singleDash = String(flag.dropFirst())
        return args.contains { arg in
            arg == flag || arg == singleDash || arg.hasPrefix("\(flag)=") || arg.hasPrefix("\(singleDash)=")
        }
    }

    private static func hasValueFlag(named flag: String, in args: [String]) -> Bool {
        let singleDash = String(flag.dropFirst())
        return args.contains { arg in
            arg == flag || arg == singleDash || arg.hasPrefix("\(flag)=") || arg.hasPrefix("\(singleDash)=")
        }
    }
}
