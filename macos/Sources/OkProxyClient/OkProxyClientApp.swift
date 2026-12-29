import AppKit
import Darwin
import Foundation
import OkProxyMenuCore
import UniformTypeIdentifiers

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private var supervisor: ChildSupervisor?
    private var menuBar: MenuBarController?
    private var signalSources: [DispatchSourceSignal] = []
    private var isTerminating = false
    private var openOnNextURL = false
    private var printURL = false
    private var homeDirectory = LaunchPlan.resolveHomeDirectory()
    private var keyActions = KeyActionTracker()
    private var isPresentingKeyPicker = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        signal(SIGPIPE, SIG_IGN)
        installSignalHandlers()

        homeDirectory = LaunchPlan.resolveHomeDirectory()
        let plan = LaunchPlan.build(
            infoDictionary: Bundle.main.infoDictionary ?? [:],
            homeDirectory: homeDirectory,
            arguments: Array(CommandLine.arguments.dropFirst())
        )
        openOnNextURL = plan.openUI
        printURL = plan.printURL

        let backendURL = plan.backendOverrideURL ?? OkProxyClientEntry.bundledBackendURL
        let supervisor = ChildSupervisor(
            config: ChildConfiguration(
                executableURL: backendURL,
                arguments: plan.childArguments,
                legacySettings: plan.legacySettings
            )
        )
        self.supervisor = supervisor

        let menuBar = MenuBarController(
            appName: plan.metadata.appName,
            isDev: plan.metadata.isDev,
            getSnapshot: { [weak supervisor] in supervisor?.snapshot ?? ShellSnapshot() },
            onOpen: { [weak self] in self?.openDashboard() },
            onRetry: { [weak self] in
                self?.openOnNextURL = true
                self?.supervisor?.retry()
            },
            onToggleTunnel: { [weak supervisor] isActive in
                _ = supervisor?.send(isActive ? .stop : .start)
            },
            onToggleAutostart: { [weak supervisor] enabled in
                _ = supervisor?.send(.autostart(enabled))
            },
            onAddKeyFile: { [weak self] in
                self?.presentAddKeyFilePicker()
            },
            onSelectClientKey: { [weak self] item in
                self?.selectClientKey(item)
            }
        )
        self.menuBar = menuBar

        supervisor.onSnapshotChange = { [weak self] snapshot in
            guard let self else { return }
            if !snapshot.isBackendRunning {
                self.keyActions.reset()
            } else {
                self.keyActions.handleStatusUpdate(identities: snapshot.identities)
            }
            self.menuBar?.refresh()
        }
        supervisor.onBackendError = { [weak self] message in
            guard let self else { return }
            let hasURL = self.supervisor?.snapshot.url != nil
            if let alert = self.keyActions.handleBackendError(message, hasSettingsURL: hasURL) {
                self.presentKeyErrorAlert(alert)
            }
        }
        supervisor.onReadyURL = { [weak self] url in
            guard let self else { return }
            if self.printURL {
                FileHandle.standardOutput.write(Data("OKPROXY_URL=\(url.absoluteString)\n".utf8))
            }
            if self.openOnNextURL {
                self.openOnNextURL = false
                NSWorkspace.shared.open(url)
            }
        }

        supervisor.start()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard let supervisor else {
            return .terminateNow
        }
        guard supervisor.isRunning else {
            supervisor.terminateImmediatelyIfRunning()
            return .terminateNow
        }
        if !isTerminating {
            isTerminating = true
            Task { @MainActor in
                await supervisor.stop()
                sender.reply(toApplicationShouldTerminate: true)
            }
        }
        return .terminateLater
    }

    func applicationWillTerminate(_ notification: Notification) {
        supervisor?.terminateImmediatelyIfRunning()
    }

    private func installSignalHandlers() {
        // Dispatch signal sources on a background queue and hop to the main
        // CFRunLoop (NOT DispatchQueue.main) before calling NSApp.terminate.
        // Calling NSApp.terminate inside _dispatch_main_queue_drain deadlocks
        // MainActor / DispatchQueue.main when applicationShouldTerminate returns
        // .terminateLater and enters AppKit's nested event loop.
        let signalQueue = DispatchQueue.global(qos: .userInitiated)
        for sig in [SIGTERM, SIGINT] {
            signal(sig, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: sig, queue: signalQueue)
            source.setEventHandler {
                let mainLoop = CFRunLoopGetMain()
                CFRunLoopPerformBlock(mainLoop, CFRunLoopMode.commonModes.rawValue) {
                    MainActor.assumeIsolated {
                        NSApp.terminate(nil)
                    }
                }
                CFRunLoopWakeUp(mainLoop)
            }
            source.resume()
            signalSources.append(source)
        }
    }

    private func openDashboard() {
        guard let url = supervisor?.snapshot.url else {
            NSSound.beep()
            return
        }
        if !NSWorkspace.shared.open(url) {
            NSSound.beep()
        }
    }

    private func presentAddKeyFilePicker() {
        guard !isPresentingKeyPicker else { return }
        guard let supervisor, supervisor.snapshot.isBackendRunning else {
            presentKeyErrorAlert(
                keyActions.handleSendFailure(for: .addIdentity(path: ""), error: MenuProtocolError.backendNotRunning)
            )
            return
        }

        isPresentingKeyPicker = true
        defer { isPresentingKeyPicker = false }

        NSApp.activate(ignoringOtherApps: true)
        let panel = NSOpenPanel()
        panel.title = "Add Key File"
        panel.message = "Choose a .okproxy client key file. Storing key files in ~/.okproxy-keys/ avoids macOS folder permission prompts."
        panel.prompt = "Add"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.showsHiddenFiles = true
        panel.allowsOtherFileTypes = false
        if let okproxyType = UTType(filenameExtension: "okproxy") {
            panel.allowedContentTypes = [okproxyType]
        }
        panel.directoryURL = MenuProtocol.defaultKeyPickerDirectory(homeDirectory: homeDirectory)

        guard panel.runModal() == .OK, let selectedURL = panel.url, selectedURL.isFileURL else {
            return
        }

        // Never read the selected file in the Swift shell; send only its path
        // to the Go backend so TCC-protected folders are never probed on our own.
        let path = selectedURL.path
        let action = PendingKeyAction.addIdentity(path: path)
        keyActions.beginAddIdentity(path: path)
        if case .failure(let error) = supervisor.sendCommand(.addIdentity(path: path)) {
            presentKeyErrorAlert(keyActions.handleSendFailure(for: action, error: error))
        }
    }

    private func selectClientKey(_ item: ClientKeyMenuItem) {
        guard !item.isActive, item.isEnabled, !item.id.isEmpty else { return }
        let action = PendingKeyAction.useIdentity(id: item.id, hadNoTarget: !item.hasTarget)
        guard let supervisor, supervisor.snapshot.isBackendRunning else {
            presentKeyErrorAlert(keyActions.handleSendFailure(for: action, error: MenuProtocolError.backendNotRunning))
            return
        }
        keyActions.beginUseIdentity(id: item.id, hadNoTarget: !item.hasTarget)
        if case .failure(let error) = supervisor.sendCommand(.useIdentity(id: item.id)) {
            presentKeyErrorAlert(keyActions.handleSendFailure(for: action, error: error))
        }
    }

    private func presentKeyErrorAlert(_ alertModel: KeyErrorAlert) {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = alertModel.title
        alert.informativeText = alertModel.message
        if alertModel.offerOpenSettings {
            alert.addButton(withTitle: "Open Settings")
            alert.addButton(withTitle: "Cancel")
            if alert.runModal() == .alertFirstButtonReturn {
                openDashboard()
            }
        } else {
            alert.addButton(withTitle: "OK")
            _ = alert.runModal()
        }
    }
}

@main
struct OkProxyClientEntry {
    static var bundledBackendURL: URL {
        Bundle.main.executableURL!
            .deletingLastPathComponent()
            .appendingPathComponent("okproxy")
    }

    @MainActor
    static func main() {
        umask(0o077)
        let app = NSApplication.shared
        let delegate = AppDelegate()
        app.delegate = delegate
        withExtendedLifetime(delegate) {
            app.run()
        }
    }
}
