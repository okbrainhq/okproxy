import AppKit
import Darwin
import Foundation
import OkProxyMenuCore

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private var supervisor: ChildSupervisor?
    private var menuBar: MenuBarController?
    private var signalSources: [DispatchSourceSignal] = []
    private var isTerminating = false
    private var openOnNextURL = false
    private var printURL = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        signal(SIGPIPE, SIG_IGN)
        installSignalHandlers()

        let plan = LaunchPlan.build(
            infoDictionary: Bundle.main.infoDictionary ?? [:],
            homeDirectory: LaunchPlan.resolveHomeDirectory(),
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
            }
        )
        self.menuBar = menuBar

        supervisor.onSnapshotChange = { [weak menuBar] _ in
            menuBar?.refresh()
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
