import AppKit
import Foundation
import OkProxyMenuCore

@MainActor
final class MenuBarController: NSObject, NSMenuDelegate {
    private let appName: String
    private let statusItem: NSStatusItem
    private let menu: NSMenu

    private let statusMenuItem = NSMenuItem(title: "Starting…", action: nil, keyEquivalent: "")
    private let noticeMenuItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    private let openMenuItem = NSMenuItem(title: "Open OkProxy", action: nil, keyEquivalent: "o")
    private let toggleMenuItem = NSMenuItem(title: "Start", action: nil, keyEquivalent: "")
    private let autostartMenuItem = NSMenuItem(title: "Start Automatically", action: nil, keyEquivalent: "")
    private let quitMenuItem = NSMenuItem(title: "Quit", action: nil, keyEquivalent: "q")

    private let getSnapshot: () -> ShellSnapshot
    private let onOpen: () -> Void
    private let onRetry: () -> Void
    private let onToggleTunnel: (Bool) -> Void
    private let onToggleAutostart: (Bool) -> Void

    private var lastPresentation: MenuPresentation?

    init(
        appName: String,
        getSnapshot: @escaping () -> ShellSnapshot,
        onOpen: @escaping () -> Void,
        onRetry: @escaping () -> Void,
        onToggleTunnel: @escaping (Bool) -> Void,
        onToggleAutostart: @escaping (Bool) -> Void
    ) {
        self.appName = appName
        self.getSnapshot = getSnapshot
        self.onOpen = onOpen
        self.onRetry = onRetry
        self.onToggleTunnel = onToggleTunnel
        self.onToggleAutostart = onToggleAutostart

        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        menu = NSMenu(title: appName)
        menu.autoenablesItems = false

        super.init()
        configureMenu()
        refresh()
    }

    private func configureMenu() {
        menu.delegate = self

        statusMenuItem.isEnabled = false
        noticeMenuItem.isEnabled = false
        noticeMenuItem.isHidden = true

        openMenuItem.target = self
        openMenuItem.action = #selector(handleOpenOrRetry)

        toggleMenuItem.target = self
        toggleMenuItem.action = #selector(handleToggleTunnel)

        autostartMenuItem.target = self
        autostartMenuItem.action = #selector(handleToggleAutostart)

        quitMenuItem.target = self
        quitMenuItem.action = #selector(handleQuit)

        menu.addItem(statusMenuItem)
        menu.addItem(noticeMenuItem)
        menu.addItem(.separator())
        menu.addItem(openMenuItem)
        menu.addItem(toggleMenuItem)
        menu.addItem(autostartMenuItem)
        menu.addItem(.separator())
        menu.addItem(quitMenuItem)

        statusItem.menu = menu
    }

    func refresh() {
        let snapshot = getSnapshot()
        let presentation = MenuPresentation.from(snapshot, appName: appName)
        lastPresentation = presentation

        statusMenuItem.title = presentation.statusLine
        if let notice = presentation.noticeLine {
            noticeMenuItem.title = notice
            noticeMenuItem.isHidden = false
        } else {
            noticeMenuItem.title = ""
            noticeMenuItem.isHidden = true
        }

        openMenuItem.title = presentation.openTitle
        openMenuItem.isEnabled = presentation.canOpen

        toggleMenuItem.title = presentation.toggleTitle
        toggleMenuItem.isEnabled = presentation.canToggle

        autostartMenuItem.state = presentation.autostartChecked ? .on : .off
        autostartMenuItem.isEnabled = presentation.canToggleAutostart

        updateStatusButton(presentation: presentation)
    }

    func menuWillOpen(_ menu: NSMenu) {
        refresh()
    }

    private func updateStatusButton(presentation: MenuPresentation) {
        guard let button = statusItem.button else { return }
        if let image = makeIcon(for: presentation.iconState, accessibility: presentation.accessibilityLabel) {
            button.image = image
            button.title = ""
        } else {
            button.image = nil
            button.title = fallbackText(for: presentation.iconState)
        }
        if let notice = presentation.noticeLine {
            button.toolTip = "\(appName) — \(presentation.statusLine): \(notice)"
        } else {
            button.toolTip = "\(appName) — \(presentation.statusLine)"
        }
    }

    private func makeIcon(for state: MenuIconState, accessibility: String) -> NSImage? {
        let canvas = NSSize(width: 18, height: 18)

        switch state {
        case .stopped:
            let symbolName = NSImage(systemSymbolName: "network.slash", accessibilityDescription: nil) != nil
                ? "network.slash"
                : "network"
            guard let symbol = NSImage(systemSymbolName: symbolName, accessibilityDescription: accessibility) else {
                return nil
            }
            let config = NSImage.SymbolConfiguration(pointSize: 13.5, weight: .regular)
            let configured = symbol.withSymbolConfiguration(config) ?? symbol
            configured.isTemplate = true
            configured.accessibilityDescription = accessibility
            return configured

        case .starting:
            guard let base = NSImage(systemSymbolName: "network", accessibilityDescription: accessibility) else {
                return nil
            }
            let config = NSImage.SymbolConfiguration(pointSize: 13.5, weight: .regular)
            let configured = base.withSymbolConfiguration(config) ?? base
            let image = NSImage(size: canvas, flipped: false) { rect in
                let drawRect = Self.centeredRect(for: configured.size, in: rect, maxSide: 14)
                configured.draw(in: drawRect, from: .zero, operation: .sourceOver, fraction: 0.55)
                return true
            }
            image.isTemplate = true
            image.accessibilityDescription = accessibility
            return image

        case .connected, .connecting, .failed:
            guard let base = NSImage(systemSymbolName: "network", accessibilityDescription: accessibility) else {
                return nil
            }
            let dotColor: NSColor
            switch state {
            case .connected: dotColor = .systemGreen
            case .connecting: dotColor = .systemOrange
            case .failed: dotColor = .systemRed
            case .stopped, .starting: dotColor = .secondaryLabelColor
            }
            let image = NSImage(size: canvas, flipped: false) { rect in
                let config = NSImage.SymbolConfiguration(pointSize: 13.5, weight: .medium)
                    .applying(NSImage.SymbolConfiguration(hierarchicalColor: .labelColor))
                let configured = base.withSymbolConfiguration(config) ?? base
                let drawRect = Self.centeredRect(for: configured.size, in: rect, maxSide: 14)
                configured.draw(in: drawRect, from: .zero, operation: .sourceOver, fraction: 1.0)

                // Status dot in the bottom-right corner with a crisp cutout ring.
                let dotDiameter: CGFloat = 5.5
                let dotRect = NSRect(
                    x: rect.maxX - dotDiameter - 0.5,
                    y: 0.5,
                    width: dotDiameter,
                    height: dotDiameter
                )
                NSGraphicsContext.saveGraphicsState()
                NSGraphicsContext.current?.compositingOperation = .clear
                NSBezierPath(ovalIn: dotRect.insetBy(dx: -1.1, dy: -1.1)).fill()
                NSGraphicsContext.restoreGraphicsState()

                dotColor.setFill()
                NSBezierPath(ovalIn: dotRect).fill()
                return true
            }
            image.isTemplate = false
            image.accessibilityDescription = accessibility
            return image
        }
    }

    private static func centeredRect(for size: NSSize, in container: NSRect, maxSide: CGFloat) -> NSRect {
        let w = max(size.width, 1)
        let h = max(size.height, 1)
        let scale = min(maxSide / w, maxSide / h)
        let scaledW = w * scale
        let scaledH = h * scale
        return NSRect(
            x: container.midX - scaledW / 2,
            y: container.midY - scaledH / 2,
            width: scaledW,
            height: scaledH
        )
    }

    private func fallbackText(for state: MenuIconState) -> String {
        switch state {
        case .connected: return "OP●"
        case .connecting: return "OP…"
        case .failed: return "OP!"
        case .stopped, .starting: return "OP"
        }
    }

    @objc private func handleOpenOrRetry() {
        let snapshot = getSnapshot()
        if snapshot.url != nil {
            onOpen()
        } else if snapshot.lockedByAnotherInstance || snapshot.restartLimitReached || snapshot.errorMessage != nil {
            onRetry()
        } else {
            NSSound.beep()
        }
    }

    @objc private func handleToggleTunnel() {
        guard let presentation = lastPresentation, presentation.canToggle else {
            NSSound.beep()
            return
        }
        onToggleTunnel(presentation.isTunnelActive)
    }

    @objc private func handleToggleAutostart() {
        guard let presentation = lastPresentation, presentation.canToggleAutostart else {
            NSSound.beep()
            return
        }
        onToggleAutostart(!presentation.autostartChecked)
    }

    @objc private func handleQuit() {
        NSApplication.shared.terminate(nil)
    }
}
