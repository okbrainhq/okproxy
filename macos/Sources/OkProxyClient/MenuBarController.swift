import AppKit
import Foundation
import OkProxyMenuCore

@MainActor
final class MenuBarController: NSObject, NSMenuDelegate {
    private let appName: String
    private let isDev: Bool
    private let statusItem: NSStatusItem
    private let menu: NSMenu

    private let headerMenuItem = NSMenuItem(title: "OkProxy Go", action: nil, keyEquivalent: "")
    private let statusMenuItem = NSMenuItem(title: "Starting…", action: nil, keyEquivalent: "")
    private let noticeMenuItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    private let openMenuItem = NSMenuItem(title: "Open OkProxy Go", action: nil, keyEquivalent: "o")
    private let toggleMenuItem = NSMenuItem(title: "Start", action: nil, keyEquivalent: "")
    private let autostartMenuItem = NSMenuItem(title: "Start Automatically", action: nil, keyEquivalent: "")
    private let clientKeyMenuItem = NSMenuItem(title: "Client Key", action: nil, keyEquivalent: "")
    private let clientKeySubmenu = NSMenu(title: "Client Key")
    private let addKeyFileMenuItem = NSMenuItem(title: "Add Key File…", action: nil, keyEquivalent: "")
    private let quitMenuItem = NSMenuItem(title: "Quit OkProxy Go", action: nil, keyEquivalent: "q")

    private let getSnapshot: () -> ShellSnapshot
    private let onOpen: () -> Void
    private let onRetry: () -> Void
    private let onToggleTunnel: (Bool) -> Void
    private let onToggleAutostart: (Bool) -> Void
    private let onAddKeyFile: () -> Void
    private let onSelectClientKey: (ClientKeyMenuItem) -> Void

    private var lastPresentation: MenuPresentation?
    private var lastClientKeyItems: [ClientKeyMenuItem]?
    private var lastClientKeyEmptyTitle: String?

    init(
        appName: String,
        isDev: Bool,
        getSnapshot: @escaping () -> ShellSnapshot,
        onOpen: @escaping () -> Void,
        onRetry: @escaping () -> Void,
        onToggleTunnel: @escaping (Bool) -> Void,
        onToggleAutostart: @escaping (Bool) -> Void,
        onAddKeyFile: @escaping () -> Void,
        onSelectClientKey: @escaping (ClientKeyMenuItem) -> Void
    ) {
        self.appName = appName
        self.isDev = isDev
        self.getSnapshot = getSnapshot
        self.onOpen = onOpen
        self.onRetry = onRetry
        self.onToggleTunnel = onToggleTunnel
        self.onToggleAutostart = onToggleAutostart
        self.onAddKeyFile = onAddKeyFile
        self.onSelectClientKey = onSelectClientKey

        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        menu = NSMenu(title: appName)
        menu.autoenablesItems = false
        clientKeySubmenu.autoenablesItems = false

        super.init()
        configureMenu()
        refresh()
    }

    private func configureMenu() {
        menu.delegate = self

        headerMenuItem.isEnabled = false
        statusMenuItem.isEnabled = false
        noticeMenuItem.isEnabled = false
        noticeMenuItem.isHidden = true

        openMenuItem.target = self
        openMenuItem.action = #selector(handleOpenOrRetry)

        toggleMenuItem.target = self
        toggleMenuItem.action = #selector(handleToggleTunnel)

        autostartMenuItem.target = self
        autostartMenuItem.action = #selector(handleToggleAutostart)

        clientKeyMenuItem.submenu = clientKeySubmenu

        addKeyFileMenuItem.target = self
        addKeyFileMenuItem.action = #selector(handleAddKeyFile)

        quitMenuItem.target = self
        quitMenuItem.action = #selector(handleQuit)

        menu.addItem(headerMenuItem)
        menu.addItem(statusMenuItem)
        menu.addItem(noticeMenuItem)
        menu.addItem(.separator())
        menu.addItem(openMenuItem)
        menu.addItem(toggleMenuItem)
        menu.addItem(autostartMenuItem)
        menu.addItem(.separator())
        menu.addItem(clientKeyMenuItem)
        menu.addItem(addKeyFileMenuItem)
        menu.addItem(.separator())
        menu.addItem(quitMenuItem)

        statusItem.menu = menu
    }

    func refresh() {
        let snapshot = getSnapshot()
        let presentation = MenuPresentation.from(snapshot, appName: appName)
        lastPresentation = presentation

        headerMenuItem.title = presentation.headerTitle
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

        clientKeyMenuItem.isEnabled = presentation.canOpenClientKeyMenu
        addKeyFileMenuItem.isEnabled = presentation.canAddKeyFile
        refreshClientKeySubmenu(presentation: presentation)

        quitMenuItem.title = presentation.quitTitle

        updateStatusButton(presentation: presentation)
    }

    private func refreshClientKeySubmenu(presentation: MenuPresentation) {
        if lastClientKeyItems == presentation.clientKeyItems
            && lastClientKeyEmptyTitle == presentation.clientKeyEmptyTitle {
            return
        }
        lastClientKeyItems = presentation.clientKeyItems
        lastClientKeyEmptyTitle = presentation.clientKeyEmptyTitle

        clientKeySubmenu.removeAllItems()
        if presentation.clientKeyItems.isEmpty {
            let emptyItem = NSMenuItem(title: presentation.clientKeyEmptyTitle, action: nil, keyEquivalent: "")
            emptyItem.isEnabled = false
            clientKeySubmenu.addItem(emptyItem)
            return
        }

        for keyItem in presentation.clientKeyItems {
            let item = NSMenuItem(
                title: keyItem.title,
                action: keyItem.isEnabled ? #selector(handleSelectClientKey(_:)) : nil,
                keyEquivalent: ""
            )
            item.target = keyItem.isEnabled ? self : nil
            item.isEnabled = keyItem.isEnabled
            item.state = keyItem.isChecked ? .on : .off
            item.representedObject = keyItem
            item.toolTip = keyItem.toolTip
            clientKeySubmenu.addItem(item)
        }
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

    /// Uses shield-based SF Symbols (`bolt.shield` / `shield.slash`) so the Go
    /// app is immediately distinguishable in the menu bar from the legacy Node
    /// app's `network` globe icon when both run side by side.
    private func activeSymbolName() -> String {
        let candidates = isDev
            ? ["bolt.shield.fill", "bolt.shield", "lock.shield"]
            : ["bolt.shield", "lock.shield", "shield"]
        for name in candidates where NSImage(systemSymbolName: name, accessibilityDescription: nil) != nil {
            return name
        }
        return "shield"
    }

    private func stoppedSymbolName() -> String {
        let candidates = ["shield.slash", "bolt.shield", "shield"]
        for name in candidates where NSImage(systemSymbolName: name, accessibilityDescription: nil) != nil {
            return name
        }
        return "shield"
    }

    private func makeIcon(for state: MenuIconState, accessibility: String) -> NSImage? {
        let canvas = NSSize(width: 18, height: 18)

        switch state {
        case .stopped:
            guard let symbol = NSImage(systemSymbolName: stoppedSymbolName(), accessibilityDescription: accessibility) else {
                return nil
            }
            let config = NSImage.SymbolConfiguration(pointSize: 13.5, weight: .regular)
            let configured = symbol.withSymbolConfiguration(config) ?? symbol
            configured.isTemplate = true
            configured.accessibilityDescription = accessibility
            return configured

        case .starting:
            guard let base = NSImage(systemSymbolName: activeSymbolName(), accessibilityDescription: accessibility) else {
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
            guard let base = NSImage(systemSymbolName: activeSymbolName(), accessibilityDescription: accessibility) else {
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
        let prefix = isDev ? "OPGD" : "OPG"
        switch state {
        case .connected: return "\(prefix)●"
        case .connecting: return "\(prefix)…"
        case .failed: return "\(prefix)!"
        case .stopped, .starting: return prefix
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

    @objc private func handleAddKeyFile() {
        guard let presentation = lastPresentation, presentation.canAddKeyFile else {
            NSSound.beep()
            return
        }
        onAddKeyFile()
    }

    @objc private func handleSelectClientKey(_ sender: NSMenuItem) {
        guard let item = sender.representedObject as? ClientKeyMenuItem, item.isEnabled else {
            NSSound.beep()
            return
        }
        if item.isActive {
            return
        }
        onSelectClientKey(item)
    }

    @objc private func handleQuit() {
        NSApplication.shared.terminate(nil)
    }
}
