import AppKit

final class AppDelegate: NSObject, NSApplicationDelegate {
    private var mainWindowController: MainWindowController?
    private var pendingOpenFiles: [String] = []

    func applicationWillFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        collectCommandLineFiles()
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag {
            mainWindowController?.showWindow(nil)
            mainWindowController?.window?.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
        }
        return true
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        buildMainMenu()

        mainWindowController = MainWindowController()
        wireMenuTargets()
        guard let window = mainWindowController?.window else {
            fputs("EnigmaVault: failed to create main window\n", stderr)
            return
        }
        window.makeKeyAndOrderFront(nil)
        window.orderFrontRegardless()
        NSApp.activate(ignoringOtherApps: true)

        if !pendingOpenFiles.isEmpty {
            let files = pendingOpenFiles
            pendingOpenFiles.removeAll()
            processOpenFiles(files)
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }

    func application(_ sender: NSApplication, openFiles filenames: [String]) {
        if mainWindowController?.mainViewController != nil {
            processOpenFiles(filenames)
        } else {
            pendingOpenFiles.append(contentsOf: filenames)
        }
    }

    private func collectCommandLineFiles() {
        let paths = CommandLine.arguments.dropFirst()
            .map { ($0 as NSString).expandingTildeInPath }
            .filter {
                FileManager.default.isReadableFile(atPath: $0)
            }

        guard !paths.isEmpty else { return }
        pendingOpenFiles.append(contentsOf: paths)
    }

    private func processOpenFiles(_ filenames: [String]) {
        guard let mainView = mainWindowController?.mainViewController else { return }

        NSApp.activate(ignoringOtherApps: true)
        mainWindowController?.showWindow(nil)
        mainWindowController?.window?.makeKeyAndOrderFront(nil)

        mainView.openFiles(filenames.map { URL(fileURLWithPath: $0) })
    }

    private func buildMainMenu() {
        let mainMenu = NSMenu()

        let appMenuItem = NSMenuItem()
        appMenuItem.title = "EnigmaVault"
        mainMenu.addItem(appMenuItem)

        let appMenu = NSMenu(title: "EnigmaVault")
        appMenu.addItem(menuItem(title: "About EnigmaVault", action: #selector(showAbout)))
        appMenu.addItem(.separator())
        appMenu.addItem(menuItem(title: "How Enigma Encryption Works", action: #selector(showDescription)))
        appMenu.addItem(.separator())
        appMenu.addItem(
            withTitle: "Quit EnigmaVault",
            action: #selector(NSApplication.terminate(_:)),
            keyEquivalent: "q"
        )
        appMenuItem.submenu = appMenu

        let fileMenuItem = NSMenuItem()
        fileMenuItem.title = "File"
        mainMenu.addItem(fileMenuItem)

        let fileMenu = NSMenu(title: "File")
        fileMenu.addItem(menuItem(title: "Choose Source File…", action: #selector(MainViewController.chooseInputFile), key: "o"))
        fileMenu.addItem(menuItem(title: "Choose Source Folder…", action: #selector(MainViewController.chooseInputFolder)))
        fileMenu.addItem(menuItem(title: "Encrypt File to .enigma…", action: #selector(MainViewController.encryptFile), key: "e"))
        fileMenu.addItem(menuItem(title: "Encrypt Folder to .enigma…", action: #selector(MainViewController.encryptFolder)))
        fileMenu.addItem(menuItem(title: "Open .enigma…", action: #selector(MainViewController.decryptFile), key: "d"))
        fileMenu.addItem(.separator())
        fileMenu.addItem(
            withTitle: "Close Window",
            action: #selector(NSWindow.performClose(_:)),
            keyEquivalent: "w"
        )
        fileMenuItem.submenu = fileMenu

        let helpMenuItem = NSMenuItem()
        helpMenuItem.title = "Help"
        mainMenu.addItem(helpMenuItem)

        let helpMenu = NSMenu(title: "Help")
        helpMenu.addItem(menuItem(title: "Encryption Description", action: #selector(showDescription)))
        helpMenuItem.submenu = helpMenu

        NSApp.mainMenu = mainMenu
    }

    private func wireMenuTargets() {
        guard let mainView = mainWindowController?.mainViewController,
              let fileMenu = NSApp.mainMenu?.item(withTitle: "File")?.submenu else {
            return
        }

        let actions: [Selector] = [
            #selector(MainViewController.chooseInputFile),
            #selector(MainViewController.chooseInputFolder),
            #selector(MainViewController.encryptFile),
            #selector(MainViewController.encryptFolder),
            #selector(MainViewController.decryptFile)
        ]

        for item in fileMenu.items {
            guard let action = item.action, actions.contains(action) else { continue }
            item.target = mainView
        }
    }

    private func menuItem(title: String, action: Selector, key: String = "") -> NSMenuItem {
        let item = NSMenuItem(title: title, action: action, keyEquivalent: key)
        if action == #selector(showAbout) || action == #selector(showDescription) {
            item.target = self
        }
        return item
    }

    @objc func showDescription() {
        DescriptionWindowController.shared.show()
    }

    @objc func showAbout() {
        let alert = NSAlert()
        alert.messageText = "EnigmaVault"
        alert.informativeText = """
        A standalone macOS file encryption utility built around the historically accurate Enigma cipher.

        Two modes, chosen with the Mode selector: Classic Enigma (educational, not secure), or Secure — modern Argon2id + AES-256-GCM (no Enigma) of files and folders.

        Cross-platform with the Windows build: classic keyless formats, modern secure ENCLAVE1 archives (Enclave-compatible), legacy secure decrypt, drag-and-drop, and filename privacy.

        Version \(AppInfo.version) (build \(AppInfo.build))
        Built for macOS

        Keyless mode is a historical toy. Secure mode is real, but unaudited — see How It Works for the honest details.
        """
        alert.alertStyle = .informational
        alert.addButton(withTitle: "OK")
        alert.runModal()
    }
}