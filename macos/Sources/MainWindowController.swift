import AppKit
import UniformTypeIdentifiers

final class MainWindowController: NSWindowController {
    init() {
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 760, height: 780),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "EnigmaVault"
        window.center()
        window.backgroundColor = Theme.background
        window.minSize = NSSize(width: 700, height: 500)
        window.isReleasedWhenClosed = false

        let viewController = MainViewController()
        super.init(window: window)
        window.contentViewController = viewController
    }

    var mainViewController: MainViewController? {
        contentViewController as? MainViewController
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }
}

/// 2.5.0 layout the user approved. No scroll view — window sizes exactly to
/// content so the header never clips and the bottom has no empty band.
/// Mode switch only enables/disables — nothing hides or jumps.
final class MainViewController: NSViewController {
    private var configuration = EnigmaConfiguration.alpha36MaximumSecurity
    private var selectedInputURL: URL?
    private var selectedFolderURL: URL?

    private let statusLabel = NSTextField.makeLabel("Ready.")
    private let progressBar = NSProgressIndicator()
    private let inputPathField = NSTextField.makeInput(placeholder: "No file selected")
    private let modeControl = NSSegmentedControl(labels: ["M3 (3 rotors)", "M4 Naval (4 rotors)"], trackingMode: .selectOne, target: nil, action: nil)
    private let rotorsField = NSTextField.makeInput(placeholder: "I-II-III")
    private let reflectorPopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let ringsField = NSTextField.makeInput(placeholder: "AAA")
    private let positionsField = NSTextField.makeInput(placeholder: "AAA")
    private let plugsField = NSTextField.makeInput(placeholder: "AB CD EF (up to 10 pairs)")
    private let passwordField = NSSecureTextField()
    private let encryptNamesCheckbox = NSButton(checkboxWithTitle: "Encrypt file names", target: nil, action: nil)
    private let cipherSuitePopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let keylessFormatPopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private weak var keylessFormatRow: NSView?
    private let appModeSelector = NSSegmentedControl(labels: ["Classic Enigma", "Secure"], trackingMode: .selectOne, target: nil, action: nil)
    private var isSecureMode: Bool { appModeSelector.selectedSegment == 1 }
    private let selfTestLabel = NSTextField.makeLabel("", muted: true)
    private let modeHintLabel = NSTextField.makeLabel("", muted: true)
    private weak var rootStack: NSStackView?
    private var hasSizedWindow = false
    private var operationInProgress = false
    private var activeCancellation: OperationCancellation?
    private weak var encryptFileButton: NSButton?
    private weak var openArchiveButton: NSButton?
    private weak var encryptFolderButton: NSButton?
    private weak var stopButton: NSButton?
    private var machineControls: [NSControl] = []

    private static let contentMargin: CGFloat = 16
    private static let contentWidth: CGFloat = 728

    override func loadView() {
        let dropView = FileDropView(frame: NSRect(x: 0, y: 0, width: 760, height: 900))
        dropView.layer?.backgroundColor = Theme.background.cgColor
        dropView.onFilesDropped = { [weak self] urls in
            self?.openFiles(urls)
        }
        // Avoid layer clipping the first line of text at the content edge.
        dropView.layer?.masksToBounds = false
        view = dropView

        let root = NSStackView()
        root.translatesAutoresizingMaskIntoConstraints = false
        root.orientation = .vertical
        root.alignment = .leading
        root.spacing = 12
        root.setHuggingPriority(.required, for: .vertical)
        rootStack = root
        view.addSubview(root)

        root.addArrangedSubview(makeHeader())
        root.addArrangedSubview(makeFilePanel())
        root.addArrangedSubview(makeMachinePanel())
        root.addArrangedSubview(makeOptionsPanel())
        root.addArrangedSubview(makeActionPanel())
        root.addArrangedSubview(makeStatusPanel())

        let m = Self.contentMargin
        NSLayoutConstraint.activate([
            root.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: m),
            root.topAnchor.constraint(equalTo: view.topAnchor, constant: m),
            root.widthAnchor.constraint(equalToConstant: Self.contentWidth)
        ])

        configureControls()
        refreshMachineFields()
        updateModeUI()
        runSelfTest()
    }

    /// Size once after the view is on-screen, using the real laid-out height
    /// (fittingSize alone was under-counting the title and clipping it).
    override func viewDidAppear() {
        super.viewDidAppear()
        guard !hasSizedWindow,
              let window = view.window,
              let root = rootStack else { return }
        hasSizedWindow = true

        view.layoutSubtreeIfNeeded()
        let laidOut = root.fittingSize.height
        let frameH = root.frame.height
        let contentH = max(laidOut, frameH, 1)
        let m = Self.contentMargin
        let height = ceil(contentH + m * 2)
        let width: CGFloat = 760
        window.setContentSize(NSSize(width: width, height: height))
        window.minSize = NSSize(width: 700, height: min(height, 640))
        window.center()
    }

    private func panelInsets() -> NSEdgeInsets {
        NSEdgeInsets(top: 12, left: 14, bottom: 12, right: 14)
    }

    private func makeHeader() -> NSView {
        // Title + How It Works share the first row so the green title can never
        // sit above the clip edge by itself.
        let column = NSStackView()
        column.orientation = .vertical
        column.alignment = .leading
        column.spacing = 4
        column.translatesAutoresizingMaskIntoConstraints = false

        let topRow = NSStackView()
        topRow.orientation = .horizontal
        topRow.alignment = .centerY
        topRow.spacing = 12

        let title = NSTextField(labelWithString: "EnigmaVault")
        title.font = Theme.title
        title.textColor = Theme.accent
        title.setContentCompressionResistancePriority(.required, for: .vertical)
        title.setContentHuggingPriority(.required, for: .vertical)
        topRow.addArrangedSubview(title)

        let spacer = NSView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        spacer.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        topRow.addArrangedSubview(spacer)

        let helpButton = NSButton(title: "How It Works", target: self, action: #selector(showDescription))
        helpButton.bezelStyle = .rounded
        topRow.addArrangedSubview(helpButton)

        topRow.translatesAutoresizingMaskIntoConstraints = false
        topRow.widthAnchor.constraint(equalToConstant: Self.contentWidth).isActive = true
        column.addArrangedSubview(topRow)

        let subtitle = NSTextField(labelWithString: "Classic Enigma cipher & modern secure file encryption")
        subtitle.font = Theme.body
        subtitle.textColor = Theme.muted
        column.addArrangedSubview(subtitle)

        column.widthAnchor.constraint(equalToConstant: Self.contentWidth).isActive = true
        return column
    }

    private func makeFilePanel() -> NSView {
        let panel = NSStackView()
        panel.orientation = .vertical
        panel.alignment = .leading
        panel.spacing = 8
        panel.edgeInsets = panelInsets()
        panel.applyPanelStyle()

        panel.addArrangedSubview(sectionTitle("SOURCE"))

        let dropHint = NSTextField(labelWithString: "Drag a file or folder to encrypt, or an .enigma archive to open.")
        dropHint.font = NSFont.systemFont(ofSize: 11, weight: .regular)
        dropHint.textColor = Theme.muted
        dropHint.preferredMaxLayoutWidth = 696
        panel.addArrangedSubview(dropHint)

        inputPathField.isEditable = false
        inputPathField.translatesAutoresizingMaskIntoConstraints = false
        inputPathField.widthAnchor.constraint(equalToConstant: 696).isActive = true
        panel.addArrangedSubview(inputPathField)

        let buttonRow = NSStackView()
        buttonRow.orientation = .horizontal
        buttonRow.spacing = 10

        let chooseButton = NSButton.makeSecondary("Choose File…")
        chooseButton.target = self
        chooseButton.action = #selector(chooseInputFile)
        buttonRow.addArrangedSubview(chooseButton)

        let folderButton = NSButton.makeSecondary("Choose Folder…")
        folderButton.target = self
        folderButton.action = #selector(chooseInputFolder)
        buttonRow.addArrangedSubview(folderButton)

        let clearButton = NSButton.makeSecondary("Clear")
        clearButton.target = self
        clearButton.action = #selector(clearSelection)
        buttonRow.addArrangedSubview(clearButton)

        panel.addArrangedSubview(buttonRow)
        return panel
    }

    private func makeMachinePanel() -> NSView {
        let panel = NSStackView()
        panel.orientation = .vertical
        panel.alignment = .leading
        panel.spacing = 8
        panel.edgeInsets = panelInsets()
        panel.applyPanelStyle()

        panel.addArrangedSubview(sectionTitle("MACHINE SETTINGS"))

        modeControl.selectedSegment = configuration.mode == .m3 ? 0 : 1
        modeControl.target = self
        modeControl.action = #selector(modeChanged)
        panel.addArrangedSubview(modeControl)

        panel.addArrangedSubview(fieldRow(label: "Rotors", field: rotorsField))
        panel.addArrangedSubview(popupRow(label: "Reflector", popup: reflectorPopup))
        panel.addArrangedSubview(fieldRow(label: "Rings", field: ringsField))
        panel.addArrangedSubview(fieldRow(label: "Positions", field: positionsField))
        panel.addArrangedSubview(fieldRow(label: "Plugboard", field: plugsField))

        let buttonRow = NSStackView()
        buttonRow.orientation = .horizontal
        buttonRow.spacing = 10

        let wikiButton = NSButton.makeSecondary("Wiki Test Vector")
        wikiButton.target = self
        wikiButton.action = #selector(applyWikiTestVector)
        buttonRow.addArrangedSubview(wikiButton)

        let randomButton = NSButton.makeSecondary("Randomize Positions")
        randomButton.target = self
        randomButton.action = #selector(randomizePositions)
        buttonRow.addArrangedSubview(randomButton)

        panel.addArrangedSubview(buttonRow)
        panel.addArrangedSubview(selfTestLabel)

        machineControls = [
            modeControl, rotorsField, reflectorPopup, ringsField, positionsField, plugsField,
            wikiButton, randomButton
        ]

        return panel
    }

    private func makeOptionsPanel() -> NSView {
        let panel = NSStackView()
        panel.orientation = .vertical
        panel.alignment = .leading
        panel.spacing = 8
        panel.edgeInsets = panelInsets()
        panel.applyPanelStyle()

        panel.addArrangedSubview(sectionTitle("MODE & OPTIONS"))

        appModeSelector.selectedSegment = 0
        appModeSelector.target = self
        appModeSelector.action = #selector(appModeChanged)
        panel.addArrangedSubview(appModeSelector)

        modeHintLabel.font = NSFont.systemFont(ofSize: 11, weight: .regular)
        modeHintLabel.textColor = Theme.muted
        modeHintLabel.lineBreakMode = .byWordWrapping
        modeHintLabel.maximumNumberOfLines = 2
        modeHintLabel.preferredMaxLayoutWidth = 696
        panel.addArrangedSubview(modeHintLabel)

        passwordField.placeholderString = "Password"
        passwordField.isBordered = true
        passwordField.isBezeled = true
        passwordField.bezelStyle = .roundedBezel
        passwordField.font = Theme.monospaced
        passwordField.textColor = Theme.text
        passwordField.backgroundColor = NSColor(calibratedWhite: 0.12, alpha: 1.0)
        passwordField.focusRingType = .none
        passwordField.translatesAutoresizingMaskIntoConstraints = false
        passwordField.widthAnchor.constraint(equalToConstant: 696).isActive = true
        passwordField.target = self
        passwordField.action = #selector(passwordChanged)
        panel.addArrangedSubview(passwordField)

        encryptNamesCheckbox.state = .on
        encryptNamesCheckbox.target = self
        encryptNamesCheckbox.action = #selector(encryptNamesChanged)
        encryptNamesCheckbox.attributedTitle = NSAttributedString(
            string: "Encrypt file names",
            attributes: [.foregroundColor: Theme.text, .font: Theme.body]
        )
        panel.addArrangedSubview(encryptNamesCheckbox)

        cipherSuitePopup.addItems(withTitles: [
            "Classic (A–Z)",
            "Alpha-36 (0–9A–Z)",
            "ASCII-94 (!–~)"
        ])
        cipherSuitePopup.selectItem(at: 1)
        cipherSuitePopup.target = self
        cipherSuitePopup.action = #selector(cipherSuiteChanged)
        panel.addArrangedSubview(popupRow(label: "Cipher suite", popup: cipherSuitePopup))

        keylessFormatPopup.addItems(withTitles: [
            "v3 — modern (default)",
            "v2 — legacy (encrypted filename)",
            "v1 — legacy (plaintext filename)"
        ])
        keylessFormatPopup.target = self
        keylessFormatPopup.action = #selector(keylessFormatChanged)
        let formatRow = popupRow(label: "Keyless format", popup: keylessFormatPopup)
        keylessFormatRow = formatRow
        panel.addArrangedSubview(formatRow)

        return panel
    }

    private func makeActionPanel() -> NSView {
        let panel = NSStackView()
        panel.orientation = .horizontal
        panel.alignment = .centerY
        panel.spacing = 12
        panel.edgeInsets = NSEdgeInsets(top: 4, left: 0, bottom: 0, right: 0)
        panel.translatesAutoresizingMaskIntoConstraints = false
        panel.widthAnchor.constraint(equalToConstant: Self.contentWidth).isActive = true

        let encryptButton = NSButton.makePrimary("Encrypt File to .enigma")
        encryptButton.target = self
        encryptButton.action = #selector(encryptFile)
        encryptFileButton = encryptButton
        panel.addArrangedSubview(encryptButton)

        let encryptFolderButton = NSButton.makePrimary("Encrypt Folder to .enigma")
        encryptFolderButton.target = self
        encryptFolderButton.action = #selector(encryptFolder)
        self.encryptFolderButton = encryptFolderButton
        panel.addArrangedSubview(encryptFolderButton)

        let spacer = NSView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        spacer.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        panel.addArrangedSubview(spacer)

        let openButton = NSButton.makePrimary("Open .enigma…")
        openButton.target = self
        openButton.action = #selector(decryptFile)
        openArchiveButton = openButton
        panel.addArrangedSubview(openButton)

        return panel
    }

    private func makeStatusPanel() -> NSView {
        let panel = NSStackView()
        panel.orientation = .vertical
        panel.alignment = .leading
        panel.spacing = 6
        panel.edgeInsets = NSEdgeInsets(top: 8, left: 14, bottom: 8, right: 14)
        panel.applyPanelStyle()
        panel.translatesAutoresizingMaskIntoConstraints = false
        panel.widthAnchor.constraint(equalToConstant: Self.contentWidth).isActive = true

        // Single row: title + message + progress + stop — less bottom bulk.
        let row = NSStackView()
        row.orientation = .horizontal
        row.alignment = .centerY
        row.spacing = 10
        row.addArrangedSubview(sectionTitle("STATUS"))

        statusLabel.lineBreakMode = .byTruncatingTail
        statusLabel.maximumNumberOfLines = 1
        statusLabel.setContentHuggingPriority(.defaultLow, for: .horizontal)
        statusLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        row.addArrangedSubview(statusLabel)

        progressBar.translatesAutoresizingMaskIntoConstraints = false
        progressBar.isIndeterminate = false
        progressBar.isHidden = true
        progressBar.maxValue = 100
        progressBar.controlSize = .small
        progressBar.widthAnchor.constraint(equalToConstant: 120).isActive = true
        row.addArrangedSubview(progressBar)

        let stopButton = NSButton(title: "Stop", target: self, action: #selector(stopOperation))
        stopButton.bezelStyle = .rounded
        stopButton.controlSize = .small
        stopButton.isEnabled = false
        self.stopButton = stopButton
        row.addArrangedSubview(stopButton)

        row.translatesAutoresizingMaskIntoConstraints = false
        row.widthAnchor.constraint(equalToConstant: Self.contentWidth - 28).isActive = true
        panel.addArrangedSubview(row)
        return panel
    }

    private func sectionTitle(_ text: String) -> NSTextField {
        let label = NSTextField(labelWithString: text)
        label.font = NSFont.systemFont(ofSize: 11, weight: .semibold)
        label.textColor = Theme.muted
        return label
    }

    private func fieldRow(label: String, field: NSTextField) -> NSView {
        let row = NSStackView()
        row.orientation = .horizontal
        row.spacing = 12
        row.alignment = .centerY

        let name = NSTextField(labelWithString: label)
        name.font = Theme.body
        name.textColor = Theme.text
        name.widthAnchor.constraint(equalToConstant: 90).isActive = true

        field.translatesAutoresizingMaskIntoConstraints = false
        field.widthAnchor.constraint(equalToConstant: 580).isActive = true

        row.addArrangedSubview(name)
        row.addArrangedSubview(field)
        return row
    }

    private func popupRow(label: String, popup: NSPopUpButton) -> NSView {
        let row = NSStackView()
        row.orientation = .horizontal
        row.spacing = 12
        row.alignment = .centerY

        let name = NSTextField(labelWithString: label)
        name.font = Theme.body
        name.textColor = Theme.text
        name.widthAnchor.constraint(equalToConstant: 90).isActive = true

        popup.translatesAutoresizingMaskIntoConstraints = false
        popup.widthAnchor.constraint(equalToConstant: 220).isActive = true

        row.addArrangedSubview(name)
        row.addArrangedSubview(popup)
        return row
    }

    private func configureControls() {
        reflectorPopup.removeAllItems()
        reflectorPopup.addItems(withTitles: ["UKW-B", "UKW-C", "UKW-B Thin", "UKW-C Thin"])
        reflectorPopup.target = self
        reflectorPopup.action = #selector(reflectorChanged)
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(passwordChanged),
            name: NSControl.textDidChangeNotification,
            object: passwordField
        )
        updateModeUI()
    }

    @objc private func passwordChanged() {
        updateFilenameOptionsUI()
    }

    @objc private func appModeChanged() {
        updateModeUI()
    }

    /// Enable/disable only — panels stay visible so layout never jumps.
    private func updateModeUI() {
        let secure = isSecureMode

        for control in machineControls {
            control.isEnabled = !secure
        }
        selfTestLabel.alphaValue = secure ? 0.45 : 1.0

        passwordField.isEnabled = secure
        if !secure {
            passwordField.stringValue = ""
        }

        cipherSuitePopup.isEnabled = !secure
        keylessFormatPopup.isEnabled = !secure && usesClassicCipherSuite()

        if secure {
            modeHintLabel.stringValue = "Secure mode: Argon2id + AES-256-GCM. Machine settings above are not used."
            passwordField.placeholderString = "Password (required)"
        } else {
            modeHintLabel.stringValue = "Classic Enigma: historical cipher (not secure). Password field is unused."
            passwordField.placeholderString = "Password (not used in Classic)"
        }

        updateFilenameOptionsUI()
    }

    @objc private func cipherSuiteChanged() {
        let mode: EnigmaMode = modeControl.selectedSegment == 0 ? .m3 : .m4
        configuration = configurationForSelectedSuite(mode: mode)
        refreshMachineFields()
        updateFilenameOptionsUI()
        switch selectedCipherSuite() {
        case .ascii:
            setStatus("Switched to ASCII-94 (v16–v18 keyless).")
        case .alpha36:
            setStatus("Switched to Alpha-36 (v10–v12 keyless).")
        case .classic:
            setStatus("Switched to classic Enigma.")
        }
    }

    @objc private func keylessFormatChanged() {
        updateFilenameOptionsUI()
    }

    private func usesAlpha36Suite() -> Bool {
        cipherSuitePopup.indexOfSelectedItem == 1
    }

    private func usesAsciiSuite() -> Bool {
        cipherSuitePopup.indexOfSelectedItem == 2
    }

    private func usesClassicCipherSuite() -> Bool {
        cipherSuitePopup.indexOfSelectedItem == 0
    }

    private func selectedCipherSuite() -> EnigmaCipherSuite {
        switch cipherSuitePopup.indexOfSelectedItem {
        case 1: return .alpha36
        case 2: return .ascii
        default: return .classic
        }
    }

    private func configurationForSelectedSuite(mode: EnigmaMode) -> EnigmaConfiguration {
        switch selectedCipherSuite() {
        case .ascii: return .ascii94Default(mode: mode)
        case .alpha36: return .alpha36Default(mode: mode)
        case .classic: return .default(mode: mode)
        }
    }

    @objc private func encryptNamesChanged() {
        updateFilenameOptionsUI()
    }

    private func selectedKeylessFormatVersion() -> Int {
        switch keylessFormatPopup.indexOfSelectedItem {
        case 1: return 2
        case 2: return 1
        default: return 3
        }
    }

    private func keylessEncryptFilenamePreference() -> Bool {
        // Legacy v1/v2 only apply to Classic; Alpha-36 / ASCII-94 always use the checkbox.
        guard usesClassicCipherSuite() else {
            return encryptNamesCheckbox.state == .on
        }
        switch selectedKeylessFormatVersion() {
        case 1: return false
        case 2: return true
        default: return encryptNamesCheckbox.state == .on
        }
    }

    private func updateFilenameOptionsUI() {
        let secure = isSecureMode
        let classic = usesClassicCipherSuite()

        // Keep row visible (stable layout); dim when it does not apply.
        // Legacy v1/v2 selector is Classic-only (not Alpha-36 or ASCII-94).
        keylessFormatPopup.isEnabled = !secure && classic
        keylessFormatRow?.alphaValue = (!secure && classic) ? 1.0 : 0.45

        if secure {
            encryptNamesCheckbox.isEnabled = true
            encryptNamesCheckbox.state = encryptNamesCheckbox.state == .off ? .off : .on
            return
        }

        guard classic else {
            encryptNamesCheckbox.isEnabled = true
            return
        }

        switch selectedKeylessFormatVersion() {
        case 1:
            encryptNamesCheckbox.state = .off
            encryptNamesCheckbox.isEnabled = false
        case 2:
            encryptNamesCheckbox.state = .on
            encryptNamesCheckbox.isEnabled = false
        default:
            encryptNamesCheckbox.isEnabled = true
        }
    }

    private func refreshMachineFields() {
        rotorsField.stringValue = configuration.rotorNames.joined(separator: "-")
        ringsField.stringValue = configuration.rings
        positionsField.stringValue = configuration.positions
        plugsField.stringValue = configuration.plugPairs.joined(separator: " ")

        modeControl.selectedSegment = configuration.mode == .m3 ? 0 : 1
        switch configuration.resolvedCipherSuite {
        case .classic: cipherSuitePopup.selectItem(at: 0)
        case .alpha36: cipherSuitePopup.selectItem(at: 1)
        case .ascii: cipherSuitePopup.selectItem(at: 2)
        }
        updateReflectorPopupSelection()
        updateFilenameOptionsUI()
    }

    private func updateReflectorPopupSelection() {
        let mapping = ["B": 0, "C": 1, "B-Thin": 2, "C-Thin": 3]
        reflectorPopup.selectItem(at: mapping[configuration.reflector] ?? 0)
    }

    private func reflectorValueFromPopup() -> String {
        switch reflectorPopup.indexOfSelectedItem {
        case 1: return "C"
        case 2: return "B-Thin"
        case 3: return "C-Thin"
        default: return "B"
        }
    }

    private func currentConfigurationFromUI() throws -> EnigmaConfiguration {
        let rotorNames = rotorsField.stringValue
            .split(whereSeparator: { $0 == "-" || $0 == " " || $0 == "," })
            .map { EnigmaValidation.normalizeRotorName(String($0)) }
            .filter { !$0.isEmpty }

        let suite = selectedCipherSuite()
        let plugPairs = EnigmaValidation.parsePlugPairTokens(plugsField.stringValue, suite: suite)
        let mode: EnigmaMode = modeControl.selectedSegment == 0 ? .m3 : .m4
        configuration.mode = mode

        return try EnigmaConfiguration(
            cipherSuite: suite == .classic ? nil : suite,
            mode: mode,
            rotorNames: rotorNames,
            reflector: reflectorValueFromPopup(),
            rings: ringsField.stringValue,
            positions: positionsField.stringValue,
            plugPairs: plugPairs
        ).validated()
    }

    private func runSelfTest() {
        if EnigmaSelfTest.run() {
            selfTestLabel.stringValue = "Self-test passed: AAAAA → BDZGO"
            selfTestLabel.textColor = Theme.accent
        } else {
            selfTestLabel.stringValue = "Self-test failed — machine implementation may be incorrect."
            selfTestLabel.textColor = .systemRed
        }
    }

    private func setStatus(_ text: String, isError: Bool = false) {
        statusLabel.stringValue = text
        statusLabel.textColor = isError ? .systemRed : Theme.text
    }

    private func setOperationInProgress(_ busy: Bool) {
        operationInProgress = busy
        encryptFileButton?.isEnabled = !busy
        openArchiveButton?.isEnabled = !busy
        encryptFolderButton?.isEnabled = !busy
        if busy {
            stopButton?.isEnabled = true
        } else {
            activeCancellation = nil
            stopButton?.isEnabled = false
            clearProgressBar()
        }
    }

    private func beginOperation() -> OperationCancellation {
        let cancellation = OperationCancellation()
        activeCancellation = cancellation
        setOperationInProgress(true)
        return cancellation
    }

    @objc private func stopOperation() {
        activeCancellation?.cancel()
        stopButton?.isEnabled = false
        setStatus("Stopping…")
    }

    private func backgroundErrorMessage(_ error: Error) -> String {
        EnigmaFileCodecError.isCancelled(error)
            ? "Operation cancelled."
            : error.localizedDescription
    }

    private func removePartialOutput(at url: URL?) {
        guard let url else { return }
        try? FileManager.default.removeItem(at: url)
    }

    private func handleExtractFailure(_ error: Error, destination: URL) {
        DispatchQueue.main.async {
            if !EnigmaFileCodecError.isPartialExtraction(error) {
                try? FileManager.default.removeItem(at: destination)
            }
            self.setOperationInProgress(false)
            self.setStatus(
                self.backgroundErrorMessage(error),
                isError: !EnigmaFileCodecError.isCancelled(error))
        }
    }

    private func clearProgressBar() {
        progressBar.stopAnimation(nil)
        progressBar.isHidden = true
    }

    private func setIndeterminateProgress(_ message: String) {
        setStatus(message)
        progressBar.isHidden = false
        progressBar.isIndeterminate = true
        progressBar.startAnimation(nil)
    }

    private func setFileProgress(current: Int, total: Int, verb: String, path: String) {
        let pct = total > 0 ? (current * 100) / total : 0
        setStatus("\(verb) \(current)/\(total): \(path)")
        progressBar.isHidden = false
        progressBar.isIndeterminate = false
        progressBar.maxValue = 100
        progressBar.doubleValue = Double(pct)
    }

    private func setByteProgress(completed: Int64, total: Int64, verb: String) {
        let pct = total > 0 ? Int((completed * 100) / total) : 0
        setStatus("\(verb)… \(pct)%")
        progressBar.isHidden = false
        progressBar.isIndeterminate = false
        progressBar.maxValue = 100
        progressBar.doubleValue = Double(pct)
    }

    private func makeByteProgressHandler(verb: String) -> ByteProgressHandler {
        { [weak self] completed, total in
            DispatchQueue.main.async {
                self?.setByteProgress(completed: completed, total: total, verb: verb)
            }
        }
    }

    private func makeContainerProgressHandler(verb: String) -> ContainerProgressHandler {
        { [weak self] current, total, path in
            DispatchQueue.main.async {
                self?.setFileProgress(current: current, total: total, verb: verb, path: path)
            }
        }
    }

    @objc func showDescription() {
        DescriptionWindowController.shared.show()
    }

    @objc private func modeChanged() {
        let mode: EnigmaMode = modeControl.selectedSegment == 0 ? .m3 : .m4
        configuration = configurationForSelectedSuite(mode: mode)
        refreshMachineFields()
        updateReflectorPopupForMode(mode)
        setStatus("Switched to \(mode.rawValue.uppercased()) mode.")
    }

    private func updateReflectorPopupForMode(_ mode: EnigmaMode) {
        if mode == .m4, configuration.reflector == "B" || configuration.reflector == "C" {
            configuration.reflector = "B-Thin"
            updateReflectorPopupSelection()
        } else if mode == .m3, configuration.reflector == "B-Thin" || configuration.reflector == "C-Thin" {
            configuration.reflector = "B"
            updateReflectorPopupSelection()
        }
    }

    @objc private func reflectorChanged() {
        configuration.reflector = reflectorValueFromPopup()
    }

    @objc private func applyWikiTestVector() {
        if usesAsciiSuite() {
            configuration = EnigmaConfiguration.ascii94Default(mode: .m3)
            refreshMachineFields()
            setStatus("Loaded ASCII-94 test vector (I-II-III, !!!, UKW-B).")
            return
        }
        if usesAlpha36Suite() {
            configuration = EnigmaConfiguration.alpha36Default(mode: .m3)
            refreshMachineFields()
            setStatus("Loaded Alpha-36 test vector (I-II-III, 000, UKW-B).")
            return
        }
        configuration = EnigmaConfiguration(
            mode: .m3,
            rotorNames: ["I", "II", "III"],
            reflector: "B",
            rings: "AAA",
            positions: "AAA",
            plugPairs: []
        )
        refreshMachineFields()
        setStatus("Loaded canonical wiki test vector (I-II-III, AAA, UKW-B).")
    }

    @objc private func randomizePositions() {
        let count = configuration.mode == .m3 ? 3 : 4
        if usesAsciiSuite() {
            let count = configuration.mode == .m3 ? 3 : 4
            configuration.positions = String((0..<count).map { _ in Ascii94Symbols.indexToChar(Int.random(in: 0..<Ascii94Symbols.alphabetSize)) })
            refreshMachineFields()
            setStatus("Randomized starting positions.")
            return
        }
        if usesAlpha36Suite() {
            let symbols = (0..<count).map { _ in Alpha36Symbols.indexToChar(Int.random(in: 0..<36)) }
            positionsField.stringValue = String(symbols)
        } else {
            let letters = (0..<count).map { _ in Character(UnicodeScalar(65 + UInt8(Int.random(in: 0..<26)))) }
            positionsField.stringValue = String(letters)
        }
        setStatus("Randomized starting positions.")
    }

    func openFiles(_ urls: [URL]) {
        guard !operationInProgress else { return }
        let archives = urls.filter { $0.pathExtension.lowercased() == EnigmaVaultFile.fileExtension }
        if archives.count > 1 {
            performOpenArchive(at: archives[0])
            setStatus("Opened \(archives[0].lastPathComponent). \(archives.count - 1) additional archive(s) ignored.")
            return
        }
        if let archive = archives.first {
            performOpenArchive(at: archive)
            return
        }

        for url in urls {
            if url.hasDirectoryPath {
                selectSourceFolder(at: url)
            } else {
                selectSourceFile(at: url)
            }
        }
    }

    func selectSourceFile(at url: URL) {
        guard FileManager.default.isReadableFile(atPath: url.path) else {
            setStatus("Cannot read file: \(url.lastPathComponent).", isError: true)
            return
        }
        selectedFolderURL = nil
        selectedInputURL = url
        inputPathField.stringValue = url.path
        setStatus("Selected \(url.lastPathComponent).")
    }

    @objc func chooseInputFile() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.prompt = "Select"
        panel.message = "Choose a file to encrypt."

        if panel.runModal() == .OK, let url = panel.url {
            selectSourceFile(at: url)
        }
    }

    @objc func chooseInputFolder() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.prompt = "Select"
        panel.message = "Choose a folder to encrypt as a container."

        if panel.runModal() == .OK, let url = panel.url {
            selectSourceFolder(at: url)
        }
    }

    func selectSourceFolder(at url: URL) {
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory), isDirectory.boolValue else {
            setStatus("Cannot read folder: \(url.lastPathComponent).", isError: true)
            return
        }
        selectedInputURL = nil
        selectedFolderURL = url.standardizedFileURL
        inputPathField.stringValue = url.path
        setStatus("Selected folder \(url.lastPathComponent).")
    }

    @objc private func clearSelection() {
        selectedInputURL = nil
        selectedFolderURL = nil
        inputPathField.stringValue = ""
        setStatus("Selection cleared.")
    }

    @objc func encryptFile() {
        guard !operationInProgress else { return }
        do {
            guard let inputURL = selectedInputURL else {
                throw EnigmaFileCodecError.emptyInput
            }
            guard FileManager.default.isReadableFile(atPath: inputURL.path) else {
                throw EnigmaFileCodecError.unreadableFile(inputURL.lastPathComponent)
            }

            let sourceBytes = try payloadFileByteCount(at: inputURL)
            let password = passwordField.stringValue
            let secure = isSecureMode
            let hideName = encryptNamesCheckbox.state == .on
            let keylessFormat = selectedKeylessFormatVersion()
            let keylessEncryptFilename = keylessEncryptFilenamePreference()
            let useStreaming = sourceBytes >= EnigmaValidation.maxPayloadBytes
            let inputName = inputURL.lastPathComponent

            if useStreaming {
                let savePanel = NSSavePanel()
                if let enigmaType = UTType(filenameExtension: EnigmaVaultFile.fileExtension) {
                    savePanel.allowedContentTypes = [enigmaType]
                }
                savePanel.directoryURL = inputURL.deletingLastPathComponent()
                savePanel.nameFieldStringValue = secure
                    ? EnigmaSecureStreamContainerCodec.suggestedContainerFilename()
                    : try EnigmaStreamContainerCodec.suggestedArchiveFilename(
                        originalFilename: inputName,
                        configuration: try currentConfigurationFromUI())
                savePanel.prompt = "Encrypt"
                let alpha36 = usesAlpha36Suite()
                let suite = selectedCipherSuite()
                savePanel.message = secure
                    ? (alpha36
                        ? "Save the large-file secure archive (v15 hybrid streaming format)."
                        : "Save the large-file secure archive (v8 hybrid streaming format).")
                    : "Save the large-file keyless archive (v\(suite.keylessStreamVersion) hybrid streaming format)."
                guard savePanel.runModal() == .OK, let outputURL = savePanel.url else { return }

                let config = secure ? nil : try currentConfigurationFromUI()
                let cancellation = beginOperation()
                let byteProgress = makeByteProgressHandler(verb: "Encrypting")
                setIndeterminateProgress("Encrypting large file…")
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    defer { DispatchQueue.main.async { self?.setOperationInProgress(false) } }
                    do {
                        if secure {
                            _ = try EnigmaSecureStreamContainerCodec.encryptSingleFile(
                                fromFile: inputURL,
                                originalFilename: inputName,
                                password: password,
                                encryptFilename: hideName,
                                to: outputURL,
                                cipherSuite: alpha36 ? .alpha36 : .classic,
                                onProgress: byteProgress,
                                cancellation: cancellation
                            )
                            DispatchQueue.main.async {
                                self?.setStatus(
                                    "Encrypted \(inputName) → \(outputURL.lastPathComponent) (\(sourceBytes) bytes, secure \(alpha36 ? "v15" : "v8") streaming).")
                            }
                        } else {
                            _ = try EnigmaStreamContainerCodec.encryptSingleFile(
                                fromFile: inputURL,
                                originalFilename: inputName,
                                configuration: config!,
                                to: outputURL,
                                onProgress: byteProgress,
                                cancellation: cancellation
                            )
                            DispatchQueue.main.async {
                                self?.setStatus(
                                    "Encrypted \(inputName) → \(outputURL.lastPathComponent) (\(sourceBytes) bytes, keyless v\(self?.selectedCipherSuite().keylessStreamVersion ?? 7) streaming).")
                            }
                        }
                    } catch {
                        DispatchQueue.main.async {
                            self?.removePartialOutput(at: outputURL)
                            let message = self?.backgroundErrorMessage(error) ?? error.localizedDescription
                            self?.setStatus(message, isError: !EnigmaFileCodecError.isCancelled(error))
                        }
                    }
                }
                return
            }

            let alpha36 = usesAlpha36Suite()

            // 2.6.0: a password now writes the modern secure format (Argon2id +
            // AES-256-GCM, no Enigma). The classic Enigma keyless path below is
            // unchanged. Legacy Enigma-secure formats remain decrypt-only.
            if secure {
                let plaintext = try Data(contentsOf: inputURL)
                let archiveData = try SecureVault.encrypt(
                    plaintext, filename: inputName, password: password, encryptFilename: hideName)
                let savePanel = NSSavePanel()
                if let t = UTType(filenameExtension: EnigmaVaultFile.fileExtension) { savePanel.allowedContentTypes = [t] }
                savePanel.directoryURL = inputURL.deletingLastPathComponent()
                savePanel.nameFieldStringValue = SecureVaultUI.suggestedBasename(originalName: inputName, hideName: hideName)
                savePanel.prompt = "Encrypt"
                savePanel.message = hideName
                    ? "Save the secure archive (Argon2id + AES-256-GCM). The original filename is hidden."
                    : "Save the secure archive (Argon2id + AES-256-GCM). The original filename is stored in the clear inside the archive."
                guard savePanel.runModal() == .OK, let outputURL = savePanel.url else { return }
                let cancellation = beginOperation()
                setIndeterminateProgress("Encrypting…")
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    defer { DispatchQueue.main.async { self?.setOperationInProgress(false) } }
                    do {
                        try OperationCancel.check(cancellation)
                        try ArchiveWriter.writeAtomic(archiveData, to: outputURL)
                        DispatchQueue.main.async {
                            self?.setStatus("Encrypted \(inputName) → \(outputURL.lastPathComponent) (\(sourceBytes) bytes) [secure, filename \(hideName ? "hidden" : "visible")].")
                        }
                    } catch {
                        DispatchQueue.main.async {
                            self?.removePartialOutput(at: outputURL)
                            let message = self?.backgroundErrorMessage(error) ?? error.localizedDescription
                            self?.setStatus(message, isError: !EnigmaFileCodecError.isCancelled(error))
                        }
                    }
                }
                return
            }

            let config = try currentConfigurationFromUI()
            let encrypted = try EnigmaFileCodec.encrypt(
                fromFile: inputURL,
                originalFilename: inputName,
                configuration: config,
                formatVersion: keylessFormat,
                encryptFilename: keylessEncryptFilename
            )

            let savePanel = NSSavePanel()
            if let enigmaType = UTType(filenameExtension: EnigmaVaultFile.fileExtension) {
                savePanel.allowedContentTypes = [enigmaType]
            }
            savePanel.directoryURL = inputURL.deletingLastPathComponent()
            savePanel.nameFieldStringValue = encrypted.suggestedArchiveFilename
            savePanel.prompt = "Encrypt"
            savePanel.message = secure
                ? (hideName
                    ? "Save the AES-256-GCM secure archive (\(alpha36 ? "v13" : "v5")). Its on-disk name reveals nothing about the original file."
                    : "Save the AES-256-GCM secure archive (\(alpha36 ? "v13" : "v5")). The on-disk name is random; the original filename is stored in the clear inside the archive.")
                : keylessFormat == 1
                    ? "Save the v1 legacy archive. The original filename is stored in plaintext inside the archive."
                    : keylessFormat == 2
                        ? "Save the v2 legacy archive. The on-disk filename is encrypted — only letters A–Z."
                        : keylessEncryptFilename
                            ? "Save the v3 archive. The on-disk filename is encrypted — only letters A–Z."
                            : "Save the v3 archive. The original filename is stored in the clear inside the archive."
            guard savePanel.runModal() == .OK, let outputURL = savePanel.url else { return }

            let cancellation = beginOperation()
            setIndeterminateProgress("Encrypting…")
            let archiveData = encrypted.data
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                defer { DispatchQueue.main.async { self?.setOperationInProgress(false) } }
                do {
                    try OperationCancel.check(cancellation)
                    try ArchiveWriter.writeAtomic(archiveData, to: outputURL)
                    DispatchQueue.main.async {
                        let formatNote: String
                        if secure {
                            formatNote = " [secure \(alpha36 ? "v13" : "v5"), filename \(hideName ? "hidden" : "visible")]"
                        } else if keylessFormat == 1 {
                            formatNote = " [keyless v1]"
                        } else if keylessFormat == 2 {
                            formatNote = " [keyless v2]"
                        } else {
                            let suite = self?.selectedCipherSuite() ?? .classic
                            let label: String
                            switch suite {
                            case .ascii: label = "ascii-94"
                            case .alpha36: label = "alpha-36"
                            case .classic: label = "keyless"
                            }
                            formatNote = " [\(label) v\(suite.keylessSingleVersion), filename \(keylessEncryptFilename ? "encrypted" : "visible")]"
                        }
                        self?.setStatus(
                            "Encrypted \(inputName) → \(outputURL.lastPathComponent) (\(sourceBytes) bytes)\(formatNote).")
                    }
                } catch {
                    DispatchQueue.main.async {
                        self?.removePartialOutput(at: outputURL)
                        let message = self?.backgroundErrorMessage(error) ?? error.localizedDescription
                        self?.setStatus(message, isError: !EnigmaFileCodecError.isCancelled(error))
                    }
                }
            }
        } catch {
            setStatus(error.localizedDescription, isError: true)
        }
    }

    @objc func encryptFolder() {
        guard !operationInProgress else { return }
        do {
            let folderURL: URL
            if let selected = selectedFolderURL {
                folderURL = selected
            } else {
                let panel = NSOpenPanel()
                panel.canChooseFiles = false
                panel.canChooseDirectories = true
                panel.allowsMultipleSelection = false
                panel.prompt = "Select"
                panel.message = "Choose a folder to encrypt as a container."
                guard panel.runModal() == .OK, let url = panel.url else { return }
                folderURL = url
            }

            let folderName = folderURL.lastPathComponent
            let password = passwordField.stringValue
            let secure = isSecureMode

            let progress = makeContainerProgressHandler(verb: "Encrypting")

            let (candidates, skippedPaths) = try FolderContainerScan.collect(from: folderURL)
            if skippedPaths > 0 { throw EnigmaFileCodecError.unsupportedPathsSkipped(skippedPaths) }
            guard !candidates.isEmpty else { throw EnigmaFileCodecError.emptyContainer }
            let largest = candidates.map(\.fileSize).max() ?? 0
            let total = candidates.reduce(0) { $0 + $1.fileSize }
            let useStreaming = EnigmaValidation.shouldUseStreamingFormat(
                largestFileBytes: largest, totalUncompressedBytes: total)
            let keylessConfig = secure ? nil : try currentConfigurationFromUI()
            let alpha36 = usesAlpha36Suite()
            let suite = selectedCipherSuite()

            // 2.6.0: a password writes the modern secure folder archive
            // (ENCLPKG1 bundle sealed with Argon2id + AES-256-GCM, no Enigma).
            // Large folders (useStreaming) still use the previous secure streaming
            // format for now — see MERGE-NOTES.md. Classic keyless is unchanged.
            if secure && !useStreaming {
                let entries = try SecureVaultUI.folderEntries(at: folderURL)
                let bundle = SecureFolder.pack(entries)
                let archiveData = try SecureVault.encrypt(
                    bundle, filename: folderName, password: password, encryptFilename: true)
                let panel = NSSavePanel()
                if let t = UTType(filenameExtension: EnigmaVaultFile.fileExtension) { panel.allowedContentTypes = [t] }
                panel.directoryURL = folderURL.deletingLastPathComponent()
                panel.nameFieldStringValue = SecureVaultUI.suggestedBasename(originalName: folderName, hideName: true)
                panel.prompt = "Encrypt"
                panel.message = "Save the secure folder archive (Argon2id + AES-256-GCM). Paths and the folder name are encrypted."
                guard panel.runModal() == .OK, let outputURL = panel.url else { return }
                let fileCount = entries.count
                let cancellation = beginOperation()
                setIndeterminateProgress("Encrypting folder…")
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    defer { DispatchQueue.main.async { self?.setOperationInProgress(false) } }
                    do {
                        try OperationCancel.check(cancellation)
                        try ArchiveWriter.writeAtomic(archiveData, to: outputURL)
                        DispatchQueue.main.async {
                            self?.setStatus("Encrypted folder \(folderName) → \(outputURL.lastPathComponent) (\(fileCount) files, secure).")
                        }
                    } catch {
                        DispatchQueue.main.async {
                            self?.removePartialOutput(at: outputURL)
                            let message = self?.backgroundErrorMessage(error) ?? error.localizedDescription
                            self?.setStatus(message, isError: !EnigmaFileCodecError.isCancelled(error))
                        }
                    }
                }
                return
            }

            let savePanel = NSSavePanel()
            if let enigmaType = UTType(filenameExtension: EnigmaVaultFile.fileExtension) {
                savePanel.allowedContentTypes = [enigmaType]
            }
            savePanel.directoryURL = folderURL.deletingLastPathComponent()
            savePanel.nameFieldStringValue = secure
                ? (useStreaming
                    ? EnigmaSecureStreamContainerCodec.suggestedContainerFilename()
                    : EnigmaSecureContainerCodec.suggestedContainerFilename())
                : try EnigmaContainerCodec.suggestedContainerFilename(
                    folderName: folderName, baseConfiguration: keylessConfig!)
            savePanel.prompt = "Encrypt"
            savePanel.message = useStreaming
                ? (secure
                    ? (alpha36
                        ? "Save the large-folder secure container (v15 hybrid streaming format)."
                        : "Save the large-folder secure container (v8 hybrid streaming format).")
                    : "Save the large-folder keyless container (v\(suite.keylessStreamVersion) hybrid streaming format).")
                : (secure
                    ? (alpha36
                        ? "Save the AES-256-GCM secure folder container (v14). Paths and the folder name are encrypted."
                        : "Save the AES-256-GCM secure folder container (v6). Paths and the folder name are encrypted.")
                    : "Save the v\(suite.keylessFolderVersion) folder container. The folder name and paths are encrypted.")
            guard savePanel.runModal() == .OK, let outputURL = savePanel.url else { return }

            let fileCount = candidates.count
            let cancellation = beginOperation()
            setIndeterminateProgress(useStreaming
                ? "Encrypting folder… (large files may take several minutes)."
                : "Encrypting folder…")

            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                defer { DispatchQueue.main.async { self?.setOperationInProgress(false) } }
                do {
                    if useStreaming {
                        if secure {
                            try EnigmaSecureStreamContainerCodec.createContainer(
                                fromDirectory: folderURL, password: password, to: outputURL,
                                cipherSuite: alpha36 ? .alpha36 : .classic,
                                onProgress: progress, cancellation: cancellation)
                            DispatchQueue.main.async {
                                self?.setStatus(
                                    "Encrypted folder \(folderName) → \(outputURL.lastPathComponent) (\(fileCount) files, secure \(alpha36 ? "v15" : "v8") streaming).")
                            }
                        } else {
                            try EnigmaStreamContainerCodec.createContainer(
                                fromDirectory: folderURL, baseConfiguration: keylessConfig!, to: outputURL,
                                onProgress: progress, cancellation: cancellation)
                            DispatchQueue.main.async {
                                self?.setStatus(
                                    "Encrypted folder \(folderName) → \(outputURL.lastPathComponent) (\(fileCount) files, keyless v\(suite.keylessStreamVersion) streaming).")
                            }
                        }
                    } else if secure {
                        let container = try EnigmaSecureContainerCodec.createContainer(
                            fromDirectory: folderURL, password: password,
                            cipherSuite: alpha36 ? .alpha36 : .classic,
                            onProgress: progress, cancellation: cancellation)
                        try OperationCancel.check(cancellation)
                        try ArchiveWriter.writeAtomic(container, to: outputURL)
                        DispatchQueue.main.async {
                            self?.setStatus(
                                "Encrypted folder \(folderName) → \(outputURL.lastPathComponent) (\(fileCount) files, secure \(alpha36 ? "v14" : "v6") container).")
                        }
                    } else {
                        let container = try EnigmaContainerCodec.createContainer(
                            fromDirectory: folderURL, baseConfiguration: keylessConfig!,
                            onProgress: progress, cancellation: cancellation)
                        try OperationCancel.check(cancellation)
                        try ArchiveWriter.writeAtomic(container, to: outputURL)
                        DispatchQueue.main.async {
                            self?.setStatus(
                                "Encrypted folder \(folderName) → \(outputURL.lastPathComponent) (\(fileCount) files, v\(suite.keylessFolderVersion) container).")
                        }
                    }
                } catch {
                    DispatchQueue.main.async {
                        self?.removePartialOutput(at: outputURL)
                        let message = self?.backgroundErrorMessage(error) ?? error.localizedDescription
                        self?.setStatus(message, isError: !EnigmaFileCodecError.isCancelled(error))
                    }
                }
            }
        } catch {
            setStatus(error.localizedDescription, isError: true)
        }
    }

    @objc func decryptFile() {
        guard !operationInProgress else { return }
        let openPanel = NSOpenPanel()
        openPanel.canChooseFiles = true
        openPanel.canChooseDirectories = false
        openPanel.allowsMultipleSelection = false
        if let type = UTType(filenameExtension: EnigmaVaultFile.fileExtension) {
            openPanel.allowedContentTypes = [type]
        }
        openPanel.prompt = "Open"
        openPanel.message = "Choose an .enigma archive (single file, folder container, or streaming)."

        guard openPanel.runModal() == .OK, let inputURL = openPanel.url else { return }
        performOpenArchive(at: inputURL)
    }

    func performOpenArchive(at inputURL: URL) {
        guard !operationInProgress else { return }
        guard FileManager.default.isReadableFile(atPath: inputURL.path) else {
            setStatus(EnigmaFileCodecError.unreadableFile(inputURL.lastPathComponent).localizedDescription, isError: true)
            return
        }

        setOperationInProgress(true)
        setIndeterminateProgress("Reading archive…")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            do {
                // 2.6.0: new secure vault archives are binary (ENCLAVE1 magic),
                // not the classic "ENIGMAVAULT vN" text header. Route them first.
                if SecureArchiveRouter.fileIsSecureVault(at: inputURL) {
                    DispatchQueue.main.async {
                        self.setOperationInProgress(false)
                        self.performOpenSecureVaultArchive(at: inputURL)
                    }
                    return
                }
                let version = try EnigmaHybridArchive.peekVersion(at: inputURL)
                DispatchQueue.main.async {
                    self.setOperationInProgress(false)
                    if version == EnigmaSecureStreamContainer.currentVersion
                        || version == EnigmaSecureStreamContainer.alpha36Version {
                        self.performOpenSecureStreamArchive(at: inputURL)
                    } else if version == EnigmaStreamContainer.currentVersion
                                || version == EnigmaStreamContainer.alpha36Version
                                || version == EnigmaStreamContainer.asciiVersion {
                        self.performOpenStreamArchive(at: inputURL)
                    } else if version == EnigmaSecureContainer.currentVersion
                                || version == EnigmaSecureContainer.alpha36Version {
                        self.loadBoundedArchiveAndContinue(at: inputURL) { data in
                            self.performExtractSecureContainer(data: data, archiveURL: inputURL)
                        }
                    } else if version == EnigmaSecureFile.currentVersion
                                || version == EnigmaSecureFile.alpha36Version {
                        self.loadBoundedArchiveAndContinue(at: inputURL) { data in
                            self.performDecryptSecureFile(data: data, inputURL: inputURL)
                        }
                    } else if version == EnigmaVaultContainer.currentVersion
                                || version == EnigmaVaultContainer.alpha36Version
                                || version == EnigmaVaultContainer.asciiVersion {
                        self.loadBoundedArchiveAndContinue(at: inputURL) { data in
                            self.performExtractContainer(data: data, archiveURL: inputURL)
                        }
                    } else if version > EnigmaVaultFile.maxSupportedVersion {
                        self.setStatus(EnigmaFileCodecError.unsupportedVersion(version).localizedDescription, isError: true)
                    } else {
                        self.loadBoundedArchiveAndContinue(at: inputURL) { data in
                            self.performDecryptSingleFile(data: data, inputURL: inputURL)
                        }
                    }
                }
            } catch {
                DispatchQueue.main.async {
                    self.setOperationInProgress(false)
                    self.setStatus(error.localizedDescription, isError: true)
                }
            }
        }
    }

    private func loadBoundedArchiveAndContinue(at inputURL: URL, onMain: @escaping (Data) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            do {
                let archiveData = try self.readBoundedFile(at: inputURL, maxBytes: EnigmaValidation.maxArchiveBytes)
                DispatchQueue.main.async {
                    onMain(archiveData)
                }
            } catch {
                DispatchQueue.main.async {
                    self.setStatus(error.localizedDescription, isError: true)
                }
            }
        }
    }

    // 2.6.0: open a modern secure archive (Argon2id + AES-256-GCM, no Enigma).
    // Handles both single files and folder bundles; interoperable with Enclave.
    private func performOpenSecureVaultArchive(at inputURL: URL) {
        guard !operationInProgress else { return }
        let fieldPassword = passwordField.stringValue.isEmpty ? nil : passwordField.stringValue
        let password: String
        if let fp = fieldPassword {
            password = fp
        } else if let entered = promptForPassword(message: "Enter the password to open \(inputURL.lastPathComponent).") {
            password = entered
        } else {
            return
        }

        setOperationInProgress(true)
        setIndeterminateProgress("Decrypting…")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            defer { DispatchQueue.main.async { self.setOperationInProgress(false) } }
            do {
                let data = try self.readBoundedFile(at: inputURL, maxBytes: EnigmaValidation.maxArchiveBytes)
                let (payload, name) = try SecureVault.decrypt(data, password: password)

                if SecureVaultUI.payloadIsFolder(payload) {
                    let entries = try SecureFolder.unpack(payload)
                    DispatchQueue.main.async {
                        let panel = NSOpenPanel()
                        panel.canChooseFiles = false
                        panel.canChooseDirectories = true
                        panel.canCreateDirectories = true
                        panel.prompt = "Extract Here"
                        panel.message = "Choose where to extract \"\(name)\"."
                        guard panel.runModal() == .OK, let parent = panel.url else { return }
                        let dest = parent.appendingPathComponent(name, isDirectory: true)
                        do {
                            let count = try SecureVaultUI.writeFolder(entries, to: dest)
                            self.setStatus("Extracted \(count) file(s) → \(dest.lastPathComponent) (secure).")
                        } catch {
                            self.setStatus(error.localizedDescription, isError: true)
                        }
                    }
                } else {
                    DispatchQueue.main.async {
                        let panel = NSSavePanel()
                        panel.nameFieldStringValue = name
                        panel.prompt = "Save"
                        panel.message = "Save the decrypted file."
                        guard panel.runModal() == .OK, let outputURL = panel.url else { return }
                        do {
                            try ArchiveWriter.writeAtomic(payload, to: outputURL)
                            self.setStatus("Decrypted \(inputURL.lastPathComponent) → \(outputURL.lastPathComponent) (secure).")
                        } catch {
                            self.setStatus(error.localizedDescription, isError: true)
                        }
                    }
                }
            } catch {
                DispatchQueue.main.async {
                    self.setStatus(self.backgroundErrorMessage(error), isError: true)
                }
            }
        }
    }

    private func performDecryptSecureFile(data: Data, inputURL: URL) {
        let fieldPassword = passwordField.stringValue.isEmpty ? nil : passwordField.stringValue
        performDecryptSecureFile(data: data, inputURL: inputURL, fieldPassword: fieldPassword)
    }

    private func performDecryptSecureFile(data: Data, inputURL: URL, fieldPassword: String?) {
        let password: String
        if let fp = fieldPassword {
            password = fp
        } else if let entered = promptForPassword(message: "Enter the password to open \(inputURL.lastPathComponent).") {
            password = entered
        } else {
            setStatus("Open cancelled.")
            return
        }

        let cancellation = beginOperation()
        setIndeterminateProgress("Decrypting…")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            do {
                try OperationCancel.check(cancellation)
                let preview = try EnigmaSecureCodec.decryptPreview(data: data, password: password)
                DispatchQueue.main.async {
                    self.configuration = preview.configuration
                    self.refreshMachineFields()

                    let savePanel = NSSavePanel()
                    savePanel.directoryURL = inputURL.deletingLastPathComponent()
                    savePanel.nameFieldStringValue = preview.filename
                    savePanel.prompt = "Save"
                    savePanel.message = "Save the decrypted original file."

                    guard savePanel.runModal() == .OK, let outputURL = savePanel.url else {
                        self.setOperationInProgress(false)
                        return
                    }

                    DispatchQueue.global(qos: .userInitiated).async {
                        do {
                            let streamed = try EnigmaSecureCodec.decryptPayloadToFile(
                                data: data, password: password, destination: outputURL,
                                cancellation: cancellation)
                            DispatchQueue.main.async {
                                self.setOperationInProgress(false)
                                self.setStatus(
                                    "Decrypted \(inputURL.lastPathComponent) → \(outputURL.lastPathComponent) (\(streamed.byteCount) bytes, secure v5).")
                            }
                        } catch {
                            DispatchQueue.main.async {
                                self.removePartialOutput(at: outputURL)
                                self.setOperationInProgress(false)
                                self.setStatus(
                                    self.backgroundErrorMessage(error),
                                    isError: !EnigmaFileCodecError.isCancelled(error))
                            }
                        }
                    }
                }
            } catch EnigmaCryptoError.authenticationFailed {
                DispatchQueue.main.async {
                    self.setOperationInProgress(false)
                    self.setStatus("Incorrect password. Try again.", isError: true)
                    self.performDecryptSecureFile(data: data, inputURL: inputURL, fieldPassword: nil)
                }
            } catch {
                DispatchQueue.main.async {
                    self.setOperationInProgress(false)
                    self.setStatus(
                        self.backgroundErrorMessage(error),
                        isError: !EnigmaFileCodecError.isCancelled(error))
                }
            }
        }
    }

    private func performExtractSecureContainer(data: Data, archiveURL: URL) {
        var fieldPassword: String? = passwordField.stringValue.isEmpty ? nil : passwordField.stringValue
        while true {
            let password: String
            if let fp = fieldPassword {
                password = fp
                fieldPassword = nil
            } else if let entered = promptForPassword(message: "Enter the password to open \(archiveURL.lastPathComponent).") {
                password = entered
            } else {
                setStatus("Open cancelled.")
                return
            }

            do {
                let folderName = try EnigmaSecureContainerCodec.folderName(data, password: password)
                let paths = try EnigmaSecureContainerCodec.listPaths(data, password: password)
                let destination = uniqueDirectory(in: archiveURL.deletingLastPathComponent(), name: folderName)

                guard confirmSecureExtract(
                    folderName: folderName,
                    paths: paths,
                    archiveName: archiveURL.lastPathComponent,
                    extractPath: destination.path
                ) else { return }

                let cancellation = beginOperation()
                let progress = makeContainerProgressHandler(verb: "Extracting")
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    guard let self else { return }
                    do {
                        let written = try EnigmaSecureContainerCodec.extractContainer(
                            data, password: password, toDirectory: destination,
                            onProgress: progress, cancellation: cancellation)
                        DispatchQueue.main.async {
                            self.setOperationInProgress(false)
                            self.setStatus(
                                "Extracted \(archiveURL.lastPathComponent) → \(destination.path) as \(folderName) (\(written.count) files, secure v6).")
                        }
                    } catch {
                        self.handleExtractFailure(error, destination: destination)
                    }
                }
                return
            } catch EnigmaCryptoError.authenticationFailed {
                setStatus("Incorrect password. Try again.", isError: true)
                // loop and re-prompt
            } catch {
                setStatus(error.localizedDescription, isError: true)
                return
            }
        }
    }

    private func performOpenStreamArchive(at archiveURL: URL) {
        do {
            let container = try EnigmaStreamContainerCodec.decodeMetadata(at: archiveURL)
            if container.entryCount == 1 && container.encryptedLabel == nil {
                let cancellation = beginOperation()
                let byteProgress = makeByteProgressHandler(verb: "Decrypting")
                setIndeterminateProgress("Decrypting…")
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    guard let self else { return }
                    do {
                        try OperationCancel.check(cancellation)
                        let preview = try EnigmaStreamContainerCodec.decryptSingleFilePreview(at: archiveURL)
                        DispatchQueue.main.async {
                            self.configuration = preview.configuration
                            self.refreshMachineFields()

                            let savePanel = NSSavePanel()
                            savePanel.directoryURL = archiveURL.deletingLastPathComponent()
                            savePanel.nameFieldStringValue = preview.filename
                            savePanel.prompt = "Save"
                            savePanel.message = "Save the decrypted original file (v7 streaming)."
                            guard savePanel.runModal() == .OK, let outputURL = savePanel.url else {
                                self.setOperationInProgress(false)
                                return
                            }

                            DispatchQueue.global(qos: .userInitiated).async {
                                do {
                                    let bytes = try EnigmaStreamContainerCodec.decryptSingleFilePayload(
                                        at: archiveURL, to: outputURL,
                                        onProgress: byteProgress, cancellation: cancellation)
                                    DispatchQueue.main.async {
                                        self.setOperationInProgress(false)
                                        self.setStatus(
                                            "Decrypted \(archiveURL.lastPathComponent) → \(outputURL.lastPathComponent) (\(bytes) bytes, keyless v7 streaming).")
                                    }
                                } catch {
                                    DispatchQueue.main.async {
                                        self.removePartialOutput(at: outputURL)
                                        self.setOperationInProgress(false)
                                        self.setStatus(
                                            self.backgroundErrorMessage(error),
                                            isError: !EnigmaFileCodecError.isCancelled(error))
                                    }
                                }
                            }
                        }
                    } catch {
                        DispatchQueue.main.async {
                            self.setOperationInProgress(false)
                            self.setStatus(
                                self.backgroundErrorMessage(error),
                                isError: !EnigmaFileCodecError.isCancelled(error))
                        }
                    }
                }
                return
            }

            let folderName = try EnigmaStreamContainerCodec.decodeFolderName(at: archiveURL)
            let paths = try EnigmaStreamContainerCodec.listPaths(at: archiveURL)
            let destination = uniqueDirectory(in: archiveURL.deletingLastPathComponent(), name: folderName)
            guard confirmSecureExtract(
                folderName: folderName, paths: paths,
                archiveName: archiveURL.lastPathComponent, extractPath: destination.path) else { return }

            let cancellation = beginOperation()
            let progress = makeContainerProgressHandler(verb: "Extracting")
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                guard let self else { return }
                do {
                    let written = try EnigmaStreamContainerCodec.extractContainer(
                        at: archiveURL, toDirectory: destination,
                        onProgress: progress, cancellation: cancellation)
                    DispatchQueue.main.async {
                        self.setOperationInProgress(false)
                        self.setStatus(
                            "Extracted \(archiveURL.lastPathComponent) → \(destination.path) as \(folderName) (\(written.count) files, keyless v7 streaming).")
                    }
                } catch {
                    self.handleExtractFailure(error, destination: destination)
                }
            }
        } catch {
            setStatus(error.localizedDescription, isError: true)
        }
    }

    private func performOpenSecureStreamArchive(at archiveURL: URL) {
        let fieldPassword = passwordField.stringValue.isEmpty ? nil : passwordField.stringValue
        performOpenSecureStreamArchive(at: archiveURL, fieldPassword: fieldPassword)
    }

    private func performOpenSecureStreamArchive(at archiveURL: URL, fieldPassword: String?) {
        let password: String
        if let fp = fieldPassword {
            password = fp
        } else if let entered = promptForPassword(message: "Enter the password to open \(archiveURL.lastPathComponent).") {
            password = entered
        } else {
            setStatus("Open cancelled.")
            return
        }

        do {
            let container = try EnigmaSecureStreamContainerCodec.decodeMetadata(at: archiveURL)
            if container.entryCount == 1 && container.filenameEncrypted != nil {
                let cancellation = beginOperation()
                let byteProgress = makeByteProgressHandler(verb: "Decrypting")
                setIndeterminateProgress("Decrypting…")
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    guard let self else { return }
                    do {
                        try OperationCancel.check(cancellation)
                        let preview = try EnigmaSecureStreamContainerCodec.decryptSingleFilePreview(
                            at: archiveURL, password: password)
                        DispatchQueue.main.async {
                            self.configuration = preview.configuration
                            self.refreshMachineFields()

                            let savePanel = NSSavePanel()
                            savePanel.directoryURL = archiveURL.deletingLastPathComponent()
                            savePanel.nameFieldStringValue = preview.filename
                            savePanel.prompt = "Save"
                            savePanel.message = "Save the decrypted original file (v8 streaming)."
                            guard savePanel.runModal() == .OK, let outputURL = savePanel.url else {
                                self.setOperationInProgress(false)
                                return
                            }

                            DispatchQueue.global(qos: .userInitiated).async {
                                do {
                                    let bytes = try EnigmaSecureStreamContainerCodec.decryptSingleFilePayload(
                                        at: archiveURL, password: password, to: outputURL,
                                        onProgress: byteProgress, cancellation: cancellation)
                                    DispatchQueue.main.async {
                                        self.setOperationInProgress(false)
                                        self.setStatus(
                                            "Decrypted \(archiveURL.lastPathComponent) → \(outputURL.lastPathComponent) (\(bytes) bytes, secure v8 streaming).")
                                    }
                                } catch {
                                    DispatchQueue.main.async {
                                        self.removePartialOutput(at: outputURL)
                                        self.setOperationInProgress(false)
                                        self.setStatus(
                                            self.backgroundErrorMessage(error),
                                            isError: !EnigmaFileCodecError.isCancelled(error))
                                    }
                                }
                            }
                        }
                    } catch EnigmaCryptoError.authenticationFailed {
                        DispatchQueue.main.async {
                            self.setOperationInProgress(false)
                            self.setStatus("Incorrect password. Try again.", isError: true)
                            self.performOpenSecureStreamArchive(at: archiveURL, fieldPassword: nil)
                        }
                    } catch {
                        DispatchQueue.main.async {
                            self.setOperationInProgress(false)
                            self.setStatus(
                                self.backgroundErrorMessage(error),
                                isError: !EnigmaFileCodecError.isCancelled(error))
                        }
                    }
                }
                return
            }

            let folderName = try EnigmaSecureStreamContainerCodec.folderName(at: archiveURL, password: password)
            let paths = try EnigmaSecureStreamContainerCodec.listPaths(at: archiveURL, password: password)
            let destination = uniqueDirectory(in: archiveURL.deletingLastPathComponent(), name: folderName)
            guard confirmSecureExtract(
                folderName: folderName, paths: paths,
                archiveName: archiveURL.lastPathComponent, extractPath: destination.path) else { return }

            let cancellation = beginOperation()
            let progress = makeContainerProgressHandler(verb: "Extracting")
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                guard let self else { return }
                do {
                    let written = try EnigmaSecureStreamContainerCodec.extractContainer(
                        at: archiveURL, password: password, toDirectory: destination,
                        onProgress: progress, cancellation: cancellation)
                    DispatchQueue.main.async {
                        self.setOperationInProgress(false)
                        self.setStatus(
                            "Extracted \(archiveURL.lastPathComponent) → \(destination.path) as \(folderName) (\(written.count) files, secure v8 streaming).")
                    }
                } catch {
                    self.handleExtractFailure(error, destination: destination)
                }
            }
        } catch EnigmaCryptoError.authenticationFailed {
            setStatus("Incorrect password. Try again.", isError: true)
            performOpenSecureStreamArchive(at: archiveURL, fieldPassword: nil)
        } catch {
            setStatus(error.localizedDescription, isError: true)
        }
    }

    /// Modal password prompt used when opening a secure archive. Returns nil if cancelled.
    private func promptForPassword(message: String) -> String? {
        let alert = NSAlert()
        alert.messageText = "Password required"
        alert.informativeText = message
        alert.alertStyle = .informational
        alert.addButton(withTitle: "Open")
        alert.addButton(withTitle: "Cancel")

        let input = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        input.placeholderString = "Password"
        input.font = Theme.monospaced
        alert.accessoryView = input
        alert.window.initialFirstResponder = input

        return alert.runModal() == .alertFirstButtonReturn ? input.stringValue : nil
    }

    private func confirmSecureExtract(folderName: String, paths: [String], archiveName: String, extractPath: String) -> Bool {
        let alert = NSAlert()
        alert.messageText = "Extract secure container?"
        alert.informativeText = """
        \(archiveName)
        Folder: \(folderName)
        \(paths.count) file(s):

        \(formatEncryptedPreview(paths))

        Extract to:
        \(extractPath)
        """
        alert.alertStyle = .informational
        alert.addButton(withTitle: "Extract")
        alert.addButton(withTitle: "Cancel")
        return alert.runModal() == .alertFirstButtonReturn
    }

    private func uniqueDirectory(in parent: URL, name: String) -> URL {
        let base = parent.appendingPathComponent(name)
        if !FileManager.default.fileExists(atPath: base.path) { return base }
        var n = 2
        while true {
            let candidate = parent.appendingPathComponent("\(name) \(n)")
            if !FileManager.default.fileExists(atPath: candidate.path) { return candidate }
            n += 1
        }
    }

    private func performDecryptSingleFile(data: Data, inputURL: URL) {
        let cancellation = beginOperation()
        setIndeterminateProgress("Decrypting…")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            do {
                try OperationCancel.check(cancellation)
                let preview = try EnigmaFileCodec.decryptPreview(data: data)
                DispatchQueue.main.async {
                    self.configuration = preview.configuration
                    self.refreshMachineFields()

                    let savePanel = NSSavePanel()
                    savePanel.directoryURL = inputURL.deletingLastPathComponent()
                    savePanel.nameFieldStringValue = preview.filename
                    savePanel.prompt = "Save"
                    savePanel.message = "Save the decrypted original file."

                    guard savePanel.runModal() == .OK, let outputURL = savePanel.url else {
                        self.setOperationInProgress(false)
                        return
                    }

                    DispatchQueue.global(qos: .userInitiated).async {
                        do {
                            let streamed = try EnigmaFileCodec.decryptPayloadToFile(
                                data: data, destination: outputURL, cancellation: cancellation)
                            DispatchQueue.main.async {
                                self.setOperationInProgress(false)
                                self.setStatus(
                                    "Decrypted \(inputURL.lastPathComponent) → \(outputURL.lastPathComponent) (\(streamed.byteCount) bytes). Machine settings restored from archive.")
                            }
                        } catch {
                            DispatchQueue.main.async {
                                self.removePartialOutput(at: outputURL)
                                self.setOperationInProgress(false)
                                self.setStatus(
                                    self.backgroundErrorMessage(error),
                                    isError: !EnigmaFileCodecError.isCancelled(error))
                            }
                        }
                    }
                }
            } catch {
                DispatchQueue.main.async {
                    self.setOperationInProgress(false)
                    self.setStatus(
                        self.backgroundErrorMessage(error),
                        isError: !EnigmaFileCodecError.isCancelled(error))
                }
            }
        }
    }

    private func performExtractContainer(data: Data, archiveURL: URL) {
        do {
            let encryptedLabel = try EnigmaContainerCodec.listEncryptedLabel(data)
            let encryptedPaths = try EnigmaContainerCodec.listEncryptedPaths(data)
            let destination = try EnigmaContainerCodec.defaultExtractDirectory(for: archiveURL, data: data)
            let folderName = try EnigmaContainerCodec.decodeFolderName(data)

            guard confirmContainerExtract(
                encryptedLabel: encryptedLabel,
                encryptedPaths: encryptedPaths,
                archiveName: archiveURL.lastPathComponent,
                extractPath: destination.path
            ) else { return }

            let cancellation = beginOperation()
            let progress = makeContainerProgressHandler(verb: "Extracting")
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                guard let self else { return }
                do {
                    let written = try EnigmaContainerCodec.extractContainer(
                        data, toDirectory: destination, onProgress: progress, cancellation: cancellation)
                    DispatchQueue.main.async {
                        self.setOperationInProgress(false)
                        self.setStatus(
                            "Extracted \(archiveURL.lastPathComponent) → \(destination.path) as \(folderName) (\(written.count) files).")
                    }
                } catch {
                    self.handleExtractFailure(error, destination: destination)
                }
            }
        } catch {
            setStatus(error.localizedDescription, isError: true)
        }
    }

    private func confirmContainerExtract(
        encryptedLabel: String,
        encryptedPaths: [String],
        archiveName: String,
        extractPath: String
    ) -> Bool {
        let alert = NSAlert()
        alert.messageText = "Extract folder container?"
        let labelDisplay = encryptedLabel.isEmpty ? "(none)" : truncateDisplay(encryptedLabel, maxChars: 64)
        alert.informativeText = """
        \(archiveName)
        Encrypted folder name: \(labelDisplay)
        \(encryptedPaths.count) encrypted path(s):

        \(formatEncryptedPreview(encryptedPaths))

        Extract to:
        \(extractPath)
        """
        alert.alertStyle = .informational
        alert.addButton(withTitle: "Extract")
        alert.addButton(withTitle: "Cancel")
        return alert.runModal() == .alertFirstButtonReturn
    }

    private func payloadFileByteCount(at url: URL) throws -> Int {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        guard let size = attrs[.size] as? NSNumber else {
            throw EnigmaFileCodecError.unreadableFile(url.lastPathComponent)
        }
        if size.intValue > EnigmaValidation.maxStreamPayloadBytes {
            throw EnigmaFileCodecError.payloadTooLarge
        }
        return size.intValue
    }

    private func readBoundedFile(at url: URL, maxBytes: Int) throws -> Data {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        if let size = attrs[.size] as? NSNumber, size.intValue > maxBytes {
            throw size.intValue > EnigmaValidation.maxArchiveBytes
                ? EnigmaFileCodecError.archiveTooLarge
                : EnigmaFileCodecError.payloadTooLarge
        }
        return try Data(contentsOf: url)
    }

    /// Shorten long ciphertext paths/labels so extract confirmation alerts stay on-screen.
    private func truncateDisplay(_ text: String, maxChars: Int = 48) -> String {
        guard text.count > maxChars else { return text }
        let end = text.index(text.startIndex, offsetBy: maxChars)
        return String(text[..<end]) + "…"
    }

    private func formatEncryptedPreview(_ paths: [String]) -> String {
        // Cap line count and line length: pair-encoded paths (esp. ASCII-94) are very long.
        let maxLines = 8
        let lines = paths.prefix(maxLines).map { truncateDisplay($0) }
        var body = lines.joined(separator: "\n")
        if paths.count > maxLines {
            body += "\n… and \(paths.count - maxLines) more"
        }
        return body
    }
}