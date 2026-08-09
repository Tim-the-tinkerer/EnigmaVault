import AppKit

final class DescriptionWindowController: NSWindowController {
    static let shared = DescriptionWindowController()

    private init() {
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 720, height: 640),
            styleMask: [.titled, .closable, .resizable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        window.title = "How EnigmaVault Encryption Works"
        window.center()
        window.backgroundColor = Theme.background
        window.isReleasedWhenClosed = false

        super.init(window: window)
        window.contentViewController = DescriptionViewController()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    func show() {
        showWindow(nil)
        window?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }
}

final class DescriptionViewController: NSViewController {
    override func loadView() {
        view = NSView(frame: NSRect(x: 0, y: 0, width: 720, height: 640))
        view.wantsLayer = true
        view.layer?.backgroundColor = Theme.background.cgColor
        let scrollView = NSScrollView(frame: view.bounds)
        scrollView.translatesAutoresizingMaskIntoConstraints = false
        scrollView.hasVerticalScroller = true
        scrollView.drawsBackground = false
        scrollView.borderType = .noBorder

        let textView = NSTextView()
        textView.isEditable = false
        textView.isSelectable = true
        textView.drawsBackground = false
        textView.isVerticallyResizable = true
        textView.isHorizontallyResizable = false
        textView.textColor = Theme.text
        textView.font = Theme.body
        textView.textContainerInset = NSSize(width: 24, height: 24)
        textView.textContainer?.widthTracksTextView = true
        textView.textContainer?.containerSize = NSSize(width: scrollView.contentSize.width, height: .greatestFiniteMagnitude)
        textView.string = Self.descriptionText

        scrollView.documentView = textView
        view.addSubview(scrollView)

        NSLayoutConstraint.activate([
            scrollView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            scrollView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            scrollView.topAnchor.constraint(equalTo: view.topAnchor),
            scrollView.bottomAnchor.constraint(equalTo: view.bottomAnchor)
        ])
    }
    private static let descriptionText = """
    ENIGMAVAULT ENCRYPTION DESCRIPTION
    ==================================

    Version 2.7.1 — macOS and Windows share the same features and archive formats. Classic keyless Enigma (v1–v8), Alpha-36 (v10–v15), and ASCII-94 (v16–v18) are available; secure mode uses the modern Argon2id + AES-256-GCM format shared with Enclave.

    EnigmaVault has two independent modes, and you pick between them with the Mode selector at the top of the window:

      - CLASSIC mode (select "Classic Enigma"): a faithful, historically accurate Enigma cipher. Fun and educational, but NOT secure.
      - SECURE mode (select "Secure", then enter a password): modern Argon2id + AES-256-GCM authenticated encryption. Genuinely protects your data.


    THE ENIGMA MACHINE
    ------------------

    Each letter passes through four mechanical stages:

    1. Plugboard (Steckerbrett)
       Up to ten letter pairs are swapped before and after the rotors. If A is plugged to B, every A becomes B and every B becomes A.
    2. Rotors (Walzen)
       Three or four wired wheels scramble the signal. Each rotor contains a fixed permutation of the alphabet. As letters are processed, the rotors step like an odometer, changing the wiring for every character.

    3. Reflector (Umkehrwalze)
       After the forward pass through the rotors, a reflector sends the signal back through the rotors on the return path. This makes Enigma reciprocal and guarantees that no letter can encrypt to itself.

    4. Stepping Logic
       The rightmost rotor advances on every keypress. When a rotor reaches its notch position, it carries the next rotor forward. Middle and left rotors can also double-step, a subtle but important detail of the real machine.
    KEYLESS MODE (no password)
    --------------------------

    This is the classic EnigmaVault. Your file is packed into letters and run through a simulated Enigma using the settings shown in the Machine Settings panel.

    Those machine settings are stored inside the .enigma file so it can be decrypted later. In other words, the key travels with the locked box: anyone who has the file can open it with EnigmaVault, no password required.

    The Enigma was fully broken during World War II; its wiring and stepping rules are public knowledge. Keyless mode therefore offers security through obscurity only.

    Do not use keyless mode to protect anything that actually matters. Use it for learning, experimentation, historical curiosity, and amusement.

    Keyless formats (Classic): v1-v3 single files (v3 default; optional legacy v1/v2 via Keyless format), v4 folder containers, v7 hybrid streaming for large inputs.

    ALPHA-36 CIPHER SUITE (Classic / keyless only)
    ----------------------------------------------

    Cipher suite defaults to Alpha-36: a 36-symbol machine (0-9 and A-Z) with the same M3/M4 layout and plugboard limit. Payloads use dense base-36 packing (slightly smaller than classic). Ciphertext on disk is alphanumeric. Switch to Classic for historical A-Z Enigma. Keyless still stores settings in the file. Secure mode does not use Alpha-36 or Enigma.

    Alpha-36 keyless formats: v10 single file, v11 folder, v12 streaming (same size rules as v3/v4/v7).
    Legacy Alpha-36 secure formats (decrypt-oriented): v13 single file, v14 folder, v15 streaming (same roles as legacy v5/v6/v8).
    Legacy v1/v2 are not offered for Alpha-36 or ASCII-94.

    ASCII-94 CIPHER SUITE (Classic / keyless only)
    -----------------------------------------------

    ASCII-94 uses 94 printable ASCII symbols (! through ~, no space). The alphabet is case-sensitive (A ≠ a). Payloads use dense base-94 packing (17 bytes → 21 symbols), which is smaller than classic base-26 and denser than Alpha-36. Plugboard pairs are separated by spaces only (comma and semicolon are valid machine symbols). Encrypted on-disk basenames map Windows-forbidden characters (\\ / : * ? " < > |) to underscores, and prefix _ if the stem is a reserved DOS device name (COM1, LPT1, …), so archives copy cleanly across platforms.

    ASCII-94 keyless formats: v16 single file, v17 folder, v18 streaming (same size rules as v3/v4/v7).
    Secure mode does not use ASCII-94 or Enigma.


    SECURE MODE (with a password)
    -----------------------------

    Select Secure mode and enter a password for real, modern encryption. As of version 2.6.0 this mode does NOT use the Enigma at all:

    1. Your password is stretched with Argon2id — a memory-hard key-derivation function (64 MiB of memory, 3 passes by default) — into a 256-bit AES key.
    2. Your file is sealed directly with AES-256-GCM. There is no Enigma step in secure mode; the historical machine belongs to classic mode only.
    3. AES-GCM provides both confidentiality and authentication: the data cannot be read without the password, and any tampering is detected on decrypt.

    A secure file stores only a self-describing key-derivation header (which algorithm and work factor were used), a random salt, and the AES-sealed data — no machine configuration. Because the header records the KDF settings, the work factor can be strengthened in future versions without changing the format.

    The secure format is shared with Enclave, EnigmaVault's companion encryption app, so a secure archive made in one opens in the other.

      - Wrong password: decryption fails cleanly, with no garbage output.
      - Filename privacy (single files): the Encrypt file names toggle. On hides the original name inside the archive; off stores it in the clear.
      - Folders: the whole tree is packed and sealed (paths and contents are not listed in the clear on disk).

    Ordinary new secure archives use the modern binary format above. Previous Enigma-based secure formats (v5, v6, v8, v13–v15) still open for decryption; very large secure inputs may still use legacy secure streaming until a modern stream format exists.


    HONEST SECURITY NOTES
    ---------------------

    Secure mode is built from standard, well-understood primitives (Argon2id and AES-256-GCM). Used with a strong, unique password, it provides real confidentiality and tamper detection. A few things you should know, stated plainly:

      - Your password is everything. AES-256 is not the weak point; a guessable password is. Use a long, random passphrase.
      - Argon2id is memory-hard, which makes large-scale password guessing on GPUs and ASICs far more expensive than with older functions like PBKDF2. This is a real improvement, but a weak password is still weak.
      - Secure mode uses no Enigma at all — the historical cipher is confined to classic keyless mode, where it is educational rather than protective. AES-256-GCM is what protects your data.
      - EnigmaVault is a personal, hobby project. It has not been independently audited or certified. For high-stakes data, prefer mature, audited tools such as macOS FileVault, Windows BitLocker, VeraCrypt, age, or GPG.

    In short: keyless mode is a toy, and secure mode is real encryption built by an enthusiast — good for everyday privacy, but not a substitute for audited software when the stakes are high.


    HOW FILES ARE ENCODED
    ---------------------

    Classic Enigma operates on the 26-letter Latin alphabet; Alpha-36 uses 36 symbols (0-9, A-Z); ASCII-94 uses 94 printable ASCII symbols (!–~). Binary files are converted before the machine runs. Keyless suites share compression, then dense packing, then the cipher:

    1. The file bytes are optionally compressed — the encoder picks the smallest of no compression, zlib (RFC 1950), or LZMA when that helps. Uniform or low-entropy blocks skip LZMA trials to save time. For single files at or above 1 MiB, zlib (or none) is streamed from disk in chunks; LZMA trials apply only on the smaller buffered path (4 KiB–512 KiB).
    2. Bytes are packed in 17-byte blocks — 29 letters (classic), 27 symbols (Alpha-36), or 21 symbols (ASCII-94).
    3. The symbol stream is processed through the Enigma one character at a time, with the rotors advancing after every symbol. Large single files (≥ 1 MiB) use bounded 1 MiB chunks with rotor state carried across chunk boundaries.

    In keyless mode this stream is the archive payload. Secure mode (2.6.0+) does not use this Enigma encoding at all — it seals the file's raw bytes directly with AES-256-GCM. v1/v2 use simpler two-symbols-per-byte encoding (no compression). v1/v2 writes use pretty-printed JSON; v3+ / v10+ / v16+ use compact JSON.


    THE .ENIGMA FILE FORMAT
    -----------------------

    Classic and keyless archives are UTF-8 text: a header line (ENIGMAVAULT vN) followed by a JSON body. Modern secure archives (2.6.0+) instead use a compact binary format shared with Enclave.

      ENCLAVE1 / ENCLPKG1  Modern secure single file / folder (Argon2id + AES-256-GCM, no Enigma; Enclave-compatible)
      v1  Legacy single file, plaintext filename, two letters per byte.      (keyless, optional)
      v2  Adds an encrypted filename.                                        (keyless, optional)
      v3  Dense base-26 codec plus optional zlib; filename privacy optional.  (keyless, default)
      v4  Folder container: per-file entries, encrypted paths and label.     (keyless)
      v5  Legacy secure single file: PBKDF2 + Enigma + AES-256-GCM.          (legacy secure)
      v6  Legacy secure folder container: same stack, sealed paths.          (legacy secure)
      v7  Keyless hybrid streaming: JSON metadata + binary payloads on disk.  (keyless, large files/folders)
      v8  Legacy secure hybrid streaming: AES-GCM payloads (large secure).   (legacy secure)
      v10 Alpha-36 single file: dense-36 codec; alphanumeric ciphertext.       (keyless, Alpha-36)
      v11 Alpha-36 folder container: pair-36 paths and label.                 (keyless, Alpha-36)
      v12 Alpha-36 hybrid streaming: JSON + binary symbol region.               (keyless, Alpha-36, large)
      v13–v15  Legacy secure Alpha-36 (same roles as v5/v6/v8).                 (legacy secure)

    Keyless archives store the machine configuration, so anyone with the file can decrypt it. Modern secure archives use ENCLAVE1; the v5–v15 secure entries above are legacy (still decryptable). Opening any archive auto-detects its type; secure archives need the password.


    VERIFIED ACCURACY
    -----------------

    EnigmaVault implements the canonical test vector used by Enigma simulators worldwide:
        Rotors:    I - II - III
        Rings:     A A A
        Positions: A A A
        Reflector: UKW-B
        Plugboard: none

        AAAAA  ->  BDZGO

    Decrypting BDZGO with the same settings returns AAAAA. Secure mode's Argon2id key derivation is deterministic and identical across the macOS and Windows builds (and Enclave), so a secure archive made on one opens on the others.

    OPERATIONAL NOTES
    -----------------

    - M3 mode uses three rotors. M4 (Naval) adds a fourth leftmost Greek rotor (Beta or Gamma) that never steps.
    - Pick Classic or Secure with the Mode selector at the top of the window. The Machine Settings panel applies to Classic (Enigma) mode only; Secure mode hides it, since it uses no Enigma.
    - Encrypt File / Folder: Classic writes keyless formats (v3/v4 or Alpha-36 v10/v11; hybrid v7/v12 when large). Secure writes modern ENCLAVE1 (and ENCLPKG1 for folders); very large secure inputs may still use legacy secure streaming. Open auto-detects type and routes to the right decoder.
    - Drag and drop a file, folder, or .enigma archive onto the window. Pass paths on the command line to select or open them at launch.
    - Folder encrypt and extract report progress in the status line (e.g. Encrypting 3/12: docs/readme.txt). Files are encoded in parallel where multiple cores are available, with one plaintext file in memory at a time.
    - Classic single files at or above 1 MiB encrypt and decrypt via a chunked disk pipeline (bounded RAM). Modern secure is in-memory for ordinary sizes.
    - Keyboard shortcuts (macOS): ⌘O choose file, ⌘E encrypt file, ⌘D open .enigma. Windows uses the same actions with Ctrl.
    - Any file type can be processed. Classic inline formats (v3–v6 family): ~256 MiB per entry, 512 MiB archive in memory. Hybrid (v7/v8 and cousins, auto): up to 2 GiB per entry and 16 GiB on disk. Modern secure: see in-memory limits in FORMAT-SECURE.md.
    - Because Enigma is reciprocal, keyless encrypt and decrypt use the same engine.
    - Keyless v2 and v3 (encrypted filename) get an Enigma-letter on-disk name; Alpha-36 uses alphanumeric basenames; ASCII-94 uses printable-ASCII basenames sanitized for Windows (illegal characters and reserved DOS device names). v1 and v3 (plaintext filename) suggest the original basename. Secure archives typically get a random on-disk name. The original name (if kept) lives inside the archive only.
    - Keyless format selector (v3 / v2 / v1) appears in Classic mode (not Alpha-36 or ASCII-94). v1 and v2 load the full file into memory (no streaming).
    - Container extract refuses to overwrite an existing destination folder; a uniquely named folder is chosen instead. If some entries fail to decode, successfully written files are kept and the status line reports partial extraction (2.3.0+).
    - Archives encrypted with 2.2.0 or earlier that contained zlib-compressed files at or above 1 MiB may have corrupt payloads; re-encrypt from originals after upgrading to 2.3.0 or later.
    - Long encrypt, decrypt, and extract operations show progress and a Stop button.
    - Dropping multiple .enigma files opens only the first; additional archives are reported in the status line.
    - macOS builds as EnigmaVault.app (ad-hoc signed, not notarized). Windows ships as a self-contained x64 executable with an optional per-user installer.
    """
}
