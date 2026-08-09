# EnigmaVault

File encryption with a historically accurate simulation of the German Enigma cipher machine (M3 and M4 Naval models). Encrypt any file to a portable `.enigma` archive, or decrypt archives created on either platform.

**Current version:** 2.7.1 (build **33**)

EnigmaVault has two modes. **Classic / keyless** is a faithful, historically accurate Enigma cipher — educational, and deliberately *not* secure. **Secure mode** (with a password) seals files and folders with modern **Argon2id** + **AES-256-GCM** (no Enigma layer), in a binary format shared with **Enclave**.

> Keyless mode is a historical toy: the machine settings ship inside the archive, so anyone with the file can decrypt it. Secure mode is genuine encryption — but it's an unaudited hobby project, so for high-stakes data prefer audited tools like FileVault, VeraCrypt, BitLocker, age, or GPG. The in-app **How It Works** window and **[SECURITY.md](SECURITY.md)** explain both modes honestly.

> **Secure path (since 2.6.0):** Argon2id (64 MiB / 3 / 1 default) + AES-256-GCM, magic `ENCLAVE1` / folder bundle `ENCLPKG1`. Classic Enigma is preserved. Legacy secure formats (v5/v6/v8, v13–v15) remain decryptable. See `FORMAT-SECURE.md`.

> **2.7.0 keyless:** optional **ASCII-94** cipher suite (v16–v18) for denser keyless archives; Classic and Alpha-36 unchanged. See `specs/EnigmaVault-ascii94-spec.txt`.

## Features

**Secure mode (password)**

- **Argon2id** + **AES-256-GCM** for single files and folders (binary `ENCLAVE1` / `ENCLPKG1`; Enclave-compatible)
- Self-describing KDF header (work factor can rise without a format bump); 32-byte salt per archive
- **No Enigma step** in secure mode — smaller archives than the old Enigma-wrapped secure path
- **Optional filename privacy** — hide or reveal the original filename in secure single-file archives
- Folder packs encrypt the whole tree (paths + contents) inside one sealed payload
- Wrong passwords fail cleanly; any tampering is detected on decrypt
- Cross-platform: key derivation pinned to `reference/` known-answer vectors
- Legacy secure archives (v5/v6/v8, v13–v15: PBKDF2 + Enigma + AES-GCM) still open; large streaming may still use those writers until a modern stream format exists

**Keyless mode (historical, no password)**

Choose **Cipher suite: Alpha-36** (default), **Classic**, or **ASCII-94** in the Machine Settings panel.

**Classic (A–Z, formats v1–v8)**

- **M3 (3 rotors)** and **M4 Naval (4 rotors)** with full plugboard support
- Maximum-security M4 preset on launch (uncommon rotors, full plugboard, non-trivial rings/positions)
- Encrypt/decrypt any binary file via the v3 dense stream codec (optional zlib/LZMA + base-26 packing), or optional legacy **v1/v2** formats (pair encoding, no compression)
- **v3 archive format** (default) — compressed/packed payloads; filename encryption optional via **Encrypt file names**
- **v1/v2 legacy formats** — optional via **Keyless format** selector (Classic suite only; not Alpha-36 or ASCII-94); v1 uses plaintext filename, v2 encrypts filename; both use pretty-printed JSON
- **v4 folder containers** — encrypt a whole folder; paths and folder name are Enigma-encrypted

**Alpha-36 (0–9A–Z, formats v10–v12)**

- Same M3/M4 layout and plugboard limit (10 pairs); machine alphabet is **36 symbols** (`0–9`, `A–Z`)
- Dense **base-36** packing (~7% smaller payloads than classic base-26); alphanumeric ciphertext on disk
- **v10** single file, **v11** folder container, **v12** hybrid streaming — same size rules and UI flow as v3/v4/v7
- Not interoperable with historical Enigma simulators or classic v1–v8 archives; see `specs/EnigmaVault-alpha36-spec.txt`

**ASCII-94 (!–~, formats v16–v18)**

- Same M3/M4 layout and plugboard limit; machine alphabet is **94 printable ASCII** symbols (`!` through `~`, no space; case-sensitive)
- Dense **base-94** packing (~27% smaller ciphertext than classic dense-26; denser than Alpha-36)
- **v16** single file, **v17** folder container, **v18** hybrid streaming
- Plugboard: space-separated pairs only; case and punctuation symbols preserved
- Encrypted on-disk basenames are Windows-safe on both platforms:
  - `\ / : * ? " < > |` → `_`
  - reserved DOS device stems (`COM1`, `LPT1`, …) get a leading `_`
- Not interoperable with classic or Alpha-36 archives; see `specs/EnigmaVault-ascii94-spec.txt`

Shared keyless features (all suites):

- Cross-platform zlib compression (RFC 1950) via macOS **libz** and .NET `ZLibStream`
- **Chunked single-file pipeline (≥1 MiB)** — large files stream from disk with bounded RAM (zlib/dense-pack/Enigma in chunks); wire format unchanged
- Drag-and-drop, file picker, keyboard shortcuts, and command-line file/folder opening
- Machine settings stored in each archive and restored on decrypt
- Canonical self-test: `AAAAA → BDZGO` (Rotors I-II-III, AAA, UKW-B)
- Cross-platform `.enigma` archives — encrypt on Mac, decrypt on Windows, and vice versa

## Platform parity

macOS and Windows ship the same core feature set at the same version (**2.7.1**, build **33**), including an explicit Classic/Secure **Mode** selector on both platforms.

| Capability | macOS | Windows |
|------------|:-----:|:-------:|
| Explicit Classic / Secure **Mode** selector | ✓ | ✓ |
| Keyless single-file (v1–v3, format selector; Classic only) | ✓ | ✓ |
| Alpha-36 cipher suite (v10–v12 keyless; legacy secure v13–v15 decrypt) | ✓ | ✓ |
| **ASCII-94** cipher suite (v16–v18 keyless) | ✓ | ✓ |
| Keyless v3 plaintext filename option | ✓ | ✓ |
| Legacy v1/v2 encrypt (pretty-printed JSON) | ✓ | ✓ |
| Keyless folder container (v4 / v11 / **v17**) | ✓ | ✓ |
| **Modern secure** single file / folder (`ENCLAVE1` / `ENCLPKG1`) | ✓ | ✓ |
| Legacy secure decrypt (v5/v6/v8, v13–v15) | ✓ | ✓ |
| Drag-and-drop (files, folders, archives) | ✓ | ✓ |
| CLI open at launch | ✓ | ✓ |
| How It Works + About | ✓ | ✓ |
| Folder encrypt/extract progress | ✓ | ✓ |
| Parallel folder encoding | ✓ | ✓ |
| Chunked classic single-file streaming (≥1 MiB) | ✓ | ✓ |
| Hybrid streaming archives (v7/v8/v12/v15/**v18**, large inputs) | ✓ | ✓ |
| Partial folder extraction (skip bad entries, keep good) | ✓ | ✓ |
| Stop button + progress on long operations | ✓ | ✓ |
| Compression heuristics + LZMA (classic / legacy paths) | ✓ | ✓ |
| Non-blocking UI during long operations | ✓ | ✓ |

The Windows port runs encrypt, decrypt, and folder operations on background threads so the window stays responsive and shows live progress.

## Screenshots

The app uses a dark theme with green accent colors, a compact single-screen layout (Windows), and the shared **E** circle icon.

## Quick Start

### Windows (x64)

**Requirements for building the app:** Windows 10/11 x64 + [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) (or newer SDK that can target `net8.0`).  
**Running a published build:** no .NET install needed (self-contained).

The WPF UI project (`net8.0-windows`) **must be built on Windows**. On macOS/Linux you can still build and test the shared library with:

```powershell
cd windows
.\build.ps1 -CoreOnly
```

**Full app (on Windows):**

```powershell
cd "C:\path\to\EnigmaVault\windows"
.\build.ps1 -Publish
```

Published exe:

```
windows\EnigmaVault\bin\Release\net8.0-windows\win-x64\publish\EnigmaVault.exe
```

**Debug build:**

```powershell
cd windows
.\build.ps1
```

**Installer** (requires [Inno Setup 6](https://jrsoftware.org/isdl.php)):

```powershell
cd windows
.\build.ps1 -Publish -Installer
```

From the repo root:

```powershell
.\build-windows.ps1 -Publish
```

Output: `windows\installer\output\EnigmaVault-2.7.1-win-x64-setup.exe`

The installer places EnigmaVault in `%LOCALAPPDATA%\Programs\EnigmaVault`, adds Start Menu shortcuts, registers `.enigma` file association (optional task), and provides an uninstaller. No administrator rights required.

**If the Windows build fails:**

1. Install **.NET 8 SDK** (not just the runtime). `dotnet --version` should print `8.x` or newer.
2. **Close EnigmaVault** if it is running (it locks `EnigmaVault.exe`). `build.ps1` tries to close it automatically.
3. Quote paths with spaces: `cd "C:\Users\...\EnigmaVault\windows"`.
4. If the icon is missing: `.\make-icon.ps1` once, or ensure `EnigmaVault\Resources\AppIcon.ico` exists.
5. Clean stale outputs: delete `windows\**\bin` and `windows\**\obj`, then `.\build.ps1 -Publish` again.
6. Prefer `.\build.ps1` over building only the WPF project in Visual Studio without restoring the solution first.

**Optional — register `.enigma` file association manually** (per-user, no admin):

```powershell
cd windows
.\register-file-association.ps1
```

### macOS

**Requirements:** macOS 13+, Xcode Command Line Tools (`swiftc`).

```bash
cd "/path/to/EnigmaVault"
chmod +x macos/build.sh build-macos.sh   # needed once after unzip
./build-macos.sh
open macos/EnigmaVault.app
```

Or:

```bash
cd macos
bash build.sh          # works even if the execute bit was lost
open EnigmaVault.app
```

**If the build fails:**

1. **Permission denied** on `./build.sh` → `chmod +x macos/build.sh` or use `bash macos/build.sh`
2. **swiftc not found** → `xcode-select --install`
3. **Wrong directory** → run from the repo root or `macos/` (path has a space: quote it)
4. **Missing vendor/lzma** → re-extract the full zip; do not copy only `Sources/`
5. Paste the full terminal output if it still fails

Install:

```bash
cp -R macos/EnigmaVault.app ~/Applications/
```

**Installer** (drag-to-Applications DMG):

```bash
cd macos && ./make-installer.sh
```

Or from the repo root:

```bash
./make-installer-macos.sh
```

Output: `macos/installer/output/EnigmaVault-2.7.1-mac.dmg`

## Usage

1. **Choose a mode** — use the **Mode** selector (*Classic Enigma* vs *Secure*) at the top of the window. Secure shows the password field; Classic shows Machine Settings.
2. **Cipher suite** (Classic only) — **Alpha-36** (default) uses a 36-symbol machine (formats v10–v12 keyless). **Classic** uses the historical 26-letter machine (formats v1–v8). Legacy secure Alpha-36 (v13–v15) is decrypt-only for ordinary new writes.
3. **Encrypt** — Select or drag a file (or folder), then click **Encrypt File to .enigma** or **Encrypt Folder to .enigma**. In **Classic** keyless mode, pick **Keyless format** (v3 default, or legacy v1/v2) and use **Encrypt file names** for v3 (the format selector is hidden for Alpha-36 and ASCII-94). Keyless v2/v3 with encrypted filenames get an Enigma-letter disk name (e.g. `QKJHPLMNVT.enigma`); Alpha-36 uses alphanumeric basenames; ASCII-94 uses printable-ASCII basenames sanitized for Windows. v1 and v3 with plaintext filenames keep the original basename. Secure archives use the modern binary format and typically a random on-disk name; uncheck **Encrypt file names** to store the real name inside the archive.
4. **Decrypt / Open** — Drag an `.enigma` (or compatible `.enclave`) file onto the window, use **Open .enigma…**, or double-click/open via command line. Type is auto-detected (`ENCLAVE1` modern secure, or `ENIGMAVAULT vN` classic/legacy): keyless archives restore machine settings from the file; secure archives need the password. Long operations show progress and a **Stop** button.
5. **Machine settings** (Classic only) — Rotor order, reflector, rings, positions, and plugboard pairs must match between encryption and decryption. Use **Wiki Test Vector** for the canonical classic configuration, or **Randomize Positions** for entropy. Secure mode does not use the Enigma machine.

### Keyboard shortcuts

| Action | Windows | macOS |
|--------|---------|-------|
| Choose source file | Ctrl+O | ⌘O |
| Encrypt file to .enigma | Ctrl+E | ⌘E |
| Open .enigma | Ctrl+D | ⌘D |

### Command line

Pass readable file or folder paths as arguments to select or open them at launch:

```powershell
EnigmaVault.exe C:\path\to\document.pdf
EnigmaVault.exe C:\path\to\my-folder
EnigmaVault.exe C:\path\to\archive.enigma
```

```bash
macos/EnigmaVault.app/Contents/MacOS/EnigmaVault ~/Documents/secret.dat
macos/EnigmaVault.app/Contents/MacOS/EnigmaVault ~/Projects/my-folder
```

## `.enigma` Archive Format

- **Modern secure (2.6.0+):** binary **`ENCLAVE1`** single file / **`ENCLPKG1`** folder bundle — see **[FORMAT-SECURE.md](FORMAT-SECURE.md)**.
- **Classic & legacy:** UTF-8 text `ENIGMAVAULT vN` + JSON (and hybrid binary payload regions for v7/v8/v12/v15/v18) — see **[FORMAT.md](FORMAT.md)**. Alpha-36: **[specs/EnigmaVault-alpha36-spec.txt](specs/EnigmaVault-alpha36-spec.txt)**. ASCII-94: **[specs/EnigmaVault-ascii94-spec.txt](specs/EnigmaVault-ascii94-spec.txt)**. Threat model: **[SECURITY.md](SECURITY.md)**.

Classic example:

```
ENIGMAVAULT v3
{
  "version": 3,
  "encryptedFilename": "QWERTYUIOP...",
  "configuration": { "mode": "m4", "rotorNames": [...], ... },
  "ciphertext": "ABCDEFGHIJ...",
  "payloadOriginalBytes": 1024,
  "payloadStoredBytes": 512,
  "payloadCompressed": true,
  "createdAt": "2026-06-27T12:00:00Z"
}
```

- **Modern secure** — `ENCLAVE1` / `ENCLPKG1`: Argon2id (default) + AES-256-GCM, no Enigma; Enclave-compatible
- **v18 (keyless, ASCII-94)** — hybrid streaming; printable ASCII symbols in binary region (auto-selected for large inputs)
- **v17 (keyless, ASCII-94)** — folder container; pair-94 paths; dense-94 payloads
- **v16 (keyless, ASCII-94)** — single file; dense-94 codec; `cipherSuite: "ascii"`
- **v15 (legacy secure, Alpha-36)** — hybrid streaming; decrypt / large-stream path
- **v14 (legacy secure, Alpha-36)** — folder container; decrypt-only for new ordinary writes
- **v13 (legacy secure, Alpha-36)** — single file; decrypt-only for new ordinary writes
- **v12 (keyless, Alpha-36)** — hybrid streaming; alphanumeric symbols in binary region (auto-selected for large inputs)
- **v11 (keyless, Alpha-36)** — folder container; pair-36 paths; dense-36 payloads
- **v10 (keyless, Alpha-36)** — single file; dense-36 codec; `cipherSuite: "alpha36"`
- **v8 (legacy secure)** — hybrid streaming; JSON metadata + binary AES-GCM payloads (large secure inputs)
- **v7 (keyless)** — hybrid streaming folder/single file; JSON metadata + binary Enigma ciphertext on disk (auto-selected for large inputs)
- **v6 (legacy secure)** — folder container; PBKDF2 + Enigma + AES-GCM (decrypt-only for ordinary new writes)
- **v5 (legacy secure)** — single file; PBKDF2 + Enigma + AES-GCM (decrypt-only for ordinary new writes)
- **v4 (keyless)** — folder container; per-file entries, Enigma-encrypted paths and label
- **v3 (keyless)** — dense stream codec for file body; optional zlib/LZMA compression; filename encrypted or plaintext
- **v2 (keyless legacy)** — pair-encoded payload; encrypted filename; pretty-printed JSON
- **v1 (keyless legacy)** — pair-encoded payload; plaintext filename; pretty-printed JSON
- Classic ciphertext uses uppercase A–Z; Alpha-36 uses `0–9A–Z`; ASCII-94 uses printable `!`–`~` (case-sensitive)
- Keyless archives embed the machine configuration; modern secure archives store a KDF header, salt, and AES-sealed blobs only

## Default Machine Settings (Maximum Security)

| Setting | Value |
|---------|-------|
| Mode | M4 Naval |
| Rotors | Gamma – VIII – IV – I |
| Reflector | UKW-C Thin |
| Rings | RNCT |
| Positions | JWMQ |
| Plugboard | AZ BY CX DW EV FU GT HS IR JQ |

## Project Structure

```
EnigmaVault/
├── README.md
├── FORMAT.md                 # Classic / legacy ENIGMAVAULT vN formats
├── FORMAT-SECURE.md          # Modern secure ENCLAVE1 / ENCLPKG1 (since 2.6.0)
├── SECURITY.md
├── CHANGELOG.md
├── specs/                    # Cipher catalogs, golden vectors, suite/v4 design notes
├── scripts/                  # Catalog generators (Alpha-36, ASCII-94)
├── reference/                # Python reference + golden vectors for secure format
├── build-macos.sh            # macOS build wrapper (repo root)
├── make-installer-macos.sh   # macOS DMG installer wrapper (repo root)
├── build-windows.ps1         # Windows build wrapper (repo root)
├── macos/                    # macOS app (Swift / AppKit)
│   ├── Sources/              # Includes Alpha36*, Ascii94*, codecs, UI
│   ├── Resources/            # Info.plist, AppIcon.png
│   ├── test_codec.swift      # macOS test suite
│   ├── build.sh
│   ├── make-installer.sh
│   └── installer/            # drag-to-Applications DMG output
└── windows/                  # Windows port (.NET 8 / WPF)
    ├── EnigmaVault.Core/     # Cipher engine, codecs, LZMA, crypto, SecureVault
    ├── EnigmaVault/          # WPF user interface
    ├── EnigmaVault.Tests/    # xUnit tests
    ├── installer/            # Inno Setup installer
    ├── build.ps1
    ├── make-installer.ps1
    ├── make-icon.ps1
    └── register-file-association.ps1
```

## Testing

**Windows:**

```powershell
cd windows
dotnet test EnigmaVault.Tests/EnigmaVault.Tests.csproj -c Release
```

**macOS:**

```bash
cd macos && ./build.sh   # runs test_codec automatically
# or: ./build-macos.sh
```

Tests cover the wiki vector, binary round-trips, empty files, M4 configuration, validation rejection, v1/v2 filename encryption, header strictness, double-step mechanics, cross-platform JSON compatibility, legacy secure PBKDF2/GCM round-trips, modern secure Argon2id/`ENCLAVE1` vectors where wired up, v4/v6 folder containers, v7/v8 hybrid streaming round-trips, Alpha-36 golden vectors, v10/v11/v12 round-trips, **ASCII-94** golden vectors (machine, pair-94, dense-94), v16/v17/**v18** round-trips, Windows-safe ASCII basenames (illegal characters and reserved DOS device stems), parallel large-zlib folder encode, compression heuristics, chunked single-file codec parity, and Windows-specific filename sanitization. Regenerate modern secure vectors with `python3 reference/evsecure_ref.py vectors`. Regenerate ASCII-94 catalog vectors with `python3 scripts/generate_ascii94_catalog.py --write`.

## Security Notice

See **[SECURITY.md](SECURITY.md)** for the full threat model.

Keyless mode stores machine settings inside each archive — it is not suitable for real secrets. Secure mode uses **Argon2id** + **AES-256-GCM** (modern path) or legacy PBKDF2 + Enigma + AES-GCM for older archives; this project is unaudited. For high-stakes data, use established tools such as FileVault, VeraCrypt, BitLocker, age, or GPG.

## Known Limitations

- **Re-encrypt after upgrading from 2.2.0 or earlier** if your folder contained zlib-compressed files ≥ 1 MiB — those archives may have corrupt payloads baked in at encrypt time (fixed in 2.3.0+).
- Classic v3–v6-style limits still apply to those formats (roughly 256 MiB per entry / 512 MiB in memory); large keyless/legacy-secure inputs auto-select hybrid streaming (v7/v8 and Alpha-36 cousins) up to higher caps
- Modern secure (`ENCLAVE1`) is **in-memory only** for now; very large secure inputs may still use legacy secure streaming
- Keyless mode has no passphrase — no real confidentiality beyond obscurity of the settings-in-file design
- Secure mode still depends on password strength; Argon2id is memory-hard but does not fix a weak passphrase
- Explicit Classic/Secure Mode selector on both platforms (see `MERGE-NOTES.md`)
- macOS build is ad-hoc signed (not notarized) — Gatekeeper may prompt on first launch
- Windows published executable is a large self-contained single file (includes .NET runtime)
- Windows build is not code-signed

## License

No license file is included in this repository. All rights reserved by the author unless otherwise specified.