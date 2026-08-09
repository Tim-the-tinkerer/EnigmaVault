# EnigmaVault Changelog

All notable changes to EnigmaVault, from initial creation through the Windows port and subsequent audit passes.

**Current version:** 2.7.1 (macOS and Windows)

---

## Version 2.7.1 — Extract dialog preview polish

UI fix so folder extract confirmations stay on-screen when archives list many long
encrypted paths (especially ASCII-94 / Alpha-36 pair-encoded paths).

### Fixed
- **Extract confirmation preview** (macOS + Windows): truncate each displayed path
  (~48 chars), show at most **8** paths then `… and N more`, and shorten long
  encrypted folder labels (~64 chars)
- Dialog titles are suite-neutral (“Extract folder container?” / “Extract streaming container?”)

### Version
- App version **2.7.1** (build **33**) on both platforms

---

## Version 2.7.0 — ASCII-94 cipher suite (keyless)

Adds a third keyless cipher suite alongside Classic (A–Z) and Alpha-36 (0–9A–Z):
**ASCII-94**, using all 94 printable ASCII symbols (`!`–`~`, no space) with dense
base-94 packing. Classic and Alpha-36 formats and behavior are unchanged. Both
platforms: **2.7.0** (build **32**).

### Added
- Cipher suite **ASCII-94** (`cipherSuite: "ascii"`) with frozen catalog `EnigmaVault-Ascii94-v1`
- Keyless formats **v16** (single), **v17** (folder), **v18** (hybrid stream)
- Dense pack **17 bytes → 21 symbols** (~1.235 symbols/byte; smaller than classic ~1.706 and Alpha-36 ~1.588)
- Generator: `scripts/generate_ascii94_catalog.py`; golden vectors and catalog under `specs/`
- Spec: `specs/EnigmaVault-ascii94-spec.txt`
- UI: Cipher suite menu entry **ASCII-94 (!–~)** on macOS and Windows
- How It Works documents ASCII-94 packing, formats, and plugboard rules

### Fixed / hardened (same release)
- **Windows-safe encrypted basenames** on Mac and Windows:
  - map `\ / : * ? " < > |` → `_` so archives copy without rename
  - if the stem is a reserved DOS device name (`CON`, `PRN`, `AUX`, `NUL`, `COM0`–`COM9`, `LPT0`–`LPT9`, case-insensitive), prefix `_` (e.g. `COM1` → `_COM1.enigma`)
- **Suite-aware plugboard parsing** for ASCII-94: whitespace-only separators, case preserved (`A` ≠ `a`; `,` / `;` valid symbols)
- **Legacy keyless format selector** (v1/v2/v3) applies only to Classic — not Alpha-36 or ASCII-94
- **Suite-aware version labels** in status/save dialogs (v16 / v17 / v18 for ASCII-94)
- **Cipher suite control syncs** when opening an archive (restored configuration updates the popup)
- Windows app project version metadata **2.7.0** (matches Core / AppInfo / installer)
- Specs reorganized under `specs/` (Alpha-36, ASCII-94, v4 notes)
- How It Works wording: keyless format selector is Classic-only (not Alpha-36 or ASCII-94)

### Tests
- Golden vectors: M3 smoke/plug/reciprocal, M4 preset + Gamma no-step, pair-94, dense-94
- Plug parse + Windows-safe name checks (illegal chars and reserved DOS device stems); v16 / v17 / **v18 streaming** round-trips (macOS + Windows unit tests)

### Notes
- Case-sensitive alphabet; machine settings are stored in keyless archives (educational, not secure)
- Secure mode remains modern `ENCLAVE1` (no Enigma / no ASCII-94 packing)
- Catalog/spec files live in `specs/`; top-level `FORMAT.md`, `FORMAT-SECURE.md`, `SECURITY.md` stay at repo root

---

## Version 2.6.0 — Modern secure mode (Argon2id + AES-256-GCM, no Enigma)

Adds a new secure mode that drops the Enigma layer entirely: files and folders are
sealed directly with **AES-256-GCM** under an **Argon2id**-derived key. The on-disk
format is byte-compatible with **Enclave 1.7**, so secure `.enigma` and `.enclave`
archives open in either app. Classic Enigma is preserved unchanged; the previous
Enigma-secure formats (v5/v6/v8, v13-v15) become **decrypt-only**.

### Added
- **Secure single file + folder** via `SecureVault` / `SecureFolder` (magic `ENCLAVE1` / `ENCLPKG1`)
- **Self-describing KDF header** — Argon2id default (64 MiB / 3 / 1); work factor upgradable without a format bump
- **Cross-app compatibility** with Enclave; `FORMAT-SECURE.md` spec + `reference/` verified implementation and golden vectors
- Argon2 backend: vendored CArgon2 (macOS), Konscious 1.3.1 (Windows)

### Changed
- App version 2.6.0 (build 31)
- A password now writes the modern secure format (was Enigma-wrapped PBKDF2)
- Open routing sniffs the `ENCLAVE1` magic and routes to the new secure handler

### Changed
- In-app "How It Works" help, the password-field hint, and the mode blurb updated to describe the modern secure mode (Argon2id + AES-256-GCM, no Enigma) on both platforms

### Added
- Explicit Classic/Secure Mode selector in the macOS UI; each mode shows only its own controls (mode is no longer inferred from the password field)
- Explicit Classic/Secure Mode selector in the **Windows** UI (parity with macOS): Machine Settings hide in Secure mode, password row shows only in Secure mode, encrypt requires a password, opening a secure archive switches the UI to Secure

### Changed
- Version bumped to 2.6.0 across AppInfo, app project, Info.plist, and Help headers
- In-app Help / About / hints rewritten for the modern secure mode on both platforms

### Notes
- New secure mode is in-memory; inputs large enough to stream still use the previous secure streaming format for now.

---

## Version 2.5.0 — Alpha-36 secure mode (v13 / v14 / v15)

Extends the Alpha-36 cipher suite to **secure mode** (password + AES-256-GCM). Inner packing and Enigma use the 36-symbol machine with password-derived settings; outer seal remains AES-256-GCM. Classic secure v5/v6/v8 unchanged. Both platforms synced to **2.5.0** (build **30**).

### Added
- **v13 secure single file** — mirrors v5; dense-36 + Alpha-36 machine; AAD `EVv13`
- **v14 secure folder** — mirrors v6; paths/label sealed with versioned AAD
- **v15 secure hybrid streaming** — mirrors v8; large files/folders with Alpha-36 inner cipher
- **Password-derived Alpha-36 settings** — `deriveConfigurationAlpha36` / `DeriveConfigurationAlpha36` (same PBKDF2 AES key as classic; independent machine seed consumption for 36-symbol rings/positions/plugs)
- Encrypt with **Cipher suite: Alpha-36** + password writes v13/v14/v15 automatically

### Changed
- App version bumped to **2.5.0** (build **30**)
- Open routing accepts v13–v15; Windows Cipher suite control for Classic | Alpha-36
- README / FORMAT / SECURITY / How It Works updated

### Verified
- macOS `build.sh` — all tests pass
- 95/95 xUnit tests pass (Windows Core)

---

## Version 2.4.0 — Alpha-36 cipher suite (v10 / v11 / v12)

Adds an optional **Alpha-36** keyless cipher suite alongside the classic A–Z Enigma. Same M3/M4 machine layout and plugboard limits, but rotors, reflector, and plugboard operate on **36 symbols** (`0–9A–Z`). Payloads use dense base-36 packing (~7% smaller than classic dense-26). Both platforms synced to **2.4.0** (build **29**).

### Added
- **Cipher suite control** — **Classic** (historical A–Z, formats v1–v8) or **Alpha-36** (alphanumeric, formats v10–v12). Secure mode (password) unchanged.
- **v10 keyless single file** — mirrors v3; `cipherSuite: "alpha36"`; pair-36 filenames/paths; dense-36 payloads; alphanumeric ciphertext.
- **v11 keyless folder container** — mirrors v4; per-entry message keys; inline ciphertext in JSON.
- **v12 keyless hybrid streaming** — mirrors v7; JSON metadata + binary symbol region; same size auto-selection rules as v7.
- **Frozen rotor catalog** — `EnigmaVault-Alpha36-v1` wirings in `specs/EnigmaVault-alpha36-catalog.txt` / `Alpha36Catalog` (Swift + C#).
- **Golden test vectors** — machine, encoding, and integration fixtures in `specs/EnigmaVault-alpha36-golden-vectors.json`.
- **Cross-platform parity** — macOS and Windows produce byte-identical alpha-36 archives for the same settings and plaintext.

### Changed
- App version bumped to **2.4.0** (build **29**) on both platforms.
- When Alpha-36 is selected, legacy v1/v2 keyless formats are hidden; v3/v4/v7 are not written (v10/v11/v12 instead).
- README, FORMAT, SECURITY, alpha-36 spec, and in-app **How It Works** updated for the new suite.

### Verified
- macOS `build.sh` — all tests pass (including v10/v11/v12 round-trips)
- 92/92 xUnit tests pass (Windows Core)

---

## Version 2.3.1 — Legacy format options, keyless filename privacy, UI polish

Restores optional **v1** and **v2** keyless single-file encryption, adds plaintext-filename support for keyless **v3**, and refines the main-window action layout. Both platforms synced to **2.3.1** (build **28**).

### Added
- **Keyless format selector** — choose **v3** (modern, default), **v2** (legacy encrypted filename), or **v1** (legacy plaintext filename) when encrypting single files without a password.
- **Encrypt file names** toggle for keyless **v3** — when off, `originalFilename` is stored in the clear inside the archive (v5/v8 secure-mode filename privacy unchanged).
- **v1/v2 pretty-printed JSON** — newly written v1 and v2 archives use indented JSON (historical style); v3 and all other formats remain compact JSON.

### Changed
- Action buttons: **Encrypt File** and **Encrypt Folder** grouped on the left; **Open .enigma…** pinned to the far right.
- App version bumped to **2.3.1** (build **28**) on both platforms.
- README, FORMAT, SECURITY, and in-app **How It Works** updated for legacy format options and v3 filename privacy.

### Fixed (audit)
- **Windows partial folder extraction** — v4/v6/v7/v8 extract no longer deletes successfully written files when some entries fail; matches macOS partial-extraction behavior.
- **v3 filename validation** — reject archives that set both `encryptedFilename` and `originalFilename`, or an empty `originalFilename`.
- **Windows single-file decrypt cancel** — Stop button now cancels v1–v3 and v5 in-memory decrypt paths.
- **Cross-platform parity** — macOS in-memory `decrypt` uses chunked Enigma processing; Windows `RawInflate` cap aligned with macOS for stream payloads.

### Verified
- macOS `build.sh` — all tests pass
- 81/81 xUnit tests pass (Windows Core)

---

## Version 2.3.0 — Critical zlib fix, audit pass, partial extraction

Full-codebase audit fixing a **critical data-corruption bug** in chunked zlib encoding, plus streaming parity, partial folder extraction, and UI responsiveness improvements. Both platforms synced to **2.3.0** (build **27**).

### Fixed (critical)
- **Chunked zlib encode corruption (≥ 1 MiB files)** — `streamZlibDeflate` in `EnigmaStreamCodec` used a dangling pointer: `deflate` ran after the input buffer was freed, producing truncated corrupt zlib for every file encoded via the file-based pack path (`packFile`, v7/v8 folder entries). The Enigma layer was fine; only zlib-compressed payloads ≥ 1 MiB were affected. **Archives created with 2.2.0 or earlier must be re-encrypted from originals** — corrupt data was baked in at encrypt time and cannot be fully recovered.
- **`unpackToFile` zlib decode** — broken streaming inflate path replaced with the same `denseDecode` + `rawInflate` pipeline as in-memory unpack (macOS + Windows).
- **v8 folder encode** — entries ≥ 1 MiB now use streaming pack + Enigma (matching v7); avoids the in-memory `packFile` + `processMessage` path that hit the zlib bug.
- **v8 folder extract** — uses streaming `decodeEntryToFile` for large entries instead of loading full decrypted payloads in RAM.
- **v8 metadata validation** — binary offset/length bounds, KDF iteration guard, duplicate encrypted-path rejection.
- **Hybrid archive layout parse** — byte-scan for newline instead of UTF-8 stringifying binary tail (avoids corrupt metadata on some archives).
- **`rawInflate`** — allows outputs up to the v7/v8 stream payload cap (2 GiB), not only the legacy 256 MiB cap.

### Added
- **Partial folder extraction (v4, v6, v7, v8)** — corrupt or conflicting entries are skipped; successfully decoded files are kept. UI reports `N of M` with a warning instead of deleting the whole extract folder.
- **Cooperative cancel** — Stop button on long encrypt/decrypt/extract operations (macOS + Windows); partial output cleaned up on cancel.
- **Byte progress** — large single-file encrypt/decrypt shows a determinate progress bar (macOS + Windows).

### Changed
- **Repository layout** — macOS sources live under `macos/`; Windows under `windows/`; all documentation (`.md` files) stays at the repo root. Root wrappers: `build-macos.sh`, `make-installer-macos.sh`, `build-windows.ps1`.
- **Path containment on extract** — all container codecs use `isExtractPathContained` (component-based, no symlink resolution) instead of string prefix checks.
- App version bumped to **2.3.0** (build **27**) on both platforms.
- Windows v7 encode: `ShouldPackInChunks` (≥ 1 MiB) now uses streaming encode (parity with macOS).

### Verified
- macOS `build.sh` — all tests pass
- 76/76 xUnit tests pass (Windows Core)
- User archive `VWTPZRJK.enigma` (277-entry v7 Docs folder, 1.2 GiB): **277/277 entries decode**; Quicken backups byte-match Synology originals

---

## Version 2.2.0 — Hybrid streaming format (Phase 3)

Archives and folders beyond legacy v1–v6 size caps via new **v7** (keyless) and **v8** (secure) hybrid layouts. Both platforms synced to **2.2.0** (build **24**).

### Added
- **v7 keyless hybrid container** — `ENIGMAVAULT v7` + compact JSON metadata + binary payload region; payloads no longer embedded in JSON strings.
- **v8 secure hybrid container** — same layout with AES-256-GCM blobs in the binary region (`EVv8-*` AAD).
- **`EnigmaHybridArchive`** — peek/parse/read/write helpers; open/extract streams from disk without loading the full archive.
- **Raised streaming limits** — up to **2 GiB** per entry, **16 GiB** on-disk archive (metadata only in RAM).
- **Auto-format selection** — files > 256 MiB or folders exceeding legacy totals use v7/v8 automatically.

### Changed
- App version bumped to **2.2.0** (build **24**) on both platforms.
- Folder scan accepts files up to 2 GiB (v7/v8 path); v3–v6 limits unchanged.
- Open `.enigma` peeks version from the file header before loading payload data.

### Tests Added
- v7/v8 single-file and folder round-trips; `ShouldUseStreamingFormat` (Swift + C#)

### Verified
- macOS `build.sh` — all tests pass
- 74/74 xUnit tests pass (Windows Core)

---

## Version 2.1.2 — Chunked single-file pipeline (Phase 2)

Bounded-RAM encrypt and decrypt for large single files within existing v1–v6 formats. Both platforms synced to **2.1.2** (build **23**).

### Added
- **Chunked single-file codec** — files at or above **1 MiB** stream from disk: zlib (or none) compress → dense-encode in 17-byte blocks → Enigma with preserved rotor state. LZMA trials remain on the smaller buffered path only (4 KiB–512 KiB).
- **`packFile` / `UnpackToFile`** (Swift + C#) — file-based dense codec without loading the full payload into memory.
- **`encryptFromFile` / `DecryptPayloadToFile`** — single-file encrypt/decrypt wired to the chunked pipeline in the UI.
- **`processMessageInChunks` / `ProcessMessageInChunks`** — Enigma over long letter strings in 1 MiB chunks.
- **`decryptPreview` / `DecryptPreview`** — read filename and config without loading the full decrypted payload.

### Changed
- App version bumped to **2.1.2** (build **23**) on both platforms.
- Single-file **encrypt** reads from disk instead of loading the whole plaintext first (when chunked path applies).
- Single-file **decrypt** previews metadata, then streams the payload to the save location.
- **How It Works**, README, FORMAT, and SECURITY updated for Phase 2 streaming behavior.

### Tests Added
- `testChunkedPackFileMatchesBufferedPack` (macOS) — chunked `packFile` matches buffered `pack`; `unpackToFile` round-trips
- `ChunkedPackFile_MatchesBufferedPack` (Windows)

### Verified
- macOS `build.sh` — all tests pass
- 69/69 xUnit tests pass (Windows Core)

---

## Version 2.1.1 — Windows feature-complete + responsive UI

Windows x64 build brought to full feature parity with macOS, with UI fixes for long-running operations. Both platforms synced to **2.1.1** (build **22**).

### Added
- **Windows platform parity table** in README — documents matching capabilities across macOS and Windows.
- **Background-thread UI** (Windows) — file encrypt, folder encrypt/extract, archive open, and all decrypt paths run off the UI thread with live status updates and a wait cursor.

### Changed
- App version bumped to **2.1.1** (build **22**) on both platforms.
- Windows **Encrypt file names** checkbox label aligned with macOS: "Encrypt file names (secure mode)".
- **How It Works** and **About** dialogs updated on macOS and Windows (LZMA compression, compact JSON, folder progress, on-disk filename behavior, platform parity, keyboard shortcuts).
- Documentation refreshed: README, FORMAT, SECURITY, v4 spec/integration notes; removed stale duplicate sections from this changelog.

### Fixed
- **Windows folder encrypt freeze** — parallel encoding workers called `Dispatcher.Invoke` for progress while the UI thread was blocked in `CreateContainer`, causing a deadlock; work now runs in `Task.Run` with non-blocking `BeginInvoke` progress updates.
- **Windows build file lock** — `build.ps1` closes a running EnigmaVault process before building so `EnigmaVault.exe` can be overwritten (fixes MSB3027 when the app is open).
- **Windows installer refused to run** — `InitializeSetup` in `EnigmaVault.iss` checked for the developer's publish-folder path at install time; removed that check (ISCC already validates sources at compile time). `make-installer.ps1` now quotes publish paths with spaces and auto-installs Inno Setup via winget when missing.

### Verified
- 68/68 xUnit tests pass (Windows)
- Published win-x64 self-contained executable builds successfully

---

## Version 2.1.0 — Streaming memory + encoding speed

Performance and memory improvements for folder containers, plus cross-platform audit fixes. Both platforms synced to **2.1.0** (build **21**).

### Added
- **Compression heuristics** — skip LZMA trials on low-entropy payloads (e.g. uniform 64 KiB blocks); still pick-smallest when LZMA may help.
- **Parallel folder encoding** — v4/v6 `createContainer` encodes files concurrently (one plaintext buffer at a time).
- **Progress callbacks** — folder encrypt/extract reports `current/total` and path in the UI.
- **`ArchiveWriter`** — centralized atomic archive writes and bounded reads (Swift + C#).

### Improved
- **Enigma engine hot path** — precomputed per-rotor forward/reverse wiring tables and notch bitmasks (`notchMask`); all letter processing funnels through a single `encryptLetterIndex` / `EncryptLetterIndex` routine. Swift marks encrypt and rotor-apply helpers `@inline(__always)`. Stepping logic and ciphertext are unchanged (`AAAAA → BDZGO`; existing round-trip tests still pass).

### Changed
- Folder **create** no longer loads every source file into RAM before encoding begins.
- New archives use **compact JSON** (no pretty-print); older indented archives still open normally.
- App version bumped to **2.1.0** (build **21**) on both platforms.

### Fixed
- **Secure save dialog filename** — always suggests a random `.enigma` basename (even when **Encrypt file names** is unchecked); plaintext name stays inside the archive only.
- **Cross-platform filename sanitization** — C# strips `\ / : * ? " < > |` on all platforms (not only `Path.GetInvalidFileNameChars()`), matching macOS behavior.
- **v6 validation** — reject duplicate paths, empty containers, excessive KDF iterations, and invalid `payloadCodec` values; refuse to overwrite an existing destination folder on extract.
- **LZMA on macOS (.NET)** — vendored encoder properties aligned with the C bridge (fixes `InvalidParamException` during compress on non-Windows hosts).

### Tests Added
- Compression heuristics, compact JSON round-trip, folder streaming round-trip (Swift + C#)
- Secure disk-name obfuscation, v6 duplicate/empty/extract-overwrite guards

---

## Version 2.0.0 — Secure Mode

A major release adding genuine, modern encryption alongside the original historical cipher. Both macOS and Windows are synced to **2.0.0** (build 20), resolving the earlier version drift.

### Added
- **Secure mode** — entering a password switches EnigmaVault from the keyless historical cipher to real **AES-256-GCM** authenticated encryption. Leaving the password blank preserves the original keyless behavior exactly.
- **Password-derived keys** — **PBKDF2-HMAC-SHA256** (600,000 iterations) stretches the password into a 256-bit AES key plus a deterministically derived Enigma machine configuration. Derivation is pinned to shared known-answer vectors, so a secure archive made on one platform opens on the other.
- **v5 secure single-file format** — the file is packed, run through the Enigma with password-derived settings, then sealed with AES-256-GCM. No machine configuration is stored — only a salt, iteration count, and sealed data. Wrong passwords fail cleanly; tampering is detected.
- **v6 secure container format** — password-protected folders. Every path and the folder name are AES-sealed (no plaintext directory listing), and each file's contents are cryptographically bound to its own path (swapping paths breaks decryption).
- **"Encrypt file names" toggle** (secure single files) — on: the name is sealed inside and the archive gets a random on-disk name; off: the original name is kept in the clear, on disk and in the file.
- **Auto-detecting open** — opening any `.enigma` detects its version (v1–v6) and routes to keyless or secure decryption; secure archives use the password from the Password field.

### Changed
- App version bumped to **2.0.0** (build **20**) on both platforms.
- The **How It Works** help text and the **About** dialog were rewritten to describe both modes honestly, including the limitations of secure mode (PBKDF2 is not memory-hard; the Enigma layer adds no cryptographic strength on its own; the project is unaudited).
- macOS `build.sh` now compiles `Sources/*.swift` and the test target automatically instead of a hand-maintained file list.

### Security notes
- Keyless mode (v1–v4) remains security-through-obscurity only — the machine settings still ship inside the archive.
- Secure mode uses standard, well-understood primitives, but EnigmaVault is an unaudited hobby project; for high-stakes data prefer audited tools such as FileVault, VeraCrypt, age, or GPG.

### Tests Added
- Cross-platform PBKDF2 and settings-derivation known-answer vectors (proof that macOS and Windows derive identical keys)
- AES-256-GCM round-trip and wrong-password rejection
- v5 round-trip in both filename-toggle states, filename-tamper detection, and a no-settings-leak check
- v6 folder round-trip, wrong password, no-plaintext-paths, and body-to-path binding (swap detection)

---

## Version 1.0.13 — Fifth Audit (macOS)

### Fixed
- **Cross-platform v3 decrypt (large payloads)** — Apple's one-shot `compression_decode_buffer` truncated multi-kilobyte zlib streams, so Windows-encrypted v3 archives failed with "The encrypted payload could not be decoded."; `EnigmaStreamCodec` now uses system **libz** for zlib inflate/deflate (RFC 1950), matching .NET `ZLibStream`
- **`processMessage` eszett handling** — filter ASCII `A–Z` / `a–z` before uppercasing so `HEßLLO` matches `HELLO` (uppercasing `ß` → `SS` no longer inserts extra letters; parity with Windows)
- **macOS build failure** — removed invalid `UnicodeScalar` force unwraps in `test_codec.swift` (current Swift toolchains treat `UnicodeScalar(UInt8)` as non-optional)

### Improved
- **`build.sh`** — links `-lz`; restored executable permissions

### Changed
- **v3 archive letter fields (Lever 3)** — new encrypts store `ciphertext` and `encryptedFilename` as continuous `A–Z` strings (no five-letter grouping spaces); decrypt still accepts legacy spaced archives
- App version updated to **1.0.13** (build **13**)

### Tests Added
- Large compressed payload round-trip (>3 KB zlib wire, regression for truncated decompress)
- `testProcessMessageIgnoresNonAscii` — separate machine instances so rotor stepping does not false-fail the test
- `testV3NoGroupingSpaces` — v3 encrypt writes unspaced letter fields; round-trip still passes

---

## Version 1.0.15 — Fourth Audit (Windows)

### Fixed (build reliability)
- **Visual Studio / `dotnet build` without `build.ps1`** — MSBuild `EnsureAppIcon` target runs `make-icon.ps1` when `AppIcon.ico` is missing (fixes `BG1002: File 'Resources\AppIcon.ico' cannot be found`)
- **Missing icon assets** — `make-icon.ps1` generates a placeholder icon instead of failing when `Resources/AppIcon.png` is absent
- **Wrong working directory** — added repo-root `build-windows.ps1` wrapper; README installer example now includes `cd windows`
- **SDK version** — `global.json` pins .NET 8; `build.ps1` checks for .NET 8 SDK with a clear error message

### Fixed
- **Cross-platform v3 compression** — Windows `EnigmaStreamCodec` switched from `DeflateStream` (raw RFC 1951) to `ZLibStream` (zlib RFC 1950) to match macOS libz; compressed v3 archives now decrypt across platforms
- **Drag-and-drop** — file drops failed over child controls (text boxes, buttons); moved to window-level `PreviewDrag*` handlers with drag-depth counter so drops work anywhere on the window
- **Status errors truncated** — removed `TextTrimming="CharacterEllipsis"` so long validation/decrypt errors wrap fully
- **Clean build failure** — `EnigmaVault.sln` now includes `EnigmaVault.Core` and `EnigmaVault.Tests`; `dotnet restore` covers the test project (fixes `NETSDK1004` after deleting `obj` folders)
- **Installer fallback version** — `EnigmaVault.iss` default version synced to current release

### Changed
- **v3 archive letter fields (Lever 3)** — new encrypts store `ciphertext` and `encryptedFilename` as continuous `A–Z` strings (no five-letter grouping spaces); decrypt still accepts legacy spaced archives
- App version updated to **1.0.15** (build **15**)

### Improved
- **Scrollable layout** — `ScrollViewer` with auto vertical scroll on the main content area so machine settings and status are reachable on short or scaled displays
- **Description operational notes** — corrected to describe v3 stream codec vs v1/v2 legacy encoding
- **`build.ps1`** — builds full solution for Release/Debug; checks restore exit code

### Tests Added
- Compressed zlib wire round-trip through dense decode
- Cross-platform forbidden filename characters (`bad:name*.txt` → `badname.txt`)
- `V3_StoredFields_HaveNoGroupingSpaces` — v3 encrypt writes unspaced letter fields; round-trip still passes

### Verified
- 41/41 xUnit tests pass

---

## Version 1.0.12 — Fourth Audit (macOS)

### Fixed
- **UTF-8 BOM on decode** — `EnigmaFileCodec.decodeArchive` strips a leading BOM before parsing (parity with Windows)
- **`processMessage` Unicode letters** — restricted to ASCII A–Z only (parity with Windows `EnigmaLetters.IsAsciiLetter`)
- **Cross-platform filename sanitization** — strips `\ / : * ? " < > |` and trailing dots/spaces so Mac-encrypted names match Windows decrypt expectations
- **`Info.plist` version drift** — `build.sh` now syncs `CFBundleShortVersionString` and `CFBundleVersion` from `AppInfo.swift` via `PlistBuddy` on every build

### Improved
- **Description operational notes** — corrected to describe v3 stream codec vs v1/v2 legacy encoding

### Tests Added
- UTF-8 BOM header acceptance
- Invalid filename character stripping
- Null `ciphertext` rejection
- Plugboard non-ASCII rejection (`Aß`)
- `processMessage` ignores non-ASCII letters (`HEßLLO` → same as `HELLO`)
- ISO-8601 UTC `createdAt` format
- v2 legacy payload decrypt
- Compressed stream round-trip (zlib)

### Changed
- App version updated to **1.0.12** (build **12**)

---

## Version 1.0.14 — Stream Codec & Installer (Windows)

### Added
- **`EnigmaStreamCodec`** — v3 payload pipeline with optional zlib compression and dense base-26 packing (17 bytes → 29 letters, ~1.7 letters/byte); produces byte-identical letters to the macOS Swift implementation
- **Archive format v3** — new encrypts write `ENIGMAVAULT v3` with `payloadOriginalBytes`, `payloadStoredBytes`, and `payloadCompressed` metadata; filename encryption unchanged from v2
- **Windows installer** — Inno Setup script (`installer/EnigmaVault.iss`) and `make-installer.ps1`; per-user install to `%LOCALAPPDATA%\Programs\EnigmaVault`, Start Menu shortcuts, optional `.enigma` association, uninstaller; build via `.\make-installer.ps1` or `.\build.ps1 -Publish -Installer`

### Changed
- **How It Works** description documents v3 stream encoding; v1/v2 decrypt path noted as legacy
- v1 and v2 archives remain fully supported on decrypt

### Tests Added
- Dense base-26 encode/decode round-trip (0–255 byte sweep)
- DEFLATE compression round-trip on repetitive data
- Empty stream pack/unpack
- v3 archive round-trip with stream metadata
- v3 missing stream metadata rejection
- v2 legacy payload decrypt (two-letters-per-byte encoding)

### Verified
- 39/39 xUnit tests pass (superseded by 41 in 1.0.15)

### Changed
- App version updated to **1.0.14** (build **14**)

---

## Version 1.0.11 — Stream Codec (macOS)

### Added
- **`EnigmaStreamCodec.swift`** — same v3 payload pipeline as Windows (zlib + dense base-26); uses Apple `Compression` framework (`COMPRESSION_ZLIB`)

### Changed
- Archive format bumped to **v3** for new encrypts; v1/v2 decrypt unchanged
- `build.sh` compiles `EnigmaStreamCodec.swift` in app and test targets
- **How It Works** description updated for v3 stream encoding
- App version updated to **1.0.11** (build **11**)

### Tests Added
- Dense encode/decode round-trip
- Compression round-trip on repetitive data
- Empty stream pack/unpack
- v3 archive round-trip
- v3 missing stream metadata rejection

---

## Version 1.0.13 — Windows Third Audit

### Fixed
- **Invalid filename characters** — `|`, `:`, `*`, `?`, `"`, `<`, `>`, and other illegal Windows path characters stripped during sanitization
- **UTF-8 BOM on decode** — archives saved with a byte-order mark prefix are accepted
- **Null JSON archive fields** — `configuration`, `ciphertext`, `rotorNames`, and `plugPairs` null values rejected with clear errors
- **Reflector popup on decrypt** — `UpdateReflectorPopupForMode` no longer resets machine settings when loading archive configuration
- **Build script false success** — `build.ps1` now checks `$LASTEXITCODE` after build and publish steps

### Improved
- **UI readability** — custom dark-theme `ControlTemplate`s for TextBox, Menu, MenuItem, ComboBox, and Buttons
- **Single-screen layout** — compact side-by-side fields (Rotors+Reflector, Rings+Positions); removed `ScrollViewer` so everything fits on one screen
- **Application icon** — `make-icon.ps1` builds `AppIcon.ico` from the macOS iconset for visual parity with the Mac app
- **Strict UTF-8 filename decoding** — `EnigmaLetters.DecodeUtf8Filename` rejects invalid byte sequences instead of silently corrupting names

### Changed
- App version updated to **1.0.13** (build **13**)
- `build.ps1 -Publish` runs a Release WPF compile before the self-contained publish step

### Tests Added
- Invalid filename character stripping (`report|data.txt` → `reportdata.txt`)
- Null `ciphertext` rejection
- UTF-8 BOM header acceptance
- Atomic file write leaves no `.tmp` files

---

## Version 1.0.12 — Windows Second Audit

### Fixed
- **Machine settings wiped on decrypt** — `ModeChanged` triggered `RefreshMachineFields()`, which reset radio buttons and overwrote archive configuration with defaults; fixed with `_suppressMachineFieldEvents` guard
- **Windows reserved filenames** — `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9` sanitized to safe names (e.g. `CON.txt` → `file-con.txt`)
- **Null configuration in archives** — decrypt rejects archives with `"configuration": null`
- **Non-atomic saves** — encrypt/decrypt output now written via `AtomicFile.WriteAllBytes` (write-temp-then-rename)

### Added
- `AtomicFile.cs` — shared atomic write helper
- `ReadableFile.cs` — shared file readability checks for App and MainWindow

### Changed
- App version updated to **1.0.12** (build **12**)

### Tests Added
- Windows reserved filename sanitization
- Missing/null `configuration` rejection

---

## Version 1.0.11 — Windows Port (Initial Release)

### Added
- **Windows x64 port** — full feature parity with macOS 1.0.10, built with **.NET 8** and **WPF**
- `EnigmaVault.Core` — C# port of the Swift cipher engine, validation, and `.enigma` codec
- `EnigmaVault` — WPF main window with drag-and-drop, file picker, machine settings, encrypt/decrypt, status panel, and **How It Works** description window
- `EnigmaVault.Tests` — xUnit test suite ported from `test_codec.swift`
- `build.ps1` — restore, test, build, and optional `-Publish` for a self-contained single-file executable
- `make-icon.ps1` — generates `Resources/AppIcon.ico` from macOS icon assets
- `register-file-association.ps1` — optional per-user `.enigma` file association (no admin required)
- Cross-platform `.enigma` archive compatibility — encrypt on Mac, decrypt on Windows, and vice versa
- ISO-8601 UTC `createdAt` timestamps for macOS interop
- Keyboard shortcuts: Ctrl+O (open), Ctrl+E (encrypt), Ctrl+D (decrypt)
- Command-line file opening at launch
- Dark theme with green accent colors
- Self-test on launch: canonical `AAAAA → BDZGO` vector
- Maximum-security M4 preset on launch (same as macOS 1.0.6+)

### Verified
- 33/33 xUnit tests pass (wiki vector, binary round-trips, v1/v2 compatibility, validation, double-step, cross-platform JSON, etc.)
- Published executable: `windows/EnigmaVault/bin/Release/net8.0-windows/win-x64/publish/EnigmaVault.exe`

---

## Version 1.0.10 — Fifth Audit (macOS)

### Fixed / Improved
- **Force-unwrap diagnostics** — internal `rotorData[name]!`, `reflectorData[...]!`, and `asciiValue!` uses (on validated data) replaced with `preconditionFailure` messages for clearer crashes if invariants are ever violated.
- **Unicode scalar construction** — removed `!` in `indexToChar` and position randomization by using constant base + direct `UnicodeScalar(UInt8)` construction.
- Rebuilt app and re-ran full test suite (all round-trips, validation, double-step, v1/v2 filename cases, header strictness, etc. continue to pass).

### Changed
- App version updated to **1.0.10** (build **10**)

---

## Version 1.0.9 — Fourth Audit

### Fixed
- **Drag highlight never appeared** — scroll view intercepted drag events without drawing the accent border; highlight now works on the scroll view
- **Silent letter decode corruption** — invalid non A–Z characters in ciphertext no longer map to `A`; decoding fails cleanly instead
- **Loose archive header parsing** — header must be exactly `ENIGMAVAULT vN` (two tokens); malformed headers rejected
- **Missing v2 filename field** — v2 archives without `encryptedFilename` rejected with a clear error
- **Missing v1 filename field** — v1 archives without `originalFilename` rejected
- **Invalid ciphertext characters** — lowercase or non-letter characters in grouped ciphertext fields rejected
- **Unreadable file errors** — encrypt/decrypt now report "Cannot read file" instead of generic invalid-format errors
- **Encrypt without re-checking readability** — source file readability verified again at encrypt time
- **Command-line launch** — startup file args now require readability, not just existence

### Added
- **Filename length cap** — sanitized filenames truncated to 120 UTF-8 bytes so encrypted disk names stay within macOS limits; file extensions preserved when possible
- **Disk basename safety cap** — suggested `.enigma` names limited to 248 ciphertext letters
- `EnigmaFileCodecError.corruptFilename` and `.unreadableFile` for clearer error messages
- Save dialogs default to the source file's directory

### Tests Added
- Long filename truncation and disk name length limits
- Strict header parsing rejection
- Invalid ciphertext character rejection
- v2 missing `encryptedFilename` rejection
- v1 missing `originalFilename` rejection

---

## Version 1.0.8 — Encrypted Disk Filenames

### Changed
- Encrypted archives are now saved with an **encrypted disk filename** — e.g. `QKJHPLMNVT.enigma` instead of `document.enigma`
- Save dialog defaults to the Enigma ciphertext of the original filename (letters A–Z only)
- `EnigmaFileCodec.encrypt` returns `EnigmaEncryptResult` with archive data and suggested filename

### Added
- `EnigmaEncryptResult.suggestedArchiveFilename` — compact ciphertext basename + `.enigma`

---

## Version 1.0.7 — Encrypted Filenames

### Added
- **Filename encryption** — original filenames are no longer stored in plaintext inside `.enigma` archives
- Archive format bumped to **v2** with an `encryptedFilename` field (grouped Enigma ciphertext)
- v1 archives with plaintext `originalFilename` remain fully supported on decrypt

### Changed
- Encrypt path resets the machine to starting positions between filename and payload encryption
- Decrypt path decrypts the filename first, resets, then decrypts the file body
- App version updated to **1.0.7** (build **7**)
- In-app encryption description documents filename encryption and v2 format

### Tests Added
- v2 round-trip with plaintext filename leak check
- v2 round-trip with non-ASCII filenames (UTF-8)
- v1 backward compatibility for legacy archives

---

## Version 1.0.6 — Maximum Security Default

### Changed
- App now launches with the **maximum-security Enigma preset** instead of the basic M3 wiki-test configuration
- M4 default (`EnigmaConfiguration.default(mode: .m4)`) now returns the same maximum-security preset

### Default Machine Settings
| Setting | Value |
|---------|-------|
| Mode | M4 Naval |
| Rotors | Gamma – VIII – IV – I |
| Reflector | UKW-C Thin |
| Rings | RNCT |
| Positions | JWMQ |
| Plugboard | AZ BY CX DW EV FU GT HS IR JQ (10 pairs) |

### Added
- `EnigmaConfiguration.maximumSecurity` — named preset for the strongest supported configuration

---

## Version 1.0.5 — Drag and Drop

### Added
- **Drag and drop file support** — drop files anywhere on the main window
  - Drop any file to select it as the encryption source
  - Drop an `.enigma` archive to decrypt it (opens the save dialog)
- Accent border highlight while dragging files over the window
- Hint text in the Source File panel describing drag-and-drop behavior
- `FileDropView.swift` — shared drag-and-drop logic used by the main view and scroll view
- `MainViewController.openFiles(_:)` — unified file handler for drag-and-drop, Finder open, and command-line launch

### Changed
- App version updated to **1.0.5** (build **5**)
- `AppDelegate` file-open path now delegates to `openFiles(_:)` for consistent behavior

---

## Version 1.0.4 — Third Audit

### Fixed
- **Header/body version mismatch** — header could say `v1` while JSON said `"version": 2`; now rejected as corrupt
- **Dock icon did nothing** — clicking the Dock icon when the window was hidden had no effect; added `applicationShouldHandleReopen`
- **Terminal launch with file arg** — `EnigmaVault.app/Contents/MacOS/EnigmaVault file.enigma` was ignored; command-line file paths now collected at startup
- **Stale mode from internal state** — encrypt used cached `configuration.mode` instead of the M3/M4 picker; now reads directly from UI segment control
- **Unreadable file selection** — broken/missing files could be selected silently; now shows "Cannot read file" error
- **Plugboard delimiter gaps** — tab and semicolon separators ignored; now accepts `AB\tCD` and `AB;CD`
- **Weak filename sanitization** — only stripped null bytes; now removes all control characters and leading dots (`.hidden` → `hidden`)
- **Silent ring/position padding in engine** — `reset()` still padded with `A` as a fallback; removed; uses exact validated values via `lettersToIndices`

### Added
- `EnigmaValidation.parsePlugPairTokens()` — shared plugboard token parsing
- `EnigmaFileCodec.parseHeaderVersion()` — extracted header version parsing with validation
- JSON `version` field cross-checked against header line version
- `build.sh` runs the full test suite automatically on every build

### Tests Added
- Header/body version mismatch rejection
- Double-step rotor mechanics: positions `AEA` → `BFB` after one keypress

---

## Version 1.0.3 — Second Audit

### Fixed
- **Launch-time file drop race** — `openFiles` could fire before the window existed; files dropped on cold launch were lost. Files are now queued in `pendingOpenFiles` and processed after `applicationDidFinishLaunching`
- **Path traversal in filenames** — archive `originalFilename` like `../../etc/passwd` appeared in the save dialog; now sanitized to basename (`passwd`)
- **Duplicate rotors** — same rotor could appear twice in the machine order; now rejected
- **Case-sensitive rotor names** — `i-ii-iii` failed validation; now normalized to `I-II-III` (Beta/Gamma handled specially)
- **Non-letter ring/position chars** — `AA1` was accepted after padding; now strictly A–Z
- **Archive version v0** — accepted as valid; now rejected (must be v1+)
- **Tampered archive configs** — invalid machine settings in JSON were not re-validated on decrypt; now validated before decryption
- **M3/M4 reflector mismatch** — switching modes left an incompatible reflector selected (e.g. thin reflector on M3); now auto-corrects on mode change

### Added
- `UTExportedTypeDeclarations` in `Info.plist` for proper macOS `.enigma` file association
- Description window text reflows correctly on resize
- `build.sh` skips icon generation gracefully if `AppIcon.png` is missing

### Tests Added
- Enigma property: no letter encrypts to itself (full alphabet)
- Duplicate rotor rejection
- Invalid ring character rejection (`AA1`)
- Filename sanitization (`../../etc/passwd` → `passwd`)
- Rotor name normalization (`i-ii-iii` → `I-II-III`)
- Invalid archive version rejection (`v0`)

---

## Version 1.0.2 — First Audit

### Fixed
- **Broken menu bar** — App/Help menu items had no titles; About and Help actions had no target and did nothing
- **File menu shortcuts** — ⌘O, ⌘E, ⌘D now wired explicitly to the main view controller
- **Silent identity rotors** — unknown rotor names fell back to identity (no encryption); now rejected at validation
- **Plugboard gaps** — duplicate letters, self-pairs, and more than 10 pairs were accepted; now validated
- **Thin reflectors on M3** — B-Thin/C-Thin allowed on 3-rotor machine; now rejected
- **Silent ring/position padding** — short strings padded with `A`; now must be exact length
- **`UTType` force-unwrap** — could crash if extension unregistered; now safely optional
- **Empty files** — could not be encrypted/decrypted; now supported
- **Raw JSON errors** — corrupt archives showed `DecodingError`; now show clean "invalid format" message

### Added
- `EnigmaValidation.swift` — centralized machine-setting validation with clear error messages
- Scrollable main window content for smaller displays
- `application(_:openFiles:)` — double-clicking `.enigma` files opens and decrypts them
- `performDecrypt(at:)` and `selectSourceFile(at:)` for programmatic file handling
- `MainWindowController.mainViewController` accessor for AppDelegate integration

### Changed
- `EnigmaMachine` init is now `throws` (validates configuration on construction)
- `setPlugboard` is now `throws`
- Description text corrected: binary files are byte-encoded, not letter-filtered

### Tests Added
- Plugboard reciprocity (`HELLO` round-trip with plugs)
- Full 0–255 byte binary round-trip
- Empty file round-trip
- M4 configuration smoke test
- Validation rejection: bad rotor count, duplicate plugs, thin reflector on M3

---

## Version 1.0.1 — Window Launch Fix

### Fixed
- **App window not appearing on launch** — `@main` on `AppDelegate` did not wire up the AppKit lifecycle correctly when compiled with `swiftc` outside Xcode; `applicationDidFinishLaunching` never ran
- Replaced `@main` with explicit `main.swift` calling `NSApplicationMain`
- Window now forced to front with `makeKeyAndOrderFront` and `orderFrontRegardless`
- Added ad-hoc code signing in `build.sh` for more reliable Finder launches

---

## Version 1.0 — Initial Release

### Added
- Standalone native macOS app (`EnigmaVault.app`) built with Swift and AppKit
- Historically accurate Enigma M3 (3-rotor) and M4 Naval (4-rotor) cipher engine
- Rotors I–VIII, Beta, Gamma with correct wirings and notch positions
- Reflectors UKW-B, UKW-C, UKW-B Thin, UKW-C Thin
- Plugboard (Steckerbrett) with up to 10 pairs
- Accurate stepping logic, including double-step behavior
- File encryption/decryption for any binary file type
- `.enigma` archive format (UTF-8 header + JSON metadata + grouped ciphertext)
- Byte encoding: each byte (0–255) → two letters A–Z before encryption
- Ciphertext written in wartime 5-letter groups
- Main window UI: file picker, machine settings, encrypt/decrypt actions, status panel
- M3/M4 mode switcher, reflector popup, wiki test vector preset, randomize positions
- In-app **How It Works** window with full encryption description
- About dialog and menu bar (App, File, Help)
- Self-test on launch: canonical `AAAAA → BDZGO` vector
- App icon and `.icns` bundle asset
- `build.sh` script to compile, bundle, and ad-hoc sign the app
- `test_codec.swift` test harness
- `Info.plist` with document type registration for `.enigma` files

### Verified
- Canonical test vector: Rotors I-II-III, Rings AAA, Positions AAA, UKW-B, no plugs → `AAAAA` encrypts to `BDZGO`