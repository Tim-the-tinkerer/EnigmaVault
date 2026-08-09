# EnigmaVault container formats — integration notes

**Status:** implemented through app **2.7.1**

| Path | Formats |
|------|---------|
| Keyless folder (Classic) | v4 inline; **v7** hybrid when large |
| Keyless folder (Alpha-36) | v11 inline; **v12** hybrid when large |
| Keyless folder (ASCII-94) | v17 inline; **v18** hybrid when large |
| **Modern secure folder (2.6.0+ default)** | `ENCLPKG1` bundle sealed as `ENCLAVE1` — see [FORMAT-SECURE.md](FORMAT-SECURE.md) |
| Legacy secure folder | v6 inline; **v8** hybrid when large (decrypt + large-stream write) |
| Legacy secure Alpha-36 folder | v14 / v15 (same roles as v6 / v8) |

On-disk field layouts: [FORMAT.md](FORMAT.md) §7 (v4), §10 (v6 legacy), §11–§12 (hybrid), §13 (Alpha-36 / ASCII-94). Modern secure: [FORMAT-SECURE.md](FORMAT-SECURE.md).

## Code locations

| Format | macOS | Windows |
|--------|-------|---------|
| v4 / v11 keyless container | `macos/Sources/EnigmaContainerCodec.swift` | `windows/EnigmaVault.Core/EnigmaContainerCodec.cs` |
| v6 legacy secure container | `macos/Sources/EnigmaSecureContainerCodec.swift` | `windows/EnigmaVault.Core/EnigmaSecureContainerCodec.cs` |
| Modern secure vault / folder | `macos/Sources/EnigmaSecureVault.swift` | `windows/EnigmaVault.Core/EnigmaSecureVault.cs` |
| Folder scan | `macos/Sources/FolderContainerScan.swift` | `windows/EnigmaVault.Core/FolderContainerScan.cs` |
| Parallel encode | `macos/Sources/ParallelContainerEncode.swift` | `windows/EnigmaVault.Core/ParallelContainerEncode.cs` |
| v7 / v12 keyless streaming | `macos/Sources/EnigmaStreamContainerCodec.swift` | `windows/EnigmaVault.Core/EnigmaStreamContainerCodec.cs` |
| v8 / v15 legacy secure streaming | `macos/Sources/EnigmaSecureStreamContainerCodec.swift` | `windows/EnigmaVault.Core/EnigmaSecureStreamContainerCodec.cs` |
| Hybrid archive I/O | `macos/Sources/EnigmaHybridArchive.swift` | `windows/EnigmaVault.Core/EnigmaHybridArchive.cs` |

**v1–v3 / v10 single-file codecs are separate.** `EnigmaFileCodec` handles keyless single files (v3 classic, v10 Alpha-36); `EnigmaSecureCodec` handles **legacy** v5/v13. Modern secure single-file uses `SecureVault` (`ENCLAVE1`). Opening a container through the single-file path returns a clean version error.

**Single-file streaming (2.1.2+):** keyless files at or above **1 MiB** use `EnigmaStreamCodec.packFile` / `PackFile` and `encryptFromFile` / `EncryptFromFile` (v3/v10). Legacy secure v5 may still use the older secure path for large work. Modern secure remains in-memory ([FORMAT-SECURE.md](FORMAT-SECURE.md) §6).

## Public API

Swift `EnigmaContainerCodec` / C# `EnigmaContainerCodec` (v4/v11):

- `encode(files:baseConfiguration:folderName:)` / `Encode(...)` — list of (path, bytes) → container bytes
- `decode(_:)` / `Decode(...)` — bytes → validated model
- `listEncryptedPaths(_:)` / `ListEncryptedPaths(...)` — encrypted path strings (UI preview)
- `listPaths(_:)` / `ListPaths(...)` — decrypt paths only (fast listing)
- `decodeEntry(_:)` / `DecodeEntry(...)` — one entry → (relativePath, bytes)
- `createContainer(fromDirectory:...)` / `CreateContainer(directory, ...)` — walk a folder → container bytes
- `extractContainer(_:toDirectory:)` / `ExtractContainer(bytes, directory, onProgress:)` — write tree, returns paths written
- `peekVersion(_:)` / `PeekVersion(...)` — header version for routing

Swift `EnigmaSecureContainerCodec` / C# `EnigmaSecureContainerCodec` (legacy v6/v14) mirrors the same create/extract/list API with a **password** parameter instead of machine configuration.

Swift `SecureVault` / `SecureFolder` (modern): pack folder → `ENCLPKG1` bytes → seal as single-file `ENCLAVE1` with folder name as the filename field.

## UI wiring

Both platforms expose **Encrypt Folder to .enigma** and route **Open .enigma** by type.

**Create container** (from a folder):

1. Folder picker (or drag-and-drop) → directory path.
2. **Classic / keyless** (macOS: Mode = Classic; Windows: password blank):
   - Size under hybrid thresholds → v4 (Classic) or v11 (Alpha-36).
   - Large → v7 / v12 hybrid.
3. **Secure** (macOS: Mode = Secure + password; Windows: password non-empty):
   - Ordinary sizes → modern `SecureFolder` + `SecureVault` (`ENCLAVE1`).
   - Large enough to stream → may still use legacy v8 / v15 until a modern stream format exists.
4. Save panel → atomic write to `.enigma`. Keyless on-disk names are obfuscated (Enigma letters / alphanumeric); modern secure typically suggests a random basename.

**Open / extract** (single button handles all types):

```
if magic == ENCLAVE1:
  → SecureVault.decrypt / SecureFolder.unpack (modern secure; password required)
else:
  version = peekVersion(file)   // ENIGMAVAULT vN; v7/v8 need not load full archive
  switch version:
    1–3  → EnigmaFileCodec.decrypt (keyless single file, classic)
    4    → EnigmaContainerCodec.extractContainer (keyless folder, classic)
    5    → EnigmaSecureCodec.decrypt (legacy secure single; password required)
    6    → EnigmaSecureContainerCodec.extractContainer (legacy secure folder)
    7    → EnigmaStreamContainerCodec.extractContainer (keyless streaming, classic)
    8    → EnigmaSecureStreamContainerCodec.extractContainer (legacy secure streaming)
    10   → EnigmaFileCodec.decrypt (keyless single, Alpha-36)
    11   → EnigmaContainerCodec.extractContainer (keyless folder, Alpha-36)
    12   → EnigmaStreamContainerCodec.extractContainer (keyless streaming, Alpha-36)
    13–15 → legacy secure Alpha-36 (same codecs as 5/6/8 with Alpha-36 suite)
```

When **Cipher suite: Alpha-36** is selected in **Classic** mode, keyless encrypt writes v10/v11/v12 instead of v3/v4/v7 (same size thresholds). Cipher suite does not apply to modern secure mode.

**Partial extraction (2.3.0+):** classic/legacy container extract skips failed entries and reports partial success. Modern secure folder extract applies path sanitization and containment checks when unpacking `ENCLPKG1`.

**Contents preview before extract:**

- v4/v11: `listEncryptedPaths` shows encrypted letter/symbol paths.
- Legacy v6/v14: `listPaths(data, password)` decrypts paths for preview (password required first).
- Modern secure: folder paths are inside the sealed bundle (not a plaintext directory listing on disk).

**Progress:** folder create and extract call `onProgress(current, total, path)` so the status bar shows e.g. `Encrypting 3/12: docs/readme.txt`. On Windows, long work runs on a background thread with non-blocking UI updates.

## Design recap

- **Per-entry message key (v4/v11).** Each entry reuses the base machine but gets freshly randomized starting positions.
- **Single derived key (legacy v6/v14).** One password → one salt → one AES key for the whole container; per-entry random GCM nonces; inner Enigma is not a security primitive.
- **Modern secure folder.** One password → one salt → one AES key; whole tree packed then sealed once (`ENCLPKG1` inside `ENCLAVE1`); no Enigma.
- **Paths:** relative, forward-slash, files only; tree rebuilds on extract. Empty directories are not stored.
- **Path safety:** `..` rejected, forbidden characters stripped, Windows reserved names guarded; extract verifies resolved paths stay inside the destination directory. Symlinks skipped when building.

## Known limitations

**Keyless v4/v11:**

- No integrity MAC — corruption surfaces as decode failure.
- No confidentiality — per-entry machine config is stored in the archive.
- Whole archive loaded into memory; per-file payload cap **256 MiB**; archive cap **512 MiB**.

**Legacy secure v6/v14:**

- AES-GCM provides authenticated encryption and tamper detection (PBKDF2 + Enigma inner layer).
- Same memory and size caps as v4.
- Extract refuses to overwrite an existing destination folder (unique folder name chosen).

**Modern secure (`ENCLAVE1`):**

- Argon2id + AES-GCM; in-memory only for now (see [FORMAT-SECURE.md](FORMAT-SECURE.md) §6).
- Shared with Enclave; see [SECURITY.md](SECURITY.md).

**Hybrid v7/v8/v12/v15:**

- Auto-selected when any file ≥ 256 MiB or total uncompressed size > 512 MiB (keyless and legacy-secure streaming).
- Payloads in a binary region; per-entry cap **2 GiB**; on-disk archive cap **16 GiB**.
- Folder encode streams files ≥ 1 MiB (fixed chunked zlib in **2.3.0**).
- **Re-encrypt from originals** if built with 2.2.0 or earlier and the folder had zlib-compressed files ≥ 1 MiB.

**Both platforms:**

- Hidden files and symlinks skipped when building from a folder.
- Empty folders cannot be encrypted (no encryptable files).
- Container extract may skip conflicting or corrupt entries; partial success reported (2.3.0+).

## Tests

Covered in `test_codec.swift` and `windows/EnigmaVault.Tests/CodecTests.cs` (plus `reference/evsecure_ref.py` for modern secure):

- Round-trip folders with nested paths; bytes and tree match.
- Empty file, non-ASCII paths, identical payloads → different ciphertext (v4 per-entry positions).
- Path-traversal entries rejected on extract.
- Cross-platform create on one OS, extract on the other.
- Legacy v6: wrong password, no plaintext paths, body-to-path binding (swap detection).
- Modern secure: golden vectors, wrong password, tamper, folder pack/unpack.
