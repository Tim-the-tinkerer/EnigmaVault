# EnigmaVault `.enigma` Archive Format

This document is the canonical reference for EnigmaVault **classic and legacy** archive formats **v1–v15** (text header `ENIGMAVAULT vN`, plus hybrid binary payload regions where noted). It describes the on-disk layout, field semantics, encoding pipelines, and version dispatch rules implemented by both the macOS (Swift) and Windows (.NET) codebases.

**Current app version:** 2.7.1

| Path | What is written |
|------|-----------------|
| **Modern secure (default with password, ordinary sizes)** | Binary **`ENCLAVE1` / `ENCLPKG1`** — see **[FORMAT-SECURE.md](FORMAT-SECURE.md)**. Not covered in this file. |
| **Classic keyless** | v1/v2 (optional), v3/v7 (single), v4/v7 (folder); Alpha-36 v10/v11/v12; ASCII-94 v16/v17/v18 — hybrid auto-selected above size caps |
| **Legacy secure** | v5/v6/v8 and Alpha-36 v13–v15 remain **readable**. Ordinary new secure encrypts use the modern format; **large streaming** secure work may still emit v8/v15 until a modern stream format exists. |
| **Formats read** | `ENCLAVE1` (route to SecureVault) **and** v1–v15 text/hybrid archives |

Alpha-36 cipher details (rotor catalog, dense-36, golden vectors): [specs/EnigmaVault-alpha36-spec.txt](specs/EnigmaVault-alpha36-spec.txt).

For threat-model and security guidance, see [SECURITY.md](SECURITY.md).

---

## 1. File envelope

**Exception (2.6.0+):** if the file begins with the 8-byte magic `ENCLAVE1`, it is a **modern secure** archive. Do not parse it as UTF-8/`ENIGMAVAULT`. See [FORMAT-SECURE.md](FORMAT-SECURE.md).

Every **classic / legacy** `.enigma` file is UTF-8 text with this structure:

```
ENIGMAVAULT v<N>
{ ...single JSON object... }
```

| Rule | Detail |
|------|--------|
| Magic | First line must be exactly `ENIGMAVAULT v<N>` where `<N>` is the format version (1–8 classic, 10–15 Alpha-36 / legacy secure Alpha-36, 16–18 ASCII-94). |
| Separator | A single newline (`\n`) separates the header from the JSON body. |
| JSON | One object. Keys are sorted alphabetically on write. **v1/v2** encrypts use pretty-printed (indented) JSON; **v3+** use compact JSON (no indentation). Older pretty-printed v3 archives and compact v1/v2 archives still open normally. |
| Dates | `createdAt` is ISO-8601 UTC with a `Z` suffix, e.g. `2026-06-28T04:12:00Z`. |
| BOM | An optional UTF-8 BOM (`EF BB BF`) at the start is stripped on read. |
| Version match | The header version **must** equal the JSON `version` field; mismatch → invalid format. |

**Version dispatch** (how the app routes an opened file):

| First bytes / header | Codec | Password required |
|----------------------|-------|-------------------|
| Magic `ENCLAVE1` | `SecureVault` / `SecureFolder` | Yes (modern secure) |
| 1–3 | `EnigmaFileCodec` | No (keyless) |
| 4 | `EnigmaContainerCodec` | No (keyless) |
| 5 | `EnigmaSecureCodec` | Yes (legacy secure) |
| 6 | `EnigmaSecureContainerCodec` | Yes (legacy secure) |
| 7 | `EnigmaStreamContainerCodec` | No (keyless hybrid) |
| 8 | `EnigmaSecureStreamContainerCodec` | Yes (legacy secure hybrid) |
| 10 | `EnigmaFileCodec` | No (keyless Alpha-36 single) |
| 11 | `EnigmaContainerCodec` | No (keyless Alpha-36 folder) |
| 12 | `EnigmaStreamContainerCodec` | No (keyless Alpha-36 hybrid) |
| 13 | `EnigmaSecureCodec` | Yes (legacy secure Alpha-36 single) |
| 14 | `EnigmaSecureContainerCodec` | Yes (legacy secure Alpha-36 folder) |
| 15 | `EnigmaSecureStreamContainerCodec` | Yes (legacy secure Alpha-36 hybrid) |
| 16 | `EnigmaFileCodec` | No (keyless ASCII-94 single) |
| 17 | `EnigmaContainerCodec` | No (keyless ASCII-94 folder) |
| 18 | `EnigmaStreamContainerCodec` | No (keyless ASCII-94 hybrid) |

Implementations should sniff `ENCLAVE1` **before** parsing a text header. Codecs expose `peekVersion(_:)` for `ENIGMAVAULT vN` without full decryption. Archives with `version` 10–15 require `configuration.cipherSuite: "alpha36"` (where a configuration is present). Archives with `version` 16–18 require `configuration.cipherSuite: "ascii"`.

---

## 2. Version overview

| Ver | Mode | Scope | Machine settings stored? | Filename / paths |
|-----|------|-------|------------------------|------------------|
| **v1** | Keyless | Single file | Yes (plaintext JSON) | Plaintext `originalFilename` |
| **v2** | Keyless | Single file | Yes | Enigma-encrypted `encryptedFilename` |
| **v3** | Keyless | Single file | Yes | `encryptedFilename` or plaintext `originalFilename` (toggle) |
| **v4** | Keyless | Folder container | Yes (per entry + label) | Enigma-encrypted paths and folder label |
| **v5** | Legacy secure | Single file | **No** (password-derived Enigma) | Plaintext or AES-sealed (toggle) |
| **v6** | Legacy secure | Folder container | **No** (password-derived Enigma) | AES-sealed paths and folder label |
| **v7** | Keyless | Hybrid streaming | Yes (per entry) | Enigma-encrypted paths; payloads in binary region |
| **v8** | Legacy secure | Hybrid streaming | **No** | AES-sealed paths; payloads in binary region |
| **v10** | Keyless (Alpha-36) | Single file | Yes | Pair-36 filename; dense-36 payload; `0–9A–Z` symbols |
| **v11** | Keyless (Alpha-36) | Folder container | Yes (per entry + label) | Pair-36 paths and label |
| **v12** | Keyless (Alpha-36) | Hybrid streaming | Yes (per entry) | Pair-36 paths; symbols in binary region |
| **v13** | Legacy secure (Alpha-36) | Single file | **No** (password-derived Alpha-36) | AES-sealed filename optional |
| **v14** | Legacy secure (Alpha-36) | Folder container | **No** | AES-sealed paths and label |
| **v15** | Legacy secure (Alpha-36) | Hybrid streaming | **No** | AES-sealed paths; binary sealed payloads |
| **v16** | Keyless (ASCII-94) | Single file | Yes | Pair-94 filename; dense-94 payload; `!`–`~` symbols |
| **v17** | Keyless (ASCII-94) | Folder container | Yes (per entry + label) | Pair-94 paths and label |
| **v18** | Keyless (ASCII-94) | Hybrid streaming | Yes (per entry) | Pair-94 paths; symbols in binary region |
| **`ENCLAVE1`** | **Modern secure (2.6.0+)** | Single file / folder via `ENCLPKG1` | N/A (no Enigma) | See [FORMAT-SECURE.md](FORMAT-SECURE.md) |

**Keyless (v1–v4, v7, v10–v12):** Educational / historical. The Enigma configuration needed to decrypt is stored inside the archive. Anyone with the file can decrypt it.

**Legacy secure (v5–v6, v8, v13–v15):** PBKDF2-HMAC-SHA256 + inner Enigma packing + AES-256-GCM. Only `salt`, `kdfIterations`, and sealed blobs are stored — no rotor settings in the file. The Enigma layer is **not** a security primitive. These formats remain **readable**; ordinary new secure writes use modern `ENCLAVE1` instead (see [FORMAT-SECURE.md](FORMAT-SECURE.md) and [SECURITY.md](SECURITY.md)).

**Modern secure (`ENCLAVE1`):** Argon2id (default) + AES-256-GCM, **no** Enigma. Specified separately so this document can stay focused on the classic text/hybrid layouts.

**Alpha-36 (v10–v15):** Opt-in suite. Keyless roles mirror v3/v4/v7; legacy secure roles mirror v5/v6/v8. Not readable by pre-2.4.0 (keyless) / pre-2.5.0 (legacy secure) apps.

**ASCII-94 (v16–v18):** Opt-in keyless suite (2.7.0+). Roles mirror v3/v4/v7 with printable ASCII alphabet and dense-94 packing; Windows-safe suggested basenames. See [specs/EnigmaVault-ascii94-spec.txt](specs/EnigmaVault-ascii94-spec.txt).

---

## 3. Shared concepts

### 3.1 Machine configuration object

Used in keyless formats (v1–v4). JSON field name is `configuration` (or `labelConfiguration` for v4 folder labels).

```json
{
  "mode": "m4",
  "rotorNames": ["Gamma", "VIII", "IV", "I"],
  "reflector": "C-Thin",
  "rings": "RNCT",
  "positions": "JWMQ",
  "plugPairs": ["AZ", "BY", "CX", "DW", "EV", "FU", "GT", "HS", "IR", "JQ"]
}
```

| Field | Type | Rules |
|-------|------|-------|
| `mode` | string | `"m3"` (3 rotors) or `"m4"` (4 rotors). |
| `rotorNames` | string[] | From `I`–`VIII`, `Beta`, `Gamma`. No duplicates. M4 requires `Beta` or `Gamma` as the leftmost rotor. |
| `reflector` | string | `B`, `C`, `B-Thin`, `C-Thin`. Thin reflectors require M4. |
| `rings` | string | One `A`–`Z` letter per rotor. |
| `positions` | string | One `A`–`Z` letter per rotor (starting positions). |
| `plugPairs` | string[] | Up to 10 disjoint two-letter pairs, e.g. `"AZ"`. Stored as `plugPairs` (not `plugboard`). |

In **legacy** secure mode (v5–v6, v8, v13–v15), an equivalent configuration is **deterministically derived** from the password (see §8) and never written to disk. **Modern** secure mode (`ENCLAVE1`) does not use an Enigma configuration at all.

### 3.2 Letter fields (`ciphertext`, `encryptedFilename`, `encryptedPath`, `encryptedLabel`)

On disk, Enigma output is stored as uppercase ASCII letters `A`–`Z`. Non-letters are ignored on read.

| Era | Spacing on write | Spacing on read |
|-----|------------------|-----------------|
| v1–v2 (legacy) | Often grouped in blocks of five (`ABCDE FGHJK …`) | Spaces accepted |
| v3+ (current keyless) | Continuous `A`–`Z`, no spaces | Spaces still accepted |

Validation: every character must be `A`–`Z` or space.

### 3.3 Pair encoding (filenames and paths in v1–v4)

Before Enigma, UTF-8 bytes are expanded two letters per byte:

```
high = byte / 26,  low = byte % 26   →   letters A + B
```

Decoding reverses this (pairs of letters → one byte, value ≤ 255). Used for `encryptedFilename` (v2–v3), `encryptedPath`, and `encryptedLabel` (v4).

### 3.4 Dense stream codec (payloads in classic/legacy v3–v6 and cousins)

Used by **keyless** and **legacy secure** formats that still run the Enigma. **Not** used by modern `ENCLAVE1` secure mode.

Arbitrary bytes are prepared for the A–Z-only Enigma in two steps:

1. **Optional compression** — the encoder tries **zlib** (RFC 1950) and, for inputs between **4 KiB** and **512 KiB**, **LZMA** (vendored Igor Pavlov SDK with pinned parameters), then keeps whichever yields the smallest wire size (or stores raw bytes if neither helps). Payloads above 512 KiB use zlib only so large files stay responsive.
2. **Dense base-26 packing:** 17 bytes → 29 letters (~1.706 letters/byte). Each 17-byte block is treated as a big-endian integer and converted to 29 base-26 digits (MSB first).

**Chunked pipeline (2.1.2+, single files ≥ 1 MiB):** implementations may read the source file from disk in 2 MiB chunks instead of buffering the full plaintext. On this path only **zlib vs none** is tried (no LZMA). Compression is streamed to a temp file, dense encoding reads that file in chunks, and the resulting letter string is processed through the Enigma in 1 MiB chunks with rotor state preserved. **Wire format is unchanged** — chunked output is byte-identical to the buffered path. Threshold: `1_048_576` bytes (`ChunkedPackThresholdBytes` / `chunkedPackThresholdBytes`). Decrypt mirrors this: preview metadata, then stream the unpacked payload to disk via `unpackToFile` / `UnpackToFile`.

The archive stores metadata to reverse this:

| Field | Meaning |
|-------|---------|
| `payloadOriginalBytes` | Size before compression (decompress target size). |
| `payloadStoredBytes` | Size of the byte stream that was dense-encoded (post-compression). |
| `payloadCompressed` | `true` if any compression was applied (legacy field; still written). |
| `payloadCodec` | `"zlib"`, `"lzma"`, or omitted / `"none"` when uncompressed. **New in 2.0.x.** If absent, `payloadCompressed: true` implies zlib (legacy). |

**LZMA wire format** (inside dense packing, before Enigma): `5-byte LZMA properties || compressed stream`. Uncompressed size comes from `payloadOriginalBytes`, not from the LZMA stream header.

**Pinned LZMA parameters** (both platforms): level 3, dictionary 1 MiB (`1 << 20`), `lc=3`, `lp=0`, `pb=2`, `fb=32`, single-threaded. Candidate window: 4 KiB … 512 KiB. See `macos/vendor/lzma/c/enigma_lzma_bridge.h`.

Empty files: `ciphertext` may be `""` with `payloadOriginalBytes: 0`.

### 3.5 Legacy payload encoding (v1–v2 only)

v1 and v2 use **pair encoding** (§3.3) on the raw file bytes — no compression, no dense packing. v3+ decrypt of v1/v2 still works through the legacy path in `EnigmaFileCodec`.

---

## 4. v1 — keyless single file (legacy)

**Status:** Active (optional). Select **v1 — legacy (plaintext filename)** in the **Keyless format** UI. Uses pretty-printed JSON on write.

### JSON object

| Field | Type | Required | Notes |
|-------|------|----------|-------|
| `version` | int | yes | `1` |
| `originalFilename` | string | yes | Plaintext original filename. |
| `configuration` | object | yes | Machine settings (§3.1). |
| `ciphertext` | string | yes | Enigma-encrypted pair-encoded payload. |
| `createdAt` | string | yes | ISO-8601 UTC. |

No `encryptedFilename`, no payload metadata fields.

### Example

```
ENIGMAVAULT v1
{
  "configuration": { "mode": "m3", "plugPairs": [], "positions": "AAA", "reflector": "B", "rings": "AAA", "rotorNames": ["I", "II", "III"] },
  "createdAt": "2020-01-01T00:00:00Z",
  "ciphertext": "…",
  "originalFilename": "document.pdf",
  "version": 1
}
```

---

## 5. v2 — keyless single file (legacy)

**Status:** Active (optional). Select **v2 — legacy (encrypted filename)** in the **Keyless format** UI. Uses pretty-printed JSON on write.

### JSON object

Same as v1, except:

| Field | Type | Required | Notes |
|-------|------|----------|-------|
| `encryptedFilename` | string | yes | Enigma-encrypted pair-encoded filename. |
| `originalFilename` | string | no | Absent on write; not used on decrypt. |

Payload still uses pair encoding (§3.5).

---

## 6. v3 — keyless single file (current keyless default)

**Status:** Active. Default output when encrypting a single file without a password.

### JSON object

| Field | Type | Required | Notes |
|-------|------|----------|-------|
| `version` | int | yes | `3` |
| `encryptedFilename` | string | one of* | Enigma-encrypted pair-encoded filename (when **Encrypt file names** is on). |
| `originalFilename` | string | one of* | Plaintext original filename (when **Encrypt file names** is off). |
| `configuration` | object | yes | Machine settings used for this file. |
| `ciphertext` | string | yes | Enigma-encrypted dense-packed payload (§3.4). May be `""` for empty files. |
| `payloadOriginalBytes` | int | yes | Original file size (0 … 256 MiB). |
| `payloadStoredBytes` | int | yes | Post-compression size before dense encoding. |
| `payloadCompressed` | bool | yes | Whether zlib was applied. |
| `createdAt` | string | yes | ISO-8601 UTC. |

### Encrypt pipeline

```
original bytes (buffered, or streamed from disk when ≥ 1 MiB)
  → optional zlib (RFC 1950) [LZMA only on buffered 4 KiB–512 KiB path]
  → dense base-26 pack (buffered or streamed from temp)
  → Enigma (configuration; chunked when letter stream is large)
  → ciphertext letters

filename UTF-8
  → pair encode (if encrypting filename)
  → Enigma (same configuration, machine reset)
  → encryptedFilename letters

  — or —

  → originalFilename plaintext (if not encrypting filename)
```

\* Exactly one of `encryptedFilename` or `originalFilename` must be present (non-empty). Archives with both fields are rejected.

### On-disk filename

When `encryptedFilename` is used, the saved archive basename is derived from it (letters only, max 248 letters) plus `.enigma`, e.g. `QKJHPLMNVT.enigma`. When `originalFilename` is used, the suggested save name is `{sanitizedOriginal}.enigma`.

### Example

```
ENIGMAVAULT v3
{
  "configuration": { "mode": "m4", "plugPairs": ["AZ", "BY"], "positions": "JWMQ", "reflector": "C-Thin", "rings": "RNCT", "rotorNames": ["Gamma", "VIII", "IV", "I"] },
  "createdAt": "2026-06-27T12:00:00Z",
  "ciphertext": "ABCDEFGHIJ…",
  "encryptedFilename": "QWERTYUIOP…",
  "payloadCompressed": true,
  "payloadOriginalBytes": 1024,
  "payloadStoredBytes": 512,
  "version": 3
}
```

---

## 7. v4 — keyless folder container

**Status:** Active. Default output when encrypting a folder without a password.

### Container object

| Field | Type | Required | Notes |
|-------|------|----------|-------|
| `version` | int | yes | `4` |
| `createdAt` | string | yes | ISO-8601 UTC. |
| `encryptedLabel` | string | no | Enigma-encrypted folder name (pair encoding). Omitted if no label. |
| `labelConfiguration` | object | no | Machine settings for `encryptedLabel`. Required when `encryptedLabel` is present. |
| `entryCount` | int | yes | Must equal `entries.length`. |
| `entries` | array | yes | Non-empty. Max 10,000 entries. |

### Entry object

| Field | Type | Required | Notes |
|-------|------|----------|-------|
| `encryptedPath` | string | yes | Enigma-encrypted relative path (pair encoding, same as v3 filenames). |
| `configuration` | object | yes | Machine settings for this entry. |
| `ciphertext` | string | yes | Enigma-encrypted dense-packed payload (§3.4). |
| `payloadOriginalBytes` | int | yes | Per-entry original size. |
| `payloadStoredBytes` | int | yes | Per-entry stored size. |
| `payloadCompressed` | bool | yes | Per-entry compression flag. |

### Per-entry “message key”

Each entry reuses the user’s base machine settings (rotors, reflector, rings, plugboard) but draws **fresh random starting positions** before encrypting that entry’s path and payload. Identical files therefore produce different ciphertext. The full `configuration` object (including those positions) is stored per entry.

The folder label uses the same base settings with its own randomized positions in `labelConfiguration`.

### Path rules

- Store **relative** paths with **forward slashes** (`docs/notes/file.txt`).
- No absolute paths, drive letters, or leading `/`.
- Files only — empty directories are not stored; the tree is rebuilt from file paths on extract.
- Paths are sanitized on create and extract: `..` rejected, forbidden characters stripped, Windows reserved device names guarded.

### Listing without full extract

`listPaths` decrypts only each entry’s `encryptedPath` (small); payloads are not touched until extract.

### Example

```
ENIGMAVAULT v4
{
  "createdAt": "2026-06-28T04:12:00Z",
  "encryptedLabel": "WImsbq…",
  "entries": [ … ],
  "entryCount": 2,
  "labelConfiguration": { "mode": "m3", "plugPairs": [], "positions": "XQK", "reflector": "B", "rings": "AAA", "rotorNames": ["I", "II", "III"] },
  "version": 4
}
```

---

## 8. Legacy secure cryptography (v5–v6, v8, v13–v15)

> **2.6.0 write policy:** ordinary-size secure encrypts use **[FORMAT-SECURE.md](FORMAT-SECURE.md)** (`ENCLAVE1` / `ENCLPKG1`: Argon2id + AES-256-GCM, **no Enigma**).  
> This section is the **legacy** secure design: still **fully readable** on both platforms; **new writers** should not target v5/v6/v13/v14 for normal sizes. Large secure inputs may still emit **v8 / v15** hybrid streaming until a modern streaming format exists.

Legacy secure archives wrap the same inner Enigma + dense-pack pipeline, then seal the result with **AES-256-GCM**. The Enigma layer adds **no meaningful cryptographic strength**; AES-GCM provides confidentiality and tamper detection.

### 8.1 Key derivation (legacy)

| Parameter | Value |
|-----------|-------|
| Algorithm | PBKDF2-HMAC-SHA256 |
| Default iterations | `600000` (stored per archive in `kdfIterations`) |
| Salt | 16 random bytes, base64-encoded in `salt` |
| Output | 64 bytes: first 32 → AES-256 key; last 32 → seed for Enigma settings |

Enigma settings are derived from the 32-byte seed via `SHA-256(seed ‖ counter_LE)` with unbiased rejection sampling and Fisher–Yates shuffles. Classic vs Alpha-36 use different configuration-derivation branches (`deriveConfiguration` vs `deriveConfigurationAlpha36`); AES key bytes are the same for a given password/salt/iterations. The algorithm is **byte-identical** on macOS and Windows (pinned known-answer vectors in `test_codec.swift` / `CodecTests.cs`).

Do **not** confuse this with modern secure KDF: modern archives use a **32-byte** salt, self-describing KDF header, default **Argon2id**, and **no** Enigma seed (see [FORMAT-SECURE.md](FORMAT-SECURE.md)).

### 8.2 AES-256-GCM blob format (legacy)

Sealed fields (`payload`, `encryptedFilename`, `encryptedPath`, `encryptedLabel`) are **base64-encoded** in JSON with this binary layout:

```
nonce (12 bytes) ‖ ciphertext ‖ tag (16 bytes)
```

Each seal uses a **fresh random 96-bit nonce**. Associated data (AAD) binds context (examples for classic secure; Alpha-36 uses parallel `EVv13*` / `EVv14*` / `EVv15*` prefixes):

| Context | AAD bytes |
|---------|-----------|
| v5 filename (when encrypted) | `EVv5-name` |
| v5 payload | `EVv5` + `0x01` (filename encrypted) or `0x00` + UTF-8 plaintext filename |
| v6 path | `EVv6-path` |
| v6 folder label | `EVv6-label` |
| v6 entry payload | `EVv6-body` + UTF-8 relative path |
| v8 streaming | `EVv8-*` prefix family (paths, labels, bodies) |

Wrong password or tampering → GCM authentication failure **before** the inner Enigma step runs.

### 8.3 Inner pipeline (legacy only)

```
password + salt → PBKDF2 → AES key + Enigma config
original bytes → optional compress → dense pack (26 or 36) → Enigma → letter/symbol string
string bytes → AES-GCM seal (AAD) → base64 field (or binary region for v8/v15)
```

Modern `ENCLAVE1` skips compression/dense/Enigma and seals raw payload bytes under Argon2id/AES-GCM.

---

## 9. v5 — legacy secure single file

**Status:** **Legacy / decrypt-oriented.** Pre-2.6.0 default for password single-file encrypt. **2.6.0+** ordinary secure single-file output is `ENCLAVE1` ([FORMAT-SECURE.md](FORMAT-SECURE.md)). Still produced by older builds; useful for interop and tests.

### JSON object

| Field | Type | Required | Notes |
|-------|------|----------|-------|
| `version` | int | yes | `5` |
| `createdAt` | string | yes | ISO-8601 UTC. |
| `kdfIterations` | int | yes | PBKDF2 iteration count (default 600000). |
| `salt` | string | yes | Base64-encoded 16-byte salt. |
| `filenameEncrypted` | bool | yes | `true` = name sealed inside; `false` = plaintext on disk and in JSON. |
| `filename` | string | conditional | Plaintext name when `filenameEncrypted` is `false`. |
| `encryptedFilename` | string | conditional | Base64 AES-GCM blob when `filenameEncrypted` is `true`. |
| `payloadOriginalBytes` | int | yes | Inner plaintext size metadata (§3.4). |
| `payloadStoredBytes` | int | yes | Inner stored size metadata. |
| `payloadCompressed` | bool | yes | Inner compression flag. |
| `payload` | string | yes | Base64 AES-GCM blob of the Enigma ciphertext (UTF-8 letters as bytes). |

No `configuration` field — machine settings are derived from the password (§8.1).

### Filename toggle

| `filenameEncrypted` | On-disk archive name | Inside JSON |
|---------------------|----------------------|-------------|
| `true` | Random 24-letter `A`–`Z` basename | `encryptedFilename` blob only |
| `false` | Original sanitized filename | `filename` in plaintext; payload AAD binds to that name |

### Encrypt pipeline (legacy)

```
password + salt → PBKDF2 → AES key + Enigma config
original bytes → zlib? → dense pack → Enigma → UTF-8 letter string
letter string → AES-GCM seal (payload AAD) → base64 payload field
```

---

## 10. v6 — legacy secure folder container

**Status:** **Legacy / decrypt-oriented.** Pre-2.6.0 default for password folder encrypt. **2.6.0+** ordinary secure folders pack `ENCLPKG1` and seal as `ENCLAVE1` ([FORMAT-SECURE.md](FORMAT-SECURE.md) §4).

### Container object

| Field | Type | Required | Notes |
|-------|------|----------|-------|
| `version` | int | yes | `6` |
| `createdAt` | string | yes | ISO-8601 UTC. |
| `kdfIterations` | int | yes | PBKDF2 iteration count. |
| `salt` | string | yes | Base64-encoded salt (one per container). |
| `encryptedLabel` | string | yes | Base64 AES-GCM blob of folder name. |
| `entryCount` | int | yes | Must equal `entries.length`. |
| `entries` | array | yes | Max 10,000 entries. |

### Entry object

| Field | Type | Required | Notes |
|-------|------|----------|-------|
| `encryptedPath` | string | yes | Base64 AES-GCM blob of relative path. |
| `payloadOriginalBytes` | int | yes | Inner size metadata. |
| `payloadStoredBytes` | int | yes | Inner stored size. |
| `payloadCompressed` | bool | yes | Inner compression flag. |
| `payload` | string | yes | Base64 AES-GCM blob of Enigma ciphertext for this file. |

One password → one salt → one AES key and one derived Enigma configuration for the **whole** container. Each entry still gets its own random GCM nonce.

### Path–payload binding

Payload AAD includes the entry’s relative path. Swapping `encryptedPath` blobs between entries causes authentication failure on extract — contents cannot be read under the wrong name.

### On-disk filename

Legacy secure containers use a random 24-letter `A`–`Z` basename (no information about the folder name leaks).

### Path rules

Same relative-path conventions as v4 (§7). Paths are sanitized at create and re-validated on extract; resolved paths must stay inside the destination directory.

---

## 11. v7 — keyless hybrid streaming container

**Status:** **Active (auto-selected)** for keyless Classic when any file exceeds 256 MiB or total uncompressed size exceeds 512 MiB. Unaffected by the 2.6.0 secure-format change.

### On-disk layout

```
ENIGMAVAULT v7\n
{compact JSON metadata}\n
<binary region: UTF-8 Enigma ciphertext per entry>
```

JSON entries mirror v4 fields but replace inline `ciphertext` with `payloadOffset` + `payloadLength` (byte offsets into the binary region). Single large files use `entryCount: 1` with no `encryptedLabel`. Folder encode streams files ≥ 1 MiB through `packFileToLetterFile` + `processMessageFromLetterFile` (zlib via fixed chunked deflate since 2.3.0). Extract uses `decodeEntryToFile` for large entries.

### Limits

Per-entry payload up to **2 GiB**; whole archive on disk up to **16 GiB** (only metadata is parsed into RAM on open).

---

## 12. v8 — legacy secure hybrid streaming container

**Status:** **Legacy secure hybrid — still writable for large secure inputs** until a modern streaming secure format exists; fully readable. Ordinary-size secure encrypts use `ENCLAVE1`, not v8.

Same hybrid layout as v7. Entry `encryptedPath` and folder `encryptedLabel` remain base64 AES-GCM blobs in JSON; sealed payloads live in the binary region. AAD context uses the `EVv8-*` prefix family. Optional `filenameEncrypted` / `filename` fields support secure single-file archives (like v5). Since 2.3.0, folder encode streams entries ≥ 1 MiB (matching v7) and extract uses streaming decode for large payloads; metadata validation checks binary placement bounds.

Crypto is the same legacy stack as §8 (PBKDF2 + Enigma + AES-GCM), not modern Argon2id/`ENCLAVE1`.

---

## 13. Alpha-36 formats (v10–v15)

### 13.1 Keyless Alpha-36 (v10–v12)

**Status:** **Active** when **Cipher suite: Alpha-36** is selected (EnigmaVault 2.4.0+). Classic keyless only; **modern secure mode does not use Alpha-36** (and does not use Enigma at all).

#### Cipher suite field

All v10+ **keyless** archives include:

```json
"cipherSuite": "alpha36"
```

on `configuration` (and `labelConfiguration` when present). Classic archives omit the field or use `"classic"`. v10+ without `cipherSuite: "alpha36"` are rejected.

#### Encoding differences

| Stage | Classic | Alpha-36 |
|-------|---------|----------|
| Filename / path wire | Pair-26 (2 letters/byte) | Pair-36 (2 symbols/byte, base 36) |
| Payload wire | Dense-26 (17 bytes → 29 letters) | Dense-36 (17 bytes → 27 symbols) |
| Machine alphabet | `A–Z` (26) | `0–9A–Z` (36) |
| On-disk symbols | Letters only | Alphanumeric |

Rotor/reflector/plugboard wirings are fixed in catalog `EnigmaVault-Alpha36-v1`. M3 uses 3 rotors; M4 uses 4. Plugboard still allows up to 10 pairs.

#### v10 — single file

Mirrors §6 (v3). `version` must be `10`. Fields match v3; `ciphertext` and `encryptedFilename` use `0–9A–Z`. Auto-selected for files &lt; 256 MiB when Alpha-36 is active.

#### v11 — folder container

Mirrors §7 (v4). `version` must be `11`. Entry layout matches v4 with Alpha-36 encoding throughout.

#### v12 — hybrid streaming

Mirrors §11 (v7). `version` must be `12`. Binary region holds UTF-8 `0–9A–Z` symbols. Auto-selected under the same thresholds as v7.

Full field tables and golden vectors: [specs/EnigmaVault-alpha36-spec.txt](specs/EnigmaVault-alpha36-spec.txt).

### 13.2 Keyless ASCII-94 (v16–v18)

**Status:** **Active** when **Cipher suite: ASCII-94** is selected (EnigmaVault **2.7.0+**). Classic keyless only; **modern secure mode does not use ASCII-94** (and does not use Enigma at all).

#### Cipher suite field

All v16–v18 archives include:

```json
"cipherSuite": "ascii"
```

on `configuration` (and `labelConfiguration` when present). v16+ without `cipherSuite: "ascii"` are rejected.

#### Encoding differences

| Stage | Classic | Alpha-36 | ASCII-94 |
|-------|---------|----------|----------|
| Filename / path wire | Pair-26 | Pair-36 | Pair-94 (2 symbols/byte, base 94) |
| Payload wire | Dense-26 (17→29) | Dense-36 (17→27) | Dense-94 (17→21) |
| Machine alphabet | `A–Z` (26) | `0–9A–Z` (36) | Printable `!`–`~` (94), case-sensitive |
| On-disk symbols | Letters only | Alphanumeric | Printable ASCII |

Rotor/reflector/plugboard wirings are fixed in catalog `EnigmaVault-Ascii94-v1`. Plugboard still allows up to 10 pairs; pairs use exact symbols (case preserved). App UI plug entry splits on whitespace only (not comma/semicolon).

**Encrypted disk basenames** (suggested save name for encrypted-filename archives; both platforms):

1. Filter to the 94-symbol alphabet (case preserved).
2. Map Windows-forbidden characters `\ / : * ? " < > |` → `_`.
3. If the stem is exactly a reserved DOS device name (`CON`, `PRN`, `AUX`, `NUL`, `COM0`–`COM9`, `LPT0`–`LPT9`, case-insensitive), prefix `_` (e.g. `COM1` → `_COM1.enigma`).

This is a UI/export suggestion only; the archive payload and JSON fields are unchanged.

#### v16 — single file

Mirrors §6 (v3). `version` must be `16`. Auto-selected for files &lt; 256 MiB when ASCII-94 is active.

#### v17 — folder container

Mirrors §7 (v4). `version` must be `17`.

#### v18 — hybrid streaming

Mirrors §11 (v7). `version` must be `18`. Binary region holds UTF-8 printable ASCII symbols. Auto-selected under the same thresholds as v7.

Full field tables and golden vectors: [specs/EnigmaVault-ascii94-spec.txt](specs/EnigmaVault-ascii94-spec.txt).

### 13.3 Legacy secure Alpha-36 (v13–v15)

**Status:** **Legacy secure.** Same roles as classic v5 / v6 / v8. Ordinary new secure writes use `ENCLAVE1` (no Alpha-36). **v15** may still be used for large secure streaming under Alpha-36, parallel to v8.

Same JSON layouts as v5 / v6 / v8. Differences:

- Header version `13` / `14` / `15`
- Inner pipeline: compress → dense-36 → Alpha-36 Enigma → AES-GCM (not classic dense-26)
- Machine settings derived via `deriveConfigurationAlpha36` (36-symbol rings/positions/plugs)
- AAD prefixes bind the version (`EVv13`, `EVv14-path`, `EVv15-body`, …) so classic and Alpha-36 legacy-secure blobs are not interchangeable

AES key material from PBKDF2 is identical for the same password/salt; only the Enigma configuration derivation branch differs by suite.

| Version | Role | Write (2.6.0) |
|---------|------|---------------|
| v13 | Legacy secure single (Alpha-36) | Decrypt-oriented; prefer `ENCLAVE1` |
| v14 | Legacy secure folder (Alpha-36) | Decrypt-oriented; prefer `ENCLPKG1`+`ENCLAVE1` |
| v15 | Legacy secure hybrid (Alpha-36) | Large secure stream path until modern stream format |

---

## 14. Limits and validation

| Limit | Value |
|-------|-------|
| Max decompressed payload (v3–v6, v10–v11, v13–v14, v16–v17) | 256 MiB (`268435456` bytes) |
| Max `.enigma` loaded into memory (inline formats) | 512 MiB |
| Max decompressed payload (v7/v8, v12/v15, v18) | 2 GiB (`2147483648` bytes) |
| Max on-disk archive (hybrid) | 16 GiB (metadata streamed; payloads read by offset) |
| Max container entries (v4, v6, v11, v14, v17) | 10,000 |
| Modern secure (`ENCLAVE1`) content | In-memory; see [FORMAT-SECURE.md](FORMAT-SECURE.md) (~4 GiB / 100k entries) |
| Max filename UTF-8 bytes (sanitized) | 120 |
| Max keyless disk basename letters | 248 (+ `.enigma`) |
| Max plugboard pairs | 10 |

**Create-time skips (folders):** hidden files, symbolic links, empty folders (no encryptable files), paths that fail sanitization.

**Extract-time safety:** path traversal rejected via component-based containment checks; duplicate paths, existing files, and per-entry decode failures are recorded rather than aborting the whole extract (partial extraction — 2.3.0+). Keyless and legacy-secure containers keep successfully written files and report how many failed. Modern secure folders apply the same path-safety rules when unpacking `ENCLPKG1`.

---

## 15. Cross-platform interoperability

Archives produced on macOS open on Windows and vice versa when:

- Format version and field layout match this document (classic / legacy) or [FORMAT-SECURE.md](FORMAT-SECURE.md) (modern secure).
- Keyless v3/v10 use zlib RFC 1950 (macOS `libz`, .NET `ZLibStream`) — not raw DEFLATE.
- **Legacy secure** uses identical PBKDF2 parameters and Enigma settings-derivation (shared test vectors in the app test suites).
- **Modern secure** uses identical Argon2id / PBKDF2 header decoding and AES-GCM layout; golden vectors live in `reference/golden-vectors.json` (regenerate via `reference/evsecure_ref.py`).
- Dense packing and pair encoding (26 / 36 / 94) are byte-identical between Swift and C# implementations.
- ASCII-94 suggested disk basenames use the same illegal-character map and reserved DOS-device stem prefix on both platforms.
- JSON body may be compact (single line) or pretty-printed; parsers accept both.
- Open path must sniff `ENCLAVE1` **before** assuming a UTF-8 `ENIGMAVAULT vN` text archive.

---

## 16. Implementation map

| Format | macOS | Windows |
|--------|-------|---------|
| **Modern secure `ENCLAVE1` / `ENCLPKG1`** | `macos/Sources/EnigmaSecureVault.swift` | `windows/EnigmaVault.Core/EnigmaSecureVault.cs` |
| v1–v3 | `macos/Sources/EnigmaFileCodec.swift` | `windows/EnigmaVault.Core/EnigmaFileCodec.cs` |
| v4 | `macos/Sources/EnigmaContainerCodec.swift` | `windows/EnigmaVault.Core/EnigmaContainerCodec.cs` |
| v5 (legacy secure) | `macos/Sources/EnigmaSecureCodec.swift` | `windows/EnigmaVault.Core/EnigmaSecureCodec.cs` |
| v6 (legacy secure) | `macos/Sources/EnigmaSecureContainerCodec.swift` | `windows/EnigmaVault.Core/EnigmaSecureContainerCodec.cs` |
| v7 | `macos/Sources/EnigmaStreamContainerCodec.swift` | `windows/EnigmaVault.Core/EnigmaStreamContainerCodec.cs` |
| v8 (legacy secure stream) | `macos/Sources/EnigmaSecureStreamContainerCodec.swift` | `windows/EnigmaVault.Core/EnigmaSecureStreamContainerCodec.cs` |
| Hybrid I/O | `macos/Sources/EnigmaHybridArchive.swift` | `windows/EnigmaVault.Core/EnigmaHybridArchive.cs` |
| Dense codec | `macos/Sources/EnigmaStreamCodec.swift` | `windows/EnigmaVault.Core/EnigmaStreamCodec.cs` |
| Legacy crypto / KDF | `macos/Sources/EnigmaCrypto.swift` | `windows/EnigmaVault.Core/EnigmaCrypto.cs` |
| Enigma machine | `macos/Sources/EnigmaEngine.swift` | `windows/EnigmaVault.Core/EnigmaMachine.cs` |
| Alpha-36 machine | `macos/Sources/Alpha36Machine.swift` | `windows/EnigmaVault.Core/Alpha36Machine.cs` |
| ASCII-94 machine | `macos/Sources/Ascii94Machine.swift` | `windows/EnigmaVault.Core/Ascii94Machine.cs` |
| Cipher dispatch | `macos/Sources/CipherMachine.swift` | `windows/EnigmaVault.Core/CipherMachine.cs` |
| Argon2 (modern secure) | `macos/Sources/CArgon2/` | Konscious.Security.Cryptography.Argon2 |
| v10 | `EnigmaFileCodec` (version 10 branch) | same |
| v11 | `EnigmaContainerCodec` (version 11 branch) | same |
| v12 | `EnigmaStreamContainerCodec` (version 12 branch) | same |
| v13–v15 | same secure codecs as v5/v6/v8 with Alpha-36 suite | same |
| v16 | `EnigmaFileCodec` (version 16 / ASCII-94 branch) | same |
| v17 | `EnigmaContainerCodec` (version 17 / ASCII-94 branch) | same |
| v18 | `EnigmaStreamContainerCodec` (version 18 / ASCII-94 branch) | same |

### Enigma engine implementation notes

The cipher is historically accurate M3/M4 Enigma (plugboard → rotors → reflector → rotors → plugboard, with double-step). **Output is defined by that algorithm**, not by how the code is structured.

Internal optimizations (since **2.1.0** on macOS; present from the initial Windows port) do **not** change ciphertext:

| Technique | Purpose |
|-----------|---------|
| Precomputed `forward` / `reverse` arrays per rotor | O(1) wiring lookup instead of string indexing |
| Precomputed `notchMask` (`UInt32` bitmask) | O(1) notch test during stepping |
| `encryptLetterIndex` / `EncryptLetterIndex` | Single hot-path routine for one letter index (0 = A … 25 = Z) |
| `@inline(__always)` on encrypt/rotor apply (Swift only) | Reduce call overhead in tight loops |

`processMessage` / `ProcessMessage` filter to ASCII `A–Z` / `a–z` only (non-letters skipped; `HEßLLO` ≡ `HELLO`). Large payloads use `processMessageInChunks` / `ProcessMessageInChunks` (Windows: true 1 MiB spans; macOS: delegates to `processMessage` but rotor state is preserved) or `processMessageFromLetterFile` / `ProcessMessageFromLetterFile` (v7/v8 streaming, 2.2.0+).

Tests: `test_codec.swift` (macOS), `windows/EnigmaVault.Tests/CodecTests.cs` (92 tests). Alpha-36 vectors in `specs/EnigmaVault-alpha36-golden-vectors.json`.

Folder **create** on both platforms encodes entries in parallel (`ParallelContainerEncode` / `DispatchQueue.concurrentPerform`). Files at or above 1 MiB use the streaming letter pipeline (`packFileToLetterFile` / `PackFileToLetterFile`) in hybrid formats (v7/v8/v12/v15); inline containers (v4/v6/v11/v14) still buffer per entry. Progress callbacks report `current/total` and the relative path to the UI. Long operations support cooperative cancellation.

**Modern secure folders** pack the tree in memory (`SecureFolder` / `ENCLPKG1`) rather than the per-entry Enigma container path.

**Important (2.3.0):** archives produced by 2.2.0 or earlier with zlib-compressed entries ≥ 1 MiB may contain corrupt payloads due to a fixed `streamZlibDeflate` bug. Re-encrypt from originals after upgrading.

---

## 17. Related documents

| Document | Contents |
|----------|----------|
| [README.md](README.md) | User-facing overview and build instructions |
| [SECURITY.md](SECURITY.md) | Threat model; modern vs legacy secure |
| [FORMAT-SECURE.md](FORMAT-SECURE.md) | **Canonical** modern secure wire format (`ENCLAVE1` / `ENCLPKG1`) |
| [CHANGELOG.md](CHANGELOG.md) | Version history |
| [MERGE-NOTES.md](MERGE-NOTES.md) | Release notes (Mode selector, 2.6.0+ secure path) |
| [specs/EnigmaVault-alpha36-spec.txt](specs/EnigmaVault-alpha36-spec.txt) | Alpha-36 cipher and v10–v15 layouts |
| [specs/EnigmaVault-alpha36-catalog.txt](specs/EnigmaVault-alpha36-catalog.txt) | Frozen Alpha-36 rotor/reflector wirings |
| [specs/EnigmaVault-ascii94-spec.txt](specs/EnigmaVault-ascii94-spec.txt) | ASCII-94 cipher, v16–v18 layouts, basename rules |
| [specs/EnigmaVault-ascii94-catalog.txt](specs/EnigmaVault-ascii94-catalog.txt) | Frozen ASCII-94 rotor/reflector wirings |
| [specs/EnigmaVault-ascii94-golden-vectors.json](specs/EnigmaVault-ascii94-golden-vectors.json) | ASCII-94 machine + encoding golden vectors |
| [specs/EnigmaVault-v4-container-spec.md](specs/EnigmaVault-v4-container-spec.md) | Original v4 design notes (implemented; §7 above is authoritative for on-disk layout) |
| [specs/EnigmaVault-v4-integration.md](specs/EnigmaVault-v4-integration.md) | Integration notes for container UI and version routing |
| `reference/evsecure_ref.py` | Python ground truth for modern secure format |