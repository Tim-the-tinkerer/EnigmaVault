# Security Policy

EnigmaVault is a personal, hobby project. This document describes, as honestly and precisely as possible, what its modes do and do not protect against, so you can decide whether it fits your needs. **It has not been independently audited.** For data whose exposure would cause real harm, prefer a mature, audited tool such as macOS FileVault, Windows BitLocker, VeraCrypt, `age`, or GPG.

## Two modes

EnigmaVault has two independent modes:

| Mode | How you select it | What it is |
|------|-------------------|------------|
| **Classic Enigma** (keyless) | **Mode** selector → *Classic Enigma* (both platforms) | Historically accurate Enigma simulation. Machine settings are stored in the archive. **Not security** — educational / amusement only. |
| **Secure** | **Mode** selector → *Secure*, then enter a password (both platforms) | Modern **Argon2id** + **AES-256-GCM**. No Enigma layer. This is the only mode intended to protect data. |

Everything below about confidentiality and integrity applies to **secure mode only**. Keyless archives (formats v1–v4, v7, v10–v12, v16–v18) offer no meaningful protection.

> **UI note:** Mode is explicit on macOS and Windows — it is **not** inferred from whether the password box has text.

## Threat model (secure mode)

### What secure mode is designed to protect

- **Confidentiality of file contents** against an adversary who obtains the archive file but does not know the password. Contents are sealed with AES-256-GCM under a key derived from the password.
- **Integrity / tamper-evidence.** AES-GCM authenticates the ciphertext (and, for modern archives, critical header fields via AAD). Any modification causes decryption to fail rather than return altered plaintext.
- **Filename privacy (optional for single files).** When filename encryption is on, the original name is sealed; the on-disk basename is typically a random suggestion. When off, the UTF-8 name is stored in the clear inside the archive (still bound to the content blob via AAD so it cannot be swapped silently).
- **Folder path confidentiality.** Secure folder archives pack the tree into an encrypted bundle: paths and file bytes are not listed in the clear on disk.
- **Cross-platform / cross-app correctness.** Key derivation is deterministic and pinned to shared known-answer vectors (`reference/`). Modern secure archives are **byte-compatible with Enclave 1.7** (`ENCLAVE1` / `ENCLPKG1`).

### What secure mode does NOT protect against

- **Weak passwords.** This is the single most important limitation. AES-256 is not the weak point; a guessable password is. Argon2id raises the cost of guessing; it does not make a short password strong.
- **A compromised device.** Malware, keyloggers, screen capture, or memory scraping on the machine running EnigmaVault defeat any file encryption. EnigmaVault protects files at rest, not a compromised endpoint.
- **The plaintext itself.** The original file still exists on disk before encryption and after decryption. EnigmaVault does not shred originals or manage secure deletion.
- **Metadata.** Ciphertext length leaks the approximate size of the original data. Magics (`ENCLAVE1`, or `ENIGMAVAULT vN` for legacy formats) make it obvious that a file is an EnigmaVault/Enclave-style archive. Classic keyless archives also store timestamps and other fields in the clear.
- **Side channels.** No claims are made about resistance to timing, cache, or power analysis beyond whatever the underlying crypto libraries provide.
- **Forward secrecy or key rotation.** There is a single password-derived key per archive. Changing your password means re-encrypting.
- **Coercion.** EnigmaVault has no plausible-deniability or hidden-volume features.
- **Very large streaming under the modern format.** New secure archives use an in-memory format (see limits). Inputs large enough to stream (~256 MiB+) may still use **legacy** secure streaming formats (v8/v15) until a modern streaming path exists.

## Cryptographic design (2.6.0+ modern secure mode)

This is what **new** secure encrypts produce. Spec: [`FORMAT-SECURE.md`](FORMAT-SECURE.md). Reference: `reference/evsecure_ref.py` and `reference/golden-vectors.json`.

### Key derivation

- **Default: Argon2id** — memory-hard, self-describing parameters in the header.
  - Defaults for new archives: **64 MiB** memory (`memory_kib=65536`), **3** iterations, **parallelism 1**, **32-byte** output.
  - Argon2 version **0x13**, no associated data, no secret — so macOS (vendored C Argon2) and Windows (Konscious) derive identical keys.
- **Also supported on decrypt (and for golden vectors): PBKDF2-HMAC-SHA256** with iterations stored in the header (vector archives use a low iteration count for test speed; production default if selected would be 600,000).
- A fresh **32-byte** random **salt** is generated per archive and stored in the clear.
- The KDF algorithm id and parameters live in the header so the work factor can be raised without a format version bump. Hostile headers are rejected via decode-time caps (PBKDF2 iters ≤ 100,000,000; Argon2 iters ≤ 64, memory ≤ 4 GiB, parallelism ≤ 8).

**Honest limitation:** Argon2id is a major improvement over PBKDF2 for password guessing cost, but **a weak password is still weak**. Use a long, high-entropy passphrase.

### Encryption

- **AES-256-GCM** with a random **96-bit** (12-byte) nonce and a **128-bit** (16-byte) tag.
- Stored form per sealed blob: raw binary `nonce(12) ‖ ciphertext ‖ tag(16)` — **not** base64, and **not** JSON.
- AAD binds sealed blobs to the header (and the content blob also binds the filename blob), so header/flag/KDF/salt/filename swaps fail authentication.

### No Enigma layer

Modern secure mode does **not** run data through the Enigma machine. Classic mode owns the historical cipher. Secure mode is plain KDF → AES-GCM.

### Folder layout

A directory is packed into an `ENCLPKG1` bundle (paths + file bytes), then that bundle is sealed exactly like a single-file payload (folder name acts as the filename field). Extraction sanitizes paths and checks component-wise containment; it refuses unsafe paths and skips symlinks/junctions/dotfiles at pack time.

### Limits (modern format)

- Content is handled **in memory** (on the order of ~4 GiB practical limit for the length prefix / process RAM).
- Folder ≤ **100,000** entries; path ≤ **4096** bytes.
- There is **no** modern streaming path yet; very large secure inputs may still fall back to legacy secure streaming writers.

## Legacy secure formats (decrypt-only for new day-to-day use)

Archives written before 2.6.0 (and still produced for **large streaming** secure work) use the older design:

- **PBKDF2-HMAC-SHA256** (historically **600,000** iterations), **16-byte** salt, 64 bytes of key material (32 AES key ‖ 32 seed for a password-derived Enigma configuration).
- Payload path: optional compression → **Enigma** symbol packing → **AES-256-GCM**, with sealed blobs typically stored **base64** inside JSON (`ENIGMAVAULT v5` / `v6` / `v8`, Alpha-36 `v13`–`v15`).
- The Enigma layer in those formats adds **essentially no cryptographic strength** — AES-GCM is what protected the data. It was retained for continuity, not security.

Readers still open these for decryption. New normal-size secure encrypts should use the modern `ENCLAVE1` path. Do not treat the Enigma step in legacy secure archives as a second line of defense.

## Format versions

| Identity | Mode | Write (current) | Protection notes |
|----------|------|-----------------|------------------|
| **`ENCLAVE1` / `ENCLPKG1`** | **secure (modern)** | **yes** (default secure) | Argon2id (default) or PBKDF2 + AES-256-GCM; no Enigma; Enclave-compatible |
| v1 | keyless | yes (legacy option) | none (settings in file) |
| v2 | keyless | yes (legacy option) | none |
| v3 | keyless | yes | none |
| v4 | keyless | yes | none (folder) |
| **v5** | **legacy secure** | **decrypt-only\*** | PBKDF2 + Enigma + AES-GCM single file |
| **v6** | **legacy secure** | **decrypt-only\*** | same, folder container |
| **v7** | keyless | yes (auto, large) | none (hybrid streaming) |
| **v8** | **legacy secure** | **streaming / large\*** | hybrid streaming + AES-GCM |
| v10–v12 | keyless (Alpha-36) | yes | none |
| **v13–v15** | **legacy secure (Alpha-36)** | **decrypt-only / streaming\*** | same AES-GCM idea; Alpha-36 is not a security primitive |
| v16–v18 | keyless (ASCII-94) | yes | none (settings in file; denser packing only; educational) |

\* New small/medium secure files and folders use modern `ENCLAVE1`. Large secure inputs may still use legacy streaming secure formats until a modern stream format exists.

Opening auto-detects type: binary magic `ENCLAVE1` first, otherwise text header `ENIGMAVAULT vN`.

## Path-traversal handling (containers)

All container formats sanitize paths at create time (rejecting `..`, stripping forbidden characters, guarding Windows reserved names) and again on extract, where each target path is verified to stay within the destination directory using component-based containment checks (2.3.0+). Extraction will not overwrite an existing destination folder; a uniquely named folder is chosen instead.

## Partial extraction (2.3.0+)

Folder extract (v4, v6, v7, v8, v11, v12, v17, v18, and modern secure folders) skips entries that fail to decode (corrupt payload, duplicate path, path escape, or existing file) and keeps successfully written files. The UI reports partial success so you can re-encrypt missing files from originals. This does **not** repair zlib corruption from pre-2.3.0 encoders — those bytes are unrecoverable.

## Encoder integrity (2.3.0)

Versions 2.2.0 and earlier had a bug in chunked zlib **encoding** for files ≥ 1 MiB that could silently truncate compressed data. Archives affected at create time cannot be fully decrypted even with later releases. Re-encrypt from source files after upgrading.

## Supported versions

Security-relevant fixes target the current release (**2.7.1**, build **33**) on both macOS and Windows. Older versions are not maintained.

## Reporting a vulnerability

If you believe you have found a security issue, please report it privately rather than opening a public issue — for example, via a GitHub private security advisory on the repository, or by contacting the maintainer directly. Please include a description, reproduction steps, and the affected platform and version. As an unfunded hobby project there is no bounty and no guaranteed response time, but well-described reports are genuinely appreciated and will be addressed on a best-effort basis.

## Summary

- **Classic / keyless mode** is a historical toy: settings travel with the file.
- **Secure mode (2.6.0+)** is real encryption: **Argon2id** (default) + **AES-256-GCM**, no Enigma, wire-compatible with **Enclave**, specified in `FORMAT-SECURE.md`.
- **Legacy secure** (v5/v6/v8, v13–v15: PBKDF2 + Enigma + AES-GCM) remains readable; it is not the preferred new-write path for ordinary sizes.
- With a **strong password**, secure mode provides genuine confidentiality and tamper-detection for everyday privacy — but the project is **unaudited** and is not a substitute for established tools when the stakes are high.
