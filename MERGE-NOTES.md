# EnigmaVault release notes (maintainer)

## Version 2.7.1 (build 33) — current

Current shipping version on macOS and Windows.

### 2.7.1
- Extract confirmation dialogs truncate long encrypted path previews (max 8 lines,
  ~48 chars per line; folder label ~64 chars) so multi-file ASCII-94/Alpha-36
  containers stay on-screen

## Version 2.7.0 (build 32) — ASCII-94

### What shipped
- Keyless **ASCII-94** suite (`cipherSuite: "ascii"`): formats **v16 / v17 / v18**
- Frozen catalog `EnigmaVault-Ascii94-v1`; generators and golden vectors under `specs/`
- UI: third cipher suite entry; How It Works documents the suite
- Hardening:
  - Windows-safe encrypted basenames (illegal characters → `_`; reserved DOS device stems get a `_` prefix)
  - Suite-aware plug parse (ASCII-94: whitespace only, case preserved)
  - Classic-only legacy format selector (not Alpha-36 or ASCII-94)
  - Suite-aware status versions; cipher suite popup sync on open
- Version stamps: AppInfo (both), Windows app + Core csproj, macOS Info.plist source, installer default

### Still true from 2.6.0
- Explicit Classic / Secure Mode selector (mode is not inferred from password text)
- Ordinary secure encrypts use `ENCLAVE1` / `ENCLPKG1` (Argon2id + AES-256-GCM, no Enigma)
- Large secure streaming may still use legacy v8 / v15 until a modern stream format exists

### Layout
- Product docs at repo root: `FORMAT.md`, `FORMAT-SECURE.md`, `SECURITY.md`, `README.md`, `CHANGELOG.md`
- Cipher/spec artifacts under `specs/` (Alpha-36, ASCII-94, v4 design notes)

---

## Version 2.6.0 — modern secure mode (historical)

Bumped to 2.6.0: AppInfo (both), app .csproj (Windows), Info.plist (macOS), Help headers.

### macOS
- Explicit Mode selector: "Classic Enigma" vs "Secure"
- Encrypt logic driven by selected mode
- Help/About/hints rewritten for Argon2id + AES-256-GCM

### Windows
- Classic / Secure Mode radios (parity with macOS)
- Secure: Machine Settings collapse; password required
- Opening a secure archive switches UI to Secure mode

### Interim behaviour (still current)
Files/folders large enough to stream (~256 MiB+) may still use previous secure
streaming formats; ordinary sizes use modern in-memory secure format.
