# EnigmaVault 2.6.0 — status

## Version
Bumped to 2.6.0 everywhere: AppInfo (both), the app .csproj (Windows), Info.plist
(macOS), and both in-app Help headers. No stale 2.5.0 strings remain.

## macOS — complete
- **Explicit Mode selector** at the top of the window: "Classic Enigma" vs
  "Secure". Selecting a mode shows only that mode's controls — Classic shows the
  Machine Settings and cipher-suite/keyless options; Secure shows the password
  field. Mode is now explicit, not inferred from whether the password box has text.
- Encrypt logic is driven by the selected mode.
- In-app "How It Works", the About text, the password hint, and the mode blurb all
  rewritten for 2.6.0 (Argon2id + AES-256-GCM secure mode, no Enigma; classic
  preserved). Consistent throughout.
- Structurally verified (braces, symbols, no leftover password-implies-mode logic),
  but build it once to confirm — I can't run swiftc here.

## Windows — Mode selector complete (parity with macOS)
- Explicit **Classic Enigma / Secure** Mode radios at the top of the window
  (same semantics as macOS). Mode is **not** inferred from password text.
- Secure mode: Machine Settings collapse; password row + filename privacy shown;
  encrypt requires a non-empty password.
- Classic mode: Machine Settings + keyless format (when Classic cipher suite);
  password field cleared and hidden.
- Opening a secure archive switches the UI to Secure mode.
- Help / About text describe the Mode selector on both platforms.

## Interim behaviour (unchanged)
Files/folders large enough to stream (~256 MiB+) still use the previous secure
streaming format; everything smaller uses the modern in-memory secure format.

## UI fix pass (this package)
- Fixed the Secure-mode layout bug where all content sank to the bottom of the
  window (unflipped scroll content; panels now anchor to the top when sections hide).
- Cipher suite and Keyless format moved into the Machine Settings panel — they are
  classic-only controls and now live with the rest of them. The Options panel is
  just filename privacy (+ password in Secure mode).
- Header subtitle updated ("Classic Enigma cipher & modern secure file encryption"),
  stale Source hint fixed, Status panel now spans the window width.

## Compact layout pass (this package)
- Mode selector is now a single inline row (no boxed panel, one-line description).
- Source hint removed; "Encrypt file names" moved into the Source button row.
- Options panel removed; the password is one slim row, visible only in Secure mode
  (guidance moved into the placeholder text).
- Machine Settings compacted: M3/M4 + Cipher suite share the top row, Rotors+Reflector
  and Rings+Positions are paired two-per-row, and the self-test result sits inline
  with the Wiki/Randomize buttons.
- Status collapsed to a single line (message + progress + Stop).
Net effect: Secure mode fits in roughly half its previous height; Classic loses
several rows of padding and text.

## Spacing is now tunable (this package)
All padding/gaps live in one block — the  enum at the top of
macos/Sources/MainWindowController.swift:
  interPanelGap  gap between the stacked panels        (default 10)
  panelInset     padding inside each bordered panel     (default 13)
  rowGap         gap between rows inside a panel         (default 8)
  controlGap     gap between controls in a horizontal row (default 10)
  labelWidth     width of left-hand field labels         (default 90)
Change those numbers and rebuild to see the effect — nothing else needs touching.
Known separate issue: the window doesn't auto-shrink when you switch to the
shorter Secure mode, so there can be empty space at the bottom. Not touched here.
