# EnigmaVault v4 — Container Format Specification

**Status:** implemented (since 1.0.x; current app **2.7.1**). Large keyless folders use auto-selected **v7** (classic), **v12** (Alpha-36), or **v18** (ASCII-94) hybrid streaming; see [FORMAT.md](FORMAT.md) §11–§13.
**Applies to:** EnigmaVault archives with header version 4 (keyless folder containers)
**Relationship to v1–v3:** additive. A v4 file is a *container* of multiple
encrypted entries. Versions 1–3 remain single-file archives and decode through
the existing path unchanged.
**Secure folders (2.6.0+):** ordinary password folder encrypts use modern **`ENCLPKG1` inside `ENCLAVE1`** — see [FORMAT-SECURE.md](FORMAT-SECURE.md). **Legacy** secure folders remain **v6** / large **v8** (and Alpha-36 v14/v15); see [FORMAT.md](FORMAT.md) §10 and §12. [FORMAT.md](FORMAT.md) §7 is authoritative for v4 on-disk layout if this design note diverges.

> Reminder, same as the rest of EnigmaVault: **v4 is a toy/educational format.**
> The Enigma settings (the "key") are stored in the file in plaintext, so a
> keyless container provides no real confidentiality. Don't use it for real secrets.

---

## 1. Purpose

A v4 container holds many files in a single `.enigma` archive — created from a
folder, extracted back to a folder. Each file inside is encrypted exactly the
way a v3 single-file archive is, so the existing `EnigmaEngine` and
`EnigmaStreamCodec` are reused per entry with no changes. The container layer is
just a serializer around a list of those entries.

There is **no virtual drive and no transparent mounting.** The two supported
operations are:

- **Create:** walk a folder, encrypt each file as an entry, write one container.
- **Open / Extract:** read the container, decrypt entries, rebuild the folder
  tree in a target directory.

---

## 2. File layout

Same header convention as single-file archives: a magic line, a newline, then a
single JSON object.

```
ENIGMAVAULT v4
{ ...container JSON... }
```

The header version (`4`) must match the `version` field in the JSON, exactly as
the existing decoder already enforces.

---

## 3. Container object

| Field         | Type      | Required | Notes |
|---------------|-----------|----------|-------|
| `version`     | int       | yes      | Always `4`. Must equal the header version. |
| `createdAt`   | string    | yes      | ISO-8601 UTC, e.g. `2026-06-28T03:54:25Z`. |
| `encryptedLabel`      | string    | no       | Enigma-encrypted folder name (same pair-encoding as v3 filenames). Omitted when no folder name is stored. |
| `labelConfiguration`  | object    | no       | Machine setup used to encrypt `encryptedLabel`. Required when `encryptedLabel` is present. |
| `entryCount`  | int       | yes      | Number of items in `entries`. Must match `entries.length`. |
| `entries`     | array     | yes      | One entry object per file (see §4). Must be non-empty for folder encrypt. |

The folder name is encrypted like any other path field — there is no plaintext
folder title in the container.

---

## 4. Entry object

An entry is self-contained and independently decryptable. It mirrors the v3
single-file body, with the filename field generalized to a relative path.

| Field                  | Type        | Required | Notes |
|------------------------|-------------|----------|-------|
| `encryptedPath`        | string      | yes      | Enigma-encrypted **relative path**, encoded exactly like a v3 `encryptedFilename`. Decodes to e.g. `docs/notes/file.txt`. |
| `configuration`        | object      | yes      | This entry's own machine setup (see §4.1). Freshly randomized per entry. |
| `ciphertext`           | string      | yes      | Enigma-encrypted, dense-packed payload — identical in form to a v3 `ciphertext`. May be empty for a 0-byte file. |
| `payloadOriginalBytes` | int         | yes      | Size of the file before compression. `0` … `268435456` (256 MiB cap). |
| `payloadStoredBytes`   | int         | yes      | Size of the bytes that were base-26 packed (post-compression). `>= 0`. |
| `payloadCompressed`    | bool        | yes      | Whether raw DEFLATE was applied before packing. |

`encryptedPath` is the only conceptually new field versus v3, and it is not new
machinery — it is the existing filename encoding carrying a path string instead
of a bare name.

### 4.1 `configuration` object

Identical shape to the configuration stored in v1–v3 archives:

| Field        | Type       | Notes |
|--------------|------------|-------|
| `mode`       | string     | `"m3"` or `"m4"`. |
| `rotorNames` | string[]   | 3 rotors for m3, 4 for m4. From the supported rotor set. |
| `reflector`  | string     | e.g. `"B"`, `"C"`, `"B-Thin"`, `"C-Thin"` (thin reflectors for m4). |
| `rings`      | string     | One A–Z letter per rotor. |
| `positions`  | string     | One A–Z letter per rotor (starting positions). |
| `plugboard`  | string[]   | Zero or more disjoint letter pairs, e.g. `["AZ","BY"]`. |

Each entry gets its **own freshly randomized** configuration. See §6 for why.

---

## 5. Path rules

- **Always store relative paths with forward slashes** (`/`), regardless of the
  OS that created the container. Normalize separators when rebuilding on extract.
- **Paths are relative to the container root** chosen at create time (the folder
  the user selected). No absolute paths, no drive letters, no leading `/`.
- **Store files only.** Empty directories are not represented; the directory
  tree is reconstructed from the file paths on extract.
- The path is **encrypted** (inside `encryptedPath`), not held in a plaintext
  manifest, so the container does not leak the folder structure to anyone who
  merely opens the file.

---

## 6. Design decisions (and the rejected alternatives)

**Per-entry configuration, freshly randomized.** Each file carries its own
machine setup rather than sharing one container-wide config. This gives three
properties:

1. **Independence** — any entry decrypts without reference to any other.
2. **Fault isolation** — a corrupt entry does not poison the rest.
3. **No reused-setup weakness** — avoids running many payloads through one
   identical Enigma state.

The cost is repeated configuration JSON per entry, which is negligible for this
format's purpose.

*Rejected:* one shared machine stepped continuously across all entries. It is
more "authentic operator," but it couples entries (you cannot read entry 7
without processing 1–6), which breaks independent extraction and listing for no
real benefit here.

**Listing without extracting.** Because each entry's path and payload are
separate encrypted fields, showing container contents only requires decrypting
the small `encryptedPath` of each entry — the payloads are never touched. The UI
should decrypt paths to build the file list, and decrypt a payload only when the
user actually extracts that file.

---

## 7. Decode dispatch

- Bump `CurrentVersion` to `4`. The existing header parser already rejects any
  version greater than `CurrentVersion`.
- On decode, branch on `version`:
  - `1`–`3` → existing single-file path, **unchanged**.
  - `4` → deserialize as a container.
- Use a **separate type** (e.g. `EnigmaVaultContainer`) alongside the existing
  single-file type rather than overloading it.
- After deserializing, validate: `version == 4`, `entryCount == entries.length`,
  and for each entry the same field-presence/range checks v3 already applies to
  payload metadata.

---

## 8. Extraction safety (required)

**Path traversal ("zip slip").** Before writing any extracted file, resolve its
decrypted path against the chosen target directory and **reject anything that
escapes that directory** — e.g. paths containing `..` segments, absolute paths,
or anything whose resolved location is not inside the target. Reuse the existing
`EnigmaValidation` filename sanitizing and extend it to validate each path
segment. This is the single most important correctness rule in the feature; a
hostile or corrupt `encryptedPath` decoding to `../../something` must never write
outside the target.

**Temp-directory lifecycle.** "Open → decrypt all to temp" places **plaintext on
disk**. Decide and document, even for a toy:

- where the temp directory lives,
- when it is wiped (on container close? on app exit?),
- what happens if the app crashes mid-extract (orphaned plaintext).

Make this a conscious choice rather than an implicit default.

---

## 9. Known limitations

- **No integrity protection.** There is no per-entry MAC or container checksum.
  A flipped byte is only detected when an entry fails to decode. If "this
  container is intact" confidence is ever wanted, add a per-entry length or hash
  check — this section is where it would be specified.
- **No confidentiality.** As with all EnigmaVault versions, the per-entry
  configuration (the key) is stored in plaintext beside the ciphertext. Security
  rests entirely on the obscurity of the format. Toy use only.
- **No streaming.** Entries are encrypted/decrypted whole, in memory, consistent
  with the rest of the codebase.
- **Size caps.** Per-file payload metadata is limited to 256 MiB; whole `.enigma`
  archives are limited to 512 MiB when loaded.
- **Extract safety.** Extract refuses to overwrite existing destination files.
  Hidden files and symlinks are skipped when building from a folder; empty folders
  are rejected.

---

## 10. Worked example (two files)

```
ENIGMAVAULT v4
{
  "version": 4,
  "createdAt": "2026-06-28T04:12:00Z",
  "encryptedLabel": "WImsbq...",
  "labelConfiguration": { "mode": "m3", "rotorNames": ["I","II","III"], "reflector": "B", "rings": "AAA", "positions": "XQK", "plugboard": [] },
  "entryCount": 2,
  "entries": [
    {
      "encryptedPath": "WImsbq...",        // decodes to: readme.txt
      "configuration": {
        "mode": "m3",
        "rotorNames": ["I","II","III"],
        "reflector": "B",
        "rings": "AAA",
        "positions": "XQK",
        "plugboard": []
      },
      "ciphertext": "AAAAAAAMXP...",
      "payloadOriginalBytes": 13,
      "payloadStoredBytes": 13,
      "payloadCompressed": false
    },
    {
      "encryptedPath": "ZtlfQp...",        // decodes to: src/main.swift
      "configuration": {
        "mode": "m4",
        "rotorNames": ["Beta","V","II","VI"],
        "reflector": "B-Thin",
        "rings": "QMLK",
        "positions": "DDRP",
        "plugboard": ["AB","CD"]
      },
      "ciphertext": "PMLIXOGHRZ...",
      "payloadOriginalBytes": 8402,
      "payloadStoredBytes": 3110,
      "payloadCompressed": true
    }
  ]
}
```

---

## 11. Build checklist

- [x] `EnigmaVaultContainer` type + JSON (de)serialization (`EnigmaVaultContainer.swift` / `.cs`).
- [x] `CurrentVersion = 4`; open dispatch branches v1–3 vs v4 vs v5 vs v6 via `peekVersion`.
- [x] Create flow: walk folder → relative forward-slash paths → encrypt each as
      an entry (reuse v3 stream codec per file) → write container.
- [x] Extract flow: read container → decrypt paths → **path-safety check** →
      rebuild tree in target → decrypt payloads.
- [x] List flow: decrypt only `encryptedPath` fields; do not touch payloads.
- [x] Parallel folder encoding (one plaintext buffer at a time) + progress callbacks (2.1.0+).
- [x] Tests: round-trip folders, nested paths, empty files, path-traversal rejection,
      cross-platform create/extract (Swift `test_codec.swift` + C# `CodecTests.cs`).
