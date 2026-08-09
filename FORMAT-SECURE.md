# EnigmaVault Secure Format (secure mode, no Enigma)

**Status:** shipped in EnigmaVault **2.6.0+** (default for new secure encrypts; current app **2.7.1**).
**Applies to:** new secure single-file and folder archives written with a password.
**Leaves untouched:** classic keyless Enigma formats (v1–v4, v7, v10–v12). Legacy secure text formats (v5/v6/v8, v13–v15) remain **decryptable**; new small/medium secure archives use this binary format instead.

## 1. Why this format

EnigmaVault's existing secure modes (v5/v6/v8, v13–v15) run data through the
Enigma machine and then seal it with AES-GCM. The Enigma layer adds no
cryptographic strength and inflates every payload ~1.6× via symbol packing. This
format drops the Enigma layer entirely for secure mode: compress-free raw bytes
are sealed directly with AES-256-GCM under an Argon2id-derived key, so the file
on disk is ~1.0× the payload instead of ~1.6×.

The wire format is **byte-for-byte identical to Enclave 1.7's format**
(`ENCLAVE1` v5 single file, `ENCLPKG1` v1 folder bundle). A secure `.enigma`
archive and a `.enclave` archive with the same content and KDF are the same
bytes — so the two apps open each other's secure archives. The reference
implementation in `reference/evsecure_ref.py` is the ground truth; its
`selftest` and `vectors` outputs are the cross-platform known-answer tests.

## 2. Coexistence inside `.enigma`

`.enigma` stays the extension and identity. Readers dispatch on the first bytes:

| First bytes | Handler |
|---|---|
| `ENCLAVE1` (0x45 0x4E 0x43 …) | **new secure** single-file archive (this spec) |
| `ENIGMAVAULT v` (text) | existing classic / legacy path (unchanged) |

The classic path already sniffs `ENIGMAVAULT vN`. Readers check for the
`ENCLAVE1` magic **first** and route to the secure vault. Nothing else in the
classic reader changes. Legacy secure text formats (v5/v6/v8, v13–v15) remain
**fully decryptable**. Ordinary new secure writes use this binary format;
**large streaming** secure work may still emit legacy v8/v15 until a modern
streaming secure format exists (see [FORMAT.md](FORMAT.md) §12 and
[MERGE-NOTES.md](MERGE-NOTES.md)).

## 3. Single-file archive layout

All multi-byte integers are **big-endian**. Blobs are length-prefixed.

```
Header (this whole region is the AAD for the sealed blobs):
  magic            8 bytes   "ENCLAVE1"
  version          1 byte    5
  flags            1 byte    bit0 = filename encrypted; other bits must be 0
  kdf_id           1 byte    1 = PBKDF2-HMAC-SHA256, 2 = Argon2id
  kdf_body_len     1 byte    length of kdf_body (0..255)
  kdf_body         N bytes   see §5
  salt             32 bytes  random per archive

Filename blob:
  length           4 bytes   uint32
  blob             L bytes   if flags.bit0: seal(nameUTF8, key, aad=header)
                             else: raw UTF-8 filename (not sealed)

Content blob:
  length           4 bytes   uint32
  blob             L bytes   seal(payload, key, aad = header || filename_blob)
```

`seal(pt, key, aad)` = AES-256-GCM producing `nonce(12) || ciphertext || tag(16)`,
with a fresh random 96-bit nonce per blob.

### AAD binding (integrity)
- Every sealed blob is authenticated against the full header, so tampering with
  version, flags, KDF id/params, or salt fails decryption rather than silently
  altering it.
- The content blob additionally binds the filename blob, so the stored filename
  can't be swapped even when it is stored in the clear.

## 4. Folder archive

A directory tree is serialized into an `ENCLPKG1` bundle, then that bundle is
encrypted exactly like a single file (the bundle is the payload; the folder name
is the filename).

```
Bundle (plaintext payload before sealing):
  magic            8 bytes   "ENCLPKG1"
  version          1 byte    1
  entry_count      4 bytes   uint32
  entries[]        sorted by ordinal path:
    path_len       4 bytes   uint32
    path           P bytes   UTF-8, '/'-separated, relative
    file_len       8 bytes   uint64  (0 is valid — empty files round-trip)
    file_data      F bytes
```

Extraction sanitizes each path and verifies component-wise containment inside
the destination (no `..` escape), refuses to overwrite an existing destination
folder, and skips symlinks/junctions and dotfiles at pack time.

## 5. KDF header (self-describing)

The KDF id and parameters live in the header, so the work factor can be raised
and new algorithms added **without a new format version**.

| kdf_id | body (big-endian) | body_len |
|---|---|---|
| 1 PBKDF2-HMAC-SHA256 | `iterations:uint32` | 4 |
| 2 Argon2id | `memory_kib:uint32 ‖ iterations:uint32 ‖ parallelism:uint8` | 9 |

**Default for new archives:** Argon2id, `memory_kib=65536` (64 MiB),
`iterations=3`, `parallelism=1`, 32-byte output. Argon2 version 0x13, no
associated data, no secret — deterministic, so macOS (C backend) and Windows
(Konscious) derive identical keys.

Decode-time safety caps (reject a hostile header): PBKDF2 iters ≤ 100,000,000;
Argon2 iters ≤ 64, memory ≤ 4 GiB, parallelism ≤ 8.

## 6. Limits

Content ≤ ~4 GiB (in-memory). Folder ≤ 100,000 entries, path ≤ 4096 bytes.
This format is **in-memory only** — there is no streaming path. Very large
inputs are out of scope for now; a future streaming variant would be a new,
clearly-marked format that this reader can reject cleanly by version.

## 7. Golden vectors

`reference/golden-vectors.json` pins a full archive built with fixed salt and
nonce (PBKDF2, 1000 iters) so both platforms can assert byte-identical output.
The self-test additionally covers wrong-password, content tamper, header tamper,
plaintext-filename mode, and a 4-entry folder round-trip. Regenerate with:

```
python3 reference/evsecure_ref.py selftest
python3 reference/evsecure_ref.py vectors
```
