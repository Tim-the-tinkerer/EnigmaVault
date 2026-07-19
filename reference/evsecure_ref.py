#!/usr/bin/env python3
"""
EnigmaVault secure-mode reference implementation.

This is the byte-level ground truth for EnigmaVault's new secure archive
format. The format is intentionally identical to Enclave's proven wire format
(magic "ENCLAVE1", version 5; folder bundle "ENCLPKG1", version 1), so a secure
.enigma archive and a .enclave archive are the same bytes and open in either app.

The ONLY difference between the two apps is the default KDF chosen at encrypt
time: production EnigmaVault/Enclave default to Argon2id. This reference uses
PBKDF2-HMAC-SHA256 for its self-test and golden vectors, because Argon2 is not
available in a stock Python install -- but the header is self-describing, so the
parser handles both, and an Argon2id archive produced by the real apps parses
here identically (only the key bytes would differ).

Run:  python3 evsecure_ref.py selftest
      python3 evsecure_ref.py vectors      # prints golden vectors JSON
"""

import hashlib
import io
import json
import os
import struct
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ----------------------------------------------------------------------------
# Constants -- must match Enclave exactly.
# ----------------------------------------------------------------------------

MAGIC = b"ENCLAVE1"          # 8 bytes
VERSION = 5                  # current single-file archive version
FLAG_ENCRYPT_FILENAME = 1

FOLDER_MAGIC = b"ENCLPKG1"   # 8 bytes
FOLDER_VERSION = 1

SALT_LEN = 32
NONCE_LEN = 12
TAG_LEN = 16
MIN_SEALED = NONCE_LEN + TAG_LEN

KDF_PBKDF2 = 1
KDF_ARGON2ID = 2

PBKDF2_DEFAULT_ITERS = 600_000
# Enclave's Argon2id default: 64 MiB, 3 passes, 1 lane.
ARGON2_DEFAULT = (65_536, 3, 1)


# ----------------------------------------------------------------------------
# KDF header encode / decode
# ----------------------------------------------------------------------------

def kdf_encode(kdf):
    """kdf is ('pbkdf2', iters) or ('argon2id', mem_kib, iters, par).
    Returns (id_byte, body_bytes)."""
    if kdf[0] == "pbkdf2":
        return KDF_PBKDF2, struct.pack(">I", kdf[1])
    if kdf[0] == "argon2id":
        _, mem, iters, par = kdf
        return KDF_ARGON2ID, struct.pack(">IIB", mem, iters, par)
    raise ValueError("unknown kdf")


def kdf_decode(kdf_id, body):
    if kdf_id == KDF_PBKDF2:
        if len(body) != 4:
            raise ValueError("invalid pbkdf2 body")
        (iters,) = struct.unpack(">I", body)
        return ("pbkdf2", iters)
    if kdf_id == KDF_ARGON2ID:
        if len(body) != 9:
            raise ValueError("invalid argon2id body")
        mem, iters, par = struct.unpack(">IIB", body)
        return ("argon2id", mem, iters, par)
    raise ValueError(f"unsupported KDF id {kdf_id}")


def derive_key(password: str, salt: bytes, kdf) -> bytes:
    pwd = password.encode("utf-8")
    if kdf[0] == "pbkdf2":
        return hashlib.pbkdf2_hmac("sha256", pwd, salt, kdf[1], dklen=32)
    if kdf[0] == "argon2id":
        try:
            from argon2.low_level import hash_secret_raw, Type
        except ImportError as e:
            raise RuntimeError(
                "Argon2id requested but argon2-cffi is not installed. "
                "The production Swift/C# builds use the C/Konscious Argon2 "
                "backend; this reference verifies the format with PBKDF2."
            ) from e
        _, mem, iters, par = kdf
        return hash_secret_raw(pwd, salt, time_cost=iters, memory_cost=mem,
                               parallelism=par, hash_len=32, type=Type.ID)
    raise ValueError("unknown kdf")


# ----------------------------------------------------------------------------
# AES-256-GCM seal / open  (stored form: nonce(12) || ciphertext || tag(16))
# ----------------------------------------------------------------------------

def seal(plaintext: bytes, key: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(NONCE_LEN)
    ct_and_tag = AESGCM(key).encrypt(nonce, plaintext, aad)  # ct || tag
    return nonce + ct_and_tag


def open_blob(blob: bytes, key: bytes, aad: bytes) -> bytes:
    if len(blob) < MIN_SEALED:
        raise ValueError("wrong password or corrupt archive")
    nonce = blob[:NONCE_LEN]
    ct_and_tag = blob[NONCE_LEN:]
    try:
        return AESGCM(key).decrypt(nonce, ct_and_tag, aad)
    except Exception as e:
        raise ValueError("wrong password or corrupt archive") from e


# ----------------------------------------------------------------------------
# Single-file archive
# ----------------------------------------------------------------------------

def _build_header(encrypt_filename: bool, kdf, salt: bytes) -> bytes:
    kdf_id, kdf_body = kdf_encode(kdf)
    assert len(kdf_body) <= 255
    h = io.BytesIO()
    h.write(MAGIC)
    h.write(bytes([VERSION]))
    h.write(bytes([FLAG_ENCRYPT_FILENAME if encrypt_filename else 0]))
    h.write(bytes([kdf_id]))
    h.write(bytes([len(kdf_body)]))
    h.write(kdf_body)
    h.write(salt)
    return h.getvalue()


def _append_blob(stream, blob: bytes):
    stream.write(struct.pack(">I", len(blob)))
    stream.write(blob)


def encrypt_bytes(data: bytes, filename: str, password: str,
                  encrypt_filename: bool = True, kdf=None,
                  salt: bytes = None, is_folder: bool = False) -> bytes:
    if not password.strip():
        raise ValueError("password required")
    kdf = kdf or ("pbkdf2", PBKDF2_DEFAULT_ITERS)
    salt = salt if salt is not None else os.urandom(SALT_LEN)
    key = derive_key(password, salt, kdf)

    stored_name = filename
    header = _build_header(encrypt_filename, kdf, salt)

    name_bytes = stored_name.encode("utf-8")
    if encrypt_filename:
        filename_blob = seal(name_bytes, key, header)          # AAD = header
    else:
        filename_blob = name_bytes                             # stored in clear

    content_aad = header + filename_blob                        # v5 binding
    content_blob = seal(data, key, content_aad)

    out = io.BytesIO()
    out.write(header)
    _append_blob(out, filename_blob)
    _append_blob(out, content_blob)
    return out.getvalue()


def _parse_header(data: bytes):
    off = 0
    if data[:len(MAGIC)] != MAGIC:
        raise ValueError("not a secure archive")
    off = len(MAGIC)
    version = data[off]; off += 1
    if version != VERSION:
        raise ValueError(f"unsupported version {version}")
    flags = data[off]; off += 1
    encrypt_filename = bool(flags & FLAG_ENCRYPT_FILENAME)
    kdf_id = data[off]; off += 1
    body_len = data[off]; off += 1
    body = data[off:off + body_len]; off += body_len
    kdf = kdf_decode(kdf_id, body)
    salt = data[off:off + SALT_LEN]; off += SALT_LEN
    header = data[:off]
    return header, off, encrypt_filename, kdf, salt


def _read_blob(data: bytes, off: int):
    (length,) = struct.unpack(">I", data[off:off + 4]); off += 4
    blob = data[off:off + length]; off += length
    return blob, off


def decrypt_bytes(data: bytes, password: str):
    header, off, encrypt_filename, kdf, salt = _parse_header(data)
    key = derive_key(password, salt, kdf)

    filename_blob, off = _read_blob(data, off)
    if encrypt_filename:
        filename = open_blob(filename_blob, key, header).decode("utf-8")
    else:
        filename = filename_blob.decode("utf-8")

    content_aad = header + filename_blob
    content_blob, off = _read_blob(data, off)
    payload = open_blob(content_blob, key, content_aad)
    if off != len(data):
        raise ValueError("trailing bytes")
    return payload, filename


# ----------------------------------------------------------------------------
# Folder bundle (ENCLPKG1) -> encrypted as a single-file archive
# ----------------------------------------------------------------------------

def pack_folder(entries) -> bytes:
    """entries: list of (relative_path_str, data_bytes). Sorted by ordinal path."""
    entries = sorted(entries, key=lambda e: e[0])
    out = io.BytesIO()
    out.write(FOLDER_MAGIC)
    out.write(bytes([FOLDER_VERSION]))
    out.write(struct.pack(">I", len(entries)))
    for path, blob in entries:
        pb = path.encode("utf-8")
        out.write(struct.pack(">I", len(pb)))
        out.write(pb)
        out.write(struct.pack(">Q", len(blob)))
        out.write(blob)
    return out.getvalue()


def unpack_folder(payload: bytes):
    off = 0
    if payload[:len(FOLDER_MAGIC)] != FOLDER_MAGIC:
        raise ValueError("not a folder bundle")
    off = len(FOLDER_MAGIC)
    if payload[off] != FOLDER_VERSION:
        raise ValueError("bad folder version")
    off += 1
    (count,) = struct.unpack(">I", payload[off:off + 4]); off += 4
    entries = []
    for _ in range(count):
        (plen,) = struct.unpack(">I", payload[off:off + 4]); off += 4
        path = payload[off:off + plen].decode("utf-8"); off += plen
        (flen,) = struct.unpack(">Q", payload[off:off + 8]); off += 8
        blob = payload[off:off + flen]; off += flen
        entries.append((path, blob))
    if off != len(payload):
        raise ValueError("trailing bytes in bundle")
    return entries


def encrypt_folder(name: str, entries, password: str, **kw) -> bytes:
    bundle = pack_folder(entries)
    return encrypt_bytes(bundle, name, password, is_folder=True, **kw)


def decrypt_folder(data: bytes, password: str):
    payload, name = decrypt_bytes(data, password)
    return name, unpack_folder(payload)


# ----------------------------------------------------------------------------
# Self-test and golden vectors
# ----------------------------------------------------------------------------

def _fixed_kdf():
    return ("pbkdf2", 1000)  # low iters so the self-test is fast & deterministic-cost


def selftest():
    ok = True

    # 1. single file round-trip, filename encrypted
    data = b"The quick brown fox jumps over 13 lazy dogs.\x00\x01\xff"
    arc = encrypt_bytes(data, "notes.txt", "correct horse battery staple",
                        encrypt_filename=True, kdf=_fixed_kdf())
    pt, name = decrypt_bytes(arc, "correct horse battery staple")
    ok &= (pt == data and name == "notes.txt")
    print(f"[{'OK' if pt==data and name=='notes.txt' else 'FAIL'}] single-file round-trip (name encrypted)")

    # 2. wrong password fails
    try:
        decrypt_bytes(arc, "wrong password")
        print("[FAIL] wrong password should not decrypt"); ok = False
    except ValueError:
        print("[OK] wrong password rejected")

    # 3. tamper detection (flip a content byte)
    bad = bytearray(arc); bad[-1] ^= 0x01
    try:
        decrypt_bytes(bytes(bad), "correct horse battery staple")
        print("[FAIL] tamper not detected"); ok = False
    except ValueError:
        print("[OK] tamper detected")

    # 4. header tamper detection (flip KDF/flags region) -> AAD auth fails
    bad = bytearray(arc); bad[9] ^= 0x01  # flags byte
    try:
        decrypt_bytes(bytes(bad), "correct horse battery staple")
        print("[FAIL] header tamper not detected"); ok = False
    except ValueError:
        print("[OK] header tamper detected (AAD)")

    # 5. plaintext filename mode
    arc2 = encrypt_bytes(data, "report.pdf", "pw", encrypt_filename=False, kdf=_fixed_kdf())
    pt2, name2 = decrypt_bytes(arc2, "pw")
    ok &= (pt2 == data and name2 == "report.pdf")
    print(f"[{'OK' if pt2==data and name2=='report.pdf' else 'FAIL'}] single-file round-trip (name in clear)")

    # 6. folder round-trip (incl. empty file and nested path)
    entries = [
        ("readme.txt", b"hello"),
        ("docs/notes.md", b"# notes\n"),
        ("data/empty.bin", b""),
        ("data/blob.bin", bytes(range(256))),
    ]
    farc = encrypt_folder("MyFolder", entries, "folderpw", kdf=_fixed_kdf())
    fname, got = decrypt_folder(farc, "folderpw")
    ok &= (fname == "MyFolder" and sorted(got) == sorted(entries))
    print(f"[{'OK' if fname=='MyFolder' and sorted(got)==sorted(entries) else 'FAIL'}] folder round-trip ({len(entries)} entries)")

    # 7. argon2id header parses even without a backend to derive the key
    kdf_id, body = kdf_encode(("argon2id", *ARGON2_DEFAULT))
    parsed = kdf_decode(kdf_id, body)
    ok &= (parsed == ("argon2id", *ARGON2_DEFAULT))
    print(f"[{'OK' if parsed==('argon2id',*ARGON2_DEFAULT) else 'FAIL'}] argon2id header encode/decode")

    print("\nALL PASS" if ok else "\nFAILURES PRESENT")
    return 0 if ok else 1


def vectors():
    """Deterministic golden vectors (fixed salt & nonce) for cross-platform KATs."""
    # Patch RNG to fixed values so the archive bytes are reproducible.
    import evsecure_ref as M
    fixed_salt = bytes(range(SALT_LEN))
    fixed_nonce = bytes([0xA0 + i for i in range(NONCE_LEN)])

    real_urandom = os.urandom
    seq = [fixed_nonce, fixed_nonce]  # filename nonce, content nonce
    def fake_urandom(n):
        if n == NONCE_LEN and seq:
            return seq.pop(0)
        return real_urandom(n)
    M.os.urandom = fake_urandom

    kdf = ("pbkdf2", 1000)
    data = b"vector-payload-0123456789"
    arc = encrypt_bytes(data, "v.txt", "vectorpw", encrypt_filename=True,
                        kdf=kdf, salt=fixed_salt)
    M.os.urandom = real_urandom

    key = derive_key("vectorpw", fixed_salt, kdf)
    out = {
        "format": "EnigmaVault-Secure / Enclave ENCLAVE1 v5",
        "kdf": {"algorithm": "pbkdf2-hmac-sha256", "iterations": 1000,
                "note": "production default is argon2id 65536KiB/3/1"},
        "salt_hex": fixed_salt.hex(),
        "filename_nonce_hex": fixed_nonce.hex(),
        "content_nonce_hex": fixed_nonce.hex(),
        "password": "vectorpw",
        "plaintext_filename": "v.txt",
        "plaintext_payload_hex": data.hex(),
        "derived_key_hex": key.hex(),
        "archive_hex": arc.hex(),
        "archive_len": len(arc),
    }
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "selftest"
    sys.exit(selftest() if cmd == "selftest" else vectors() if cmd == "vectors" else 2)
