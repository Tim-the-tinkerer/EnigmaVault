#!/usr/bin/env python3
"""Regenerate and verify the frozen EnigmaVault ASCII-94 catalog and golden vectors.

Alphabet: printable ASCII 0x21–0x7E (94 symbols, no space). Even size for
fixed-point-free reflector. Dense packing: 17 bytes → 21 symbols.

Seed domain: EnigmaVault-Ascii94-v1
DO NOT change seeds after publication — macOS and Windows must stay byte-identical.
"""
from __future__ import annotations

import hashlib
import json
import math
import sys
from pathlib import Path

ALPHABET = "".join(chr(c) for c in range(0x21, 0x7F))  # ! through ~
N = 94
assert len(ALPHABET) == N
BLOCK_BYTES = 17
BLOCK_SYMBOLS = 21
assert BLOCK_SYMBOLS * math.log2(N) >= BLOCK_BYTES * 8

NOTCHES = {
    "I": "Q",
    "II": "E",
    "III": "V",
    "IV": "J",
    "V": "Z",
    "VI": "ZM",
    "VII": "ZM",
    "VIII": "ZM",
    "Beta": "",
    "Gamma": "",
}

ROTOR_NAMES = ["I", "II", "III", "IV", "V", "VI", "VII", "VIII", "Beta", "Gamma"]
REFLECTOR_NAMES = ["B", "C", "B-Thin", "C-Thin"]

CATALOG_VERSION = "EnigmaVault-Ascii94-v1"
MAX_SECURITY_PLUGS = ["AZ", "BY", "CX", "DW", "EV", "FU", "GT", "HS", "IR", "JQ"]
ZERO_RING = ALPHABET[0] * 3  # "!!!"


def sym_index(ch: str) -> int:
    return ALPHABET.index(ch)


def index_sym(i: int) -> str:
    return ALPHABET[i % N]


class DetRNG:
    def __init__(self, label: str):
        self.buf = b""
        self.counter = 0
        self.seed = f"{CATALOG_VERSION}|{label}".encode()

    def _refill(self) -> None:
        self.buf += hashlib.sha256(self.seed + self.counter.to_bytes(4, "big")).digest()
        self.counter += 1

    def next_below(self, bound: int) -> int:
        limit = 256 - (256 % bound)
        while True:
            if not self.buf:
                self._refill()
            value = self.buf[0]
            self.buf = self.buf[1:]
            if value < limit:
                return value % bound


def permute_wiring(label: str) -> str:
    rng = DetRNG(f"rotor:{label}")
    symbols = list(ALPHABET)
    for i in range(N - 1, 0, -1):
        j = rng.next_below(i + 1)
        symbols[i], symbols[j] = symbols[j], symbols[i]
    return "".join(symbols)


def reflector_wiring(label: str) -> str:
    rng = DetRNG(f"reflector:{label}")
    indices = list(range(N))
    for i in range(N - 1, 0, -1):
        j = rng.next_below(i + 1)
        indices[i], indices[j] = indices[j], indices[i]
    mapping = [0] * N
    for k in range(0, N, 2):
        a, b = indices[k], indices[k + 1]
        mapping[a] = b
        mapping[b] = a
    return "".join(index_sym(mapping[i]) for i in range(N))


def verify_permutation(name: str, wiring: str) -> None:
    if len(wiring) != N or sorted(wiring) != sorted(ALPHABET):
        raise SystemExit(f"invalid permutation: {name}")


def verify_reflector(name: str, wiring: str) -> None:
    verify_permutation(name, wiring)
    for i, ch in enumerate(wiring):
        j = sym_index(ch)
        if sym_index(wiring[j]) != i:
            raise SystemExit(f"reflector not involution: {name} at {i}")
        if i == j:
            raise SystemExit(f"reflector fixed point: {name} at {i}")


def make_rotor(name: str, rotors: dict[str, str]):
    wiring = rotors[name]
    forward = [sym_index(c) for c in wiring]
    reverse = [0] * N
    for i, out in enumerate(forward):
        reverse[out] = i
    notches: set[int] = set()
    for ch in NOTCHES[name]:
        notches.add(sym_index(ch))
    return forward, reverse, notches


class Machine:
    def __init__(
        self,
        rotor_names: list[str],
        reflector_name: str,
        rings: list[int],
        positions: list[int],
        plug_pairs: list[str],
        rotors: dict[str, str],
        reflectors: dict[str, str],
        mode: str = "m3",
    ):
        self.mode = mode
        self.rotors = [make_rotor(n, rotors) for n in rotor_names]
        self.reflector = [sym_index(c) for c in reflectors[reflector_name]]
        self.positions = list(positions)
        self.rings = list(rings)
        self.notches = [r[2] for r in self.rotors]
        self.plugboard = list(range(N))
        used: set[int] = set()
        for pair in plug_pairs:
            a, b = sym_index(pair[0]), sym_index(pair[1])
            if a == b or a in used or b in used:
                raise SystemExit(f"invalid plug pair: {pair}")
            used.add(a)
            used.add(b)
            self.plugboard[a] = b
            self.plugboard[b] = a

    def step(self) -> None:
        count = len(self.rotors)
        step_start = 1 if self.mode == "m4" else 0
        right = count - 1
        middle = count - 2
        left = count - 3
        right_pos = self.positions[right]
        middle_pos = self.positions[middle] if middle >= step_start else -1
        step_middle = right_pos in self.notches[right]
        step_left = middle >= step_start and middle_pos in self.notches[middle]
        self.positions[right] = (right_pos + 1) % N
        if step_middle and middle >= step_start:
            self.positions[middle] = (middle_pos + 1) % N
        if step_middle and step_left and left >= step_start:
            self.positions[left] = (self.positions[left] + 1) % N
        elif step_left and not step_middle and middle >= step_start and left >= step_start:
            self.positions[left] = (self.positions[left] + 1) % N
            self.positions[middle] = (self.positions[middle] + 1) % N

    def encrypt_index(self, signal: int) -> int:
        value = self.plugboard[signal]
        self.step()
        for i in range(len(self.rotors) - 1, -1, -1):
            forward, _, _ = self.rotors[i]
            offset = (self.positions[i] - self.rings[i]) % N
            sig = (value + offset) % N
            value = forward[sig]
            value = (value - offset) % N
        value = self.reflector[value]
        for i in range(len(self.rotors)):
            _, reverse, _ = self.rotors[i]
            offset = (self.positions[i] - self.rings[i]) % N
            sig = (value + offset) % N
            value = reverse[sig]
            value = (value - offset) % N
        return self.plugboard[value]

    def process(self, text: str) -> str:
        out = []
        for ch in text:
            if ch not in ALPHABET:
                continue
            out.append(index_sym(self.encrypt_index(sym_index(ch))))
        return "".join(out)

    def positions_string(self) -> str:
        return "".join(index_sym(p) for p in self.positions)


def symbols_to_indices(value: str) -> list[int]:
    return [sym_index(ch) for ch in value]


def pair94_encode(data: bytes) -> str:
    chars: list[str] = []
    for byte in data:
        chars.append(index_sym(byte // N))
        chars.append(index_sym(byte % N))
    return "".join(chars)


def pair94_decode(symbols: str) -> bytes:
    chars = [ch for ch in symbols if ch in ALPHABET]
    if len(chars) % 2 != 0:
        raise SystemExit("pair94: odd symbol count")
    out = bytearray()
    for i in range(0, len(chars), 2):
        high = sym_index(chars[i])
        low = sym_index(chars[i + 1])
        value = high * N + low
        if value > 255:
            raise SystemExit(f"pair94: byte overflow {value}")
        out.append(value)
    return bytes(out)


def dense94_encode(data: bytes) -> str:
    chars: list[str] = []
    index = 0
    while index < len(data):
        block = list(data[index : index + BLOCK_BYTES])
        buf = [0] * BLOCK_BYTES
        start = BLOCK_BYTES - len(block)
        for i, byte in enumerate(block):
            buf[start + i] = byte
        digits = [0] * BLOCK_SYMBOLS
        for d in range(BLOCK_SYMBOLS - 1, -1, -1):
            rem = 0
            for i in range(BLOCK_BYTES):
                cur = rem * 256 + buf[i]
                buf[i] = cur // N
                rem = cur % N
            digits[d] = rem
        chars.extend(index_sym(d) for d in digits)
        index += BLOCK_BYTES
    return "".join(chars)


def dense94_decode(symbols: str, stored_length: int) -> bytes:
    chars = [ch for ch in symbols if ch in ALPHABET]
    blocks = (stored_length + BLOCK_BYTES - 1) // BLOCK_BYTES
    if len(chars) != blocks * BLOCK_SYMBOLS:
        raise SystemExit("dense94: symbol length mismatch")
    out = bytearray()
    for block in range(blocks):
        slice_ = chars[block * BLOCK_SYMBOLS : (block + 1) * BLOCK_SYMBOLS]
        buf = [0] * BLOCK_BYTES
        for ch in slice_:
            value = sym_index(ch)
            carry = value
            for i in range(BLOCK_BYTES - 1, -1, -1):
                cur = buf[i] * N + carry
                buf[i] = cur & 0xFF
                carry = cur >> 8
            if carry:
                raise SystemExit("dense94: overflow")
        take = min(BLOCK_BYTES, stored_length - len(out))
        out.extend(buf[BLOCK_BYTES - take :])
    return bytes(out)


def make_machine(
    rotor_names: list[str],
    reflector: str,
    rings: str,
    positions: str,
    plug_pairs: list[str],
    rotors: dict[str, str],
    reflectors: dict[str, str],
    mode: str = "m3",
) -> Machine:
    return Machine(
        rotor_names,
        reflector,
        symbols_to_indices(rings),
        symbols_to_indices(positions),
        plug_pairs,
        rotors,
        reflectors,
        mode=mode,
    )


def golden_vectors(rotors: dict[str, str], reflectors: dict[str, str]) -> dict:
    zero = ZERO_RING
    # five symbols from the start of the alphabet
    smoke_in = ALPHABET[:5]
    inv_plain = ALPHABET[:15]

    m3_smoke = make_machine(["I", "II", "III"], "B", zero, zero, [], rotors, reflectors)
    m3_plug = make_machine(["I", "II", "III"], "B", zero, zero, ["AZ"], rotors, reflectors)
    m3_reciprocal = make_machine(["I", "II", "III"], "B", zero, zero, [], rotors, reflectors)
    cipher = m3_reciprocal.process(inv_plain)
    roundtrip = make_machine(["I", "II", "III"], "B", zero, zero, [], rotors, reflectors).process(cipher)

    m4_preset = make_machine(
        ["Gamma", "VIII", "IV", "I"],
        "C-Thin",
        "RNCT",
        "JWMQ",
        MAX_SECURITY_PLUGS,
        rotors,
        reflectors,
        mode="m4",
    )
    m4_step = make_machine(
        ["Gamma", "VIII", "IV", "I"],
        "C-Thin",
        "RNCT",
        "JWMQ",
        [],
        rotors,
        reflectors,
        mode="m4",
    )
    m4_step.process(smoke_in)

    pair_input = bytes([0, 35, 255, 128, 1])
    pair_symbols = pair94_encode(pair_input)

    dense17 = bytes(range(17))
    dense17_symbols = dense94_encode(dense17)

    dense34 = bytes((i * 7 + 13) & 0xFF for i in range(34))
    dense34_symbols = dense94_encode(dense34)

    return {
        "catalogVersion": CATALOG_VERSION,
        "alphabet": ALPHABET,
        "alphabetSize": N,
        "denseBlock": {"bytes": BLOCK_BYTES, "symbols": BLOCK_SYMBOLS},
        "machine": {
            "A94-M3-01": {
                "description": "M3 smoke test",
                "configuration": {
                    "cipherSuite": "ascii",
                    "mode": "m3",
                    "rotorNames": ["I", "II", "III"],
                    "reflector": "B",
                    "rings": zero,
                    "positions": zero,
                    "plugPairs": [],
                },
                "input": smoke_in,
                "output": m3_smoke.process(smoke_in),
            },
            "A94-M3-02": {
                "description": "M3 with plugboard pair AZ",
                "configuration": {
                    "cipherSuite": "ascii",
                    "mode": "m3",
                    "rotorNames": ["I", "II", "III"],
                    "reflector": "B",
                    "rings": zero,
                    "positions": zero,
                    "plugPairs": ["AZ"],
                },
                "input": smoke_in,
                "output": m3_plug.process(smoke_in),
            },
            "A94-M3-03": {
                "description": "M3 reciprocal decrypt from initial settings",
                "configuration": {
                    "cipherSuite": "ascii",
                    "mode": "m3",
                    "rotorNames": ["I", "II", "III"],
                    "reflector": "B",
                    "rings": zero,
                    "positions": zero,
                    "plugPairs": [],
                },
                "plaintext": inv_plain,
                "ciphertext": cipher,
                "decrypt_output": roundtrip,
            },
            "A94-M4-01": {
                "description": "M4 maximum-security preset smoke test",
                "configuration": {
                    "cipherSuite": "ascii",
                    "mode": "m4",
                    "rotorNames": ["Gamma", "VIII", "IV", "I"],
                    "reflector": "C-Thin",
                    "rings": "RNCT",
                    "positions": "JWMQ",
                    "plugPairs": MAX_SECURITY_PLUGS,
                },
                "input": smoke_in,
                "output": m4_preset.process(smoke_in),
            },
            "A94-M4-02": {
                "description": "M4 leftmost (Gamma) rotor does not step",
                "configuration": {
                    "cipherSuite": "ascii",
                    "mode": "m4",
                    "rotorNames": ["Gamma", "VIII", "IV", "I"],
                    "reflector": "C-Thin",
                    "rings": "RNCT",
                    "positions": "JWMQ",
                    "plugPairs": [],
                },
                "input": smoke_in,
                "positionsAfter": m4_step.positions_string(),
                "gammaPositionUnchanged": m4_step.positions[0] == sym_index("J"),
            },
        },
        "encoding": {
            "A94-PAIR-01": {
                "description": "Pair-94 filename/path encoding",
                "inputHex": pair_input.hex(),
                "symbols": pair_symbols,
                "roundtripHex": pair94_decode(pair_symbols).hex(),
            },
            "A94-DENSE-01": {
                "description": "Dense-94 single full block (17 bytes)",
                "storedBytes": 17,
                "inputHex": dense17.hex(),
                "symbols": dense17_symbols,
                "roundtripHex": dense94_decode(dense17_symbols, 17).hex(),
            },
            "A94-DENSE-02": {
                "description": "Dense-94 two blocks (34 bytes)",
                "storedBytes": 34,
                "inputHex": dense34.hex(),
                "symbols": dense34_symbols,
                "roundtripHex": dense94_decode(dense34_symbols, 34).hex(),
            },
            "A94-DENSE-03": {
                "description": "Dense-94 empty payload",
                "storedBytes": 0,
                "symbols": "",
                "roundtripHex": "",
            },
        },
        "integration": {
            "A94-INT-V16-01": {
                "description": "v16 round-trip fixture (implementation test)",
                "note": "Encrypt 1024-byte deterministic payload with M4 preset; decrypt must match input bytes.",
                "payloadHexSeed": "EnigmaVault-Ascii94-v1|integration|v16|1024",
                "payloadBytes": 1024,
                "configuration": {
                    "cipherSuite": "ascii",
                    "mode": "m4",
                    "rotorNames": ["Gamma", "VIII", "IV", "I"],
                    "reflector": "C-Thin",
                    "rings": "RNCT",
                    "positions": "JWMQ",
                    "plugPairs": MAX_SECURITY_PLUGS,
                },
                "encryptFilename": True,
                "originalFilename": "ascii94-fixture.bin",
            },
            "A94-INT-V16-02": {
                "description": "v16 empty file fixture",
                "payloadBytes": 0,
                "ciphertext": "",
            },
            "A94-INT-V17-01": {
                "description": "v17 folder fixture (implementation test)",
                "note": "Three entries with fixed relative paths and deterministic payloads; extract must restore tree.",
                "entries": [
                    {"path": "readme.txt", "payloadBytes": 0},
                    {"path": "docs/notes.txt", "payloadBytes": 64},
                    {"path": "data/blob.bin", "payloadBytes": 1024},
                ],
            },
            "A94-INT-V18-01": {
                "description": "v18 streaming fixture (implementation test)",
                "note": "Single file payloadBytes 1048576 (1 MiB); must match v16 pipeline output for same bytes/settings.",
                "payloadBytes": 1048576,
            },
        },
    }


def verify_golden_vectors(vectors: dict) -> None:
    m3_03 = vectors["machine"]["A94-M3-03"]
    if m3_03["decrypt_output"] != m3_03["plaintext"]:
        raise SystemExit("A94-M3-03 reciprocal check failed")

    if not vectors["machine"]["A94-M4-02"]["gammaPositionUnchanged"]:
        raise SystemExit("A94-M4-02 gamma step check failed")

    for key in ("A94-PAIR-01", "A94-DENSE-01", "A94-DENSE-02"):
        section = vectors["encoding"][key]
        if section["roundtripHex"] != section["inputHex"]:
            raise SystemExit(f"{key} roundtrip failed")


def write_golden_vectors_json(vectors: dict, path: Path) -> None:
    path.write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8")


def write_golden_vectors_txt(vectors: dict, path: Path) -> None:
    lines = [
        "EnigmaVault ASCII-94 Golden Test Vectors",
        "=======================================",
        f"CATALOG_VERSION: {CATALOG_VERSION}",
        "Regenerate: python3 scripts/generate_ascii94_catalog.py --write",
        "",
        f"Alphabet ({N}): {ALPHABET}",
        f"Dense pack: {BLOCK_BYTES} bytes -> {BLOCK_SYMBOLS} symbols",
        "",
        "MACHINE VECTORS",
        "---------------",
    ]
    for name, item in vectors["machine"].items():
        lines.append(name)
        lines.append(f"  {item['description']}")
        if "input" in item and "output" in item:
            lines.append(f"  input:  {item['input']}")
            lines.append(f"  output: {item['output']}")
        if "plaintext" in item:
            lines.append(f"  plaintext:  {item['plaintext']}")
            lines.append(f"  ciphertext: {item['ciphertext']}")
            lines.append(f"  decrypt:    {item['decrypt_output']}")
        if "positionsAfter" in item:
            lines.append(f"  input:  {item['input']}")
            lines.append(f"  positionsAfter: {item['positionsAfter']}")
            lines.append(f"  gammaPositionUnchanged: {item['gammaPositionUnchanged']}")
        lines.append("")

    lines.extend(["ENCODING VECTORS", "----------------"])
    for name, item in vectors["encoding"].items():
        lines.append(name)
        lines.append(f"  {item['description']}")
        if "inputHex" in item:
            lines.append(f"  inputHex:     {item['inputHex']}")
        lines.append(f"  symbols:      {item['symbols']}")
        if item.get("storedBytes") is not None:
            lines.append(f"  storedBytes:  {item['storedBytes']}")
        lines.append(f"  roundtripHex: {item['roundtripHex']}")
        lines.append("")

    lines.extend(["INTEGRATION FIXTURES (implementation)", "------------------------------------"])
    for name, item in vectors["integration"].items():
        lines.append(name)
        lines.append(f"  {item['description']}")
        if "note" in item:
            lines.append(f"  {item['note']}")
        lines.append("")

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def build_catalog_text(rotors: dict[str, str], reflectors: dict[str, str], vectors: dict) -> str:
    lines = [
        "EnigmaVault ASCII-94 Frozen Catalog",
        "===================================",
        f"CATALOG_VERSION: {CATALOG_VERSION}",
        "Status: FROZEN — do not change wirings after release (cross-platform parity).",
        "",
        "See also: specs/EnigmaVault-ascii94-golden-vectors.json",
        "",
        f"Alphabet (index 0..{N - 1}):",
        f"  {ALPHABET}",
        f"Dense pack: {BLOCK_BYTES} bytes -> {BLOCK_SYMBOLS} symbols (~{BLOCK_SYMBOLS / BLOCK_BYTES:.3f} symbols/byte)",
        "",
        "Format versions (keyless): v16 single, v17 folder, v18 hybrid stream",
        'cipherSuite JSON value: "ascii"',
        "",
        "ROTORS",
        "------",
    ]
    for name in ROTOR_NAMES:
        lines.append(f"{name:6} {rotors[name]}   notch={NOTCHES[name]!r}")
    lines.extend(["", "REFLECTORS", "----------"])
    for name in REFLECTOR_NAMES:
        lines.append(f"{name:8} {reflectors[name]}")
    lines.extend(["", "GOLDEN VECTORS (summary)", "------------------------"])
    for name, item in vectors["machine"].items():
        if "output" in item:
            lines.append(f"{name}: input={item['input']} output={item['output']}")
        elif "plaintext" in item:
            lines.append(f"{name}: plaintext={item['plaintext']} ciphertext={item['ciphertext']}")
    return "\n".join(lines) + "\n"


def emit_swift_catalog(rotors: dict[str, str], reflectors: dict[str, str]) -> str:
    lines = [
        "import Foundation",
        "",
        "enum Ascii94Catalog {",
        f'    static let version = "{CATALOG_VERSION}"',
        "",
        "    static let rotorWirings: [String: String] = [",
    ]
    for name in ROTOR_NAMES:
        # Escape for Swift string literals
        w = rotors[name].replace("\\", "\\\\").replace('"', '\\"')
        lines.append(f'        "{name}": "{w}",')
    lines[-1] = lines[-1].rstrip(",")
    lines.append("    ]")
    lines.append("")
    lines.append("    static let rotorNotches: [String: String] = [")
    for name in ROTOR_NAMES:
        lines.append(f'        "{name}": "{NOTCHES[name]}",')
    lines[-1] = lines[-1].rstrip(",")
    lines.append("    ]")
    lines.append("")
    lines.append("    static let reflectorWirings: [String: String] = [")
    for name in REFLECTOR_NAMES:
        w = reflectors[name].replace("\\", "\\\\").replace('"', '\\"')
        lines.append(f'        "{name}": "{w}",')
    lines[-1] = lines[-1].rstrip(",")
    lines.append("    ]")
    lines.append("}")
    lines.append("")
    return "\n".join(lines)


def emit_csharp_catalog(rotors: dict[str, str], reflectors: dict[str, str]) -> str:
    lines = [
        "namespace EnigmaVault.Core;",
        "",
        "public static class Ascii94Catalog",
        "{",
        f'    public const string Version = "{CATALOG_VERSION}";',
        "",
        "    public static readonly IReadOnlyDictionary<string, string> RotorWirings = new Dictionary<string, string>",
        "    {",
    ]
    for name in ROTOR_NAMES:
        w = rotors[name].replace("\\", "\\\\").replace('"', '\\"')
        lines.append(f'        ["{name}"] = "{w}",')
    lines.append("    };")
    lines.append("")
    lines.append("    public static readonly IReadOnlyDictionary<string, string> RotorNotches = new Dictionary<string, string>")
    lines.append("    {")
    for name in ROTOR_NAMES:
        lines.append(f'        ["{name}"] = "{NOTCHES[name]}",')
    lines.append("    };")
    lines.append("")
    lines.append("    public static readonly IReadOnlyDictionary<string, string> ReflectorWirings = new Dictionary<string, string>")
    lines.append("    {")
    for name in REFLECTOR_NAMES:
        w = reflectors[name].replace("\\", "\\\\").replace('"', '\\"')
        lines.append(f'        ["{name}"] = "{w}",')
    lines.append("    };")
    lines.append("}")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    write_outputs = "--write" in sys.argv

    rotors = {name: permute_wiring(name) for name in ROTOR_NAMES}
    reflectors = {name: reflector_wiring(name) for name in REFLECTOR_NAMES}

    for name, wiring in rotors.items():
        verify_permutation(name, wiring)
    for name, wiring in reflectors.items():
        verify_reflector(name, wiring)

    vectors = golden_vectors(rotors, reflectors)
    verify_golden_vectors(vectors)

    root = Path(__file__).resolve().parents[1]
    if write_outputs:
        specs = root / "specs"
        specs.mkdir(exist_ok=True)
        write_golden_vectors_json(vectors, specs / "EnigmaVault-ascii94-golden-vectors.json")
        write_golden_vectors_txt(vectors, specs / "EnigmaVault-ascii94-golden-vectors.txt")
        (specs / "EnigmaVault-ascii94-catalog.txt").write_text(
            build_catalog_text(rotors, reflectors, vectors), encoding="utf-8"
        )
        (root / "macos" / "Sources" / "Ascii94Catalog.swift").write_text(
            emit_swift_catalog(rotors, reflectors), encoding="utf-8"
        )
        (root / "windows" / "EnigmaVault.Core" / "Ascii94Catalog.cs").write_text(
            emit_csharp_catalog(rotors, reflectors), encoding="utf-8"
        )

    print(f"CATALOG_VERSION={CATALOG_VERSION}")
    print(f"ALPHABET_SIZE={N} DENSE={BLOCK_BYTES}->{BLOCK_SYMBOLS}")
    print("[machine]")
    for name in ("A94-M3-01", "A94-M3-02", "A94-M4-01"):
        item = vectors["machine"][name]
        print(f"{name}\t{item['input']}\t{item['output']}")
    print("[encoding]")
    print(f"A94-DENSE-01\t{vectors['encoding']['A94-DENSE-01']['symbols']}")
    if write_outputs:
        print("Wrote golden vectors, catalog text, and Swift/C# catalog sources")
    return 0


if __name__ == "__main__":
    sys.exit(main())
