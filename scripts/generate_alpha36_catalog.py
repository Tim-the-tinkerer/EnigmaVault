#!/usr/bin/env python3
"""Regenerate and verify the frozen EnigmaVault Alpha-36 catalog and golden vectors.

Seed domain: EnigmaVault-Alpha36-v1
DO NOT change seeds after publication — macOS and Windows must stay byte-identical.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
N = 36
BLOCK_BYTES = 17
BLOCK_SYMBOLS = 27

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

CATALOG_VERSION = "EnigmaVault-Alpha36-v1"
MAX_SECURITY_PLUGS = ["AZ", "BY", "CX", "DW", "EV", "FU", "GT", "HS", "IR", "JQ"]


def sym_index(ch: str) -> int:
    return ALPHABET.index(ch.upper() if ch.isalpha() else ch)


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
    mask = 0
    for ch in NOTCHES[name]:
        mask |= 1 << sym_index(ch)
    return forward, reverse, mask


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
    ):
        self.rotors = [make_rotor(n, rotors) for n in rotor_names]
        self.reflector = [sym_index(c) for c in reflectors[reflector_name]]
        self.positions = list(positions)
        self.rings = list(rings)
        self.notch_masks = [r[2] for r in self.rotors]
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
        right = count - 1
        middle = count - 2
        left = count - 3
        right_pos = self.positions[right]
        middle_pos = self.positions[middle]
        step_middle = (self.notch_masks[right] >> right_pos) & 1
        step_left = (self.notch_masks[middle] >> middle_pos) & 1
        self.positions[right] = (right_pos + 1) % N
        if step_middle:
            self.positions[middle] = (middle_pos + 1) % N
        if step_middle and step_left:
            self.positions[left] = (self.positions[left] + 1) % N
        elif step_left and not step_middle:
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
        return "".join(index_sym(self.encrypt_index(sym_index(ch))) for ch in text)

    def positions_string(self) -> str:
        return "".join(index_sym(p) for p in self.positions)


def symbols_to_indices(value: str) -> list[int]:
    return [sym_index(ch) for ch in value]


def pair36_encode(data: bytes) -> str:
    chars: list[str] = []
    for byte in data:
        chars.append(index_sym(byte // 36))
        chars.append(index_sym(byte % 36))
    return "".join(chars)


def pair36_decode(symbols: str) -> bytes:
    chars = [ch for ch in symbols if ch in ALPHABET]
    if len(chars) % 2 != 0:
        raise SystemExit("pair36: odd symbol count")
    out = bytearray()
    for i in range(0, len(chars), 2):
        high = sym_index(chars[i])
        low = sym_index(chars[i + 1])
        value = high * 36 + low
        if value > 255:
            raise SystemExit(f"pair36: byte overflow {value}")
        out.append(value)
    return bytes(out)


def dense36_encode(data: bytes) -> str:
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
                buf[i] = cur // 36
                rem = cur % 36
            digits[d] = rem
        chars.extend(index_sym(d) for d in digits)
        index += BLOCK_BYTES
    return "".join(chars)


def dense36_decode(symbols: str, stored_length: int) -> bytes:
    chars = [ch for ch in symbols if ch in ALPHABET]
    blocks = (stored_length + BLOCK_BYTES - 1) // BLOCK_BYTES
    if len(chars) != blocks * BLOCK_SYMBOLS:
        raise SystemExit("dense36: symbol length mismatch")
    out = bytearray()
    for block in range(blocks):
        slice_ = chars[block * BLOCK_SYMBOLS : (block + 1) * BLOCK_SYMBOLS]
        buf = [0] * BLOCK_BYTES
        for ch in slice_:
            value = sym_index(ch)
            carry = value
            for i in range(BLOCK_BYTES - 1, -1, -1):
                cur = buf[i] * 36 + carry
                buf[i] = cur & 0xFF
                carry = cur >> 8
            if carry:
                raise SystemExit("dense36: overflow")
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
) -> Machine:
    return Machine(
        rotor_names,
        reflector,
        symbols_to_indices(rings),
        symbols_to_indices(positions),
        plug_pairs,
        rotors,
        reflectors,
    )


def golden_vectors(rotors: dict[str, str], reflectors: dict[str, str]) -> dict:
    zero = "000"
    inv_plain = "0123456789ABCDE"

    m3_smoke = make_machine(["I", "II", "III"], "B", zero, zero, [], rotors, reflectors)
    m3_plug = make_machine(["I", "II", "III"], "B", zero, zero, ["A0"], rotors, reflectors)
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
    )
    m4_step = make_machine(["Gamma", "VIII", "IV", "I"], "C-Thin", "RNCT", "JWMQ", [], rotors, reflectors)
    m4_step.process("00000")

    pair_input = bytes([0, 35, 255, 128, 1])
    pair_symbols = pair36_encode(pair_input)

    dense17 = bytes(range(17))
    dense17_symbols = dense36_encode(dense17)

    dense34 = bytes((i * 7 + 13) & 0xFF for i in range(34))
    dense34_symbols = dense36_encode(dense34)

    return {
        "catalogVersion": CATALOG_VERSION,
        "machine": {
            "A36-M3-01": {
                "description": "M3 smoke test",
                "configuration": {
                    "cipherSuite": "alpha36",
                    "mode": "m3",
                    "rotorNames": ["I", "II", "III"],
                    "reflector": "B",
                    "rings": zero,
                    "positions": zero,
                    "plugPairs": [],
                },
                "input": "00000",
                "output": m3_smoke.process("00000"),
            },
            "A36-M3-02": {
                "description": "M3 with plugboard pair A0",
                "configuration": {
                    "cipherSuite": "alpha36",
                    "mode": "m3",
                    "rotorNames": ["I", "II", "III"],
                    "reflector": "B",
                    "rings": zero,
                    "positions": zero,
                    "plugPairs": ["A0"],
                },
                "input": "00000",
                "output": m3_plug.process("00000"),
            },
            "A36-M3-03": {
                "description": "M3 reciprocal decrypt from initial settings",
                "configuration": {
                    "cipherSuite": "alpha36",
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
            "A36-M4-01": {
                "description": "M4 maximum-security preset smoke test",
                "configuration": {
                    "cipherSuite": "alpha36",
                    "mode": "m4",
                    "rotorNames": ["Gamma", "VIII", "IV", "I"],
                    "reflector": "C-Thin",
                    "rings": "RNCT",
                    "positions": "JWMQ",
                    "plugPairs": MAX_SECURITY_PLUGS,
                },
                "input": "00000",
                "output": m4_preset.process("00000"),
            },
            "A36-M4-02": {
                "description": "M4 leftmost (Gamma) rotor does not step",
                "configuration": {
                    "cipherSuite": "alpha36",
                    "mode": "m4",
                    "rotorNames": ["Gamma", "VIII", "IV", "I"],
                    "reflector": "C-Thin",
                    "rings": "RNCT",
                    "positions": "JWMQ",
                    "plugPairs": [],
                },
                "input": "00000",
                "positionsAfter": m4_step.positions_string(),
                "gammaPositionUnchanged": m4_step.positions[0] == sym_index("J"),
            },
        },
        "encoding": {
            "A36-PAIR-01": {
                "description": "Pair-36 filename/path encoding",
                "inputHex": pair_input.hex(),
                "symbols": pair_symbols,
                "roundtripHex": pair36_decode(pair_symbols).hex(),
            },
            "A36-DENSE-01": {
                "description": "Dense-36 single full block (17 bytes)",
                "storedBytes": 17,
                "inputHex": dense17.hex(),
                "symbols": dense17_symbols,
                "roundtripHex": dense36_decode(dense17_symbols, 17).hex(),
            },
            "A36-DENSE-02": {
                "description": "Dense-36 two blocks (34 bytes)",
                "storedBytes": 34,
                "inputHex": dense34.hex(),
                "symbols": dense34_symbols,
                "roundtripHex": dense36_decode(dense34_symbols, 34).hex(),
            },
            "A36-DENSE-03": {
                "description": "Dense-36 empty payload",
                "storedBytes": 0,
                "symbols": "",
                "roundtripHex": "",
            },
        },
        "integration": {
            "A36-INT-V10-01": {
                "description": "v10 round-trip fixture (implementation test)",
                "note": "Encrypt 1024-byte deterministic payload with M4 preset; decrypt must match input bytes.",
                "payloadHexSeed": "EnigmaVault-Alpha36-v1|integration|v10|1024",
                "payloadBytes": 1024,
                "configuration": {
                    "cipherSuite": "alpha36",
                    "mode": "m4",
                    "rotorNames": ["Gamma", "VIII", "IV", "I"],
                    "reflector": "C-Thin",
                    "rings": "RNCT",
                    "positions": "JWMQ",
                    "plugPairs": MAX_SECURITY_PLUGS,
                },
                "encryptFilename": True,
                "originalFilename": "alpha36-fixture.bin",
            },
            "A36-INT-V10-02": {
                "description": "v10 empty file fixture",
                "payloadBytes": 0,
                "ciphertext": "",
            },
            "A36-INT-V11-01": {
                "description": "v11 folder fixture (implementation test)",
                "note": "Three entries with fixed relative paths and deterministic payloads; extract must restore tree.",
                "entries": [
                    {"path": "readme.txt", "payloadBytes": 0},
                    {"path": "docs/notes.txt", "payloadBytes": 64},
                    {"path": "data/blob.bin", "payloadBytes": 1024},
                ],
            },
            "A36-INT-V12-01": {
                "description": "v12 streaming fixture (implementation test)",
                "note": "Single file payloadBytes 1048576 (1 MiB); must match v10 pipeline output for same bytes/settings.",
                "payloadBytes": 1048576,
            },
        },
    }


def verify_golden_vectors(vectors: dict) -> None:
    m3_03 = vectors["machine"]["A36-M3-03"]
    if m3_03["decrypt_output"] != m3_03["plaintext"]:
        raise SystemExit("A36-M3-03 reciprocal check failed")

    if not vectors["machine"]["A36-M4-02"]["gammaPositionUnchanged"]:
        raise SystemExit("A36-M4-02 gamma step check failed")

    for key in ("A36-PAIR-01", "A36-DENSE-01", "A36-DENSE-02"):
        section = vectors["encoding"][key]
        if section["roundtripHex"] != section["inputHex"]:
            raise SystemExit(f"{key} roundtrip failed")


def write_golden_vectors_json(vectors: dict, path: Path) -> None:
    path.write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8")


def write_golden_vectors_txt(vectors: dict, path: Path) -> None:
    lines = [
        "EnigmaVault Alpha-36 Golden Test Vectors",
        "========================================",
        f"CATALOG_VERSION: {CATALOG_VERSION}",
        "Regenerate: python3 scripts/generate_alpha36_catalog.py --write",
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
        write_golden_vectors_json(vectors, specs / "EnigmaVault-alpha36-golden-vectors.json")
        write_golden_vectors_txt(vectors, specs / "EnigmaVault-alpha36-golden-vectors.txt")
        catalog_path = specs / "EnigmaVault-alpha36-catalog.txt"
        catalog_path.write_text(build_catalog_text(rotors, reflectors, vectors), encoding="utf-8")

    print(f"CATALOG_VERSION={CATALOG_VERSION}")
    print("[machine]")
    for name in ("A36-M3-01", "A36-M3-02", "A36-M4-01"):
        item = vectors["machine"][name]
        print(f"{name}\t{item['input']}\t{item['output']}")
    print("[encoding]")
    print(f"A36-DENSE-01\t{vectors['encoding']['A36-DENSE-01']['symbols']}")
    if write_outputs:
        print("Wrote specs/EnigmaVault-alpha36-golden-vectors.json")
        print("Wrote specs/EnigmaVault-alpha36-golden-vectors.txt")
        print("Updated specs/EnigmaVault-alpha36-catalog.txt")
    return 0


def build_catalog_text(rotors: dict[str, str], reflectors: dict[str, str], vectors: dict) -> str:
    lines = [
        "EnigmaVault Alpha-36 Frozen Catalog",
        "===================================",
        f"CATALOG_VERSION: {CATALOG_VERSION}",
        "Status: FROZEN — do not change wirings after release (cross-platform parity).",
        "",
        "See also: specs/EnigmaVault-alpha36-golden-vectors.json",
        "",
        "Alphabet (index 0..35):",
        "  0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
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


if __name__ == "__main__":
    sys.exit(main())