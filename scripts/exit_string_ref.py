"""Reference reader of the custom exit string v1 (custom_exit_string_v1.json).

Written apart from the engine reader (warrenguard-multihop exit_string), from
the layout the vector file states, with the standard library only. It gives
the reason code the engine gives, or None for a string it accepts. The key
checks a vector exercises are the ones done here: the length each registry
gives, the FIPS 203 section 7.2 modulus check of the ML-KEM half of an
X-Wing key, the point decoding and small-order check of a frozen-suite
Ed25519 key, and the classical half of the hybrid key matching the classical
key. Keys of the other signature suites are taken on their length.
"""

import hashlib

import ed25519_ref

MLKEM_EK_LEN = 1184
MLKEM_Q = 3329
FROZEN_SIG_ALG = 1
CLASSICAL_KEM_SUITE = 1
HYBRID_KEM_SUITE = 2
CLASSICAL_KEY_LEN = 32

# The Unicode White_Space characters, the set Rust's char::is_whitespace
# tests. Python's str.split() also splits on U+001C..U+001F, which the engine
# keeps, so the reader filters on this set instead.
WHITE_SPACE = frozenset(
    chr(c)
    for c in [*range(0x09, 0x0E), 0x20, 0x85, 0xA0, 0x1680, *range(0x2000, 0x200B),
              0x2028, 0x2029, 0x202F, 0x205F, 0x3000]
)


def _frozen_identity_usable(key: bytes) -> bool:
    """The engine's frozen identity rule: the key decodes the way
    ed25519-dalek decodes it (y reduced modulo p, a sign bit on x = 0
    ignored), and is not of small order, since strict verification refuses
    every signature under a small-order key."""
    y = int.from_bytes(key, "little")
    sign = y >> 255
    y = (y & ((1 << 255) - 1)) % ed25519_ref._P
    x = ed25519_ref._recover_x(y, 0)
    if x is None:
        return False
    if sign:
        x = (ed25519_ref._P - x) % ed25519_ref._P
    point = (x, y, 1, x * y % ed25519_ref._P)
    return not ed25519_ref._small_order(point)


def checksum(prefix: str, body: bytes, length: int) -> bytes:
    return hashlib.sha256(prefix.encode() + body).digest()[:length]


def write(prefix: str, exit_id: bytes, identity_keys, seal_keys, checksum_len: int) -> str:
    """The exit string of these `(number, key)` lists."""
    body = bytearray(exit_id)
    for keys in (identity_keys, seal_keys):
        body.append(len(keys))
        for number, key in keys:
            body += number.to_bytes(2, "big") + len(key).to_bytes(2, "big") + key
    return prefix + (bytes(body) + checksum(prefix, bytes(body), checksum_len)).hex()


def _mlkem_reduced(ek: bytes) -> bool:
    encoded = ek[: MLKEM_EK_LEN - 32]
    for i in range(0, len(encoded), 3):
        b0, b1, b2 = encoded[i], encoded[i + 1], encoded[i + 2]
        if (b0 | (b1 & 0x0F) << 8) >= MLKEM_Q or (b1 >> 4 | b2 << 4) >= MLKEM_Q:
            return False
    return True


def read(text: str, prefix: str, checksum_len: int, kem_lengths: dict, sig_lengths: dict):
    """The reason code refusing `text`, or None. `kem_lengths` maps each
    implemented KEM suite number to its public key length, `sig_lengths` each
    signature suite number."""
    compact = "".join(c for c in text if c not in WHITE_SPACE)
    if not compact.startswith(prefix):
        return "prefix"
    try:
        decoded = bytes.fromhex(compact[len(prefix):])
    except ValueError:
        return "encoding"
    if len(decoded) < checksum_len:
        return "checksum"
    body, tag = decoded[:-checksum_len], decoded[-checksum_len:]
    if checksum(prefix, body, checksum_len) != tag:
        return "checksum"
    at = 16
    if len(body) < at:
        return "truncated"
    lists = []
    for kind, lengths in (("sig", sig_lengths), ("kem", kem_lengths)):
        if len(body) < at + 1:
            return "truncated"
        count = body[at]
        at += 1
        keys = []
        for _ in range(count):
            if len(body) < at + 4:
                return "truncated"
            number = int.from_bytes(body[at:at + 2], "big")
            length = int.from_bytes(body[at + 2:at + 4], "big")
            at += 4
            if len(body) < at + length:
                return "truncated"
            key = body[at:at + length]
            at += length
            if number not in lengths:
                return "unknown_sig_alg" if kind == "sig" else "unknown_kem_suite"
            keys.append((number, key))
        lists.append(keys)
    if at != len(body):
        return "trailing_bytes"
    identity, seal = lists
    if not identity:
        return "no_identity_key"
    if not seal:
        return "no_seal_key"
    seen = set()
    for number, key in identity:
        if number in seen:
            return "duplicate_identity_key"
        seen.add(number)
        if len(key) != sig_lengths[number]:
            return "identity_key_length"
        if number == FROZEN_SIG_ALG and not _frozen_identity_usable(key):
            return "identity_key_rejected"
    seen = set()
    for number, key in seal:
        if number in seen:
            return "duplicate_seal_key"
        seen.add(number)
        if len(key) != kem_lengths[number]:
            return "seal_key_length"
        if number == HYBRID_KEM_SUITE and not _mlkem_reduced(key[:MLKEM_EK_LEN]):
            return "seal_key_rejected"
    listed = dict(seal)
    if (
        HYBRID_KEM_SUITE in listed
        and CLASSICAL_KEM_SUITE in listed
        and listed[HYBRID_KEM_SUITE][-CLASSICAL_KEY_LEN:] != listed[CLASSICAL_KEM_SUITE]
    ):
        return "seal_keys_disagree"
    return None
