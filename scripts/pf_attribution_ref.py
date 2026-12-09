"""Standard-library reference of the port-forward attribution tag of
warren-contract (`pf_attribution`, warren-core doc 105 section 3), the two
versions a verifier reads:

  version 1   seals the 32-byte Ed25519 key of a `wb` account
  version 3   seals the 32-byte id of an account of either kind, the kind
              bound by the AEAD associated data (1 = `wb` Ed25519 key,
              2 = `wq` key-set account id)

Version 2 is never assigned: pf_attribution.json pins a tag of version 2 as
an unknown version, and every consumer replays that file.

  tag      = version:u8 || epoch:u64 BE || nonce:24 || ciphertext:48 || signature:64
  aad v1   = "warren/pf-attribution/v1" || 1 || epoch BE
  aad v3   = "warren/pf-attribution/v3" || 3 || epoch BE || kind:u8
  preimage = domain || version || epoch BE || nonce || ciphertext

The ciphertext is XChaCha20-Poly1305 under k_enc; the signature is Ed25519
under k_sign. The verifier without k_enc (an exit) checks the signature only,
over a preimage that names no kind, so the kind stays sealed. The opener with
k_enc tries each kind's associated data: exactly one authenticates.

XChaCha20 is HChaCha20 (draft-irtf-cfrg-xchacha section 2.2) in front of the
ChaCha20-Poly1305 of RFC 8439 that hpke_x25519 implements. gen_pf_attribution_v3
checks this file against the libsodium bytes of pf_attribution.json before it
writes anything. Nothing here is constant time: it is a reference for test
vectors, never a production implementation.
"""

import ed25519_ref
import hpke_x25519 as hpke

DOMAIN_V1 = b"warren/pf-attribution/v1"
DOMAIN_V3 = b"warren/pf-attribution/v3"
TAG_VERSION_V1 = 1
TAG_VERSION_V3 = 3
KIND_LEGACY = 1
KIND_KEYSET = 2
KINDS = (KIND_LEGACY, KIND_KEYSET)
KIND_NAMES = {KIND_LEGACY: "legacy", KIND_KEYSET: "keyset"}
NONCE_LEN = 24
ID_LEN = 32
CIPHERTEXT_LEN = ID_LEN + 16
SIGNATURE_LEN = 64
TAG_LEN = 1 + 8 + NONCE_LEN + CIPHERTEXT_LEN + SIGNATURE_LEN


def _rotl(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    """HChaCha20: the ChaCha20 rounds without the final addition, words
    0..3 and 12..15 of the result."""
    assert len(key) == 32 and len(nonce16) == 16

    def quarter(s, a, b, c, d):
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF
        s[d] = _rotl(s[d] ^ s[a], 16)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF
        s[b] = _rotl(s[b] ^ s[c], 12)
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF
        s[d] = _rotl(s[d] ^ s[a], 8)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF
        s[b] = _rotl(s[b] ^ s[c], 7)

    def words(raw):
        return [int.from_bytes(raw[i : i + 4], "little") for i in range(0, len(raw), 4)]

    s = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574] + words(key) + words(nonce16)
    for _ in range(10):
        quarter(s, 0, 4, 8, 12)
        quarter(s, 1, 5, 9, 13)
        quarter(s, 2, 6, 10, 14)
        quarter(s, 3, 7, 11, 15)
        quarter(s, 0, 5, 10, 15)
        quarter(s, 1, 6, 11, 12)
        quarter(s, 2, 7, 8, 13)
        quarter(s, 3, 4, 9, 14)
    return b"".join(w.to_bytes(4, "little") for w in s[0:4] + s[12:16])


def xchacha20poly1305_seal(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    assert len(nonce) == NONCE_LEN
    subkey = hchacha20(key, nonce[:16])
    return hpke.chacha20poly1305_seal(subkey, b"\x00" * 4 + nonce[16:], plaintext, aad)


def xchacha20poly1305_open(key: bytes, nonce: bytes, sealed: bytes, aad: bytes):
    """The plaintext, or None when the tag does not verify."""
    assert len(nonce) == NONCE_LEN
    subkey = hchacha20(key, nonce[:16])
    return hpke.chacha20poly1305_open(subkey, b"\x00" * 4 + nonce[16:], sealed, aad)


def header(version: int, epoch: int) -> bytes:
    domain = {TAG_VERSION_V1: DOMAIN_V1, TAG_VERSION_V3: DOMAIN_V3}[version]
    return domain + bytes([version]) + epoch.to_bytes(8, "big")


def aad(version: int, epoch: int, kind: int) -> bytes:
    """Version 1 binds no kind: it only ever sealed a `wb` key."""
    if version == TAG_VERSION_V1:
        assert kind == KIND_LEGACY
        return header(version, epoch)
    return header(version, epoch) + bytes([kind])


def signing_preimage(version: int, epoch: int, nonce: bytes, ciphertext: bytes) -> bytes:
    return header(version, epoch) + nonce + ciphertext


def seal(k_enc: bytes, k_sign_seed: bytes, version: int, epoch: int, nonce: bytes, kind: int, account_id: bytes) -> dict:
    """Every intermediate of one tag, as the vector files pin them."""
    assert len(account_id) == ID_LEN
    the_aad = aad(version, epoch, kind)
    ciphertext = xchacha20poly1305_seal(k_enc, nonce, account_id, the_aad)
    preimage = signing_preimage(version, epoch, nonce, ciphertext)
    signature = ed25519_ref.sign(k_sign_seed, preimage)
    tag = bytes([version]) + epoch.to_bytes(8, "big") + nonce + ciphertext + signature
    assert len(tag) == TAG_LEN
    return {
        "aad": the_aad,
        "ciphertext": ciphertext,
        "signing_preimage": preimage,
        "signature": signature,
        "tag": tag,
    }


def parse(tag: bytes):
    """(version, epoch, nonce, ciphertext, signature), or the refusal name."""
    if len(tag) != TAG_LEN:
        return "wrong_length"
    version = tag[0]
    if version not in (TAG_VERSION_V1, TAG_VERSION_V3):
        return "unsupported_version"
    epoch = int.from_bytes(tag[1:9], "big")
    nonce = tag[9 : 9 + NONCE_LEN]
    ciphertext = tag[9 + NONCE_LEN : 9 + NONCE_LEN + CIPHERTEXT_LEN]
    signature = tag[9 + NONCE_LEN + CIPHERTEXT_LEN :]
    return version, epoch, nonce, ciphertext, signature


def verify(tag: bytes, verifying_key: bytes):
    """None when the tag verifies, else the refusal name an exit returns."""
    parsed = parse(tag)
    if isinstance(parsed, str):
        return parsed
    version, epoch, nonce, ciphertext, signature = parsed
    if not ed25519_ref.verify_strict(verifying_key, signing_preimage(version, epoch, nonce, ciphertext), signature):
        return "bad_signature"
    return None


def open_tag(tag: bytes, k_enc: bytes):
    """(kind, account id) the tag seals, or None when no kind's associated
    data authenticates it under k_enc."""
    parsed = parse(tag)
    if isinstance(parsed, str):
        return None
    version, epoch, nonce, ciphertext, _signature = parsed
    kinds = (KIND_LEGACY,) if version == TAG_VERSION_V1 else KINDS
    opened = []
    for kind in kinds:
        plaintext = xchacha20poly1305_open(k_enc, nonce, ciphertext, aad(version, epoch, kind))
        if plaintext is not None:
            opened.append((kind, plaintext))
    assert len(opened) <= 1, "one ciphertext authenticated under two kinds"
    return opened[0] if opened else None
