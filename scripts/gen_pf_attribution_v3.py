"""Generates pf_attribution_v3.json: the port-forward attribution tag of
version 3, which seals the account id of either kind (a `wb` Ed25519 key or
a `wq` key-set account id) with the kind bound by the AEAD associated data,
the envelope that carries it, and the tags and openings a consumer must
refuse.

Standard library only, on pf_attribution_ref. Before writing anything it
replays pf_attribution.json, whose bytes libsodium produced, through the
reference: the version 1 tag must come out byte for byte, so the XChaCha20 of
the reference is checked against an independent implementation. The keys are
those of pf_attribution.json, so the verifying key an exit holds is the same;
epochs, nonces and account ids are synthetic, drawn from SHA-256 of a label,
so a rerun writes the same bytes.

Usage: python3 scripts/gen_pf_attribution_v3.py
"""

import hashlib
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import ed25519_ref  # noqa: E402
import pf_attribution_ref as pf  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent


def synth(label: str, size: int = 32) -> bytes:
    out, counter = b"", 0
    while len(out) < size:
        out += hashlib.sha256(f"warren/pf_attribution_v3/{label}/{counter}".encode()).digest()
        counter += 1
    return out[:size]


def check_against_v1(v1: dict) -> None:
    """The reference must reproduce the libsodium bytes of version 1."""
    keys, tag = v1["keys"], v1["tag"]
    sealed = pf.seal(
        bytes.fromhex(keys["k_enc_hex"]),
        bytes.fromhex(keys["k_sign_seed_hex"]),
        pf.TAG_VERSION_V1,
        tag["epoch"],
        bytes.fromhex(tag["nonce_hex"]),
        pf.KIND_LEGACY,
        bytes.fromhex(tag["account_pubkey_hex"]),
    )
    for field in ("aad", "ciphertext", "signing_preimage", "signature", "tag"):
        if sealed[field].hex() != tag[f"{field}_hex"]:
            sys.exit(f"the reference does not reproduce pf_attribution.json {field}")
    if ed25519_ref.public_key(bytes.fromhex(keys["k_sign_seed_hex"])).hex() != keys["verifying_key_hex"]:
        sys.exit("the reference does not derive pf_attribution.json's verifying key")
    opened = pf.open_tag(bytes.fromhex(tag["tag_hex"]), bytes.fromhex(keys["k_enc_hex"]))
    if opened != (pf.KIND_LEGACY, bytes.fromhex(tag["account_pubkey_hex"])):
        sys.exit("the reference does not open pf_attribution.json's tag")


def flip(raw: bytes, index: int) -> bytes:
    out = bytearray(raw)
    out[index] ^= 0x01
    return bytes(out)


def main() -> None:
    v1 = json.loads((ROOT / "pf_attribution.json").read_text(encoding="utf-8"))
    check_against_v1(v1)

    k_enc = bytes.fromhex(v1["keys"]["k_enc_hex"])
    k_sign_seed = bytes.fromhex(v1["keys"]["k_sign_seed_hex"])
    verifying_key = bytes.fromhex(v1["keys"]["verifying_key_hex"])
    epoch = 472_223

    tags = []
    for kind in pf.KINDS:
        name = pf.KIND_NAMES[kind]
        nonce = synth(f"nonce/{name}", pf.NONCE_LEN)
        account_id = synth(f"account/{name}")
        sealed = pf.seal(k_enc, k_sign_seed, pf.TAG_VERSION_V3, epoch, nonce, kind, account_id)
        tags.append({
            "name": name,
            "version": pf.TAG_VERSION_V3,
            "kind": kind,
            "epoch": epoch,
            "nonce_hex": nonce.hex(),
            "account_id_hex": account_id.hex(),
            "aad_hex": sealed["aad"].hex(),
            "ciphertext_hex": sealed["ciphertext"].hex(),
            "signing_preimage_hex": sealed["signing_preimage"].hex(),
            "signature_hex": sealed["signature"].hex(),
            "tag_hex": sealed["tag"].hex(),
        })
    legacy = bytes.fromhex(tags[0]["tag_hex"])
    keyset = bytes.fromhex(tags[1]["tag_hex"])

    token = bytes.fromhex(v1["envelope"]["token_hex"])
    envelope = bytes([1]) + token + keyset

    # Same layout, the kind swapped in the associated data the tag was sealed
    # under: the exit verifies it (the preimage names no kind), the API opens
    # it as the kind it was sealed for and never as the other.
    swapped_nonce = synth("nonce/swapped", pf.NONCE_LEN)
    swapped = pf.seal(
        k_enc, k_sign_seed, pf.TAG_VERSION_V3, epoch, swapped_nonce, pf.KIND_LEGACY,
        bytes.fromhex(tags[1]["account_id_hex"]),
    )["tag"]

    # A version-2 byte on a tag signed under the version 3 rules with that
    # byte: version 2 stays unknown (pf_attribution.json pins it so).
    unknown_nonce = synth("nonce/unknown", pf.NONCE_LEN)
    unknown_ct = synth("ciphertext/unknown", pf.CIPHERTEXT_LEN)
    unknown_preimage = pf.DOMAIN_V3 + bytes([2]) + epoch.to_bytes(8, "big") + unknown_nonce + unknown_ct
    unknown = (
        bytes([2]) + epoch.to_bytes(8, "big") + unknown_nonce + unknown_ct
        + ed25519_ref.sign(k_sign_seed, unknown_preimage)
    )
    # The version 3 body under the version 1 byte: the preimage then takes the
    # version 1 domain, so the signature no longer covers it.
    downgraded = bytes([1]) + keyset[1:]
    foreign_key = ed25519_ref.public_key(synth("foreign-sign-seed"))

    invalid_tags = [
        {"name": "flipped_signature_bit", "tag_hex": flip(keyset, pf.TAG_LEN - 1).hex(),
         "verifying_key_hex": verifying_key.hex(), "expect": "bad_signature"},
        {"name": "flipped_ciphertext_bit", "tag_hex": flip(keyset, 9 + pf.NONCE_LEN).hex(),
         "verifying_key_hex": verifying_key.hex(), "expect": "bad_signature"},
        {"name": "retargeted_epoch", "tag_hex": flip(keyset, 8).hex(),
         "verifying_key_hex": verifying_key.hex(), "expect": "bad_signature"},
        {"name": "downgraded_to_version_1", "tag_hex": downgraded.hex(),
         "verifying_key_hex": verifying_key.hex(), "expect": "bad_signature"},
        {"name": "foreign_verifying_key", "tag_hex": keyset.hex(),
         "verifying_key_hex": foreign_key.hex(), "expect": "bad_signature"},
        {"name": "version_2_stays_unknown", "tag_hex": unknown.hex(),
         "verifying_key_hex": verifying_key.hex(), "expect": "unsupported_version"},
        {"name": "version_4", "tag_hex": (bytes([4]) + keyset[1:]).hex(),
         "verifying_key_hex": verifying_key.hex(), "expect": "unsupported_version"},
        {"name": "truncated", "tag_hex": keyset[:-1].hex(),
         "verifying_key_hex": verifying_key.hex(), "expect": "wrong_length"},
    ]
    for case in invalid_tags:
        verdict = pf.verify(bytes.fromhex(case["tag_hex"]), bytes.fromhex(case["verifying_key_hex"]))
        if verdict != case["expect"]:
            sys.exit(f"{case['name']}: the reference says {verdict}, the vector {case['expect']}")

    def opening(name, tag, key, expect):
        got = pf.open_tag(tag, key)
        want = None if expect is None else (expect[0], expect[1])
        if got != want:
            sys.exit(f"{name}: the reference opens {got}, the vector {want}")
        return {
            "name": name,
            "tag_hex": tag.hex(),
            "k_enc_hex": key.hex(),
            "expect": None if expect is None else {
                "kind": expect[0], "account_id_hex": expect[1].hex(),
            },
        }

    v1_tag = bytes.fromhex(v1["tag"]["tag_hex"])
    v1_account = bytes.fromhex(v1["tag"]["account_pubkey_hex"])
    openings = [
        opening("legacy_opens_as_legacy", legacy, k_enc,
                (pf.KIND_LEGACY, bytes.fromhex(tags[0]["account_id_hex"]))),
        opening("keyset_opens_as_keyset", keyset, k_enc,
                (pf.KIND_KEYSET, bytes.fromhex(tags[1]["account_id_hex"]))),
        opening("sealed_as_legacy_never_opens_as_keyset", swapped, k_enc,
                (pf.KIND_LEGACY, bytes.fromhex(tags[1]["account_id_hex"]))),
        opening("version_1_tag_opens_as_legacy", v1_tag, k_enc, (pf.KIND_LEGACY, v1_account)),
        opening("foreign_k_enc", keyset, bytes.fromhex(v1["wrong_k_enc_hex"]), None),
    ]

    data = {
        "version": 3,
        "_comment": (
            "Port-forward attribution tag v3 (warren-core doc 105 section 3, warren-contract "
            "pf_attribution). The layout and length are those of v1: version:u8 (=3) || epoch:u64 BE "
            "|| nonce:24 || ciphertext:48 || Ed25519 signature:64, 145 bytes, in the same envelope "
            "version:u8 (=1) || token:354 || tag:145. The ciphertext is XChaCha20-Poly1305 under k_enc "
            "of the 32-byte account id with aad = domain || version || epoch BE || kind, kind 1 a wb "
            "Ed25519 key and 2 a wq key-set account id; the signature is Ed25519 under k_sign over "
            "domain || version || epoch BE || nonce || ciphertext, which names no kind, so an exit "
            "verifies a tag without learning the kind. The opener tries each kind's aad and exactly one "
            "authenticates. Version 2 is never assigned: pf_attribution.json pins it as unknown. A "
            "verifier reads versions 1 and 3; a v1 tag opens as kind 1. Keys are those of "
            "pf_attribution.json; epochs, nonces and ids are synthetic. Generated by "
            "scripts/gen_pf_attribution_v3.py on scripts/pf_attribution_ref.py, whose XChaCha20 is "
            "checked against the libsodium bytes of pf_attribution.json first."
        ),
        "domain_utf8": pf.DOMAIN_V3.decode(),
        "tag_version": pf.TAG_VERSION_V3,
        "accepted_tag_versions": [pf.TAG_VERSION_V1, pf.TAG_VERSION_V3],
        "kinds": {"legacy": pf.KIND_LEGACY, "keyset": pf.KIND_KEYSET},
        "tag_len": pf.TAG_LEN,
        "envelope_len": len(envelope),
        "keys": dict(v1["keys"]),
        "tags": tags,
        "envelope": {
            "version": 1,
            "token_hex": token.hex(),
            "tag_hex": keyset.hex(),
            "envelope_hex": envelope.hex(),
        },
        "invalid_tags": invalid_tags,
        "openings": openings,
    }
    path = ROOT / "pf_attribution_v3.json"
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {path.name}")


if __name__ == "__main__":
    main()
