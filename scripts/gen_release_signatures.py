"""Generates the vectors of the release documents that carry a signature set
(plan section 6):

  release_manifest_v2.json     the exit release manifest /2 (warren-contract
                               `release.rs`) beside the frozen /1 it
                               replaces, under the two modes of a verifier,
                               and the wclaude update manifest /2 with its
                               detached set
  update_metadata_hybrid.json  the app update metadata carrying a composite
                               entry beside its legacy Ed25519 one
                               (warren-app `mullvad-update`), under the two
                               modes of the app's verifier

Standard library only: every primitive comes from sigsuite_ref (and the
references it builds on), the document rules from release_sig_ref, which the
validator reuses. Inputs are synthetic, drawn from SHA-256 of a label, so a
rerun writes the same bytes.

Usage: python3 scripts/gen_release_signatures.py
"""

import hashlib
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import release_sig_ref as rel  # noqa: E402
import sigsuite_ref as ref  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent


def synth(label: str, size: int = 32) -> bytes:
    out, counter = b"", 0
    while len(out) < size:
        out += hashlib.sha256(f"warren/release_signatures/{label}/{counter}".encode()).digest()
        counter += 1
    return out[:size]


def write(path: pathlib.Path, data) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {path.relative_to(ROOT)}")


def holder(label: str, key_class: str):
    seed = synth(label)
    material = ref.derive(seed, key_class, rel.ANCHOR_ALG, "objects")
    return seed, material, ref.public_key(rel.ANCHOR_ALG, material)


def anchor_json(pk: bytes):
    return [{"alg": ref.ALGS[rel.ANCHOR_ALG][0], "purpose": "objects", "public_key_hex": pk.hex()}]


ROW_JSON = {"policy": "hybrid", "offered": [ref.ALGS[rel.ANCHOR_ALG][0]],
            "accepted": [ref.ALGS[rel.ANCHOR_ALG][0]], "retired": []}


def flip(sig: bytes, at: int = 100) -> bytes:
    return sig[:at] + bytes([sig[at] ^ 1]) + sig[at + 1:]


# ------------------------------------------------------- exit release manifest


def build_exit():
    seed, material, pk = holder("release-signer-seed", "release_signer")
    _, stranger_material, _ = holder("stranger-seed", "release_signer")
    legacy_seed = synth("legacy-release-signer-seed")
    legacy_pk = ref.public_key(1, legacy_seed)
    anchor = [(rel.ANCHOR_ALG, "objects", pk)]
    fields = {
        "version": 2,
        "release_version": "v0.9.0-12-gabc1234 (0.9.0) (engine 5093fd0)",
        "channel": "beta",
        "binary_sha256_hex": hashlib.sha256(b"warren/release_signatures/exit-binary").hexdigest(),
        "binary_size": 14_680_064,
        "generation": 42,
        "signed_at": 1_796_000_000,
        "expires_at": 1_796_172_800,
    }

    def v2(entries, override=None):
        doc = dict(fields)
        doc["signatures"] = entries
        if override:
            doc.update(override)
        return rel.compact(doc).decode("utf-8")

    body = rel.exit_v2_body(fields)
    good = rel.sign_entry(material, body, synth("exit-rnd"))
    stranger = rel.sign_entry(stranger_material, body, synth("exit-stranger-rnd"))
    unknown = {"alg": "falcon_1024", "key_id_hex": "01" * 8, "sig_hex": "aa" * 40}
    v1_fields = dict(fields, version=1, signer_pubkey_hex=legacy_pk.hex())
    v1_sig = ref.sign(1, legacy_seed, rel.exit_v1_preimage(v1_fields), b"")
    v1 = rel.compact(dict(v1_fields, signature_hex=v1_sig.hex())).decode("utf-8")
    other_legacy = synth("another-legacy-seed")
    v1_other_fields = dict(fields, version=1, signer_pubkey_hex=ref.public_key(1, other_legacy).hex())
    v1_other = rel.compact(dict(v1_other_fields, signature_hex=ref.sign(
        1, other_legacy, rel.exit_v1_preimage(v1_other_fields), b"").hex())).decode("utf-8")
    no_alg = rel.set_json([good])
    del no_alg[0]["alg"]

    cases = [
        ("a_set_by_the_anchor_key_verifies", v2(rel.set_json([good]))),
        ("an_unknown_entry_beside_a_valid_one_is_ignored", v2([unknown] + rel.set_json([good]))),
        ("a_field_changed_after_signing_is_refused", v2(rel.set_json([good]), {"generation": 43})),
        ("a_flipped_signature_byte_is_refused", v2(rel.set_json([(good[0], good[1], flip(good[2]))]))),
        ("a_set_by_a_key_outside_the_anchor_is_refused", v2(rel.set_json([stranger]))),
        ("an_empty_set_is_refused", v2([])),
        ("an_entry_without_a_suite_refuses_the_set", v2(no_alg)),
        ("a_manifest_carrying_an_unsigned_field_is_refused", v2(rel.set_json([good]), {"note": "x"})),
        ("the_frozen_v1_form_by_the_legacy_pin", v1),
        ("the_frozen_v1_form_by_another_key", v1_other),
        ("a_version_this_reader_does_not_know", v2(rel.set_json([good]), {"version": 3})),
    ]
    out = []
    for name, manifest in cases:
        case = {"name": name, "manifest_json": manifest}
        for mode in ("either", "set_required"):
            got = rel.exit_verdict(manifest, legacy_pk.hex(), anchor, mode)
            if got[0] == "accept":
                case[mode] = {"accepted": got[1]}
            else:
                case[mode] = {"refused": got[1]} if got[2] is None else {"refused": got[1], "reason": got[2]}
        out.append(case)
    expect = {
        "a_set_by_the_anchor_key_verifies": (True, True),
        "an_unknown_entry_beside_a_valid_one_is_ignored": (True, True),
        "the_frozen_v1_form_by_the_legacy_pin": (True, False),
    }
    for case in out:
        want = expect.get(case["name"], (False, False))
        got = ("accepted" in case["either"], "accepted" in case["set_required"])
        assert got == want, (case["name"], got)
    return {
        "domain_hex": rel.EXIT_RELEASE_DOMAIN.hex(),
        "signer": {"class": "release_signer", "alg": ref.ALGS[rel.ANCHOR_ALG][0], "seed_hex": seed.hex(),
                   "public_key_hex": pk.hex(), "key_id_hex": ref.key_id(rel.ANCHOR_ALG, pk).hex(),
                   "rnd_hex": synth("exit-rnd").hex()},
        "legacy_pin_hex": legacy_pk.hex(),
        "anchor": anchor_json(pk),
        "row": ROW_JSON,
        "fields": fields,
        "body_hex": body.hex(),
        "signature_hex": good[2].hex(),
        "cases": out,
    }


# -------------------------------------------------------- wclaude manifest


def build_wclaude():
    seed, material, pk = holder("wclaude-manifest-signer-seed", "wclaude_manifest_signer")
    _, stranger_material, _ = holder("stranger-seed", "wclaude_manifest_signer")
    anchor = [(rel.ANCHOR_ALG, "objects", pk)]
    manifest = (json.dumps({
        "schema": "wclaude-update-manifest/2",
        "version": "1.21.0",
        "assets": {
            "darwin-arm64": {"sha256": hashlib.sha256(b"warren/release_signatures/darwin").hexdigest(), "size": 9_000_000},
            "linux-x64": {"sha256": hashlib.sha256(b"warren/release_signatures/linux").hexdigest(), "size": 9_500_000},
        },
    }, indent=2) + "\n").encode("utf-8")
    body = rel.wclaude_body(manifest)
    good = rel.sign_entry(material, body, synth("wclaude-rnd"))
    stranger = rel.sign_entry(stranger_material, body, synth("wclaude-stranger-rnd"))
    v1_bytes = manifest.replace(b"wclaude-update-manifest/2", b"wclaude-update-manifest/1")
    altered = manifest.replace(b"1.21.0", b"1.21.1")
    # The detached set file a signer serves is compact JSON, so a signer's
    # output is comparable byte for byte.
    good_set = rel.compact(rel.set_json([good])).decode("utf-8")
    stranger_set = rel.compact(rel.set_json([stranger])).decode("utf-8")
    cases = [
        ("a_set_by_the_anchor_key_verifies", manifest, good_set),
        ("the_manifest_bytes_changed_after_signing", altered, good_set),
        ("a_set_by_a_key_outside_the_anchor", manifest, stranger_set),
        ("a_set_over_the_v1_bytes_of_the_same_release", v1_bytes, good_set),
        ("an_empty_set", manifest, "[]"),
        ("a_set_file_that_is_not_json", manifest, "not json"),
    ]
    out = []
    for name, data, sigset in cases:
        got = rel.wclaude_verdict(data, sigset, anchor)
        verdict = "accepted" if got[0] == "accept" else ({"refused": got[1]} if got[2] is None
                                                         else {"refused": got[1], "reason": got[2]})
        out.append({"name": name, "manifest_hex": data.hex(), "sigset_json": sigset, "verdict": verdict})
    assert [c["verdict"] == "accepted" for c in out] == [True, False, False, False, False, False]
    return {
        "domain_hex": rel.WCLAUDE_MANIFEST_DOMAIN.hex(),
        "signer": {"class": "wclaude_manifest_signer", "alg": ref.ALGS[rel.ANCHOR_ALG][0], "seed_hex": seed.hex(),
                   "public_key_hex": pk.hex(), "key_id_hex": ref.key_id(rel.ANCHOR_ALG, pk).hex(),
                   "rnd_hex": synth("wclaude-rnd").hex()},
        "anchor": anchor_json(pk),
        "row": ROW_JSON,
        "body_hex": body.hex(),
        "signature_hex": good[2].hex(),
        "cases": out,
    }


def build_release_manifest_v2():
    return {
        "_comment": (
            "Release documents signed by a signature set (plan rules R3 and R4, section 6). Every entry signs "
            "\"warren/sigset/v1\" || body, and the body opens with the document's domain. exit_release: the exit "
            "release manifest /2 of warren-contract release.rs, the /1 fields minus signer_pubkey_hex and "
            "signature_hex plus `signatures`, the JSON set entries {alg, key_id_hex, sig_hex}; its body is "
            "domain_hex then the serde_json compact encoding of the eight fields in their order (version, "
            "release_version, channel, binary_sha256_hex, binary_size, generation, signed_at, expires_at). A "
            "reader dispatches on `version` alone: 1 is the frozen Ed25519 form checked against the legacy pin, "
            "2 the set, any other value is refused, and a /2 carrying a field outside the eight and `signatures` "
            "is refused. Two verifier modes: `either` accepts the /1 form by the legacy pin or a /2 whose set "
            "meets the row, `set_required` refuses the /1 form. Refusal kinds: invalid_json, too_large, "
            "unsupported_version, legacy_form, signer_mismatch, invalid_hex, bad_signature (the /1 form), "
            "malformed_signatures (an entry without a suite, a key id that is not 8 bytes of hex), uncovered "
            "(with the reason of sigset/v1). The signer derives its key from seed_hex under class "
            "release_signer (sig_suite/v1 derivation) and signs with rnd_hex; signature_hex is that signature. "
            "wclaude_update: the wclaude update manifest /2, its bytes signed as served (no canonical form), "
            "the set detached in a JSON array; body is domain_hex then the manifest bytes. A launcher checks "
            "the schema `wclaude-update-manifest/2` once the bytes verify, so the case over /1 bytes is refused "
            "for its signature here. Generated by scripts/gen_release_signatures.py."
        ),
        "schema": "release_manifest/v2",
        "exit_release": build_exit(),
        "wclaude_update": build_wclaude(),
    }


# ---------------------------------------------------------- update metadata


def build_update_metadata():
    seed, material, pk = holder("update-signer-seed", "update_signer")
    _, stranger_material, _ = holder("stranger-seed", "update_signer")
    legacy_seed = synth("legacy-update-key-seed")
    legacy_pk = ref.public_key(1, legacy_seed)
    anchor = [(rel.ANCHOR_ALG, "objects", pk)]
    signed = {
        "metadata_version": 7,
        "metadata_expiry": "2027-06-01T00:00:00Z",
        "releases": [{
            "version": "2026.12.1",
            "changelog": "notes",
            "installers": [{
                "architecture": "arm64",
                "urls": ["https://example.invalid/WarrenVPN-2026.12.1.pkg"],
                "size": 123456,
                "sha256": hashlib.sha256(b"warren/release_signatures/installer").hexdigest(),
            }],
        }],
    }
    canon = rel.canonical(signed)
    body = rel.metadata_body(signed)
    legacy = {"keytype": "ed25519", "keyid": legacy_pk.hex(), "sig": ref.sign(1, legacy_seed, canon, b"").hex()}
    good = rel.sign_entry(material, body, synth("metadata-rnd"))
    stranger = rel.sign_entry(stranger_material, body, synth("metadata-stranger-rnd"))

    def entry(e):
        return {"keytype": ref.ALGS[e[0]][0], "keyid": e[1].hex(), "sig": e[2].hex()}

    def doc(signatures, signed_doc=None):
        return json.dumps({"signatures": signatures, "signed": signed_doc or signed}, indent=2)

    composite = entry(good)
    bad_legacy = dict(legacy, sig=flip(bytes.fromhex(legacy["sig"]), 10).hex())
    bad_composite = dict(composite, sig=flip(good[2]).hex())
    edited = dict(signed, metadata_version=8)
    cases = [
        ("both_signatures", doc([legacy, composite])),
        ("the_legacy_signature_alone", doc([legacy])),
        ("the_composite_signature_alone", doc([composite])),
        ("a_bad_composite_beside_a_good_legacy", doc([legacy, bad_composite])),
        ("a_bad_legacy_beside_a_good_composite", doc([bad_legacy, composite])),
        ("a_composite_by_a_key_outside_the_anchor", doc([legacy, entry(stranger)])),
        ("the_signed_part_edited_after_signing", doc([legacy, composite], edited)),
        ("an_entry_of_an_unknown_suite_is_ignored",
         doc([legacy, {"keytype": "falcon_1024", "keyid": "01" * 8, "sig": "aa" * 40}, composite])),
        ("a_set_entry_whose_signature_is_not_hex_refuses_the_set",
         doc([legacy, composite, {"keytype": "new shiny key", "keyid": "test 1", "sig": "test 2"}])),
    ]
    out = []
    for name, metadata in cases:
        verdict = rel.metadata_verdict(metadata, [legacy_pk.hex()], anchor)
        out.append({"name": name, "metadata_json": metadata, **verdict})
    want = {
        "both_signatures": ("accept", "accept"),
        "the_legacy_signature_alone": ("accept", "refuse"),
        "the_composite_signature_alone": ("accept", "accept"),
        "a_bad_composite_beside_a_good_legacy": ("accept", "refuse"),
        "a_bad_legacy_beside_a_good_composite": ("accept", "accept"),
        "a_composite_by_a_key_outside_the_anchor": ("accept", "refuse"),
        "the_signed_part_edited_after_signing": ("refuse", "refuse"),
        "an_entry_of_an_unknown_suite_is_ignored": ("accept", "accept"),
        "a_set_entry_whose_signature_is_not_hex_refuses_the_set": ("accept", "refuse"),
    }
    for case in out:
        assert (case["either"], case["composite_required"]) == want[case["name"]], case["name"]
    return {
        "_comment": (
            "App update metadata carrying a composite signature beside its legacy Ed25519 one (warren-app "
            "mullvad-update, plan section 6). A document is {signatures, signed}. The legacy entry {keytype: "
            "ed25519, keyid: the 32-byte public key in hex, sig} signs the RFC 8785 canonical JSON of `signed` "
            "(canonical_hex), as every installed client checks it. Every other entry {keytype: the suite's text "
            "id, keyid: the 8-byte key id in hex, sig} is read as a signature set entry {alg, key_id_hex, "
            "sig_hex} (sigset/v1) over body_hex, the domain then the same canonical bytes; every field of such "
            "an entry is a string, so a client that predates it reads it as an unknown key type and ignores it. "
            "A set entry without a suite or whose key id or signature is not hex refuses the set (the legacy "
            "path still applies under `either`). Two verifier modes: `either` accepts a valid legacy signature "
            "by a pinned key or a set meeting the row, `composite_required` the set alone. The signer derives "
            "its key from seed_hex under class update_signer and signs with rnd_hex. Generated by "
            "scripts/gen_release_signatures.py."
        ),
        "schema": "update_metadata_hybrid/v1",
        "domain_hex": rel.UPDATE_METADATA_DOMAIN.hex(),
        "signer": {"class": "update_signer", "alg": ref.ALGS[rel.ANCHOR_ALG][0], "seed_hex": seed.hex(),
                   "public_key_hex": pk.hex(), "key_id_hex": ref.key_id(rel.ANCHOR_ALG, pk).hex(),
                   "rnd_hex": synth("metadata-rnd").hex()},
        "legacy_pins_hex": [legacy_pk.hex()],
        "anchor": anchor_json(pk),
        "row": ROW_JSON,
        "signed": signed,
        "canonical_hex": canon.hex(),
        "body_hex": body.hex(),
        "signature_hex": good[2].hex(),
        "cases": out,
    }


def main() -> None:
    write(ROOT / "release_manifest_v2.json", build_release_manifest_v2())
    write(ROOT / "update_metadata_hybrid.json", build_update_metadata())


if __name__ == "__main__":
    main()
