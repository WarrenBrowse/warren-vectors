"""Generates the signature-suite vectors of warrenguard-suite:

  sig_suite_v1.json           the SigAlg and SigPolicy registries, the key id
                              and bound message of a signature set, and the
                              labelled derivation of a key holder's keys
  composite_sig_v1.json       RFC 10073 composite signatures as Warren calls
                              them (empty ctx), with the negative cases
  rfc10073_composite_v1.json  RFC 10073 Appendix E, the entries of the two
                              combinations Warren uses and of their ML-DSA
                              parameter sets, copied unmodified
  sigset_v1.json              signature sets: encodings and verdicts under
                              the policy rows
  succession_v1.json          a three-generation succession chain and every
                              refusal of its replay
  key_derivation_v1.json      the account keys a recovery phrase derives,
                              frozen on decision D15 once an implementation
                              independent of Warren's code reproduced it

Standard library only: every primitive comes from mldsa_ref, slhdsa_ref,
p384_ref and ed25519_ref, which are checked against RFC 10073 Appendix E, RFC
6979 and RFC 8032 before anything is written. Inputs are synthetic, drawn from
SHA-256 of a label, so a rerun writes the same bytes.

Usage: python3 scripts/gen_sig_suite_v1.py <rfc10073.txt>
Fetch the RFC first from https://www.rfc-editor.org/rfc/rfc10073.txt
"""

import base64
import hashlib
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import ed25519_ref  # noqa: E402
import gen_bip39_wordlists_v1 as bip39  # noqa: E402
import mldsa_ref  # noqa: E402
import p384_ref  # noqa: E402
import sigsuite_ref as ref  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
RFC_SHA256 = None  # filled from the file read, printed for the record
APPENDIX_E_IDS = ["id-ML-DSA-65", "id-ML-DSA-87", "id-MLDSA65-Ed25519-SHA512", "id-MLDSA87-ECDSA-P384-SHA512"]
RFC_TC = {"id-MLDSA65-Ed25519-SHA512": 2, "id-MLDSA87-ECDSA-P384-SHA512": 3}


def synth(label: str, size: int = 32) -> bytes:
    out, counter = b"", 0
    while len(out) < size:
        out += hashlib.sha256(f"warren/sig_suite_v1/{label}/{counter}".encode()).digest()
        counter += 1
    return out[:size]


def text(alg: int) -> str:
    return ref.ALGS[alg][0]


def write(path: pathlib.Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {path.relative_to(ROOT)}")


# ---------------------------------------------------------------- RFC 10073


def appendix_e(rfc_text: str):
    lines = rfc_text.split("\n")
    start = next(i for i, l in enumerate(lines) if l.startswith("Appendix E.  Test Vectors") and i > 3000)
    body, began, depth = [], False, 0
    for line in lines[start:]:
        s = line.replace("\f", "").strip()
        if re.match(r"^Ounsworth, et al\.", s) or re.match(r"^RFC 10073\s", s):
            continue
        if not began:
            if s != "{":
                continue
            began = True
        body.append(s)
        depth += s.count("{") - s.count("}")
        if depth == 0:
            break
    return json.loads("".join(body))


def check_references(e) -> None:
    """The references reproduce every public key of Appendix E from its
    private key and verify every signature, with and without ctx."""
    m = base64.b64decode(e["m"])
    ctx = base64.b64decode(e["ctx"])
    for t in e["tests"]:
        if t["tcId"] not in APPENDIX_E_IDS:
            continue
        pk, sk = base64.b64decode(t["pk"]), base64.b64decode(t["sk"])
        s, s_ctx = base64.b64decode(t["s"]), base64.b64decode(t["sWithContext"])
        if t["tcId"] in RFC_TC:
            alg = RFC_TC[t["tcId"]]
            if alg == 3:
                # sk is the ML-DSA seed then the RFC 5915 ECPrivateKey DER; the
                # scalar sits after its 7-byte header.
                d = int.from_bytes(sk[32 + 7:32 + 7 + 48], "big")
                derived = mldsa_ref.public_key("ML-DSA-87", sk[:32]) + p384_ref.public_key(d)
            else:
                derived = ref.public_key(alg, sk)
            assert derived == pk, t["tcId"]
            assert ref.verify(alg, pk, m, s) and ref.verify(alg, pk, m, s_ctx, ctx), t["tcId"]
            assert not ref.verify(alg, pk, m, s_ctx) and not ref.verify(alg, pk, m + b".", s), t["tcId"]
        else:
            name = t["tcId"][3:]
            assert mldsa_ref.public_key(name, sk) == pk, t["tcId"]
            assert mldsa_ref.verify(name, pk, m, s, b"") and mldsa_ref.verify(name, pk, m, s_ctx, ctx), t["tcId"]


def build_rfc_copy(e, rfc_sha256: str):
    return {
        "_comment": (
            "RFC 10073 (Composite ML-DSA, Standards Track, November 2026) Appendix E, copied "
            "unmodified: the message m and context ctx, and the test cases of the two "
            "combinations Warren uses (id-MLDSA65-Ed25519-SHA512, id-MLDSA87-ECDSA-P384-SHA512) "
            "and of their ML-DSA parameter sets. Every field is base64 as the RFC prints it. pk "
            "is the composite public key (the ML-DSA key then the traditional key), sk the RFC "
            "4.2 private key (the 32-byte ML-DSA seed then the traditional private key: a 32-byte "
            "Ed25519 seed, or an RFC 5915 ECPrivateKey DER), s a signature over m with an empty "
            "ctx and sWithContext one with ctx. Signatures are hedged, so a signer reproduces "
            "verdicts, not bytes. Extracted from https://www.rfc-editor.org/rfc/rfc10073.txt "
            f"(SHA-256 {rfc_sha256}) by scripts/gen_sig_suite_v1.py."
        ),
        "schema": "rfc10073_composite/v1",
        "m": e["m"],
        "ctx": e["ctx"],
        "tests": [t for t in e["tests"] if t["tcId"] in APPENDIX_E_IDS],
    }


# ------------------------------------------------------------ the registry

ROOT_SEED = synth("root-holder-seed")
ROOT_ANCHOR_SEED = synth("root-hash-anchor-seed")


def build_sig_suite():
    registry = []
    for alg, (tid, fams, pk_len, sig_len, mat_len, kind) in ref.ALGS.items():
        entry = {
            "id": alg,
            "text_id": tid,
            "status": "implemented",
            "families": fams,
            "public_key_len": pk_len,
            "max_signature_len": sig_len,
            "fixed_signature_len": alg != 3,
            "key_material_len": mat_len,
        }
        if kind == "composite":
            entry["rfc10073_label"] = ref.COMPOSITE[alg]["label"].decode()
        registry.append(entry)
    key_ids = []
    holder = []
    for alg, purpose, seed, note in (
        (3, "objects", ROOT_SEED, "the composite of a random-seed key holder (plan 4.2)"),
        (4, "succession_only", ROOT_ANCHOR_SEED, "its hash-based anchor key, on a seed of its own"),
    ):
        salt, info = ref.derivation_labels("root", alg, purpose)
        material = ref.derive(seed, "root", alg, purpose)
        pk = ref.public_key(alg, material)
        holder.append({
            "_comment": note,
            "key_class": "root",
            "alg": text(alg),
            "purpose": purpose,
            "seed_hex": seed.hex(),
            "hkdf_salt": salt.decode(),
            "hkdf_info": info.decode(),
            "key_material_hex": material.hex(),
            "public_key_hex": pk.hex(),
        })
        key_ids.append({"alg": text(alg), "public_key_hex": pk.hex(), "key_id_hex": ref.key_id(alg, pk).hex()})
    legacy_pk = ed25519_ref.public_key(synth("legacy-ed25519-seed"))
    key_ids.append({"alg": text(1), "public_key_hex": legacy_pk.hex(), "key_id_hex": ref.key_id(1, legacy_pk).hex()})
    body = b"warren/test-document/v1" + bytes(range(8))
    return {
        "_comment": (
            "The signature registries v1 of warrenguard-suite (plan rules R3, R4, R7, R12, R14, "
            "R18 and its section 4.1). SigAlg: each signature suite's u16 id, its text id "
            "(lowercase with underscores; JSON carries the text id, binary frames the number), "
            "the primitive families it rests on (each family a class, classical or post_quantum), "
            "its public key length, its maximum signature length (exact unless "
            "fixed_signature_len is false: the ECDSA half is DER), and the length of the key "
            "material its labelled derivation draws. Ids 2 and 3 are RFC 10073 composites with "
            "the label given, called with an empty ctx. SigPolicy: each policy's id, text id and "
            "clauses; a clause is met by one valid signature whose suite, counted only for its "
            "families still in service, meets every requirement of the clause (family:X names a "
            "family, class:Y any family of that class); a policy is met when every clause is. "
            "Policy 1 is legal only inside the frozen formats. An id in unknown_ids is refused "
            "by a reader, never mapped to a default. key_id is the first 8 bytes of "
            "SHA-256(\"warren/key-id/v1\" || alg as u16 big-endian || public key). Every entry of "
            "a set signs bound_message = \"warren/sigset/v1\" || body. holder_key_derivation: a "
            "key holder's key material is HKDF-SHA256 over its 32-byte seed, salt "
            "\"warren/<class>/v1\", info \"warren/<class>/<text id>/v1\" (a key that signs only "
            "successions: \"warren/<class>/anchor/<text id>/v1\"), of the registry's "
            "key_material_len; for mldsa87_ecdsa_p384_sha512 the first 32 bytes are the ML-DSA "
            "seed and the next 56 give the P-384 scalar d = (c mod (n - 1)) + 1 of FIPS 186-5 "
            "Appendix A.2.1; for SLH-DSA the bytes are SK.seed, SK.prf, PK.seed. Generated by "
            "scripts/gen_sig_suite_v1.py."
        ),
        "schema": "sig_suite/v1",
        "families": [{"text_id": f, "class": c} for f, c in ref.FAMILY_CLASS.items()],
        "registry": registry,
        "unknown_ids": [0, 6, 65535],
        "unknown_text_ids": ["", "ed25519", "ml_dsa_65", "MLDSA65_ED25519_SHA512"],
        "policies": [{"id": pid, "text_id": tid, "clauses": clauses} for pid, (tid, clauses) in ref.POLICIES.items()],
        "unknown_policy_ids": [0, 4, 65535],
        "key_ids": key_ids,
        "bound_message": {
            "domain": ref.SIGSET_DOMAIN.decode(),
            "body_hex": body.hex(),
            "bound_message_hex": ref.bound_message(body).hex(),
        },
        "holder_key_derivation": holder,
    }


# ------------------------------------------------------------ composites


def composite_cases(alg: int, material: bytes, other: bytes):
    pk = ref.public_key(alg, material)
    c = ref.COMPOSITE[alg]
    msg = b"warren composite vector " + text(alg).encode()
    rnd = synth(f"rnd-{alg}")
    sig = ref.sign(alg, material, msg, rnd)
    ml, trad = ref.composite_split(alg, sig)
    mp = ref.composite_message(alg, msg)
    cases = [
        dict(name="valid", message=msg, sig=sig, valid=True, rnd=rnd,
             note="signed as Warren signs: empty ctx, the 32 hedging bytes rnd"),
    ]
    rnd2 = synth(f"rnd2-{alg}")
    cases.append(dict(name="valid_other_hedge", message=msg, sig=ref.sign(alg, material, msg, rnd2), valid=True, rnd=rnd2,
                      note="a second valid signature over the same message: an object is named by its body, never by its signature (R15)"))
    cases.append(dict(name="wrong_message", message=msg + b"!", sig=sig, valid=False, note="the message differs by one byte"))
    ctx_sig = ref.sign(alg, material, msg, rnd, ctx=b"warren")
    cases.append(dict(name="wrong_context", message=msg, sig=ctx_sig, valid=False,
                      note="signed with ctx \"warren\", verified with the empty ctx Warren uses"))
    cases.append(dict(name="mldsa_half_alone", message=msg, sig=ml, valid=False, note="the ML-DSA half without the traditional half"))
    cases.append(dict(name="traditional_half_alone", message=msg, sig=trad, valid=False, note="the traditional half without the ML-DSA half"))
    cases.append(dict(name="swapped_halves", message=msg, sig=trad + ml, valid=False, note="the traditional half first"))
    no_label = mldsa_ref.sign(c["mldsa"], material[:32], mp, b"", rnd)
    cases.append(dict(name="mldsa_half_without_label", message=msg, sig=no_label + trad, valid=False,
                      note="the ML-DSA half signs M' with an empty ML-DSA context in place of the label"))
    other_ml, other_trad = ref.composite_split(alg, ref.sign(alg, material, msg + b"?", rnd))
    cases.append(dict(name="mldsa_half_of_another_message", message=msg, sig=other_ml + trad, valid=False,
                      note="a valid traditional half beside an ML-DSA half over another message: both halves must verify"))
    cases.append(dict(name="traditional_half_of_another_message", message=msg, sig=ml + other_trad, valid=False,
                      note="a valid ML-DSA half beside a traditional half over another message"))
    _, foreign_trad = ref.composite_split(alg, ref.sign(alg, other, msg, rnd))
    cases.append(dict(name="traditional_half_of_another_key", message=msg, sig=ml + foreign_trad, valid=False,
                      note="the traditional half by another composite key over the same message"))
    cases.append(dict(name="trailing_byte", message=msg, sig=sig + b"\x00", valid=False, note="one byte appended"))
    cases.append(dict(name="truncated", message=msg, sig=sig[:-1], valid=False, note="the last byte removed"))
    if alg == 2:
        s = int.from_bytes(trad[32:], "little") + (2**252 + 27742317777372353535851937790883648493)
        cases.append(dict(name="ed25519_half_non_canonical_s", message=msg, sig=ml + trad[:32] + s.to_bytes(32, "little"),
                          valid=False, note="the Ed25519 half with s + L: the strict rule refuses a non-canonical s"))
    else:
        r, s = p384_ref.parse_der_signature(trad)
        high = p384_ref.der_signature(r, p384_ref.N - s)
        cases.append(dict(name="ecdsa_half_high_s", message=msg, sig=ml + high, valid=True,
                          note="the ECDSA half with s replaced by n - s, valid under ECDSA: two valid signatures over one body (R15)"))
        cases.append(dict(name="ecdsa_half_not_der", message=msg, sig=ml + r.to_bytes(48, "big") + s.to_bytes(48, "big"),
                          valid=False, note="the ECDSA half as raw r || s, not the DER Ecdsa-Sig-Value RFC 10073 requires"))
    for case in cases:
        assert ref.verify(alg, pk, case["message"], case["sig"]) == case["valid"], (alg, case["name"])
    components = [
        dict(name="mldsa_half_as_plain_mldsa", component=c["mldsa"], public_key=pk[:mldsa_ref.sizes(c["mldsa"])[0]],
             message=msg, ctx=b"", sig=ml, valid=False,
             note="the ML-DSA half verified as a plain ML-DSA signature over the message: the label binds it to the composite"),
        dict(name="mldsa_half_with_its_label_over_m_prime", component=c["mldsa"], public_key=pk[:mldsa_ref.sizes(c["mldsa"])[0]],
             message=mp, ctx=c["label"], sig=ml, valid=True,
             note="the same half verifies only over M' with the label as its context (RFC 10073 section 3.3)"),
    ]
    for comp in components:
        got = mldsa_ref.verify(comp["component"], comp["public_key"], comp["message"], comp["sig"], comp["ctx"])
        assert got == comp["valid"], comp["name"]
    trad_pk = pk[mldsa_ref.sizes(c["mldsa"])[0]:]
    trad_alone = ed25519_ref.verify_strict(trad_pk, msg, trad) if alg == 2 else p384_ref.verify(trad_pk, msg, trad)
    assert not trad_alone
    components.append(dict(name="traditional_half_as_plain_signature", component=c["trad"], public_key=trad_pk,
                           message=msg, ctx=b"", sig=trad, valid=False,
                           note="the traditional half verified alone over the message: it signed M', never the message"))
    return {
        "alg": text(alg),
        "key_material_hex": material.hex(),
        "public_key_hex": pk.hex(),
        "m_prime_hex": mp.hex(),
        "cases": [
            {k: v for k, v in dict(
                name=case["name"], note=case["note"], message_hex=case["message"].hex(),
                rnd_hex=case["rnd"].hex() if "rnd" in case else None,
                signature_hex=case["sig"].hex(), valid=case["valid"]).items() if v is not None}
            for case in cases
        ],
        "component_cases": [
            dict(name=x["name"], note=x["note"], component=x["component"], public_key_hex=x["public_key"].hex(),
                 message_hex=x["message"].hex(), ctx_hex=x["ctx"].hex(), signature_hex=x["sig"].hex(), valid=x["valid"])
            for x in components
        ],
    }


def build_composite():
    m65 = synth("composite-65-material", 64)
    o65 = synth("composite-65-other", 64)
    m87 = ref.derive(ROOT_SEED, "root", 3, "objects")
    o87 = synth("composite-87-other", 88)
    return {
        "_comment": (
            "RFC 10073 composite signatures as Warren calls them: Composite-ML-DSA.Sign and "
            "Verify of section 3 with an empty ctx, M' = Prefix || Label || 0x00 || SHA-512(M) "
            "(m_prime_hex for the first case), the ML-DSA half signing M' with the label as its "
            "context, the traditional half signing M' (Ed25519, or ECDSA-SHA384 on P-384 with "
            "the RFC 6979 nonce, DER), signature = ML-DSA signature || traditional signature, "
            "public key = ML-DSA key || traditional key. key_material_hex is what the registry's "
            "key_material_len names: for mldsa65_ed25519_sha512 the RFC 4.2 private key (ML-DSA "
            "seed then Ed25519 seed); for mldsa87_ecdsa_p384_sha512 the ML-DSA seed then the 56 "
            "bytes of the P-384 scalar (FIPS 186-5 A.2.1), here the root key of "
            "sig_suite_v1.json. A case with rnd_hex is reproduced byte for byte by a signer "
            "given those 32 hedging bytes; every case states the verdict a verifier returns. "
            "component_cases verify one half alone with its component algorithm: a half is "
            "never valid outside the composite. Generated by scripts/gen_sig_suite_v1.py."
        ),
        "schema": "composite_sig/v1",
        "combinations": [composite_cases(2, m65, o65), composite_cases(3, m87, o87)],
    }


# ------------------------------------------------------------ signature sets

LEGACY_SEED = synth("legacy-ed25519-seed")
K65 = synth("composite-65-material", 64)
K87 = ref.derive(ROOT_SEED, "root", 3, "objects")
A256 = ref.derive(ROOT_ANCHOR_SEED, "root", 4, "succession_only")


def anchor_json(keys):
    return [{"alg": text(a), "purpose": p, "public_key_hex": pk.hex()} for a, p, pk in keys]


def row_json(policy, accepted, retired=(), offered=None):
    return {
        "policy": ref.POLICIES[policy][0],
        "offered": [text(a) for a in (offered if offered is not None else accepted)],
        "accepted": [text(a) for a in accepted],
        "retired": list(retired),
    }


def row_ref(row):
    pid = next(k for k, v in ref.POLICIES.items() if v[0] == row["policy"])
    return dict(policy=pid, accepted=[ref.BY_TEXT[a] for a in row["accepted"]], retired=row["retired"])


def entry(alg, material, body, rnd_label):
    pk = ref.public_key(alg, material)
    return (alg, ref.key_id(alg, pk), ref.sign(alg, material, ref.bound_message(body), synth(rnd_label)))


def set_json(entries):
    return [{"alg": text(a) if a in ref.ALGS else f"unregistered_{a}", "key_id_hex": k.hex(), "sig_hex": s.hex()}
            for a, k, s in entries]


def build_sigset():
    pk = {name: ref.public_key(alg, mat) for name, alg, mat in
          (("legacy", 1, LEGACY_SEED), ("c65", 2, K65), ("c87", 3, K87), ("a256", 4, A256))}
    anchor = [(1, "objects", pk["legacy"]), (2, "objects", pk["c65"]), (3, "objects", pk["c87"]),
              (4, "succession_only", pk["a256"])]
    body = b"warren/test-document/v1" + b" a signed document"
    e_leg = entry(1, LEGACY_SEED, body, "set-legacy")
    e65 = entry(2, K65, body, "set-65")
    e87 = entry(3, K87, body, "set-87")
    e256 = entry(4, A256, body, "set-256")
    digest_body = hashlib.sha512(body).digest()
    e87_digest = entry(3, K87, digest_body, "set-87-digest")
    bad87 = (e87[0], e87[1], e87[2][:100] + bytes([e87[2][100] ^ 1]) + e87[2][101:])
    unknown = (0x7777, b"\x01" * 8, b"\xaa" * 40)
    stranger = (3, b"\x02" * 8, e87[2])
    hybrid = row_json(2, [2, 3])
    with_anchor = row_json(3, [2, 3, 4])
    cases = [
        ("composite_meets_the_hybrid_policy", hybrid, "objects", [e87], None),
        ("either_composite_meets_the_hybrid_policy", hybrid, "objects", [e65], None),
        ("one_set_under_the_frozen_legacy_policy", row_json(1, [1]), "objects", [e_leg, e87], None),
        ("the_same_set_under_the_hybrid_policy", hybrid, "objects", [e_leg, e87], None),
        ("a_legacy_signature_alone_misses_the_post_quantum_class", hybrid, "objects", [e_leg], ("class:post_quantum", "no_signature")),
        ("an_unknown_algorithm_entry_is_ignored", hybrid, "objects", [unknown, e87], None),
        ("an_entry_by_a_key_outside_the_anchor_is_ignored", hybrid, "objects", [stranger], ("class:post_quantum", "no_signature")),
        ("a_bad_signature_is_named", hybrid, "objects", [bad87], ("class:post_quantum", "bad_signature:mldsa87_ecdsa_p384_sha512")),
        ("a_suite_no_longer_accepted_is_named", row_json(2, [2]), "objects", [e87],
         ("class:post_quantum", "suite_not_accepted:mldsa87_ecdsa_p384_sha512")),
        ("a_suite_counts_only_for_its_families_in_service", row_json(2, [2, 3], retired=["module_lattices"]), "objects", [e87],
         ("class:post_quantum", "family_retired:module_lattices")),
        ("another_suite_covers_what_a_retirement_took", row_json(2, [2, 3], retired=["p384"]), "objects", [e87, e65], None),
        ("a_succession_only_key_signs_no_object", with_anchor, "objects", [e87, e256], ("family:hash_functions", "no_signature")),
        ("the_hash_based_anchor_counts_for_a_succession", with_anchor, "succession", [e87, e256], None),
        ("the_composite_alone_misses_the_hash_anchor", with_anchor, "succession", [e87], ("family:hash_functions", "no_signature")),
        ("the_hash_anchor_alone_misses_the_hybrid", with_anchor, "succession", [e256], ("class:classical", "no_signature")),
        ("a_set_signed_over_a_digest_of_the_body_is_refused", hybrid, "objects", [e87_digest],
         ("class:post_quantum", "bad_signature:mldsa87_ecdsa_p384_sha512")),
    ]
    out = []
    for name, row, purpose, entries, expect in cases:
        purposes = ("objects",) if purpose == "objects" else ("objects", "succession_only")
        got = ref.evaluate_set(anchor, row_ref(row), body, entries, purposes)
        assert got == expect, (name, got, expect)
        case = {"name": name, "row": row, "verify_as": purpose, "set_hex": ref.encode_set(entries).hex()}
        if name == "an_unknown_algorithm_entry_is_ignored":
            case["set_json"] = set_json(entries)
        case["verdict"] = "valid" if expect is None else {"refused": "uncovered", "requirement": expect[0], "reason": expect[1]}
        out.append(case)
    json_cases = [
        {"name": "absent_alg", "entry": {"key_id_hex": e87[1].hex(), "sig_hex": e87[2].hex()}, "verdict": "malformed"},
        {"name": "null_alg", "entry": {"alg": None, "key_id_hex": e87[1].hex(), "sig_hex": e87[2].hex()}, "verdict": "malformed"},
        {"name": "empty_alg", "entry": {"alg": "", "key_id_hex": e87[1].hex(), "sig_hex": e87[2].hex()}, "verdict": "malformed"},
        {"name": "numeric_alg", "entry": {"alg": 3, "key_id_hex": e87[1].hex(), "sig_hex": e87[2].hex()}, "verdict": "malformed"},
        {"name": "short_key_id", "entry": {"alg": text(3), "key_id_hex": e87[1][:7].hex(), "sig_hex": e87[2].hex()}, "verdict": "malformed"},
        {"name": "unknown_text_id_is_kept_and_ignored", "entry": {"alg": "falcon_1024", "key_id_hex": e87[1].hex(), "sig_hex": "00"}, "verdict": "ignored"},
    ]
    binary_cases = [
        {"name": "truncated_set", "set_hex": ref.encode_set([e87])[:-1].hex(), "verdict": "malformed"},
        {"name": "trailing_byte", "set_hex": (ref.encode_set([e87]) + b"\x00").hex(), "verdict": "malformed"},
        {"name": "alg_above_u16", "set_hex": (ref.varint(1) + ref.varint(70000) + bytes(8) + ref.varint(0)).hex(), "verdict": "malformed"},
        {"name": "alg_varint_longer_than_a_u16_takes", "set_hex": (ref.varint(1) + b"\x83\x80\x80\x00" + bytes(8) + ref.varint(0)).hex(),
         "verdict": "malformed"},
        {"name": "non_minimal_alg_varint_decodes", "set_hex": (ref.varint(1) + b"\x83\x00" + bytes(8) + ref.varint(0)).hex(),
         "verdict": "decodes"},
        {"name": "empty_set", "set_hex": ref.varint(0).hex(), "verdict": "decodes"},
    ]
    for case in binary_cases:
        try:
            ref.decode_set(bytes.fromhex(case["set_hex"]))
            got = "decodes"
        except ValueError:
            got = "malformed"
        assert got == case["verdict"], case["name"]
    return {
        "_comment": (
            "Signature sets (plan rule R3): a set is a list of entries {alg, key_id, sig}; every "
            "entry signs \"warren/sigset/v1\" || body. Binary form (set_hex): postcard, a varint "
            "count then per entry alg as a varint u16, the 8-byte key_id, and sig as a varint "
            "length and its bytes. JSON form (set_json): alg as the registry text id, key_id_hex, "
            "sig_hex (shown once, on an_unknown_algorithm_entry_is_ignored). A verifier holds an anchor (keys with their purpose: objects, or "
            "succession_only for a hash-based anchor key) and a policy row (the policy, the "
            "suites offered and accepted, the families retired). Evaluation: an entry of an "
            "unknown algorithm, or by no key of the anchor of that algorithm and a purpose the "
            "verification admits (objects: objects keys only; succession: both), is ignored; an "
            "entry of a suite the row does not accept, or whose signature fails, counts for "
            "nothing; a valid entry counts for its families minus the retired ones. For each "
            "clause of the policy in order, the clause is met when one counted entry meets all "
            "its requirements. Otherwise the refusal names the requirement: the first one not "
            "met by the counted entry meeting the most (the first on a tie, none if no entry "
            "counts), and the reason, the first that would have met it among, in this order, a "
            "retired family, a suite not accepted, a bad signature, else no_signature. "
            "json_entry_cases: an entry whose alg is absent, null, empty or not a string is "
            "malformed and refuses the set (a reader takes no suite by default, R18); an unknown "
            "text id is kept and ignored. binary_cases: decoding only; a varint follows postcard (at most ceil(bits / 7) bytes, the value within its type, a non-minimal encoding accepted). Generated by "
            "scripts/gen_sig_suite_v1.py."
        ),
        "schema": "sigset/v1",
        "body_hex": body.hex(),
        "anchor": anchor_json(anchor),
        "cases": out,
        "json_entry_cases": json_cases,
        "binary_cases": binary_cases,
    }


# ------------------------------------------------------------ succession

SUBJECT = b"warren/test-anchor"


def holder(label: str, alg: int, purpose: str):
    material = ref.derive(synth(label), "root", alg, purpose)
    return dict(alg=alg, purpose=purpose, material=material, pk=ref.public_key(alg, material))


def keyset(*keys):
    return [(k["alg"], 0 if k["purpose"] == "objects" else 1, k["pk"]) for k in keys]


def signed(statement: bytes, signers, tag: str):
    entries = [(k["alg"], ref.key_id(k["alg"], k["pk"]),
                ref.sign(k["alg"], k["material"], ref.bound_message(statement), synth(f"succ-{tag}-{i}")))
               for i, k in enumerate(signers)]
    return ref.encode_signed(statement, entries), entries


def anchor_state(generation, keys):
    return dict(subject=SUBJECT, generation=generation, keys=[(a, ref.PURPOSES[p], pk) for a, p, pk in keys])


def anchor_out(state):
    return {"subject_hex": state["subject"].hex(), "generation": state["generation"], "keys": anchor_json(state["keys"])}


def build_succession():
    c0 = holder("succ-c0", 3, "objects")
    a0 = holder("succ-a0", 4, "succession_only")
    c1 = holder("succ-c1", 3, "objects")
    c2 = holder("succ-c2", 3, "objects")
    a1 = holder("succ-a1", 4, "succession_only")
    c3 = holder("succ-c3", 2, "objects")
    gen0, gen1, gen2, gen3 = keyset(c0, a0), keyset(c1, a0), keyset(c2, a1), keyset(c3, a1)
    st1 = ref.encode_statement(SUBJECT, 1, gen1)
    st2 = ref.encode_statement(SUBJECT, 2, gen2)
    st3 = ref.encode_statement(SUBJECT, 3, gen3)
    s1, e1 = signed(st1, [c0, a0], "1")
    s2, _ = signed(st2, [c1, a0], "2")
    s3, _ = signed(st3, [c2, a1], "3")
    s1_composite_only = ref.encode_signed(st1, [e1[0]])
    s1_anchor_only = ref.encode_signed(st1, [e1[1]])
    s1_self, _ = signed(st1, [c1, a1], "self")
    other = ref.encode_statement(b"warren/another-anchor", 1, gen1)
    s_other, _ = signed(other, [c0, a0], "other")
    empty = ref.encode_statement(SUBJECT, 1, [])
    s_empty, _ = signed(empty, [c0, a0], "empty")
    tampered = ref.encode_statement(SUBJECT, 1, keyset(c2, a0))
    s_tampered = ref.encode_signed(tampered, e1)
    unknown_only = ref.encode_statement(SUBJECT, 1, [(0x7777, 0, b"\x05" * 40)])
    s_unknown_only, _ = signed(unknown_only, [c0, a0], "unknown")
    identity_point = b"\x01" + bytes(31)
    bad_key = ref.encode_statement(SUBJECT, 1, [(2, 0, c3["pk"][:1952] + identity_point)] + keyset(a1))
    s_bad_key, _ = signed(bad_key, [c0, a0], "bad-key")
    row = row_json(3, [2, 3, 4])
    hybrid_row = row_json(2, [2, 3, 4])
    retired_row = row_json(3, [2, 3, 4], retired=["p384"])
    legacy_row = row_json(1, [1, 2, 3, 4])
    start0, start1 = anchor_state(0, gen0), anchor_state(1, gen1)
    cases = [
        ("a_three_generation_chain_replays_to_the_current_key_set", start0, row, [s1, s2, s3], 3, None),
        ("a_client_two_generations_behind_replays_both_statements", start1, row, [s2, s3], 3, None),
        ("a_gap_in_generations_is_refused", start0, row, [s1, s3], 1, "generation_gap"),
        ("a_statement_replayed_twice_is_refused", start0, row, [s1, s1], 1, "stale_generation"),
        ("a_statement_without_the_hash_based_anchor_is_refused", start0, row, [s1_composite_only], 0,
         "uncovered:family:hash_functions:no_signature"),
        ("the_hash_based_anchor_alone_is_refused", start0, row, [s1_anchor_only], 0, "uncovered:class:classical:no_signature"),
        ("a_statement_signed_by_a_retired_family_alone_is_refused", start0, retired_row, [s1], 0,
         "uncovered:class:classical:family_retired:p384"),
        ("a_successor_cannot_name_itself", start0, row, [s1_self], 0, "uncovered:class:post_quantum:no_signature"),
        ("a_statement_for_another_subject_is_refused", start0, row, [s_other], 0, "subject_mismatch"),
        ("a_statement_under_the_legacy_policy_is_refused", start0, legacy_row, [s1], 0, "legacy_policy"),
        ("a_truncated_statement_is_refused", start0, row, [s1[:-1]], 0, "malformed"),
        ("a_statement_naming_no_key_is_refused", start0, row, [s_empty], 0, "empty_key_set"),
        ("a_statement_naming_a_key_its_decoder_refuses_is_refused", start0, row, [s_bad_key], 0, "malformed"),
        ("a_statement_naming_only_unknown_suites_is_refused", start0, row, [s_unknown_only], 0, "empty_key_set"),
        ("a_statement_changed_after_signing_is_refused", start0, row, [s_tampered], 0,
         "uncovered:class:post_quantum:bad_signature:mldsa87_ecdsa_p384_sha512"),
        ("a_row_without_the_hash_anchor_clause_takes_the_composite_alone", start0, hybrid_row, [s1_composite_only], 1, None),
    ]
    statements = {
        "st1": s1, "st2": s2, "st3": s3, "st1_composite_only": s1_composite_only, "st1_anchor_only": s1_anchor_only,
        "st1_signed_by_successor": s1_self, "other_subject": s_other, "no_key": s_empty, "tampered": s_tampered,
        "unknown_suite_only": s_unknown_only, "bad_key": s_bad_key, "st1_truncated": s1[:-1],
    }
    names = {v: k for k, v in statements.items()}
    out = []
    for name, start, r, chain, final_gen, expect in cases:
        state, refusal = ref.replay(start, row_ref(r), chain)
        assert refusal == expect, (name, refusal, expect)
        assert state["generation"] == final_gen, (name, state["generation"])
        out.append({
            "name": name,
            "start": anchor_out(start),
            "row": r,
            "chain": [names[c] for c in chain],
            "verdict": "valid" if expect is None else "refused",
            "refusal": expect,
            "reached_generation": final_gen,
            "reached": anchor_out(state),
        })
    obj = b"warren/test-document/v1 signed after a succession"
    old = ref.encode_set([entry(3, c0["material"], obj, "obj-old")])
    new = ref.encode_set([entry(3, c1["material"], obj, "obj-new")])
    after1 = anchor_state(1, gen1)
    objects = [
        {"name": "an_object_signed_by_a_replaced_generation_is_refused", "anchor": anchor_out(after1), "row": hybrid_row,
         "body_hex": obj.hex(), "set_hex": old.hex(), "verdict": "refused", "requirement": "class:post_quantum", "reason": "no_signature"},
        {"name": "an_object_signed_by_the_current_generation_verifies", "anchor": anchor_out(after1), "row": hybrid_row,
         "body_hex": obj.hex(), "set_hex": new.hex(), "verdict": "valid"},
    ]
    for o in objects:
        keys = [(ref.BY_TEXT[k["alg"]], k["purpose"], bytes.fromhex(k["public_key_hex"])) for k in o["anchor"]["keys"]]
        got = ref.evaluate_set(keys, row_ref(o["row"]), obj, ref.decode_set(bytes.fromhex(o["set_hex"])))
        assert (got is None) == (o["verdict"] == "valid"), o["name"]
    return {
        "_comment": (
            "Succession statements (plan rule R13). A statement is the body "
            "\"warren/succession/v1\" || postcard {subject: bytes, generation: u64, keys: "
            "[{alg: u16, purpose: u8 (0 objects, 1 succession_only), public_key: bytes}]}; the "
            "signed form is postcard {statement: bytes, signatures: set} with the set of "
            "sigset_v1.json over the statement bytes (signed_statements, named by the cases' "
            "chain). A verifier holds the subject's anchor at "
            "some generation and a policy row, and replays a chain in order: a statement that "
            "does not decode, or names a key of a registered suite its decoder refuses (the "
            "registry length; for a composite, an Ed25519 half that re-encodes to its bytes and "
            "is not of small order, or an uncompressed P-384 point on the curve), is malformed; another subject is subject_mismatch; a generation at "
            "or below the anchor's is stale_generation, above the next one generation_gap; a "
            "key set holding no registered suite is empty_key_set; the set is evaluated as in "
            "sigset_v1.json against every key of the current anchor (both purposes), and a "
            "refusal is written uncovered:<requirement>:<reason>; a row of policy "
            "curve25519_legacy refuses every replay (legacy_policy). A valid statement makes its "
            "key set (registered suites only) the anchor's. The first refusal stops the replay "
            "and reached is the anchor the verifier keeps. objects: once a statement is "
            "replayed, an object signed by a replaced generation is refused. Key holders here "
            "are derived as in sig_suite_v1.json from synthetic seeds; no private key is "
            "pinned. Generated by scripts/gen_sig_suite_v1.py."
        ),
        "schema": "succession/v1",
        "signed_statements": {k: v.hex() for k, v in statements.items()},
        "cases": out,
        "objects": objects,
    }


# ------------------------------------------------------------ account keys


def build_key_derivation_v1():
    phrases = [
        ("twelve_words", "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"),
        ("twenty_four_words", "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title"),
    ]
    vectors = []
    for name, phrase in phrases:
        seed64 = bip39.seed(phrase)
        wallet = seed64[:32]
        composite = ref.derive(wallet, "identity", 2, "objects")
        anchor = ref.derive(wallet, "identity", 5, "succession_only")
        vectors.append({
            "name": name,
            "words": len(phrase.split()),
            "mnemonic": phrase,
            "bip39_seed_hex": seed64.hex(),
            "wallet_seed_hex": wallet.hex(),
            "address_key_public_hex": bip39.warren_pubkey(seed64).hex(),
            "composite": {"alg": text(2), "hkdf_salt": "warren/identity/v1", "hkdf_info": ref.derivation_labels("identity", 2, "objects")[1].decode(),
                          "key_material_hex": composite.hex(), "public_key_hex": ref.public_key(2, composite).hex()},
            "account_anchor": {"alg": text(5), "hkdf_salt": "warren/identity/v1", "hkdf_info": ref.derivation_labels("identity", 5, "succession_only")[1].decode(),
                               "key_material_hex": anchor.hex(), "public_key_hex": ref.public_key(5, anchor).hex()},
        })
    boundary_composite = synth("draft-boundary-composite", 64)
    boundary_slh = synth("draft-boundary-slh-192s", 72)
    return {
        "_comment": (
            "FROZEN on 2026-12-08 (decision D15). The account keys a recovery phrase derives "
            "(plan section 4.3, rules W1 to W7, conventions O1 and O2). Every wallet derives "
            "its account keys this way for good: a label, a cut or a byte here never changes; "
            "another derivation is a new schema version. Reproduced before freezing, with no "
            "Warren code, by @noble/post-quantum 0.8.0, @noble/curves 2.5.0, @noble/hashes "
            "2.5.0 and @scure/bip39 2.4.0 (every value of this file). "
            "Phrases are public BIP-39 reference phrases (the Trezor vector list), seed "
            "PBKDF2-HMAC-SHA512 with an empty passphrase, wallet seed its first 32 bytes, the "
            "address key as identity.json. composite: HKDF-SHA256(wallet seed, salt, info) to "
            "64 bytes, the ML-DSA-65 seed then the Ed25519 seed (RFC 10073 section 4.2). "
            "account_anchor: the same to 72 bytes, SK.seed, SK.prf, PK.seed of SLH-DSA-SHA2-192s "
            "(FIPS 205 slh_keygen_internal), pure mode, empty context. boundary: the two "
            "signature boundary functions of W5 from their input bytes; the X-Wing one is "
            "pinned by xwing_kem.json. Generated by scripts/gen_sig_suite_v1.py."
        ),
        "schema": "key_derivation/v1",
        "new_wallet_words": 24,
        "vectors": vectors,
        "boundary": [
            {"function": "composite_from_64_bytes", "alg": text(2), "input_hex": boundary_composite.hex(),
             "public_key_hex": ref.public_key(2, boundary_composite).hex()},
            {"function": "slh_dsa_from_3n_bytes", "alg": text(5), "input_hex": boundary_slh.hex(),
             "public_key_hex": ref.public_key(5, boundary_slh).hex()},
        ],
    }


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    raw = pathlib.Path(sys.argv[1]).read_bytes()
    rfc_sha256 = hashlib.sha256(raw).hexdigest()
    e = appendix_e(raw.decode("utf-8"))
    check_references(e)
    write(ROOT / "rfc10073_composite_v1.json", build_rfc_copy(e, rfc_sha256))
    write(ROOT / "sig_suite_v1.json", build_sig_suite())
    write(ROOT / "composite_sig_v1.json", build_composite())
    write(ROOT / "sigset_v1.json", build_sigset())
    write(ROOT / "succession_v1.json", build_succession())
    write(ROOT / "key_derivation_v1.json", build_key_derivation_v1())


if __name__ == "__main__":
    main()
