"""Standard-library reference of the three release documents that carry a
signature set (plan rule R3, section 6): the exit release manifest `/2`, the
wclaude update manifest `/2`, and the app update metadata carrying a
composite entry beside its legacy Ed25519 one. The generator writes
`release_manifest_v2.json` and `update_metadata_hybrid.json` from it, and
validate_vectors.py recomputes every verdict with it, independently of every
Warren implementation.

Each document type separates its domain inside the body the set signs; every
entry then signs `"warren/sigset/v1" || body` (sigsuite_ref.bound_message).
The verifier holds an anchor of `objects` keys and the policy row `hybrid`
accepting and offering the anchor suite alone.
"""

import json

import sigsuite_ref as ref

ANCHOR_ALG = 3
ROW = dict(policy=2, accepted=[ANCHOR_ALG], retired=[])

EXIT_RELEASE_DOMAIN = b"warren/exit-release-manifest/v2\n"
WCLAUDE_MANIFEST_DOMAIN = b"warren/wclaude-update-manifest/v2\n"
UPDATE_METADATA_DOMAIN = b"warren/app-update-metadata/v1\n"

MAX_MANIFEST_JSON_LEN = 64 * 1024

# The exit release manifest /1 and /2 fields, in their frozen order.
V1_FIELDS = ["version", "release_version", "channel", "binary_sha256_hex", "binary_size", "generation",
             "signed_at", "expires_at", "signer_pubkey_hex"]
V2_FIELDS = ["version", "release_version", "channel", "binary_sha256_hex", "binary_size", "generation",
             "signed_at", "expires_at"]
V2_TYPES = dict(version=int, release_version=str, channel=str, binary_sha256_hex=str, binary_size=int,
                generation=int, signed_at=int, expires_at=int)

UNKNOWN = -1


def compact(obj) -> bytes:
    """serde_json's compact encoding of an object whose keys keep their order."""
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def canonical(value) -> bytes:
    """RFC 8785 canonical JSON for the shapes the update metadata holds
    (objects, arrays, strings, integers): keys sorted, no whitespace."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, sort_keys=True).encode("utf-8")


def set_from_json(entries):
    """The entries of a JSON set as (alg id, key id, sig), the alg of an
    unknown text id as UNKNOWN; None when the set is malformed (an alg
    absent, null, empty or not a string, a key id that is not 8 bytes of
    hex, a signature that is not hex)."""
    if not isinstance(entries, list):
        return None
    out = []
    for entry in entries:
        if not isinstance(entry, dict):
            return None
        alg = entry.get("alg")
        if not isinstance(alg, str) or not alg:
            return None
        try:
            kid = bytes.fromhex(entry.get("key_id_hex", ""))
            sig = bytes.fromhex(entry.get("sig_hex", ""))
        except (TypeError, ValueError):
            return None
        if len(kid) != 8:
            return None
        out.append((ref.BY_TEXT.get(alg, UNKNOWN), kid, sig))
    return out


def evaluate(anchor_keys, body: bytes, entries):
    got = ref.evaluate_set(anchor_keys, ROW, body, entries)
    return None if got is None else f"uncovered:{got[0]}:{got[1]}"


def set_json(entries):
    return [{"alg": ref.ALGS[a][0], "key_id_hex": k.hex(), "sig_hex": s.hex()} for a, k, s in entries]


def sign_entry(material: bytes, body: bytes, rnd: bytes):
    pk = ref.public_key(ANCHOR_ALG, material)
    return (ANCHOR_ALG, ref.key_id(ANCHOR_ALG, pk), ref.sign(ANCHOR_ALG, material, ref.bound_message(body), rnd))


# ------------------------------------------------------- exit release manifest


def exit_v2_body(fields: dict) -> bytes:
    return EXIT_RELEASE_DOMAIN + compact({k: fields[k] for k in V2_FIELDS})


def exit_v1_preimage(fields: dict) -> bytes:
    return compact({k: fields[k] for k in V1_FIELDS})


def exit_verdict(manifest_json: str, legacy_pin_hex, anchor_keys, mode: str):
    """`mode` is `either` (a /1 manifest by the legacy pin, or a /2 manifest
    whose set meets the row) or `set_required` (a /2 manifest only).
    Returns ("accept", fields) or ("refuse", kind, detail)."""
    if len(manifest_json.encode("utf-8")) > MAX_MANIFEST_JSON_LEN:
        return ("refuse", "too_large", None)
    try:
        obj = json.loads(manifest_json)
    except json.JSONDecodeError:
        return ("refuse", "invalid_json", None)
    if not isinstance(obj, dict) or not isinstance(obj.get("version"), int):
        return ("refuse", "invalid_json", None)
    version = obj["version"]
    if version == 1:
        if mode == "set_required":
            return ("refuse", "legacy_form", None)
        if not all(k in obj for k in V1_FIELDS + ["signature_hex"]):
            return ("refuse", "invalid_json", None)
        if legacy_pin_hex is None or obj["signer_pubkey_hex"].lower() != legacy_pin_hex.lower():
            return ("refuse", "signer_mismatch", None)
        try:
            pk = bytes.fromhex(obj["signer_pubkey_hex"])
            sig = bytes.fromhex(obj["signature_hex"])
        except ValueError:
            return ("refuse", "invalid_hex", None)
        if not ref.verify(1, pk, exit_v1_preimage(obj), sig):
            return ("refuse", "bad_signature", None)
        return ("accept", {k: obj[k] for k in V2_FIELDS[1:]})
    if version != 2:
        return ("refuse", "unsupported_version", None)
    if set(obj) != set(V2_FIELDS + ["signatures"]):
        return ("refuse", "invalid_json", None)
    for key, kind in V2_TYPES.items():
        if not isinstance(obj[key], kind) or isinstance(obj[key], bool):
            return ("refuse", "invalid_json", None)
    entries = set_from_json(obj["signatures"])
    if entries is None:
        return ("refuse", "malformed_signatures", None)
    refusal = evaluate(anchor_keys, exit_v2_body(obj), entries)
    if refusal is not None:
        return ("refuse", "uncovered", refusal)
    return ("accept", {k: obj[k] for k in V2_FIELDS[1:]})


# -------------------------------------------------------- wclaude manifest


def wclaude_body(manifest: bytes) -> bytes:
    return WCLAUDE_MANIFEST_DOMAIN + manifest


def wclaude_verdict(manifest: bytes, sigset_json: str, anchor_keys):
    """The signature verdict of a wclaude manifest /2 and its detached set:
    ("accept",) or ("refuse", kind, detail). The manifest's own fields are the
    launcher's to read once the bytes are authentic."""
    try:
        entries_json = json.loads(sigset_json)
    except json.JSONDecodeError:
        return ("refuse", "invalid_json", None)
    entries = set_from_json(entries_json)
    if entries is None:
        return ("refuse", "malformed_signatures", None)
    refusal = evaluate(anchor_keys, wclaude_body(manifest), entries)
    if refusal is not None:
        return ("refuse", "uncovered", refusal)
    return ("accept",)


# ---------------------------------------------------------- update metadata


def metadata_body(signed) -> bytes:
    return UPDATE_METADATA_DOMAIN + canonical(signed)


def metadata_verdict(metadata_json: str, legacy_pins_hex, anchor_keys):
    """{"either": accept|refuse, "composite_required": accept|refuse}: the
    legacy path holds when an `ed25519` entry whose key id is a pinned key
    verifies over the canonical `signed`; the set path holds when the other
    entries, read as a set, meet the row over the domain-separated body."""
    obj = json.loads(metadata_json)
    canon = canonical(obj["signed"])
    pins = {p.lower() for p in legacy_pins_hex}
    legacy_ok = False
    others = []
    for entry in obj["signatures"]:
        if entry.get("keytype") == "ed25519":
            keyid = entry["keyid"].lower()
            if keyid in pins and ref.verify(1, bytes.fromhex(keyid), canon, bytes.fromhex(entry["sig"])):
                legacy_ok = True
            continue
        others.append({"alg": entry.get("keytype"), "key_id_hex": entry.get("keyid"), "sig_hex": entry.get("sig")})
    entries = set_from_json(others)
    set_ok = entries is not None and evaluate(anchor_keys, metadata_body(obj["signed"]), entries) is None
    return {
        "either": "accept" if legacy_ok or set_ok else "refuse",
        "composite_required": "accept" if set_ok else "refuse",
    }
