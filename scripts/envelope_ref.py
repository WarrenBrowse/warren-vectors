"""Standard-library reference of the documents of plan Lot 5b: the signed
envelope every server-signed document travels in, and the payloads of the
multi-hop directory chain `/v3`.

The envelope is `{"schema", "body", "signatures"}`. Each entry of the
signature set signs, under the set's own domain (sigsuite_ref.bound_message),

    "warren/envelope/v1" || u16 BE length of the schema || schema || body

with the body taken as the bytes received. The verdict is the one of
sigsuite_ref.evaluate_set under the verifier's anchor and policy row; no
field of the envelope selects either.

The `/v3` chain payloads are a context string followed by postcard:

    root certifies     "warren/multihop/v3/root-signs-operational" || {keys}
    relay              "warren/multihop/v3/operational-signs-relay"
                       || {node_id: [u8; 16], identity_keys}
    exit               "warren/multihop/v3/operational-signs-exit"
                       || {node_id, identity_keys, dns_disabled: bool, seal_keys}
    attestation        "warren/multihop/v3/operational-signs-node"
                       || {node_id, identity_keys, asn: u32, country: str}
    node digest        SHA-256(postcard {relay, exit, attestation} as byte vectors)
    node list          "warren/multihop/v3/operational-signs-node-list"
                       || {digests: [[u8; 32]]} in ascending byte order

A key is `{id: u16, public_key: bytes}`, its id from the registry of its use
(SigAlg for identity and operational keys, KemSuite for seal keys).
"""

import hashlib
import json

import sigsuite_ref as ref

ENVELOPE_DOMAIN = b"warren/envelope/v1"

CTX_ROOT = b"warren/multihop/v3/root-signs-operational"
CTX_RELAY = b"warren/multihop/v3/operational-signs-relay"
CTX_EXIT = b"warren/multihop/v3/operational-signs-exit"
CTX_NODE = b"warren/multihop/v3/operational-signs-node"
CTX_LIST = b"warren/multihop/v3/operational-signs-node-list"


def envelope_message(schema: str, body: str) -> bytes:
    raw = schema.encode()
    return ENVELOPE_DOMAIN + len(raw).to_bytes(2, "big") + raw + body.encode()


def json_entries(entries):
    return [{"alg": ref.ALGS[a][0], "key_id_hex": kid.hex(), "sig_hex": sig.hex()} for a, kid, sig in entries]


def entries_from_json(items):
    """ValueError for an entry a reader refuses; an entry of an unknown text
    id is left out, as a reader ignores it (plan rule R3)."""
    if not isinstance(items, list):
        raise ValueError("signatures is not a list")
    out = []
    for item in items:
        alg = item.get("alg") if isinstance(item, dict) else None
        if not isinstance(alg, str) or alg == "":
            raise ValueError("an entry with no suite")
        kid = bytes.fromhex(item["key_id_hex"])
        if len(kid) != 8:
            raise ValueError("a key id is 8 bytes")
        sig = bytes.fromhex(item["sig_hex"])
        if alg in ref.BY_TEXT:
            out.append((ref.BY_TEXT[alg], kid, sig))
    return out


def sign_set(signers, body: bytes):
    """signers: [(alg, material, public key, rnd)] -> entries over body."""
    message = ref.bound_message(body)
    return [(alg, ref.key_id(alg, pk), ref.sign(alg, material, message, rnd)) for alg, material, pk, rnd in signers]


def sign_envelope(schema: str, body: str, signers) -> dict:
    entries = sign_set(signers, envelope_message(schema, body))
    return {"schema": schema, "body": body, "signatures": json_entries(entries)}


def set_verdict(anchor_keys, row, body: bytes, entries) -> str:
    verdict = ref.evaluate_set(anchor_keys, row, body, entries)
    if verdict is None:
        return "ok"
    return "refused:" + verdict[1].split(":", 1)[0]


def envelope_verdict(text: str, expected_schema: str, anchor_keys, row):
    """(verdict, body): verdict is ok, json, schema_mismatch,
    malformed_signatures or refused:<reason>; body is the verified text."""
    try:
        env = json.loads(text)
        schema, body, items = env["schema"], env["body"], env["signatures"]
        if not isinstance(schema, str) or not isinstance(body, str):
            raise ValueError("schema and body are strings")
    except (ValueError, KeyError, TypeError):
        return "json", None
    if schema != expected_schema:
        return "schema_mismatch", None
    try:
        entries = entries_from_json(items)
    except (ValueError, KeyError, TypeError, AttributeError):
        return "malformed_signatures", None
    verdict = set_verdict(anchor_keys, row, envelope_message(schema, body), entries)
    return verdict, body if verdict == "ok" else None


# ------------------------------------------------------------- /v3 chain


def _bytes(data: bytes) -> bytes:
    return ref.varint(len(data)) + data


def encode_keys(keys) -> bytes:
    """keys: [(id, public key)]"""
    out = ref.varint(len(keys))
    for ident, pk in keys:
        out += ref.varint(ident) + _bytes(pk)
    return out


def cert_payload(keys) -> bytes:
    return CTX_ROOT + encode_keys(keys)


def relay_payload(node) -> bytes:
    return CTX_RELAY + node["node_id"] + encode_keys(node["identity_keys"])


def exit_payload(node) -> bytes:
    return (CTX_EXIT + node["node_id"] + encode_keys(node["identity_keys"])
            + bytes([1 if node["dns_disabled"] else 0]) + encode_keys(node["seal_keys"]))


def attestation_payload(node) -> bytes:
    return (CTX_NODE + node["node_id"] + encode_keys(node["identity_keys"])
            + ref.varint(node["asn"]) + _bytes(node["country"].encode()))


def node_digest(node) -> bytes:
    wire = _bytes(relay_payload(node)) + _bytes(exit_payload(node)) + _bytes(attestation_payload(node))
    return hashlib.sha256(wire).digest()


def list_payload(digests) -> bytes:
    ordered = sorted(digests)
    return CTX_LIST + ref.varint(len(ordered)) + b"".join(ordered)


def chain_verdict(root_keys, row, operational_keys, cert_entries, served, omitted, list_entries) -> str:
    """ok, operational_certificate_refused, duplicate_node or
    node_list_refused. operational_keys: [(id, pk)]; served: nodes;
    omitted: digests."""
    if set_verdict(root_keys, row, cert_payload(operational_keys), cert_entries) != "ok":
        return "operational_certificate_refused"
    op_anchor = [(ident, "objects", pk) for ident, pk in operational_keys if ident in ref.ALGS and ident != 1]
    digests = [node_digest(n) for n in served] + list(omitted)
    if len(set(digests)) != len(digests):
        return "duplicate_node"
    if set_verdict(op_anchor, row, list_payload(digests), list_entries) != "ok":
        return "node_list_refused"
    return "ok"


def _anchor(keys):
    return [(ref.BY_TEXT[k["alg"]], k["purpose"], bytes.fromhex(k["public_key_hex"])) for k in keys]


def _row(row):
    pid = next(k for k, v in ref.POLICIES.items() if v[0] == row["policy"])
    if any(a not in row["accepted"] for a in row["offered"]):
        raise ValueError("a row offers a suite it does not accept")
    return dict(policy=pid, accepted=[ref.BY_TEXT[a] for a in row["accepted"] if a in ref.BY_TEXT],
                retired=row["retired"])


def _check_keys(name, data, errors):
    for label, key in data.get("keys", {}).items():
        alg = ref.BY_TEXT[key["alg"]]
        seed = bytes.fromhex(key["seed_hex"])
        material = seed if alg == 1 else ref.derive(seed, key["key_class"], alg, "objects")
        pk = ref.public_key(alg, material)
        if pk.hex() != key["public_key_hex"] or ref.key_id(alg, pk).hex() != key["key_id_hex"]:
            errors.append(f"{name}: key {label} does not derive from its seed")


def _route_kem_verdict(case, anchor, row) -> str:
    block = json.loads(case["route_admission_json"])
    envelope = block.get("kem_key_envelope")
    if envelope is None:
        return "unsigned"
    verdict, body = envelope_verdict(json.dumps(envelope), "warren/route-kem-key/v2", anchor, row)
    if verdict != "ok":
        return verdict
    signed = json.loads(body)
    if [signed.get(k) for k in ("version", "kem_key_id", "kem_pubkey_hex")] != \
            [block["version"], block["kem_key_id"], block["kem_pubkey_hex"]]:
        return "key_mismatch"
    return "expired" if case["now"] >= signed["valid_until"] else "ok"


def _chain_case_verdict(data, case) -> str:
    nodes = [node_from_json(n) for n in data["nodes"]]
    served = [nodes[i] for i in case["served"]]
    if "replace_first_node" in case:
        served[0] = node_from_json(case["replace_first_node"])
    omitted = [bytes.fromhex(data["nodes"][i]["digest_hex"]) for i in case["omitted"]]
    keys = [(k["id"], bytes.fromhex(k["public_key_hex"])) for k in data["operational_keys"]]
    return chain_verdict(_anchor(case.get("root_anchor", data["root_anchor"])), _row(data["row"]), keys,
                         entries_from_json(data["operational_cert"]), served, omitted,
                         entries_from_json(data["node_list_signatures"]))


def validate(name: str, data) -> list:
    """Recompute every verdict and payload of the Lot 5b files; the errors
    found, empty when the file agrees with this reference."""
    errors = []
    _check_keys(name, data, errors)
    if name == "multihop_directory_v3.json":
        keys = [(k["id"], bytes.fromhex(k["public_key_hex"])) for k in data["operational_keys"]]
        if cert_payload(keys).hex() != data["operational_cert_payload_hex"]:
            errors.append(f"{name}: operational certificate payload does not match")
        nodes = [node_from_json(n) for n in data["nodes"]]
        for item, node in zip(data["nodes"], nodes):
            got = (relay_payload(node).hex(), exit_payload(node).hex(), attestation_payload(node).hex(),
                   node_digest(node).hex())
            want = (item["relay_payload_hex"], item["exit_payload_hex"], item["attestation_payload_hex"],
                    item["digest_hex"])
            if got != want:
                errors.append(f"{name}: payloads of node {item['node_id_hex']} do not match")
        if list_payload([node_digest(n) for n in nodes]).hex() != data["node_list_payload_hex"]:
            errors.append(f"{name}: node list payload does not match")
        for case in data["cases"]:
            if _chain_case_verdict(data, case) != case["verdict"]:
                errors.append(f"{name}: case {case['name']} verdict does not match")
        return errors
    anchor = _anchor(data["anchor"])
    if name == "signed_envelope_v1.json":
        message = data["message"]
        if envelope_message(message["schema"], message["body"]).hex() != message["message_hex"]:
            errors.append(f"{name}: envelope message does not match")
    for case in data["cases"]:
        if name == "route_kem_signature_v2.json":
            got = _route_kem_verdict(case, anchor, _row(data["row"]))
        else:
            got, body = envelope_verdict(case["envelope_json"], data["expected_schema"], anchor, _row(case["row"]))
            if got == "ok" and name == "crl_v3.json" and json.loads(body)["environment"] != case["exit_environment"]:
                got = "environment_mismatch"
        if got != case["verdict"]:
            errors.append(f"{name}: case {case['name']} gives {got}, the file says {case['verdict']}")
    return errors


def node_from_json(item) -> dict:
    keys = lambda ks: [(k["id"], bytes.fromhex(k["public_key_hex"])) for k in ks]  # noqa: E731
    return {
        "node_id": bytes.fromhex(item["node_id_hex"]),
        "identity_keys": keys(item["identity_keys"]),
        "seal_keys": keys(item["seal_keys"]),
        "dns_disabled": item["dns_disabled"],
        "asn": item["asn"],
        "country": item["country"],
    }
