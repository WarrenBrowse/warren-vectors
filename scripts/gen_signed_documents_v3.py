"""Generates the vectors of plan Lot 5b, every server-signed document in the
signed envelope and the multi-hop directory chain `/v3`:

  signed_envelope_v1.json        the envelope itself: its signed message and
                                 its verdicts under the server anchor
  relays_v3.json                 the relay list (GET /v3/exits)
  crl_v3.json                    the CRL an exit obeys (GET /v3/subscribers/crl)
  route_kem_signature_v2.json    the route KEM key envelope of the
                                 route_admission block (GET /v1/tokens/keys)
  multihop_directory_v3.json     the chain: root certificate over the
                                 operational key set, node payloads and
                                 digests, operational signature over the list

Standard library only: every primitive comes from sigsuite_ref and its
references (mldsa_ref, p384_ref, ed25519_ref), every layout from
envelope_ref. Inputs are synthetic, drawn from SHA-256 of a label, and the
hedging bytes are fixed, so a rerun writes the same bytes.

Usage: python3 scripts/gen_signed_documents_v3.py
"""

import hashlib
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import envelope_ref as env  # noqa: E402
import sigsuite_ref as ref  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
ANCHOR = 3  # mldsa87_ecdsa_p384_sha512
LEGACY = 1
NOW = 1_800_000_000


def synth(label: str, size: int = 32) -> bytes:
    out, counter = b"", 0
    while len(out) < size:
        out += hashlib.sha256(f"warren/signed_documents_v3/{label}/{counter}".encode()).digest()
        counter += 1
    return out[:size]


def write(name: str, data) -> None:
    path = ROOT / name
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {name}")


def holder(label: str, key_class: str, alg: int = ANCHOR) -> dict:
    seed = synth(f"seed/{label}")
    material = seed if alg == LEGACY else ref.derive(seed, key_class, alg, "objects")
    return {"label": label, "class": key_class, "alg": alg, "seed": seed,
            "material": material, "pk": ref.public_key(alg, material)}


def signer(h: dict, rnd_label: str):
    return (h["alg"], h["material"], h["pk"], synth(f"rnd/{rnd_label}"))


def key_json(h: dict) -> dict:
    return {"key_class": h["class"], "alg": ref.ALGS[h["alg"]][0], "seed_hex": h["seed"].hex(),
            "public_key_hex": h["pk"].hex(), "key_id_hex": ref.key_id(h["alg"], h["pk"]).hex()}


def anchor_json(keys) -> list:
    return [{"alg": ref.ALGS[h["alg"]][0], "purpose": "objects", "public_key_hex": h["pk"].hex()} for h in keys]


def anchor_ref(keys) -> list:
    return [(h["alg"], "objects", h["pk"]) for h in keys]


def row_json(retired=()) -> dict:
    return {"policy": "hybrid", "offered": [ref.ALGS[ANCHOR][0]], "accepted": [ref.ALGS[ANCHOR][0]],
            "retired": list(retired)}


def row_ref(row: dict) -> dict:
    pid = next(k for k, v in ref.POLICIES.items() if v[0] == row["policy"])
    return dict(policy=pid, accepted=[ref.BY_TEXT[a] for a in row["accepted"]], retired=row["retired"])


def body_text(document) -> str:
    return json.dumps(document, separators=(",", ":"))


def check(case: dict, schema: str, anchor, row) -> dict:
    """Recompute the verdict the case states, so a generator bug cannot
    write a case the reference disagrees with."""
    got, _ = env.envelope_verdict(case["envelope_json"], schema, anchor_ref(anchor), row_ref(row))
    if got != case["verdict"]:
        raise SystemExit(f"{case['name']}: reference says {got}, case says {case['verdict']}")
    return case


SERVER = holder("server", "server")
STRANGER = holder("stranger-server", "server")
SERVER_LEGACY = holder("server-legacy", "server", LEGACY)


def envelope_cases(schema: str, body: str, name_prefix: str = "") -> list:
    row = row_json()
    valid = env.sign_envelope(schema, body, [signer(SERVER, f"{schema}/valid")])
    cases = [{"name": f"{name_prefix}a_composite_signature_of_the_anchor_verifies", "row": row,
              "envelope_json": json.dumps(valid), "verdict": "ok"}]
    tampered = dict(valid, body=body + " ")
    cases.append({"name": f"{name_prefix}a_changed_body_breaks_the_signature", "row": row,
                  "envelope_json": json.dumps(tampered), "verdict": "refused:bad_signature"})
    legacy = env.sign_envelope(schema, body, [signer(SERVER_LEGACY, f"{schema}/legacy")])
    cases.append({"name": f"{name_prefix}a_legacy_signature_alone_is_refused", "row": row,
                  "envelope_json": json.dumps(legacy), "verdict": "refused:no_signature"})
    stranger = env.sign_envelope(schema, body, [signer(STRANGER, f"{schema}/stranger")])
    cases.append({"name": f"{name_prefix}a_key_outside_the_anchor_is_refused", "row": row,
                  "envelope_json": json.dumps(stranger), "verdict": "refused:no_signature"})
    cases.append({"name": f"{name_prefix}a_policy_that_retired_the_family_refuses_it",
                  "row": row_json(["p384"]), "envelope_json": json.dumps(valid),
                  "verdict": "refused:family_retired"})
    return [check(c, schema, [SERVER], c["row"]) for c in cases]


def signed_envelope() -> None:
    schema = "warren/notices/v3"
    body = body_text({"notices": [], "generation": 7, "signed_at": NOW, "expires_at": NOW + 21600})
    cases = envelope_cases(schema, body)
    valid = json.loads(cases[0]["envelope_json"])
    row = row_json()
    unknown = dict(valid, signatures=[{"alg": "future_suite", "key_id_hex": "00" * 8, "sig_hex": "ab"}]
                   + valid["signatures"])
    extra = [
        {"name": "an_entry_of_an_unknown_suite_is_ignored", "row": row,
         "envelope_json": json.dumps(unknown), "verdict": "ok"},
        {"name": "an_entry_with_no_suite_is_malformed", "row": row,
         "envelope_json": json.dumps(dict(valid, signatures=[dict(valid["signatures"][0], alg=None)])),
         "verdict": "malformed_signatures"},
        {"name": "an_envelope_of_another_schema_is_not_this_document", "row": row,
         "envelope_json": json.dumps(env.sign_envelope("warren/announcements/v3", body,
                                                       [signer(SERVER, "other-schema")])),
         "verdict": "schema_mismatch"},
        {"name": "an_unknown_field_of_the_body_does_not_break_the_signature", "row": row,
         "envelope_json": json.dumps(env.sign_envelope(schema, body[:-1] + ',"later":true}',
                                                       [signer(SERVER, "later-field")])),
         "verdict": "ok"},
    ]
    cases += [check(c, schema, [SERVER], c["row"]) for c in extra]
    write("signed_envelope_v1.json", {
        "schema": "signed_envelope/v1",
        "_comment": (
            "The signed envelope of every server-signed document of plan Lot 5b: "
            "{schema, body, signatures}. Each entry of the signature set signs, under the set's domain "
            "(sigset_v1.json), 'warren/envelope/v1' || u16 BE length of the schema || schema || body, the "
            "body taken as the bytes received and parsed only once verified. The verifier's anchor and row "
            "decide; no field of the envelope selects them. Verdicts: ok, json, schema_mismatch, "
            "malformed_signatures, refused:<reason> with the reason of sigset_v1.json. Every case is "
            "verified as a document of 'expected_schema'. Synthetic keys only."),
        "envelope_domain_utf8": env.ENVELOPE_DOMAIN.decode(),
        "expected_schema": schema,
        "keys": {"server": key_json(SERVER), "server_legacy": key_json(SERVER_LEGACY),
                 "stranger": key_json(STRANGER)},
        "anchor": anchor_json([SERVER]),
        "message": {"schema": schema, "body": body, "message_hex": env.envelope_message(schema, body).hex()},
        "cases": cases,
    })


def relays_v3() -> None:
    schema = "warren/relay-list/v3"
    node = {
        "id": synth("relay/id").hex(), "exit_id": synth("relay/exit", 16).hex(),
        "location": {"country": "NL", "city": "Amsterdam"}, "weight": 100, "active": True,
        "egress": {"ipv4": True, "ipv6": False},
        "endpoints": [{"addr": "198.51.100.7", "family": "ipv4",
                       "listeners": [{"port": 443, "transport": "quic", "alpn": "h3"}]}],
        "port_forward": True, "tcp_fallback": True,
        "last_seen_unix": NOW - 30, "stale": False, "environment": "beta",
    }
    body = body_text({"nodes": [node], "generation": 42, "signed_at": NOW, "expires_at": NOW + 86400})
    write("relays_v3.json", {
        "schema": "relays/v3",
        "_comment": (
            "The relay list of GET /v3/exits: the /v2/exits nodes (v11 vocabulary) and their freshness as "
            "the body of a 'warren/relay-list/v3' envelope (signed_envelope_v1.json) under the server "
            "anchor. A verified list yields the same relays, generation and freshness as /v2. Synthetic "
            "keys and RFC 5737 addresses only."),
        "expected_schema": schema,
        "keys": {"server": key_json(SERVER)},
        "anchor": anchor_json([SERVER]),
        "body": json.loads(body),
        "cases": envelope_cases(schema, body),
    })


def crl_v3() -> None:
    schema = "warren/crl/v3"
    body = body_text({
        "environment": "beta", "version": 12, "generated_at_unix_secs": NOW - 600,
        "issued_at_unix_secs": NOW,
        "revocations": [{"pubkey_ss58": "wb7kgy8FF4rx4tamkksPfoymeeeZVXLrnSjbBxCun3XhP9DnB",
                         "revoked_at_unix_secs": NOW - 600, "reason": "chargeback"}],
    })
    cases = envelope_cases(schema, body)
    for case in cases:
        case["exit_environment"] = "beta"
    valid = cases[0]
    cases.append({"name": "a_list_for_another_environment_is_refused_after_its_signature",
                  "row": valid["row"], "envelope_json": valid["envelope_json"],
                  "exit_environment": "staging", "verdict": "environment_mismatch"})
    write("crl_v3.json", {
        "schema": "crl/v3",
        "_comment": (
            "The CRL of GET /v3/subscribers/crl: environment, version, generation and signing times and "
            "the revocations as the body of a 'warren/crl/v3' envelope (signed_envelope_v1.json) under "
            "the server anchor. An exit applies it only when the envelope verifies and the environment is "
            "its own (environment_mismatch otherwise, read after the signature); version and freshness "
            "stay the exit's policy. Synthetic keys only."),
        "expected_schema": schema,
        "keys": {"server": key_json(SERVER)},
        "anchor": anchor_json([SERVER]),
        "body": json.loads(body),
        "cases": cases,
    })


def route_kem_v2() -> None:
    schema = "warren/route-kem-key/v2"
    valid_until = 1_790_035_200
    kem_pubkey_hex = synth("route-kem/key").hex()
    block = {"version": 1, "kem_key_id": 1, "kem_pubkey_hex": kem_pubkey_hex,
             "max_routes_per_anchor": 32, "exit_ids_hex": [synth("route-kem/exit", 16).hex()]}
    body = body_text({"version": 1, "kem_key_id": 1, "kem_pubkey_hex": kem_pubkey_hex,
                      "valid_until": valid_until})
    valid = env.sign_envelope(schema, body, [signer(SERVER, "route-kem/valid")])
    stranger = env.sign_envelope(schema, body, [signer(STRANGER, "route-kem/stranger")])
    verify_at = valid_until - 86400

    def blk(envelope, **over):
        out = dict(block, **over)
        if envelope is not None:
            out["kem_key_envelope"] = envelope
        return json.dumps(out)

    cases = [
        {"name": "the_envelope_vouches_for_the_served_key", "route_admission_json": blk(valid),
         "now": verify_at, "verdict": "ok"},
        {"name": "the_route_limit_and_exit_list_are_not_signed",
         "route_admission_json": blk(valid, max_routes_per_anchor=1, exit_ids_hex=[]),
         "now": verify_at, "verdict": "ok"},
        {"name": "the_vouching_ends_at_valid_until", "route_admission_json": blk(valid),
         "now": valid_until, "verdict": "expired"},
        {"name": "an_envelope_for_another_key_vouches_for_nothing",
         "route_admission_json": blk(valid, kem_pubkey_hex=synth("route-kem/other").hex()),
         "now": verify_at, "verdict": "key_mismatch"},
        {"name": "an_envelope_for_another_key_id_vouches_for_nothing",
         "route_admission_json": blk(valid, kem_key_id=2), "now": verify_at, "verdict": "key_mismatch"},
        {"name": "a_block_without_an_envelope_is_unsigned", "route_admission_json": blk(None),
         "now": verify_at, "verdict": "unsigned"},
        {"name": "an_envelope_by_a_key_outside_the_anchor_is_refused",
         "route_admission_json": blk(stranger), "now": verify_at, "verdict": "refused:no_signature"},
    ]
    write("route_kem_signature_v2.json", {
        "schema": "route_kem_signature/v2",
        "_comment": (
            "The API's vouching for its route KEM key under the server anchor: kem_key_envelope of the "
            "route_admission block (GET /v1/tokens/keys), a 'warren/route-kem-key/v2' envelope "
            "(signed_envelope_v1.json) whose body is {version, kem_key_id, kem_pubkey_hex, valid_until}. "
            "A client seals to the key only when the envelope verifies, the body names the block's "
            "version, key id and key (key_mismatch otherwise) and now < valid_until (expired). The "
            "frozen Ed25519 kem_signature of route_kem_signature_v1.json travels beside it. Verdicts in "
            "that order: unsigned, refused:<reason>, key_mismatch, expired, ok. Synthetic keys only."),
        "expected_schema": schema,
        "keys": {"server": key_json(SERVER)},
        "anchor": anchor_json([SERVER]),
        "row": row_json(),
        "cases": cases,
    })


def directory_v3() -> None:
    root = holder("root", "root")
    op = holder("operational", "operational")
    op_legacy = holder("operational-legacy", "operational", LEGACY)
    stranger_root = holder("stranger-root", "root")
    operational_keys = [(ANCHOR, op["pk"]), (LEGACY, op_legacy["pk"])]
    cert = env.sign_set([signer(root, "cert")], env.cert_payload(operational_keys))

    nodes = []
    for index, (country, asn, dns) in enumerate([("RO", 9009, False), ("NL", 60068, True), ("FI", 24940, False)]):
        x25519 = synth(f"node/{index}/x25519")
        mlkem = synth(f"node/{index}/mlkem", 1184)
        nodes.append({
            "node_id": synth(f"node/{index}/id", 16),
            "identity_keys": [(LEGACY, synth(f"node/{index}/identity"))],
            "seal_keys": [(2, mlkem + x25519), (1, x25519)],
            "dns_disabled": dns, "asn": asn, "country": country,
        })
    digests = [env.node_digest(n) for n in nodes]
    signed_list = env.sign_set([signer(op, "node-list")], env.list_payload(digests))
    row = row_json()

    def keys_json(keys):
        return [{"id": i, "public_key_hex": pk.hex()} for i, pk in keys]

    def node_json(n):
        return {
            "node_id_hex": n["node_id"].hex(), "identity_keys": keys_json(n["identity_keys"]),
            "seal_keys": keys_json(n["seal_keys"]), "dns_disabled": n["dns_disabled"], "asn": n["asn"],
            "country": n["country"], "relay_payload_hex": env.relay_payload(n).hex(),
            "exit_payload_hex": env.exit_payload(n).hex(),
            "attestation_payload_hex": env.attestation_payload(n).hex(), "digest_hex": env.node_digest(n).hex(),
        }

    seal_swapped = dict(nodes[0], seal_keys=[(2, b"\x77" * 1184 + nodes[0]["seal_keys"][1][1]),
                                             nodes[0]["seal_keys"][1]])
    dns_flipped = dict(nodes[0], dns_disabled=True)
    cases = [
        {"name": "every_node_in_the_signed_order", "served": [0, 1, 2], "omitted": [], "verdict": "ok"},
        {"name": "a_server_may_reorder_the_nodes", "served": [2, 0, 1], "omitted": [], "verdict": "ok"},
        {"name": "a_node_left_out_and_named_by_its_digest", "served": [0, 2], "omitted": [1], "verdict": "ok"},
        {"name": "a_node_left_out_without_being_named", "served": [0, 2], "omitted": [], "verdict": "node_list_refused"},
        {"name": "a_node_served_twice", "served": [0, 0, 1, 2], "omitted": [], "verdict": "duplicate_node"},
        {"name": "a_node_served_and_named_as_left_out", "served": [0, 1, 2], "omitted": [1], "verdict": "duplicate_node"},
        {"name": "an_exit_kem_key_swapped_after_signing", "served": [0, 1, 2], "omitted": [],
         "replace_first_node": node_json(seal_swapped), "verdict": "node_list_refused"},
        {"name": "an_exit_dns_bit_flipped_after_signing", "served": [0, 1, 2], "omitted": [],
         "replace_first_node": node_json(dns_flipped), "verdict": "node_list_refused"},
        {"name": "a_certificate_checked_under_another_root", "served": [0, 1, 2], "omitted": [],
         "root_anchor": anchor_json([stranger_root]), "verdict": "operational_certificate_refused"},
    ]
    for case in cases:
        served = [nodes[i] for i in case["served"]]
        if "replace_first_node" in case:
            served[0] = env.node_from_json(case["replace_first_node"])
        root_anchor = [stranger_root] if "root_anchor" in case else [root]
        got = env.chain_verdict(anchor_ref(root_anchor), row_ref(row), operational_keys, cert, served,
                                [digests[i] for i in case["omitted"]], signed_list)
        if got != case["verdict"]:
            raise SystemExit(f"{case['name']}: reference says {got}, case says {case['verdict']}")

    write("multihop_directory_v3.json", {
        "schema": "multihop_directory/v3",
        "_comment": (
            "The multi-hop directory chain /v3 (warrenguard-multihop directory_chain_v3, served by GET "
            "/v3/multihop/directory inside a 'warren/multihop-directory/v3' envelope). The root anchor's "
            "signature set certifies the operational key set (its composite key and the Ed25519 key of "
            "the /v2 descriptors) over 'warren/multihop/v3/root-signs-operational' || postcard {keys}. "
            "Each node's relay, exit and attestation payloads, in their own /v3 contexts, cover its "
            "identity keys, its seal suite list with the keys (KemSuite ids: 2 X-Wing, 1 DHKEM), its DNS "
            "bit, AS and country; its digest is SHA-256 of postcard {relay, exit, attestation}. One "
            "operational signature set covers the sorted digests of every node (decision D9), so a "
            "server may reorder its nodes and leave some out by naming their digests. Verdicts: ok, "
            "operational_certificate_refused, duplicate_node, node_list_refused. Keys are typed "
            "{id, public_key_hex}. Synthetic keys and filler key bytes only."),
        "contexts_utf8": {"root_signs_operational": env.CTX_ROOT.decode(), "relay": env.CTX_RELAY.decode(),
                          "exit": env.CTX_EXIT.decode(), "attestation": env.CTX_NODE.decode(),
                          "node_list": env.CTX_LIST.decode()},
        "keys": {"root": key_json(root), "operational": key_json(op),
                 "operational_legacy": key_json(op_legacy), "stranger_root": key_json(stranger_root)},
        "root_anchor": anchor_json([root]),
        "row": row,
        "operational_keys": keys_json(operational_keys),
        "operational_cert_payload_hex": env.cert_payload(operational_keys).hex(),
        "operational_cert": env.json_entries(cert),
        "nodes": [node_json(n) for n in nodes],
        "node_list_payload_hex": env.list_payload(digests).hex(),
        "node_list_signatures": env.json_entries(signed_list),
        "cases": cases,
    })


def main() -> None:
    signed_envelope()
    relays_v3()
    crl_v3()
    route_kem_v2()
    directory_v3()


if __name__ == "__main__":
    main()
