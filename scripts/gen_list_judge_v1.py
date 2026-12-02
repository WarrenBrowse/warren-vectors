"""Writes list_judge_v1.json: the cases of warren-contract's `ListJudge` and
`ListVersion` tests (warren-discovery `candidacy.rs`), each with the verdict
the contract asserts, transcribed by hand. The reference of
`list_judge_ref.py` must agree with every one before the file is written.

Keys are synthetic: one byte repeated 32 times.

Run from the repo root: python3 scripts/gen_list_judge_v1.py
"""

import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import list_judge_ref  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent

LIVE = {"active": True, "weight": 100, "stale": False}
DEAD = {"active": True, "weight": 100, "stale": True}
DRAINED = {"active": False, "weight": 100, "stale": False}
PARKED = {"active": True, "weight": 0, "stale": False}


def key(k: int) -> str:
    return f"{k:02x}" * 32


def case(name, directory, listed, age, expired, expect, spell_list_keys=None):
    out = {
        "name": name,
        "directory_keys_hex": [key(k) for k in directory],
        "list": [{"key_hex": key(k), **marks} for k, marks in listed],
        "list_age_secs": age,
        "list_expired": expired,
        "expect": [{"key_hex": key(k), "candidacy": verdict} for k, verdict in expect],
    }
    if spell_list_keys is not None:
        out["spell_list_keys"] = spell_list_keys
    return out


def fleet(n):
    return list(range(1, n + 1))


CASES = [
    case("one_dead_exit_among_live_ones_in_a_young_list_is_withdrawn",
         fleet(2), [(1, LIVE), (2, DEAD)], 30, False,
         [(1, "candidate"), (2, "withdrawn")]),
    case("a_list_where_every_node_is_stale_believes_no_mark",
         fleet(3), [(1, DEAD), (2, DEAD), (3, DRAINED)], 30, False,
         [(1, "unknown"), (2, "unknown"), (3, "withdrawn")]),
    case("a_stale_mark_one_second_inside_the_window_is_believed",
         fleet(2), [(1, LIVE), (2, DEAD)], list_judge_ref.STALE_MARK_MAX_AGE_SECS - 1, False,
         [(2, "withdrawn")]),
    case("a_stale_mark_held_past_the_apis_stale_window_is_unknown",
         fleet(2), [(1, LIVE), (2, DEAD)], list_judge_ref.STALE_MARK_MAX_AGE_SECS, False,
         [(1, "candidate"), (2, "unknown")]),
    case("half_the_fleet_fresh_believes_the_marks",
         fleet(4), [(1, LIVE), (2, LIVE), (3, DEAD), (4, DEAD)], 30, False,
         [(3, "withdrawn"), (4, "withdrawn")]),
    case("less_than_half_the_fleet_fresh_believes_no_mark",
         fleet(3), [(1, LIVE), (2, DEAD), (3, DEAD)], 30, False,
         [(1, "candidate"), (2, "unknown"), (3, "unknown")]),
    case("a_drained_or_parked_node_is_not_part_of_the_fleet_that_serves",
         fleet(5), [(1, LIVE), (2, DEAD), (3, DEAD), (4, DRAINED), (5, PARKED)], 30, False,
         [(2, "unknown"), (3, "unknown"), (4, "withdrawn"), (5, "withdrawn")]),
    case("drained_nodes_do_not_dilute_the_fresh_share",
         fleet(4), [(1, LIVE), (2, DEAD), (3, DRAINED), (4, DRAINED)], 30, False,
         [(2, "withdrawn")]),
    case("a_list_of_unknown_age_believes_no_mark",
         fleet(3), [(1, LIVE), (2, LIVE), (3, DEAD)], None, False,
         [(3, "unknown")]),
    case("an_exit_dead_for_an_hour_among_live_ones_is_withdrawn_while_marked",
         fleet(3), [(1, LIVE), (2, LIVE), (3, DEAD)], 30, False,
         [(3, "withdrawn")]),
    case("an_exit_dead_for_an_hour_stays_withdrawn_once_the_list_drops_it",
         fleet(3), [(1, LIVE), (2, LIVE)], 30, False,
         [(1, "candidate"), (3, "withdrawn")]),
    case("an_api_stall_that_dropped_the_fleet_withdraws_no_exit",
         fleet(3), [], 30, False,
         [(1, "unknown"), (2, "unknown"), (3, "unknown")]),
    case("one_exit_let_through_a_heartbeat_path_is_not_half_the_fleet",
         fleet(3), [(1, LIVE)], 30, False,
         [(1, "candidate"), (2, "unknown"), (3, "unknown")]),
    case("an_evicted_exit_stays_withdrawn_in_a_young_list",
         fleet(4), [(1, LIVE), (2, LIVE), (3, LIVE)], 30, False,
         [(1, "candidate"), (4, "withdrawn")]),
    case("an_evicted_exit_stays_withdrawn_in_a_list_held_an_hour",
         fleet(4), [(1, LIVE), (2, LIVE), (3, LIVE)], 3600, False,
         [(4, "withdrawn")]),
    case("an_evicted_exit_stays_withdrawn_in_a_list_of_unknown_age",
         fleet(4), [(1, LIVE), (2, LIVE), (3, LIVE)], None, False,
         [(4, "withdrawn")]),
    case("an_evicted_exit_stays_withdrawn_past_the_lists_expiry",
         fleet(4), [(1, LIVE), (2, LIVE), (3, LIVE)], 90000, True,
         [(1, "candidate"), (4, "withdrawn")]),
    case("a_stale_mark_lapses_with_the_window_and_an_absence_does_not",
         fleet(4), [(1, LIVE), (2, LIVE), (3, DEAD)], list_judge_ref.STALE_MARK_MAX_AGE_SECS, False,
         [(3, "unknown"), (4, "withdrawn")]),
    case("an_absent_node_is_counted_in_the_fleet_and_a_drained_one_is_not",
         fleet(4), [(1, LIVE), (3, DRAINED), (4, DRAINED)], 30, False,
         [(1, "candidate"), (2, "withdrawn"), (3, "withdrawn"), (4, "withdrawn")]),
    case("two_absent_nodes_against_one_fresh_are_the_stall_shape",
         fleet(3), [(1, LIVE)], 30, False,
         [(2, "unknown"), (3, "unknown")]),
    case("a_node_named_twice_by_the_directory_is_counted_once",
         [1, 2, 2], [(1, LIVE)], 30, False,
         [(1, "candidate"), (2, "withdrawn")]),
    case("a_key_the_directory_does_not_name_is_never_dialled",
         fleet(2), [(1, LIVE), (2, LIVE), (9, LIVE)], 30, False,
         [(1, "candidate"), (9, "withdrawn")]),
    case("a_list_past_its_expiry_withdraws_nothing_it_lists",
         fleet(2), [(1, LIVE), (2, DRAINED)], 90000, True,
         [(1, "candidate"), (2, "candidate")]),
    case("a_drain_or_a_zero_weight_withdraws_while_marks_are_believed",
         fleet(3), [(1, LIVE), (2, DRAINED), (3, PARKED)], 30, False,
         [(1, "candidate"), (2, "withdrawn"), (3, "withdrawn")]),
    case("a_drain_or_a_zero_weight_withdraws_while_marks_are_ignored",
         fleet(3), [(1, LIVE), (2, DRAINED), (3, PARKED)], None, False,
         [(1, "candidate"), (2, "withdrawn"), (3, "withdrawn")]),
    # A key listed twice: the later entry is the one judged, in every port
    # (a map built from the list in order).
    case("a_key_listed_twice_is_judged_by_its_later_entry",
         fleet(2), [(1, DEAD), (2, LIVE), (1, LIVE)], 30, False,
         [(1, "candidate"), (2, "candidate")]),
    case("a_key_listed_twice_withdrawn_last_is_withdrawn",
         fleet(2), [(1, LIVE), (2, LIVE), (1, DRAINED)], 30, False,
         [(1, "withdrawn"), (2, "candidate")]),
    # Hex spelling: a port that takes keys as text must read them whatever
    # their case. The list's keys are handed to it upper-case.
    # Keys made of letters, so upper-casing them changes the text a port reads.
    case("a_list_key_spelled_upper_case_is_the_same_node",
         [0xAB, 0xCD], [(0xAB, LIVE), (0xCD, DRAINED)], 30, False,
         [(0xAB, "candidate"), (0xCD, "withdrawn")], spell_list_keys="upper"),
    # A directory naming no node: nothing it lists is dialled.
    case("an_empty_directory_names_nothing_to_dial",
         [], [(1, LIVE), (2, LIVE)], 30, False,
         [(1, "withdrawn"), (2, "withdrawn")]),
]


def version(generation, signed_at):
    return {"generation": generation, "signed_at": signed_at}


HELD = version(5, 1000)
LIST_VERSION_CASES = [
    {"name": "a_drain_in_the_same_second_is_newer", "candidate": version(6, 1000),
     "held": HELD, "is_newer": True},
    {"name": "a_higher_generation_signed_by_a_clock_stepped_back_is_newer",
     "candidate": version(6, 900), "held": HELD, "is_newer": True},
    {"name": "the_same_generation_resigned_later_is_newer", "candidate": version(5, 1001),
     "held": HELD, "is_newer": True},
    {"name": "the_same_list_served_again_is_not_newer", "candidate": HELD,
     "held": HELD, "is_newer": False},
    {"name": "an_older_generation_is_not_newer", "candidate": HELD,
     "held": version(6, 1000), "is_newer": False},
    {"name": "any_list_is_newer_than_none", "candidate": HELD, "held": None,
     "is_newer": True},
]

DOCUMENT = {
    "schema": "list_judge/v1",
    "_comment": (
        "The signed exit list judged over the signed multi-hop directory "
        "(warren-contract warren-discovery candidacy.rs, ListJudge and "
        "ListVersion): for each case, the directory's node keys, the list's "
        "entries with their marks, the list's age in seconds since it was read "
        "from the API (null when the read time is unknown, which believes no "
        "stale mark), whether the list is past its signed expiry, and the "
        "verdict for each key asked about. A case with spell_list_keys \"upper\" "
        "hands its list's keys upper-case to a port that takes keys as text. A key "
        "listed twice is judged by its later entry. candidacy_semantics says what each "
        "verdict lets a selection do. A list carries no stale field on /v1/exits "
        "(v10), where every node reads stale false. Keys are synthetic."
    ),
    "stale_mark_max_age_secs": list_judge_ref.STALE_MARK_MAX_AGE_SECS,
    "candidacy_semantics": list_judge_ref.CANDIDACY_SEMANTICS,
    "cases": CASES,
    "list_version_cases": LIST_VERSION_CASES,
}


def main() -> int:
    for c in CASES:
        got = list_judge_ref.candidacies(c)
        for asked in c["expect"]:
            if got[asked["key_hex"]] != asked["candidacy"]:
                print(f"reference disagrees with {c['name']}: {asked['key_hex'][:2]}")
                return 1
    for c in LIST_VERSION_CASES:
        if list_judge_ref.is_newer(c["candidate"], c["held"]) != c["is_newer"]:
            print(f"reference disagrees with {c['name']}")
            return 1
    out = ROOT / "list_judge_v1.json"
    out.write_text(json.dumps(DOCUMENT, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out.name}: {len(CASES)} cases, {len(LIST_VERSION_CASES)} version cases")
    return 0


if __name__ == "__main__":
    sys.exit(main())
