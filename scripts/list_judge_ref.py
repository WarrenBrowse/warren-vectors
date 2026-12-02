"""Reference implementation of the list judge v1 (warren-contract
warren-discovery `candidacy.rs`, `ListJudge` and `ListVersion`), with the
standard library only. `gen_list_judge_v1.py` writes `list_judge_v1.json`
from it, and `validate_vectors.py` recomputes every expectation of that file
with it.

The rule, for a signed exit list judged over the signed multi-hop directory
at a known age:
- a node listed drained or weighted to zero is withdrawn while the list's
  signature holds;
- a node listed stale is withdrawn while the list is younger than
  STALE_MARK_MAX_AGE_SECS and at least half of the directory's fleet is
  listed fresh, and unknown otherwise;
- a node the directory names and the list does not carry is withdrawn while
  at least half of the fleet is listed fresh, whatever the list's age and
  after its expiry too, and unknown otherwise (the stall shape);
- a key the directory does not name is withdrawn;
- a list past its signed expiry withdraws nothing it lists.
The fleet is the directory's distinct keys, a node listed drained or weighted
to zero left out and an absent one counted.
"""

STALE_MARK_MAX_AGE_SECS = 600

# What each verdict lets a selection do: dial with no session, and leave a
# working fallback for the node (a pinned client's return).
CANDIDACY_SEMANTICS = {
    "candidate": {"may_dial": True, "serves_a_return": True},
    "unknown": {"may_dial": True, "serves_a_return": False},
    "withdrawn": {"may_dial": False, "serves_a_return": False},
}


def _serves(marks: dict) -> bool:
    return bool(marks["active"]) and marks["weight"] > 0


def candidacies(case: dict) -> dict:
    """The verdict for every key asked about in `case`, keyed by hex.

    `case` carries `directory_keys_hex`, `list` (entries with `key_hex`,
    `active`, `weight`, `stale`), `list_age_secs` (None when the read time is
    unknown), `list_expired`, and `expect` (entries with `key_hex`).
    """
    listed = {entry["key_hex"]: entry for entry in case["list"]}
    listings = {}
    for key in case["directory_keys_hex"]:
        listings[key] = listed.get(key)
    fleet = 0
    fresh = 0
    for marks in listings.values():
        if marks is None:
            fleet += 1
        elif _serves(marks):
            fleet += 1
            if not marks["stale"]:
                fresh += 1
    most_fleet_fresh = fresh > 0 and fresh * 2 >= fleet
    age = case["list_age_secs"]
    stale_believed = age is not None and age < STALE_MARK_MAX_AGE_SECS and most_fleet_fresh
    list_withdraws = not case["list_expired"]

    out = {}
    for asked in case["expect"]:
        key = asked["key_hex"]
        if key not in listings:
            verdict = "withdrawn"
        elif listings[key] is None:
            verdict = "withdrawn" if most_fleet_fresh else "unknown"
        elif not list_withdraws:
            verdict = "candidate"
        elif not _serves(listings[key]):
            verdict = "withdrawn"
        elif not listings[key]["stale"]:
            verdict = "candidate"
        else:
            verdict = "withdrawn" if stale_believed else "unknown"
        out[key] = verdict
    return out


def is_newer(candidate: dict, held) -> bool:
    """Whether a list of version `candidate` replaces the one `held` (None
    when none is held): generation first, signing time second."""
    if held is None:
        return True
    return (candidate["generation"], candidate["signed_at"]) > (
        held["generation"],
        held["signed_at"],
    )
