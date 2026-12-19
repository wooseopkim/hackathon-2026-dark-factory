"""Exercise Stage 4 revisions, knowledge prefixes, accepted risk and migration."""

from pathlib import Path
import random
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory

from check import RESET, call, error_code
from check_stage3 import advisory, install, plan_for, plan_versions, release
from contract import decode, encode
from dependency_planning import starting_plan
from service import Store


def ranges(first, fixed):
    return [{"introduced": first, "fixed": fixed}]


def amend(store, day, key, status=200, **fields):
    return call(store, "/advisories/A/amendments", {"day": day, **fields}, "feed", key, status)


def exposure(store, query=""):
    result = call(store, "/exposures?deployment_id=d" + query, token="ops")
    return result["exposures"][0] if result["exposures"] else None


def accept(store, aid, day, until, key, token="team", status=201):
    return call(store, "/acceptances", {
        "deployment_id": "d", "advisory_id": aid, "day": day, "until": until,
    }, token, key, status)


def revisions(root):
    store = Store(root / "revisions.db")
    call(store, "/_test/reset", RESET, status=204)
    release(store, "p", "1.0.0")
    release(store, "p", "2.0.0")
    published = advisory(store, "A", "p", "2.0.0", 70, day=2)["advisory"]
    assert published["amended_day"] is None and published["withdrawn_day"] is None
    install(store, {"p": "1.0.0"}, "start", 3)
    assert exposure(store)["fix_by"] == 33
    assert error_code(call(store, "/advisories/A/exploited", {"day": 4, "since": 1},
                           "feed", "early", 409)) == "before_publication"
    assert error_code(call(store, "/advisories/A/exploited", {"day": 4, "since": 5},
                           "feed", "bad-since", 422)) == "validation_failed"
    assert call(store, "/summary", token="ops")["day"] == 3
    revised = amend(store, 11, "raise", severity=92)["advisory"]
    assert revised["amended_day"] == 11 and revised["severity"] == 92
    assert exposure(store)["opened_day"] == 3 and exposure(store)["fix_by"] == 10
    assert exposure(store)["overdue"] and exposure(store, "&as_of=10")["fix_by"] == 33

    amend(store, 12, "remove", ranges=ranges("2.0.0", None))
    assert exposure(store) is None
    install(store, {"p": "2.0.0"}, "late", 10)
    assert exposure(store)["opened_day"] == 12
    assert exposure(store, "&as_of=10") is None
    assert exposure(store, "&as_of=10&known=11")["opened_day"] == 3
    assert exposure(store, "&as_of=10&known=12") is None

    flag = call(store, "/advisories/A/exploited", {"day": 20, "since": 5},
                "feed", "flag")["advisory"]
    assert flag["exploited_day"] == 5
    assert exposure(store, "&as_of=9")["exploited"] is True
    assert exposure(store, "&as_of=9&known=12")["exploited"] is False
    # Two changes on one day close and reopen the same deployment/advisory pair.
    amend(store, 20, "same-day-close", ranges=ranges(None, "2.0.0"))
    amend(store, 20, "same-day-open", ranges=ranges("2.0.0", None), severity=39)
    assert exposure(store)["opened_day"] == 20 and exposure(store)["fix_by"] == 200
    assert exposure(store, "&as_of=19")["opened_day"] == 12
    assert exposure(store, "&as_of=19")["fix_by"] == 19
    withdrawn = call(store, "/advisories/A/withdrawal", {"day": 21}, "feed", "withdraw")["advisory"]
    assert withdrawn["withdrawn_day"] == 21 and withdrawn["amended_day"] == 20
    assert exposure(store) is None and exposure(store, "&as_of=20")["opened_day"] == 20
    for route, fields in (
        ("withdrawal", {}), ("amendments", {"severity": 50}), ("exploited", {}),
    ):
        failure = call(store, f"/advisories/A/{route}", {"day": 21, **fields},
                       "feed", "rejected-" + route, 409)
        assert error_code(failure) == "withdrawn"
    assert amend(store, 11, "raise", severity=92)["advisory"] == revised
    store.db.close()
    print("Amendments, severity-dependent deadlines, same-day reopening, late flags and withdrawals passed")


def late_scans(root):
    path = root / "late-scans.db"
    store = Store(path)
    call(store, "/_test/reset", RESET, status=204)
    release(store, "p", "1.0.0")
    release(store, "p", "2.0.0")
    advisory(store, "A", "p", "2.0.0", 90)
    install(store, {"p": "1.0.0"}, "day-0")
    install(store, {"p": "1.0.0"}, "day-4", 4)
    install(store, {"p": "1.0.0"}, "day-7", 7)
    plan_for(store, 10, 0)
    reply = install(store, {"p": "2.0.0"}, "late-day-4", 4)["deployment"]
    assert reply["last_scan_day"] == 7 and reply["packages"][0]["version"] == "1.0.0"
    assert exposure(store, "&as_of=4") is None
    assert exposure(store, "&as_of=4&known=9")["opened_day"] == 0
    assert exposure(store, "&as_of=4&known=10") is None
    assert exposure(store)["opened_day"] == 7
    assert install(store, {"p": "1.0.0"}, "reopen-day-4", 4)["deployment"] == reply
    assert exposure(store)["opened_day"] == 4
    assert exposure(store, "&as_of=4&known=9")["opened_day"] == 0
    plan_for(store, 18, 0)
    install(store, {"p": "2.0.0"}, "limit-day-4", 4)
    assert exposure(store, "&as_of=5") is None
    assert exposure(store, "&as_of=5&known=17")["opened_day"] == 4
    stale = call(store, "/deployments/d/scans", {"day": 3, "packages": []},
                 "scanner", "too-old", 409)
    assert error_code(stale) == "stale_time"
    assert call(store, "/deployments/d?as_of=5", token="team")["deployment"]["packages"][0][
        "version"] == "2.0.0"
    assert call(store, "/deployments/d?as_of=5", token="team")["deployment"]["last_scan_day"] == 4
    for query in ("known=18", "as_of=7&known=19", "as_of=7&known=6", "as_of=7&known=10&known=11"):
        assert error_code(call(store, f"/summary?{query}", token="ops", status=422)) == "validation_failed"
    error = call(store, "/exposures?after=broken&as_of=broken&known=broken", token="ops", status=422)
    assert "after" in error["error"]["message"]
    error = call(store, "/exposures?as_of=broken&known=broken", token="ops", status=422)
    assert "as_of" in error["error"]["message"]

    snapshot = call(store, "/_test/export")
    key = store.transfer_key
    store.db.close()
    restored = Store(path)
    imported = Store(root / "late-scan-import.db", key)
    call(imported, "/_test/import", snapshot, status=204)
    for current in (restored, imported):
        assert install(current, {"p": "2.0.0"}, "late-day-4", 4)["deployment"] == reply
        assert exposure(current, "&as_of=5&known=17")["opened_day"] == 4
        assert exposure(current)["opened_day"] == 7
        assert call(current, "/summary", token="ops")["day"] == 18
        current.db.close()
    print("14-day scan window, receipt prefixes, same-day order, historical deployments, and durability passed")


def risk_acceptances(root):
    store = Store(root / "acceptances.db")
    call(store, "/_test/reset", RESET, status=204)
    for package in ("p", "q"):
        for version in ("1.0.0", "2.0.0"):
            release(store, package, version)
    advisory(store, "A", "p", "2.0.0", 95)
    advisory(store, "B", "q", "2.0.0", 70)
    install(store, {"p": "1.0.0", "q": "1.0.0"}, "initial")
    call(store, "/advisories/A/exploited", {"day": 8}, "feed", "exploit")
    assert exposure(store)["overdue"]
    assert error_code(accept(store, "A", 8, 14, "forbidden-team", "other-token", 404)) == "not_found"
    unknown = accept(store, "missing", 8, 14, "no-exposure", "ops", 409)
    assert error_code(unknown) == "not_exposed"
    acceptance = accept(store, "A", 8, 14, "correct")
    assert acceptance == {"acceptance": {"deployment_id": "d", "advisory_id": "A", "from": 8, "until": 14}}
    accept(store, "A", 9, 12, "shorter")
    current = exposure(store)
    assert current["accepted_until"] == 14 and not current["overdue"] and current["exploited"]
    assert call(store, "/summary", token="ops") == {
        "day": 9, "open_exposures": 2, "overdue": 0, "exploited_open": 1, "risk": 210,
    }
    assert exposure(store, "&as_of=7")["accepted_until"] is None
    assert exposure(store, "&as_of=8")["accepted_until"] == 14
    assert plan_versions(starting_plan(store.fleet, 10, 1)) == {"q": "2.0.0"}
    assert plan_versions(plan_for(store, 10, 1)) == {"q": "2.0.0"}
    # The attempt failed, so the next plan still includes q.
    assert plan_versions(plan_for(store, 14, 1)) == {"q": "2.0.0"}
    assert call(store, "/summary?as_of=14", token="ops")["open_exposures"] == 2
    install(store, {"p": "2.0.0", "q": "2.0.0"}, "close", 14)
    install(store, {"p": "1.0.0", "q": "2.0.0"}, "reopen", 14)
    assert exposure(store)["accepted_until"] == 14
    assert exposure(store)["opened_day"] == 14
    assert starting_plan(store.fleet, 14, 3) == []
    accept(store, "A", 14, 17, "extension", "ops")
    assert plan_for(store, 17, 3) == []
    assert plan_versions(plan_for(store, 21, 1)) == {"p": "2.0.0"}
    assert exposure(store)["accepted_until"] is None
    assert accept(store, "A", 8, 14, "correct") == acceptance
    store.db.close()
    print("Accepted risk is inclusive, suppresses weights and overdue, and leaves failed plan upgrades uninstalled")


def accepted_support(root):
    store = Store(root / "acceptance-support.db")
    call(store, "/_test/reset", RESET, status=204)
    release(store, "p", "1.0.0")
    release(store, "p", "2.0.0")
    release(store, "q", "1.0.0")
    call(store, "/releases", {
        "day": 0, "package": "q", "version": "2.0.0",
        "requires": [{"package": "p", "range": {"introduced": "2.0.0", "fixed": None}}],
    }, "feed", "release-q-support", 201)
    advisory(store, "A", "p", "2.0.0", 95)
    advisory(store, "B", "q", "2.0.0", 75)
    install(store, {"p": "1.0.0", "q": "1.0.0"}, "initial")
    accept(store, "A", 0, 20, "accept-support")
    expected = {"p": "2.0.0", "q": "2.0.0"}
    assert plan_versions(starting_plan(store.fleet, 0, 2)) == expected
    assert plan_versions(plan_for(store, 0, 2)) == expected
    store.db.close()
    print("An accepted exposure can be upgraded to support a required bundle")


def compare_policies(root):
    losses = {}
    for policy in ("starting", "production"):
        store = Store(root / f"quarter-{policy}.db")
        call(store, "/_test/reset", RESET, status=204)
        for version in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
            release(store, "p", version)
        advisory(store, "A", "p", "1.1.0", 90)
        advisory(store, "B", "p", "1.2.0", 80)
        advisory(store, "X", "p", "1.3.0", 100)
        install(store, {"p": "1.0.0"}, "base")
        accept(store, "X", 0, 89, "accepted-quarter")
        proposed = (starting_plan(store.fleet, 0, 1) if policy == "starting"
                    else plan_for(store, 0, 1))
        versions = plan_versions(proposed)
        assert versions == {"p": "1.1.0" if policy == "starting" else "1.2.0"}
        install(store, versions, "execute")
        total = call(store, "/summary", token="ops")["risk"]
        for day in range(1, 90):
            plan_for(store, day, 0)
            total += call(store, "/summary", token="ops")["risk"]
        losses[policy] = total
        store.db.close()
    assert losses == {"starting": 78240, "production": 0}, losses
    print(f"Matched 90-day accepted-risk fixture loss: starting {losses['starting']}, production {losses['production']}")


def migrate_stage_three(root, stage_three):
    key = secrets.token_bytes(32)
    program = """
from pathlib import Path
import sys
from check import call, seed, scan
from contract import encode
from service import Store
store = Store(Path(sys.argv[1]), bytes.fromhex(sys.stdin.readline().strip()))
seed(store)
scan(store, '1.0.0', 3, 'new-scan')
call(store, '/plans', {'day':10,'slots':1}, 'ops', 'old-plan', 201)
scan(store, None, 9, 'old-stale', 409)
sys.stdout.buffer.write(encode(call(store, '/_test/export')))
"""
    exported = subprocess.run(
        [sys.executable, "-c", program, str(root / "accepted-stage-three.db")], cwd=stage_three,
        input=key.hex().encode() + b"\n", capture_output=True, check=True,
    ).stdout
    document = decode(exported)
    path = root / "migration.db"
    store = Store(path, key)
    call(store, "/_test/import", document, status=204)
    before = call(store, "/advisories/A", token="ops")["advisory"]
    assert before["amended_day"] is None and before["withdrawn_day"] is None
    outcomes = {(event[0][0], event[1]): encode(event[-1]) for event in document["state"]["events"]}
    assert call(store, "/advisories/A", token="ops")["advisory"]["exploited_day"] is None
    assert call(store, "/plans", {"day": 10, "slots": 1}, "ops", "old-plan", 201,
                raw_response=True) == outcomes["ops", "old-plan"]
    assert call(store, "/deployments/d/scans", {"day": 9, "packages": []}, "scanner", "old-stale",
                409, raw_response=True) == outcomes["scanner", "old-stale"]
    assert call(store, "/deployments/d/scans", {"day": 3, "packages": [
        {"package": "p", "version": "1.0.0"},
    ]}, "scanner", "new-scan", raw_response=True) == outcomes["scanner", "new-scan"]
    for status, day in ((409, 9), (200, 10)):
        call(store, "/deployments/d/scans", {"day": day, "packages": []}, "scanner",
             f"new-at-{day}", status)
    plan_for(store, 14, 0)
    round_trip = call(store, "/_test/export")
    assert round_trip["state"]["floors"] == {"as_of": 0, "known": 10, "scan": 10}
    store.db.close()

    def verify(current):
        assert call(current, "/summary?as_of=2", token="ops")["open_exposures"] == 2
        call(current, "/summary?as_of=2&known=9", token="ops", status=422)
        assert call(current, "/summary?as_of=2&known=10", token="ops")["open_exposures"] == 2
        assert error_code(call(current, "/deployments/d/scans", {"day": 8, "packages": []},
                               "scanner", "after-copy-floor", 409)) == "stale_time"

    reopened = Store(path, key)
    second = Store(root / "migration-round-trip.db", key)
    unrelated = Store(root / "wrong-key.db")
    verify(reopened)
    call(second, "/_test/import", round_trip, status=204)
    verify(second)
    round_trip["state"]["floors"]["known"] = 0
    call(second, "/_test/import", round_trip, status=422)
    verify(second)
    call(unrelated, "/_test/import", document, status=422)
    for current in (reopened, second, unrelated):
        current.db.close()
    print("Authentic Stage 3 migration preserved byte-exact old responses, scan/known floors, and earlier as_of reads")


def reference(events, as_of, known):
    prefix = []
    for item in events:
        if known is not None and item[0] > known:
            break
        prefix.append(item)
    installed = False
    interval = None
    opened = None
    for event_day, _, action, value in sorted(prefix):
        if event_day > as_of:
            break
        if action == "scan":
            installed = value
        elif action == "revise":
            interval = value
        if installed and interval is not None:
            if opened is None:
                opened = event_day
        else:
            opened = None
    since = next((value for _, _, action, value in prefix if action == "flag"), None)
    if opened is None:
        return None
    return opened, opened + interval, since is not None and since <= as_of


def knowledge_oracle(root):
    rng = random.Random(490)
    for trial in range(12):
        store = Store(root / f"oracle-{trial}.db")
        call(store, "/_test/reset", RESET, status=204)
        release(store, "p", "1.0.0")
        advisory(store, "A", "p", "2.0.0", 90)
        events = [(0, 0, "revise", 7)]

        def append(day, action, value):
            events.append((day, len(events), action, value))

        for day in range(0, 21, 2):
            enabled = rng.choice((True, False))
            severity = rng.choice((75, 95))
            amend(store, day, f"change-{day}", severity=severity,
                  ranges=ranges(None, "2.0.0") if enabled else ranges("2.0.0", None))
            append(day, "revise", (7 if severity >= 90 else 30) if enabled else None)
            for sequence in range(3):
                effective = rng.randint(max(0, day - 14), day)
                present = rng.choice((True, False))
                install(store, {"p": "1.0.0"} if present else {}, f"scan-{day}-{sequence}", effective)
                append(effective, "scan", present)
            if day == 12:
                since = rng.randint(0, 12)
                call(store, "/advisories/A/exploited", {"day": day, "since": since},
                     "feed", "flag")
                append(day, "flag", since)
        for day in range(21):
            for known in (None, day, rng.randint(day, 20), 20):
                suffix = "" if known is None else f"&known={known}"
                actual = exposure(store, f"&as_of={day}{suffix}")
                view = None if actual is None else (actual["opened_day"], actual["fix_by"],
                                                     actual["exploited"])
                assert view == reference(events, day, known), (trial, day, known, view)
        store.db.close()
    print("Twelve randomized receipt logs matched independent chronological replay at 1,008 history and knowledge points")


if __name__ == "__main__":
    with TemporaryDirectory() as temp:
        root = Path(temp)
        revisions(root)
        late_scans(root)
        risk_acceptances(root)
        accepted_support(root)
        compare_policies(root)
        knowledge_oracle(root)
        if len(sys.argv) == 2:
            migrate_stage_three(root, Path(sys.argv[1]).resolve())
