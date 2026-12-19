"""Check joint plans, historical reads and migration independently of production policy."""

from itertools import product
from pathlib import Path
import random
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory

from check import RESET, call, error_code, publish, scan
from contract import decode, encode
from dependency_planning import production_plan, starting_plan
from fleet import Fleet
from service import Store


def requirement(package, start=None, end=None):
    return {"package": package, "range": {"introduced": start, "fixed": end}}


def release(store, package, value, requirements=(), ecosystem="plain", day=0, status=201):
    return call(store, "/releases", {
        "package": package, "version": value, "ecosystem": ecosystem, "day": day,
        "requires": list(requirements),
    }, "feed", f"release-{ecosystem}-{package}-{value}", status)


def advisory(store, name, package, fixed, severity=85, ecosystem="plain", day=0):
    return call(store, "/advisories", {
        "advisory_id": name, "package": package, "ecosystem": ecosystem, "day": day,
        "severity": severity, "likelihood": 100,
        "ranges": [{"introduced": None, "fixed": fixed}],
    }, "feed", f"advisory-{name}", 201)


def install(store, versions, key, day=0, dep="d", ecosystem="plain"):
    return call(store, f"/deployments/{dep}/scans", {
        "day": day,
        "packages": [{"package": package, "ecosystem": ecosystem, "version": value}
                     for package, value in versions.items()],
    }, "scanner", key)


def plan_for(store, day, slots):
    return call(store, "/plans", {"day": day, "slots": slots}, "ops",
                f"plan-{day}", 201)["plan"]["upgrades"]


def plan_versions(plan):
    return {item["package"]: item["version"] for item in plan}


def bundle_fixture(root):
    store = Store(root / "minimum-bundle.db")
    call(store, "/_test/reset", RESET, status=204)
    release(store, "api", "1.0.0", [requirement("p", end="1.1.0")])
    release(store, "worker", "1.0.0", [requirement("p", end="1.1.0")])
    release(store, "p", "1.0.0")
    release(store, "api", "2.0.0", [requirement("p", "1.1.0")])
    release(store, "worker", "2.0.0", [requirement("p", "1.1.0", "2.0.0")])
    release(store, "p", "1.1.0")
    release(store, "p", "2.0.0")
    release(store, "p", "3.0.0", [requirement("absent")])
    release(store, "broken", "1.0.0", [requirement("different-absent")])
    advisory(store, "P", "p", "1.1.0")
    install(store, {item: "1.0.0" for item in ("api", "worker", "p", "broken")}, "install")
    exposures = call(store, "/exposures", token="ops")["exposures"]
    assert exposures[0]["via"] == ["api", "worker"]
    assert starting_plan(store.fleet, 0, 2) == []
    expected = {"api": "2.0.0", "worker": "2.0.0", "p": "1.1.0"}
    assert plan_versions(starting_plan(store.fleet, 0, 3)) == expected
    assert plan_for(store, 0, 2) == []
    assert plan_versions(plan_for(store, 3, 3)) == expected
    assert call(store, "/exposures", token="ops")["exposures"][0]["version"] == "1.0.0"
    assert error_code(release(store, "self", "1.0.0", [requirement("self")],
                              day=3, status=422)) == "validation_failed"
    assert error_code(release(store, "duplicate", "1.0.0", [
        requirement("p"), requirement("p"),
    ], day=3, status=422)) == "validation_failed"
    store.db.close()

    store = Store(root / "fewest-upgrades.db")
    call(store, "/_test/reset", RESET, status=204)
    release(store, "p", "1.0.0")
    release(store, "p", "1.1.0", [requirement("api", "2.0.0"), requirement("worker", "2.0.0")])
    release(store, "p", "1.2.0", [requirement("api", "2.0.0")])
    for package in ("api", "worker"):
        for value in ("1.0.0", "2.0.0"):
            release(store, package, value)
    advisory(store, "P", "p", "1.1.0")
    install(store, {item: "1.0.0" for item in ("api", "worker", "p")}, "install")
    assert plan_versions(starting_plan(store.fleet, 0, 3)) == {"p": "1.2.0", "api": "2.0.0"}
    store.db.close()
    print("Three-package atomic fix, slot exhaustion, missing requirements, and minimum-bundle reference passed")


def shared_bundle_fixture(root):
    store = Store(root / "shared-bundles.db")
    call(store, "/_test/reset", RESET, status=204)
    for value in ("1.0.0", "2.0.0"):
        release(store, "p", value, ecosystem="wren")
    release(store, "api", "1.0.0", [requirement("p", end="2.0.0")], ecosystem="wren")
    release(store, "api", "2.0.0", [requirement("p", "2.0.0")], ecosystem="wren")
    advisory(store, "P", "p", "2.0.0", ecosystem="wren")
    for dep in ("d", "z"):
        install(store, {"p": "1.0.0+scan", "api": "1.0.0"}, dep, dep=dep, ecosystem="wren")
    assert plan_for(store, 0, 1) == []
    result = plan_for(store, 7, 2)
    assert len(result) == 4
    assert {(item["package"], item["version"]) for item in result} == {
        ("api", "2.0.0"), ("p", "2.0.0"),
    }
    store.db.close()
    print("Two atomic bundles across deployments shared exactly two slots")


def compare_bundles(root):
    losses = {}
    for policy in ("starting", "production"):
        store = Store(root / f"compare-bundles-{policy}.db")
        call(store, "/_test/reset", RESET, status=204)
        for value in ("1.0.0", "1.1.0", "1.2.0"):
            release(store, "p", value)
        release(store, "api", "1.0.0", [requirement("p", end="1.1.0")])
        release(store, "api", "2.0.0", [requirement("p", "1.1.0")])
        advisory(store, "A", "p", "1.1.0", 90)
        advisory(store, "B", "p", "1.2.0", 80)
        install(store, {"api": "1.0.0", "p": "1.0.0"}, "install")
        upgrades = (starting_plan(store.fleet, 0, 2) if policy == "starting"
                    else plan_for(store, 0, 2))
        versions = plan_versions(upgrades)
        assert versions == {
            "api": "2.0.0", "p": "1.1.0" if policy == "starting" else "1.2.0",
        }
        install(store, versions, "patch")
        total = call(store, "/summary", token="ops")["risk"]
        for day in range(1, 90):
            plan_for(store, day, 0)
            total += call(store, "/summary", token="ops")["risk"]
        losses[policy] = total
        store.db.close()
    assert losses == {"starting": 78240, "production": 0}, losses
    print(f"90-day dependency-bundle fixture loss: starting {losses['starting']}, production {losses['production']}")


def historical_fixture(root):
    path = root / "history.db"
    store = Store(path)
    call(store, "/_test/reset", RESET, status=204)
    release(store, "p", "1.0.0", [requirement("loop")])
    release(store, "loop", "1.0.0", [requirement("p")])
    release(store, "api", "1.0.0", [requirement("loop", "2.0.0")])
    release(store, "worker", "1.0.0", [requirement("p")])
    release(store, "p", "2.0.0")
    advisory(store, "A", "p", "2.0.0", 90)
    install(store, {"p": "1.0.0", "loop": "1.0.0"}, "cycle")
    install(store, {"p": "1.0.0", "loop": "1.0.0", "api": "1.0.0", "worker": "1.0.0"}, "roots", 1)
    call(store, "/deployments/d/changes", {"day": 1, "criticality": 5, "windows": [6]},
         "ops", "day-one-change")
    call(store, "/advisories/A/exploited", {"day": 3}, "feed", "flag")
    install(store, {"p": "2.0.0"}, "close", 3)
    install(store, {"p": "1.0.0"}, "reopen", 3)
    install(store, {"p": "2.0.0"}, "close-for-good", 14)
    assert call(store, "/exposures", token="ops")["exposures"] == []
    snapshot = call(store, "/_test/export")
    store.db.close()

    def verify(current):
        rows = {
            day: call(current, f"/exposures?as_of={day}", token="ops")["exposures"][0]
            for day in (0, 1, 2, 3, 11)
        }
        assert rows[0]["via"] == []
        assert rows[1]["via"] == rows[2]["via"] == ["api", "worker"]
        assert rows[0]["opened_day"] == rows[2]["opened_day"] == 0
        assert rows[2]["exploited"] is False and rows[3]["exploited"] is True
        assert rows[3]["opened_day"] == 3 and rows[3]["fix_by"] == 10 and rows[3]["via"] == ["p"]
        assert rows[11]["overdue"] is True
        assert call(current, "/summary?as_of=0", token="ops")["risk"] == 270
        assert call(current, "/summary?as_of=2", token="ops")["risk"] == 450
        assert call(current, "/summary?as_of=10", token="ops")["risk"] == 4500
        assert call(current, "/summary?as_of=11", token="ops")["risk"] == 22500
        historic = call(current, "/deployments/d?as_of=2", token="team")["deployment"]
        assert historic["windows"] == [6] and historic["last_scan_day"] == 1
        assert len(historic["packages"]) == 4
        assert call(current, "/deployments/d?as_of=0", token="ops")["deployment"]["criticality"] == 3
        error = call(current, "/exposures?limit=0&after=bad&as_of=bad", token="ops", status=422)
        assert "limit" in error["error"]["message"]
        error = call(current, "/exposures?after=bad&as_of=bad", token="ops", status=422)
        assert "after" in error["error"]["message"]
        for query in ("-1", "15", "1.0", "", "1&as_of=2"):
            assert error_code(call(current, f"/summary?as_of={query}", token="ops",
                                   status=422)) == "validation_failed"

    store = Store(path)
    verify(store)
    copy = Store(root / "history-copy.db", store.transfer_key)
    call(copy, "/_test/import", snapshot, status=204)
    verify(copy)
    copy.db.close()
    store.db.close()
    print("End-of-day views retained cycles, unchecked graph edges, reopenings, gaps, and risk after restart/import")


def migrate_stage_two(root, stage_two):
    key = secrets.token_bytes(32)
    program = """
from pathlib import Path
import sys
from check import RESET, call, publish
from service import Store
from contract import encode
store = Store(Path(sys.argv[1]), bytes.fromhex(sys.stdin.readline().strip()))
call(store, '/_test/reset', RESET, status=204)
for package, vals in [('p',['1','2']),('app',['1'])]:
    for value in vals:
        call(store, '/releases', {'ecosystem':'heron','package':package,'version':value,
                                 'day':0}, 'feed', package+value, 201)
call(store, '/advisories', {'ecosystem':'heron','package':'p','ranges':[{'introduced':None,
     'fixed':'2'}],'severity':85,'likelihood':1,'day':0,'advisory_id':'P'}, 'feed', 'adv', 201)
call(store, '/deployments/d/scans', {'day':3,'packages':[
     {'ecosystem':'heron','package':'p','version':'1.0'},
     {'ecosystem':'heron','package':'app','version':'1'}]}, 'scanner', 'scan')
call(store, '/plans', {'day':3,'slots':0}, 'ops', 'old-plan', 201)
sys.stdout.buffer.write(encode(call(store, '/_test/export')))
"""
    exported = subprocess.run(
        [sys.executable, "-c", program, str(root / "accepted-stage-two.db")], cwd=stage_two,
        check=True, input=key.hex().encode() + b"\n", capture_output=True,
    ).stdout
    document = decode(exported)
    path = root / "stage-two-migration.db"
    store = Store(path, key)
    call(store, "/_test/import", document, status=204)
    expected = {(tuple(event[0]), event[1]): encode(event[-1]) for event in document["state"]["events"]}
    original = call(store, "/releases", {
        "day": 0, "ecosystem": "heron", "package": "p", "version": "2",
    }, "feed", "p2", 201, raw_response=True)
    assert original == expected[("feed", ""), "p2"]
    historical = call(store, "/exposures?as_of=3&ecosystem=heron", token="ops")["exposures"]
    assert historical[0]["via"] == ["p"] and historical[0]["version"] == "1.0"
    assert call(store, "/summary?as_of=2", token="ops", status=422)["error"]["code"] == "validation_failed"
    assert plan_for(store, 7, 1) == [
        {"deployment_id": "d", "ecosystem": "heron", "package": "p", "version": "2"},
    ]
    round_trip = call(store, "/_test/export")
    store.db.close()

    def verify(destination):
        assert call(destination, "/summary?as_of=3", token="ops")["day"] == 3
        for route in ("/summary", "/exposures", "/deployments/d"):
            assert call(destination, f"{route}?as_of=0", token="ops",
                        status=422)["error"]["code"] == "validation_failed"
        assert call(destination, "/plans", {"day": 3, "slots": 0}, "ops", "old-plan", 201,
                    raw_response=True) == expected[("ops", ""), "old-plan"]

    store = Store(path, key)
    verify(store)
    destination = Store(root / "stage-three-roundtrip.db", key)
    call(destination, "/_test/import", round_trip, status=204)
    verify(destination)
    round_trip["state"]["floors"]["as_of"] = 0
    call(destination, "/_test/import", round_trip, status=422)
    verify(destination)
    wrong_key = Store(root / "wrong-key.db")
    call(wrong_key, "/_test/import", document, status=422)
    for current in (store, destination, wrong_key):
        current.db.close()
    print("Real Stage 2 migration preserved exact replies, independently upgradeable releases, and the durable history floor")


def oracle_checks():
    randomizer = random.Random(731)
    packages = ("a", "b", "c", "d")
    for case in range(100):
        fleet = Fleet(RESET)
        constraints = {}
        def add(action, target, body, response):
            fleet.apply((["feed", ""], "", "", action, target, body, 201, response))

        for source in packages:
            for value in range(3):
                allowed = {}
                for target in (*packages, "absent"):
                    if target != source and randomizer.random() < .22:
                        start = randomizer.randrange(3)
                        end = randomizer.randrange(start + 1, 4)
                        allowed[target] = (start, end)
                constraints[source, value] = allowed
                add("release", None, {
                    "package": source, "version": f"1.0.{value}", "day": 0,
                    "requires": [requirement(target, f"1.0.{start}", f"1.0.{end}")
                                 for target, (start, end) in allowed.items()],
                }, {})
        vulnerable = set(randomizer.sample(packages, 2))
        for source in vulnerable:
            add("advisory", None, {"package": source, "advisory_id": source, "day": 0}, {
                "advisory": {"package": source, "advisory_id": source, "severity": 80,
                             "exploited_day": None, "ranges": [requirement(source, end="1.0.1")["range"]]},
            })
        add("scan", "d", {
            "day": 0, "packages": [{"package": source, "version": "1.0.0"} for source in packages],
        }, {})

        def legal(assignment, capacity):
            if sum(value > 0 for value in assignment.values()) > capacity:
                return False
            for source, value in assignment.items():
                for target, (start, end) in constraints[source, value].items():
                    other = assignment.get(target)
                    if (value or other) and (other is None or not start <= other < end):
                        return False
            return True

        def check_result(result, slots):
            selected = {item["package"]: int(item["version"][-1]) for item in result}
            assert len(selected) == len(result) and legal(
                {source: selected.get(source, 0) for source in packages}, slots
            ), (case, slots, result)
            if len(result) < slots:
                for choices in product(range(3), repeat=len(packages)):
                    assignment = dict(zip(packages, choices))
                    if any(assignment[source] != value for source, value in selected.items()):
                        continue
                    if legal(assignment, slots):
                        assert not any(assignment[source] and source not in selected
                                       for source in vulnerable), (case, slots, result, assignment)

        for slots in (1, 2, 4):
            check_result(starting_plan(fleet, 0, slots), slots)
            check_result(production_plan(fleet, 0, slots), slots)
    print("100 generated dependency graphs matched exhaustive legality and rule-4 checks for both policies")


if __name__ == "__main__":
    with TemporaryDirectory() as temp:
        root = Path(temp)
        bundle_fixture(root)
        shared_bundle_fixture(root)
        compare_bundles(root)
        historical_fixture(root)
        oracle_checks()
        if len(sys.argv) == 2:
            migrate_stage_two(root, Path(sys.argv[1]).resolve())
