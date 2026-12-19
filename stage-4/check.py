"""Run Stage 4 contract checks without a network socket."""

from concurrent.futures import ThreadPoolExecutor
from email.message import Message
from html.parser import HTMLParser
from io import BytesIO
from pathlib import Path
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory

from contract import decode, encode
from dependency_planning import starting_plan
from service import Handler, Store
from versions import version_key


class Wire(Handler):
    """Run the same HTTP parser and response writer over byte streams."""

    def setup(self):
        self.rfile = BytesIO(self.request)
        self.wfile = BytesIO()

    def finish(self):
        pass


def call(store, path, body=None, token=None, key=None, status=200, *, raw_response=False):
    method = "GET" if body is None else "POST"
    raw = b"" if body is None else encode(body)
    headers = Message()
    headers["Host"] = "localhost"
    headers["Connection"] = "close"
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if key is not None:
        headers["Idempotency-Key"] = key
    if body is not None:
        headers["Content-Length"] = str(len(raw))
    request = f"{method} {path} HTTP/1.1\r\n".encode() + headers.as_bytes().replace(
        b"\n", b"\r\n"
    ) + raw
    server = type("TestServer", (), {"store": store})()
    response = Wire(request, ("127.0.0.1", 12345), server).wfile.getvalue()
    head, _, payload = response.partition(b"\r\n\r\n")
    observed = int(head.split(b" ", 2)[1])
    assert observed == status, (path, status, observed, payload)
    return payload if raw_response else (decode(payload) if payload else None)


RESET = {
    "teams": [{"team_id": "t", "token": "team"}, {"team_id": "other", "token": "other-token"}],
    "deployments": [
        {"deployment_id": "d", "team_id": "t", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "z", "team_id": "other", "criticality": 2, "windows": [0]},
    ],
    "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops",
}


def release(store, version, day=0, key=None, token="feed", status=201):
    return call(
        store, "/releases", {"day": day, "package": "p", "version": version},
        token, key or version, status,
    )


def publish(store, advisory_id, fixed, severity, introduced="1.0.0"):
    return call(store, "/advisories", {
        "day": 0, "advisory_id": advisory_id, "package": "p", "severity": severity,
        "likelihood": 120, "ranges": [{"introduced": introduced, "fixed": fixed}],
    }, "feed", advisory_id, 201)


def scan(store, version, day, key, status=200):
    packages = [] if version is None else [{"package": "p", "version": version}]
    return call(store, "/deployments/d/scans", {"day": day, "packages": packages},
                "scanner", key, status)


def error_code(response):
    return response["error"]["code"]


def seed(store):
    call(store, "/_test/reset", RESET, status=204)
    for version in ("1.0.0", "1.1.0", "1.2.0"):
        release(store, version)
    publish(store, "A", "1.1.0", 90)
    publish(store, "B", "1.2.0", 80)
    scan(store, "1.0.0", 0, "scan")


def check_contract(root):
    path = root / "fleet.db"
    store = Store(path)
    assert call(store, "/health") == {"status": "ok"}
    seed(store)

    changes = "/deployments/d/changes"
    assert error_code(call(store, changes, {}, status=401)) == "unauthenticated"
    assert error_code(call(store, changes, {}, "team", status=403)) == "forbidden"
    assert error_code(call(store, "/deployments/no/changes", {}, "ops", status=404)) == "not_found"
    assert error_code(call(store, changes, {"day": True}, "ops", status=422)) == "validation_failed"
    assert error_code(call(store, "/deployments/d", token="other-token", status=404)) == "not_found"
    assert error_code(release(store, "01.1.0", status=422)) == "validation_failed"
    first = call(store, "/exposures?limit=1", token="team")
    assert first["has_more"] and first["exposures"][0]["advisory_id"] == "A"
    page = call(store, "/exposures?after=d/A", token="team")
    assert not page["has_more"] and page["exposures"][0]["advisory_id"] == "B"

    assert error_code(scan(store, "8.0.0", 8, "refusal", 409)) == "unknown_release"
    assert call(store, "/summary", token="ops")["day"] == 0
    release(store, "8.0.0", 1)
    call(store, "/advisories/A/exploited", {"day": 1}, "feed", "flag")
    call(store, changes, {"day": 8, "criticality": 5}, "ops", "change")
    assert call(store, "/summary", token="ops") == {
        "day": 8, "open_exposures": 2, "overdue": 1, "exploited_open": 1, "risk": 22900,
    }
    assert error_code(scan(store, "8.0.0", 8, "refusal", 409)) == "unknown_release"
    assert error_code(release(store, "8.0.1", 7, "stale", status=409)) == "stale_time"
    assert error_code(scan(store, "1.0.0", 8, "refusal", 409)) == "idempotency_key_reuse"
    assert call(store, "/tokens", {"day": 8, "role": "feed", "token": "rotated"},
                "ops", "rotate") == {"token": {"day": 8, "role": "feed"}}
    assert error_code(release(store, "1.1.0", token="feed", status=401)) == "unauthenticated"
    assert release(store, "1.1.0", token="rotated")["release"]["day"] == 0

    scan(store, "1.1.0", 8, "second-scan")
    still_open = call(store, "/exposures", token="ops")["exposures"]
    assert [(item["advisory_id"], item["opened_day"], item["fix_by"]) for item in still_open] == [
        ("B", 0, 30)
    ]
    scan(store, None, 9, "empty")
    scan(store, "1.0.0", 9, "reopen")
    reopened = call(store, "/exposures", token="ops")["exposures"]
    assert [(item["opened_day"], item["fix_by"]) for item in reopened] == [(9, 16), (9, 39)]
    assert error_code(call(store, "/tokens", {"day": 9, "team_id": "t", "token": "feed"},
                           "ops", "old-token", 409)) == "token_taken"

    def race(_):
        return release(store, "2.0.0", 9, token="rotated")

    with ThreadPoolExecutor(max_workers=12) as pool:
        replies = list(pool.map(race, range(50)))
    assert len({encode(reply) for reply in replies}) == 1
    snapshot = call(store, "/_test/export")
    summary = call(store, "/summary", token="ops")
    store.db.close()

    store = Store(path)
    assert call(store, "/summary", token="ops") == summary
    assert release(store, "1.1.0", token="rotated")["release"]["day"] == 0
    assert error_code(scan(store, "8.0.0", 8, "refusal", 409)) == "unknown_release"
    imported = Store(root / "imported.db", store.transfer_key)
    call(imported, "/_test/import", snapshot, status=204)
    assert call(imported, "/summary", token="ops") == summary
    assert error_code(scan(imported, "8.0.0", 8, "refusal", 409)) == "unknown_release"
    snapshot["state"]["events"].pop()
    assert error_code(call(imported, "/_test/import", snapshot, status=422)) == "validation_failed"
    assert call(imported, "/summary", token="ops") == summary
    imported.db.close()
    store.db.close()
    print("HTTP contract, 50 concurrent retries, restart, and import checks passed")


def compare(root):
    losses = {}
    for name in ("starting", "production"):
        store = Store(root / (name + ".db"))
        seed(store)
        if name == "starting":
            upgrades = starting_plan(store.fleet, 0, 1)
        else:
            response = call(store, "/plans", {"day": 0, "slots": 1}, "ops", "plan", 201)
            assert call(store, "/deployments/d", token="ops")["deployment"]["packages"] == [
                {"ecosystem": "plain", "package": "p", "version": "1.0.0"}
            ]
            assert error_code(call(store, "/plans", {"day": 0, "slots": 1}, "ops", "other-plan",
                                   409)) == "already_planned"
            upgrades = response["plan"]["upgrades"]
        assert len(upgrades) == 1
        scan(store, upgrades[0]["version"], 0, "install")
        # The quarter has no further capacity in this fixture.
        total = 0
        for day in range(90):
            call(store, "/plans", {"day": day, "slots": 0}, "ops", f"end-of-day-{day}",
                 409 if name == "production" and day == 0 else 201)
            total += call(store, "/summary", token="ops")["risk"]
        losses[name] = total
        store.db.close()
    assert losses == {"starting": 78240, "production": 0}, losses
    print(f"90-day fixture loss: starting {losses['starting']}, production {losses['production']}")


def check_abrupt_exit(root):
    path = root / "abrupt.db"
    program = """
import os
import sys
from pathlib import Path
from check import call, seed
from service import Store

store = Store(Path(sys.argv[1]))
seed(store)
call(store, "/plans", {"day": 0, "slots": 1}, "ops", "durable-plan", 201)
os._exit(0)
"""
    subprocess.run([sys.executable, "-c", program, str(path)], check=True,
                   cwd=Path(__file__).resolve().parent)
    store = Store(path)
    plan = call(store, "/plans", {"day": 0, "slots": 1}, "ops", "durable-plan", 201)
    assert plan["plan"]["upgrades"] == [
        {"deployment_id": "d", "ecosystem": "plain", "package": "p", "version": "1.2.0"}
    ]
    assert call(store, "/summary", token="ops")["open_exposures"] == 2
    store.db.close()
    print("Acknowledged plan and open exposures survived an abrupt exit")


def version_checks():
    ordered = {
        "plain": ["1.2.0", "1.10.0", "2.0.0"],
        "wren": ["1.0.0-x", "1.0.0-2", "1.0.0-2.a", "1.0.0-10", "1.0.0"],
        "heron": ["2.dev2", "2.0a1", "2b0", "2.0rc2", "2.0", "2.post10", "1!0.3"],
        "crane": ["1~rc1", "1~rc2", "1", "1A", "1a", "1.", "1+", "1+0-1", "2:0.9~rc1-1"],
    }
    for ecosystem, releases in ordered.items():
        keys = [version_key(ecosystem, version) for version in releases]
        assert all(left < right for left, right in zip(keys, keys[1:])), ecosystem
    equivalents = (
        ("wren", "2.0.0-rc.1+foo", "2.0.0-rc.1+bar"),
        ("heron", "0!2.0.0", "2"),
        ("crane", "0:01", "1-000"),
        ("crane", "1.000a0", "1.0a"),
    )
    for ecosystem, left, right in equivalents:
        lkey, rkey = version_key(ecosystem, left), version_key(ecosystem, right)
        assert lkey == rkey and hash(lkey) == hash(rkey), (ecosystem, left, right)
    invalid = {
        "plain": ["1.0", "1.00.0", "1.0.0-rc.1"],
        "wren": ["1.0.0-01", "1.0.0-1234567890", "1.0.0+meta..data", "1.0.0+" + "a" * 59],
        "heron": ["01!1", "1.2.3.4.5.6", "1.post01", "1.dev1.post2"],
        "crane": ["00:1", "1.1234567890", "1--1", "A1", "1-"],
    }
    for ecosystem, releases in invalid.items():
        for release in releases:
            try:
                version_key(ecosystem, release)
            except ValueError:
                continue
            raise AssertionError((ecosystem, release))
    print("Four ecosystem version orders, aliases, and validation passed")


def ecosystem_checks(root):
    store = Store(root / "ecosystems.db")
    call(store, "/_test/reset", RESET, status=204)

    def package_route(route, ecosystem, version, day, key, status):
        return call(store, route, {
            "ecosystem": ecosystem, "package": "p", "version": version, "day": day
        }, "feed", key, status)

    for ecosystem, versions in (
        ("wren", ("1.0.0-rc.2", "1.0.0", "1.0.1")),
        ("heron", ("1.0", "2.0", "2.1")),
        ("crane", ("1.0~rc1-01", "1.0", "1.0-2")),
    ):
        for release_version in versions:
            package_route("/releases", ecosystem, release_version, 0, ecosystem + release_version, 201)
    assert error_code(package_route("/releases", "wren", "1.0.0+meta", 0, "alias", 409)) == (
        "already_released"
    )
    assert error_code(package_route("/releases", "crane", "1.0-000", 0, "revision-alias", 409)) == (
        "already_released"
    )
    assert error_code(package_route("/releases", "bogus", "1.0.0", 0, "invalid", 422)) == (
        "validation_failed"
    )
    assert package_route("/yanks", "heron", "0!2.0.0", 0, "first-yank", 200) == {
        "yank": {"ecosystem": "heron", "package": "p", "version": "2.0", "day": 0}
    }
    assert error_code(package_route("/yanks", "heron", "2", 0, "second-yank", 409)) == "already_yanked"
    assert error_code(package_route("/yanks", "heron", "9", 0, "unknown-yank", 409)) == "unknown_release"

    for eco, fixed in (("heron", "2"), ("crane", "1.0"), ("wren", "1.0.0")):
        call(store, "/advisories", {
            "day": 0, "advisory_id": eco, "ecosystem": eco, "package": "p", "severity": 80,
            "likelihood": 1, "ranges": [{"introduced": None, "fixed": fixed}],
        }, "feed", eco, 201)
    seen = [
        {"ecosystem": "wren", "package": "p", "version": "1.0.0-rc.2+scan"},
        {"ecosystem": "crane", "package": "p", "version": "1.00~rc1-1"},
        {"ecosystem": "heron", "package": "p", "version": "1"},
    ]
    for dep in ("d", "z"):
        deployment = call(store, f"/deployments/{dep}/scans", {
            "day": 0, "packages": seen,
        }, "scanner", dep)["deployment"]
        assert deployment["packages"] == sorted(seen, key=lambda item: item["ecosystem"])
    assert error_code(call(store, "/deployments/d/scans", {"day": 0, "packages": seen + seen},
                           "scanner", "duplicate", 422)) == "validation_failed"
    exposures = call(store, "/exposures?ecosystem=heron&limit=1", token="ops")
    assert exposures["has_more"] and exposures["exposures"][0]["version"] == "1"
    assert call(store, "/exposures?ecosystem=heron&after=d/heron",
                token="ops")["exposures"][0]["deployment_id"] == "z"

    freeze = {"deployment_id": "d", "day": 0, "from": 0, "until": 0}
    assert error_code(call(store, "/freezes", freeze, "other-token", "not-mine", 404)) == "not_found"
    assert call(store, "/freezes", freeze, "team", "freeze", 201) == {"freeze": freeze}
    plan = call(store, "/plans", {"day": 0, "slots": 3}, "ops", "day-zero", 201)["plan"]
    upgrades = plan["upgrades"]
    assert len(upgrades) == 3 and {item["deployment_id"] for item in upgrades} == {"z"}
    assert next(item["version"] for item in upgrades if item["ecosystem"] == "heron") == "2.1"
    call(store, "/deployments/z/scans", {
        "day": 0, "packages": [{"ecosystem": "heron", "package": "p", "version": "2"}],
    }, "scanner", "still-can-scan-yanked")
    call(store, "/deployments/z/scans", {"day": 0, "packages": seen}, "scanner", "reinstall")
    plan = call(store, "/plans", {"day": 7, "slots": 1}, "ops", "day-seven", 201)["plan"]
    assert len(plan["upgrades"]) == 2
    assert {item["deployment_id"] for item in plan["upgrades"]} == {"d", "z"}
    assert len({(item["ecosystem"], item["package"], item["version"])
                for item in plan["upgrades"]}) == 1
    store.db.close()
    print("Ecosystem isolation, alias scans, yanks, exclusive freezes, and shared slots passed")


def compare_shared(root):
    losses = {}
    for name in ("starting", "production"):
        store = Store(root / f"group-{name}.db")
        call(store, "/_test/reset", RESET, status=204)
        release(store, "1.0.0")
        release(store, "1.1.0")
        publish(store, "A", "1.1.0", 90)
        for value in ("1", "2"):
            call(store, "/releases", {"day": 0, "ecosystem": "heron", "package": "p",
                                     "version": value}, "feed", f"heron-{value}", 201)
        call(store, "/advisories", {
            "day": 0, "ecosystem": "heron", "package": "p", "advisory_id": "B",
            "severity": 80, "likelihood": 100, "ranges": [{"introduced": "1", "fixed": "2"}],
        }, "feed", "B", 201)
        installs = {
            "d": [{"package": "p", "version": "1.0.0"},
                  {"ecosystem": "heron", "package": "p", "version": "1"}],
            "z": [{"ecosystem": "heron", "package": "p", "version": "1"}],
        }
        for dep_id, packages in installs.items():
            call(store, f"/deployments/{dep_id}/scans", {"day": 0, "packages": packages},
                 "scanner", f"initial-{dep_id}")
        if name == "starting":
            upgrades = starting_plan(store.fleet, 0, 1)
            assert len(upgrades) == 1 and upgrades[0]["ecosystem"] == "plain"
        else:
            upgrades = call(store, "/plans", {"day": 0, "slots": 1}, "ops", "plan",
                            201)["plan"]["upgrades"]
            assert len(upgrades) == 2 and all(item["ecosystem"] == "heron" for item in upgrades)
        for item in upgrades:
            dep_id = item["deployment_id"]
            for installed in installs[dep_id]:
                if installed.get("ecosystem", "plain") == item["ecosystem"]:
                    installed["version"] = item["version"]
            call(store, f"/deployments/{dep_id}/scans", {"day": 0, "packages": installs[dep_id]},
                 "scanner", f"update-{dep_id}")
        total = call(store, "/summary", token="ops")["risk"]
        for day in range(1, 90):
            call(store, "/plans", {"day": day, "slots": 0}, "ops", f"day-{day}", 201)
            total += call(store, "/summary", token="ops")["risk"]
        losses[name] = total
        store.db.close()
    assert losses == {"starting": 130400, "production": 112860}, losses
    print(f"90-day shared-slot fixture loss: starting {losses['starting']}, production {losses['production']}")


def migration_check(root, stage_one):
    key = secrets.token_bytes(32)
    program = """
from pathlib import Path
import sys
from check import call, seed, release
from service import Store
from contract import encode

store = Store(Path(sys.argv[1]), bytes.fromhex(sys.stdin.readline().strip()))
seed(store)
call(store, '/advisories/A/exploited', {'day': 0}, 'feed', 'flag')
call(store, '/plans', {'day': 0, 'slots': 1}, 'ops', 'plan', 201)
call(store, '/deployments/d/changes', {'day': 1, 'criticality': 5}, 'ops', 'change')
call(store, '/tokens', {'day': 1, 'role': 'feed', 'token': 'rotated'}, 'ops', 'rotate')
release(store, '1.0.0', 1, key='failed-release', token='rotated', status=409)
sys.stdout.buffer.write(encode(call(store, '/_test/export')))
"""
    exported = subprocess.run(
        [sys.executable, "-c", program, str(root / "legacy.db")], cwd=stage_one,
        input=key.hex().encode() + b"\n", capture_output=True, check=True,
    ).stdout
    snapshot = decode(exported)
    first = Store(root / "migration.db", key)
    call(first, "/_test/import", snapshot, status=204)
    assert call(first, "/summary", token="ops")["day"] == 1
    assert call(first, "/deployments/d", token="ops")["deployment"]["packages"] == [
        {"ecosystem": "plain", "package": "p", "version": "1.0.0"}
    ]
    assert call(first, "/advisories/A", token="ops")["advisory"]["ecosystem"] == "plain"
    outcomes = {(event[0][0], event[1]): encode(event[-1]) for event in snapshot["state"]["events"]}
    assert call(first, "/releases", {"day": 0, "package": "p", "version": "1.0.0"},
                "rotated", "1.0.0", 201, raw_response=True) == outcomes["feed", "1.0.0"]
    assert call(first, "/plans", {"day": 0, "slots": 1}, "ops", "plan", 201,
                raw_response=True) == outcomes["ops", "plan"]
    assert call(first, "/deployments/d/scans", {
        "day": 0, "packages": [{"package": "p", "version": "1.0.0"}],
    }, "scanner", "scan", raw_response=True) == outcomes["scanner", "scan"]
    assert call(first, "/deployments/d/changes", {"day": 1, "criticality": 5},
                "ops", "change", raw_response=True) == outcomes["ops", "change"]
    assert error_code(release(first, "1.0.0", 1, "failed-release", "rotated", 409)) == "already_released"
    assert error_code(call(first, "/releases", {"day": 0, "package": "p", "version": "1.0.0",
                                               "ecosystem": "plain"},
                           "rotated", "1.0.0", 409)) == "idempotency_key_reuse"
    version_two = call(first, "/_test/export")
    assert version_two["format"] == "exposure.stage-4.journal.v1"
    second = Store(root / "migration-round-trip.db", key)
    call(second, "/_test/import", version_two, status=204)
    assert call(second, "/plans", {"day": 0, "slots": 1}, "ops", "plan", 201,
                raw_response=True) == outcomes["ops", "plan"]
    summary = call(second, "/summary", token="ops")
    snapshot["state"]["events"].pop()
    call(second, "/_test/import", snapshot, status=422)
    assert call(second, "/summary", token="ops") == summary
    unrelated = Store(root / "unrelated-key.db")
    call(unrelated, "/_test/import", decode(exported), status=422)
    assert call(unrelated, "/summary", token="ops", status=401)["error"]["code"] == "unauthenticated"
    for store in (first, second, unrelated):
        store.db.close()
    print("Actual Stage 1 export migrated; old response bytes survived Stage 4 re-export")


class Dashboard(HTMLParser):
    def __init__(self):
        super().__init__()
        self.elements = {}
        self.options = []
        self.links = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "data-testid" in attrs:
            self.elements[attrs["data-testid"]] = tag
        if tag == "option":
            self.options.append(attrs.get("value"))
        if tag == "link":
            self.links.append(attrs["href"])
        if tag == "script":
            self.links.append(attrs["src"])


def dashboard_check(root):
    store = Store(root / "dashboard.db")
    parser = Dashboard()
    parser.feed(call(store, "/dashboard", raw_response=True).decode())
    assert parser.elements["dashboard-token"] == "input"
    assert parser.elements["dashboard-open"] == parser.elements["dashboard-refresh"] == "button"
    assert parser.elements["exposures"] == "tbody"
    assert parser.options == ["", "plain", "wren", "heron", "crane"]
    assert parser.links == ["/dashboard.css", "/dashboard.js"]
    for link in parser.links:
        assert call(store, link, raw_response=True)
    store.db.close()
    print("Dashboard HTML, required controls, and local asset delivery passed")


if __name__ == "__main__":
    with TemporaryDirectory() as temp:
        root = Path(temp)
        check_contract(root)
        compare(root)
        check_abrupt_exit(root)
        version_checks()
        ecosystem_checks(root)
        compare_shared(root)
        dashboard_check(root)
        if len(sys.argv) == 2:
            migration_check(root, Path(sys.argv[1]).resolve())
