"""Run Stage 1 contract checks without requiring a network socket."""

from concurrent.futures import ThreadPoolExecutor
from email.message import Message
from io import BytesIO
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from contract import decode, encode
from planning import starting_plan
from service import Handler, Store


class Wire(Handler):
    """Run the same HTTP parser and response writer over byte streams."""

    def setup(self):
        self.rfile = BytesIO(self.request)
        self.wfile = BytesIO()

    def finish(self):
        pass


def call(store, path, body=None, token=None, key=None, status=200):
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
    return decode(payload) if payload else None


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
    assert error_code(scan(store, "8.0.0", 7, "stale", 409)) == "stale_time"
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
                {"package": "p", "version": "1.0.0"}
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
        {"deployment_id": "d", "package": "p", "version": "1.2.0"}
    ]
    assert call(store, "/summary", token="ops")["open_exposures"] == 2
    store.db.close()
    print("Acknowledged plan and open exposures survived an abrupt exit")


if __name__ == "__main__":
    with TemporaryDirectory() as temp:
        root = Path(temp)
        check_contract(root)
        compare(root)
        check_abrupt_exit(root)
