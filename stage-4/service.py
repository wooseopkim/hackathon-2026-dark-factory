"""Exposure HTTP service and durable request journal."""

import hashlib
import hmac
import logging
import os
import re
import secrets
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
from urllib.parse import parse_qs, unquote, urlsplit

from contract import (
    Error, ID, conflict, decode, ecosystem_name, encode, integer, invalid, matches, not_found,
    request_body, reset_body, shape,
)
from fleet import Fleet


ROUTES = (
    ("POST", r"/releases", "release", ("feed",)),
    ("POST", r"/yanks", "yank", ("feed",)),
    ("POST", r"/freezes", "freeze", ("team", "ops")),
    ("POST", r"/acceptances", "acceptance", ("team", "ops")),
    ("POST", r"/advisories", "advisory", ("feed",)),
    ("POST", r"/advisories/([^/]+)/exploited", "exploit", ("feed",)),
    ("POST", r"/advisories/([^/]+)/amendments", "amend", ("feed",)),
    ("POST", r"/advisories/([^/]+)/withdrawal", "withdraw", ("feed",)),
    ("GET", r"/advisories/([^/]+)", "advisory_view", ("ops",)),
    ("POST", r"/deployments/([^/]+)/scans", "scan", ("scanner",)),
    ("POST", r"/deployments/([^/]+)/changes", "change", ("ops",)),
    ("GET", r"/deployments/([^/]+)", "deployment_view", ("team", "ops")),
    ("GET", r"/exposures", "exposure_page", ("team", "ops")),
    ("GET", r"/summary", "summary", ("ops",)),
    ("POST", r"/plans", "plan", ("ops",)),
    ("POST", r"/tokens", "token", ("ops",)),
)
ROUTES = [(method, re.compile(path), action, roles) for method, path, action, roles in ROUTES]
TRANSFER_FORMAT = "exposure.stage-4.journal.v1"
STAGE_THREE_FORMAT = "exposure.stage-3.journal.v1"
STAGE_TWO_FORMAT = "exposure.stage-2.journal.v1"
STAGE_ONE_FORMAT = "exposure.stage-1.journal.v1"
STATIC = {
    f"/{name}": (content_type, Path(__file__).with_name(filename).read_bytes())
    for name, filename, content_type in (
        ("dashboard", "dashboard.html", "text/html; charset=utf-8"),
        ("dashboard.css", "dashboard.css", "text/css; charset=utf-8"),
        ("dashboard.js", "dashboard.js", "text/javascript; charset=utf-8"),
    )
}
INSERT_EVENT = "INSERT INTO journal(role, team, retry_key, data) VALUES (?, ?, ?, ?)"


def journal_row(event, raw):
    (role, team), retry_key = event[:2]
    return role, team, retry_key, raw


class Store:
    def __init__(self, path, transfer_key=None):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode = WAL")
        self.db.execute("PRAGMA synchronous = FULL")
        with self.db:
            self.db.execute("CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, data BLOB)")
            self.db.execute("""
                CREATE TABLE IF NOT EXISTS journal (
                    seq INTEGER PRIMARY KEY, role TEXT NOT NULL, team TEXT NOT NULL,
                    retry_key TEXT NOT NULL, data BLOB NOT NULL, UNIQUE(role, team, retry_key)
                )
            """)
            key_row = self.db.execute("SELECT data FROM settings WHERE name = 'transfer_key'").fetchone()
            if transfer_key is None and key_row is None:
                transfer_key = secrets.token_bytes(32)
                self.db.execute("INSERT INTO settings VALUES ('transfer_key', ?)", (transfer_key,))
            if transfer_key is None:
                transfer_key = key_row[0]
        self.transfer_key = transfer_key
        row = self.db.execute("SELECT data FROM settings WHERE name = 'reset'").fetchone()
        self.reset = row[0] if row else b"null"
        self.fleet = Fleet(decode(self.reset))
        for (raw,) in self.db.execute("SELECT data FROM journal ORDER BY seq"):
            self.fleet.apply(decode(raw))
        floors = self.db.execute("SELECT data FROM settings WHERE name = 'history_floors'").fetchone()
        if floors is not None:
            self.fleet.history.floors = decode(floors[0])

    def replace(self, reset, events, fleet):
        with self.db:
            self.db.execute("DELETE FROM journal")
            self.db.execute("INSERT OR REPLACE INTO settings VALUES ('reset', ?)", (reset,))
            self.db.execute("INSERT OR REPLACE INTO settings VALUES ('history_floors', ?)",
                            (encode(fleet.history.floors),))
            self.db.executemany(INSERT_EVENT, events)
        self.reset = reset
        self.fleet = fleet

    def signature(self, format_name, payload):
        return hmac.new(self.transfer_key, format_name.encode() + b"\n" + payload,
                        hashlib.sha256).hexdigest()

    def export(self):
        entries = (raw for (raw,) in self.db.execute("SELECT data FROM journal ORDER BY seq"))
        payload = (
            b'{"events":[' + b",".join(entries) + b'],"floors":'
            + encode(self.fleet.history.floors) + b',"reset":' + self.reset + b"}"
        )
        return (
            b'{"format":' + encode(TRANSFER_FORMAT) + b',"seal":'
            + encode(self.signature(TRANSFER_FORMAT, payload)) + b',"state":' + payload + b"}"
        )

    def import_state(self, body):
        document = decode(body)
        shape(document, "format seal state")
        seal = document["seal"]
        format_name = document["format"]
        if format_name not in (TRANSFER_FORMAT, STAGE_THREE_FORMAT, STAGE_TWO_FORMAT, STAGE_ONE_FORMAT) or not isinstance(
            seal, str
        ) or not re.fullmatch(r"[0-9a-f]{64}", seal):
            invalid("Invalid Exposure export.")
        state = document["state"]
        if format_name == TRANSFER_FORMAT:
            shape(state, "events floors reset")
            shape(state["floors"], "as_of known scan")
            for floor in state["floors"].values():
                integer(floor, "history floor")
        elif format_name == STAGE_THREE_FORMAT:
            shape(state, "events floor reset")
            integer(state["floor"], "history floor")
        else:
            shape(state, "events reset")
        # Re-serialize each row once. This permits insignificant JSON formatting changes.
        events = state["events"]
        if not isinstance(events, list):
            invalid("Invalid Exposure export.")
        raw_events = [encode(event) for event in events]
        reset = encode(state["reset"])
        payload = b'{"events":[' + b",".join(raw_events) + b"]"
        if format_name == TRANSFER_FORMAT:
            payload += b',"floors":' + encode(state["floors"])
        elif format_name == STAGE_THREE_FORMAT:
            payload += b',"floor":' + encode(state["floor"])
        payload += b',"reset":' + reset + b"}"
        if not hmac.compare_digest(self.signature(format_name, payload), seal):
            invalid("The export could not be authenticated.")
        fleet = Fleet(state["reset"])
        for event in events:
            fleet.apply(event)
        if format_name == STAGE_TWO_FORMAT:
            fleet.history.floors["as_of"] = fleet.day
        elif format_name == STAGE_THREE_FORMAT:
            integer(state["floor"], "history floor", 0, fleet.day)
            fleet.history.floors = {"as_of": state["floor"], "known": fleet.day, "scan": fleet.day}
        elif format_name == TRANSFER_FORMAT:
            for floor in state["floors"].values():
                integer(floor, "history floor", 0, fleet.day)
            fleet.history.floors = state["floors"]
        rows = (journal_row(event, raw) for event, raw in zip(events, raw_events))
        self.replace(reset, rows, fleet)

    def mutate(self, caller, path, action, target, headers, raw):
        ecosystem = self.fleet.advisories[target]["ecosystem"] if action == "amend" else None
        body = request_body(action, raw, ecosystem)
        keys = headers.get_all("Idempotency-Key", [])
        if len(keys) != 1 or not 1 <= len(keys[0]) <= 200:
            invalid("Supply one Idempotency-Key of 1 to 200 characters.")
        key = keys[0]
        previous = self.db.execute(
            "SELECT data FROM journal WHERE role = ? AND team = ? AND retry_key = ?",
            (*caller, key),
        ).fetchone()
        if previous is not None:
            _, _, old_path, _, _, old_body, status, response = decode(previous[0])
            if path != old_path or body != old_body:
                conflict("idempotency_key_reuse", "That key belongs to a different request.")
            return status, response
        try:
            status, response = self.fleet.decide(caller, action, target, body)
        except Error as error:
            status, response = error.status, error.body
        event = (caller, key, path, action, target, body, status, response)
        with self.db:
            self.db.execute(INSERT_EVENT, journal_row(event, encode(event)))
        self.fleet.apply(event)
        return status, response

    def dispatch(self, method, url, headers, raw):
        split = urlsplit(url)
        path = unquote(split.path)
        if method == "GET" and path == "/health":
            return 200, {"status": "ok"}
        if method == "GET" and path in STATIC:
            return 200, STATIC[path]
        with self.lock:
            if method == "POST" and path == "/_test/reset":
                reset = reset_body(decode(raw))
                self.replace(encode(reset), (), Fleet(reset))
                return 204, None
            if method == "POST" and path == "/_test/import":
                self.import_state(raw)
                return 204, None
            if method == "GET" and path == "/_test/export":
                return 200, self.export()

            auth = headers.get_all("Authorization", [])
            caller = None
            if len(auth) == 1:
                scheme, _, token = auth[0].partition(" ")
                if scheme.lower() == "bearer":
                    caller = self.fleet.callers.get(token)
            if caller is None:
                raise Error(401, "unauthenticated", "Supply a valid bearer token.")

            for verb, pattern, action, roles in ROUTES:
                match = pattern.fullmatch(path)
                if verb == method and match is not None:
                    break
            else:
                not_found()
            if caller[0] not in roles:
                raise Error(403, "forbidden", "This caller cannot perform the requested action.")
            target = match[1] if match.groups() else None
            if target is not None:
                if action in ("advisory_view", "exploit", "amend", "withdraw"):
                    self.fleet.advisory(target)
                else:
                    self.fleet.deployment(target, caller)

            if method == "POST":
                return self.mutate(caller, path, action, target, headers, raw)
            if action == "advisory_view":
                return 200, {"advisory": self.fleet.advisory(target)}
            if action == "deployment_view":
                day = self.as_of(parse_qs(split.query, keep_blank_values=True))
                return 200, {"deployment": self.fleet.deployment_view(target, day)}
            if action == "summary":
                fields = parse_qs(split.query, keep_blank_values=True)
                day = self.as_of(fields)
                return 200, self.fleet.summary(day, self.known(fields, day))
            return 200, self.exposures(caller, split.query)

    def as_of(self, fields):
        if "as_of" not in fields:
            return None
        values = fields["as_of"]
        if len(values) != 1 or not re.fullmatch(r"[0-9]+", values[0]):
            invalid("as_of must be an integer day in available history.")
        day = int(values[0])
        integer(day, "as_of", self.fleet.history.floors["as_of"], self.fleet.day)
        return day

    def known(self, fields, day):
        if "known" not in fields:
            return None
        values = fields["known"]
        if day is None or len(values) != 1 or not re.fullmatch(r"[0-9]+", values[0]):
            invalid("known requires as_of and must be an integer day in available history.")
        known = int(values[0])
        integer(known, "known", max(day, self.fleet.history.floors["known"]), self.fleet.day)
        return known

    def exposures(self, caller, query):
        fields = parse_qs(query, keep_blank_values=True)
        if set(fields) - {"deployment_id", "limit", "after", "ecosystem", "as_of", "known"} or any(
            len(values) != 1 for key, values in fields.items() if key not in ("as_of", "known")
        ):
            invalid("Invalid exposure query parameters.")
        dep_id = fields.get("deployment_id", [None])[0]
        if dep_id is not None:
            self.fleet.deployment(dep_id, caller)
        limit = fields.get("limit", ["100"])[0]
        if not re.fullmatch(r"[0-9]+", limit):
            invalid("limit must be an integer from 1 to 500.")
        limit = int(limit)
        integer(limit, "limit", 1, 500)
        after = ("", "")
        if "after" in fields:
            parts = fields["after"][0].split("/")
            if len(parts) != 2:
                invalid("after must contain a deployment id and an advisory id.")
            for value in parts:
                matches(value, ID, "cursor id")
            after = tuple(parts)
        ecosystem = fields.get("ecosystem", [None])[0]
        if ecosystem is not None:
            ecosystem_name(ecosystem)
        day = self.as_of(fields)
        return self.fleet.exposure_page(caller, dep_id, after, limit, ecosystem, day,
                                        self.known(fields, day))


class Server(ThreadingHTTPServer):
    request_queue_size = 128


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        self.request.settimeout(15)
        super().setup()

    def do_GET(self):
        self.handle_request()

    def do_POST(self):
        self.handle_request()

    def handle_request(self):
        try:
            lengths = self.headers.get_all("Content-Length", [])
            raw = b""
            framing_error = bool(self.headers.get("Transfer-Encoding"))
            if lengths:
                if len(lengths) != 1 or not re.fullmatch(r"[0-9]+", lengths[0]):
                    framing_error = True
                elif not framing_error:
                    size = int(lengths[0])
                    if size < 2**63:
                        raw = self.rfile.read(size)
                        framing_error = len(raw) != size
                    else:
                        framing_error = True
            if framing_error:
                self.close_connection = True
                raw = b""
            status, response = self.server.store.dispatch(self.command, self.path, self.headers, raw)
        except Error as error:
            status, response = error.status, error.body
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True
            return
        except Exception:
            logging.exception("Error handling an Exposure request")
            status, response = 500, {"error": {"code": "internal_error", "message": "Internal error."}}

        if status == 204:
            self.send_response(status)
            self.end_headers()
            return
        content_type = "application/json"
        if isinstance(response, tuple):
            content_type, data = response
        else:
            data = response if isinstance(response, bytes) else encode(response)
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    def log_message(self, format, *args):
        # Access paths and headers can contain customer data.
        pass


def main():
    key_path = Path(os.environ.get("EXPOSURE_TRANSFER_KEY_FILE", "/app/transfer.key"))
    key = key_path.read_bytes() if key_path.is_file() else None
    store = Store(Path(os.environ.get("EXPOSURE_DB", "data/exposure.sqlite3")), key)
    with Server(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler) as server:
        server.store = store
        server.serve_forever()


if __name__ == "__main__":
    main()
