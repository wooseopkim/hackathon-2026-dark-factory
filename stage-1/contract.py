"""Validation and exact wire representations for the Exposure API."""

import json
import re
import sys

# The contract has no upper bound on a request day.
sys.set_int_max_str_digits(0)

ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")


class Error(Exception):
    def __init__(self, status, code, message):
        self.status = status
        self.body = {"error": {"code": code, "message": message}}
        super().__init__(message)


def invalid(message):
    raise Error(422, "validation_failed", message)


def not_found():
    raise Error(404, "not_found", "The requested resource was not found.")


def conflict(code, message):
    raise Error(409, code, message)


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            invalid("JSON object fields must be unique.")
        obj[key] = value
    return obj


def reject_constant(value):
    invalid(f"{value} is not a JSON value.")


def reject_fraction(value):
    invalid("Numeric fields must be integers.")


def decode(data):
    try:
        return json.loads(
            data, object_pairs_hook=unique_object, parse_constant=reject_constant,
            parse_float=reject_fraction,
        )
    except (ValueError, UnicodeError, RecursionError):
        invalid("The request body must contain valid JSON.")


def encode(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def shape(value, required, optional=()):
    if not isinstance(value, dict):
        invalid("Expected an object.")
    required = set(required.split())
    keys = value.keys()
    if not required <= keys or not keys <= required.union(optional):
        invalid("The object has missing or unexpected fields.")


def integer(value, label, minimum=0, maximum=None):
    if type(value) is not int or value < minimum or (
        maximum is not None and value > maximum
    ):
        invalid(f"{label} must be an integer in its allowed range.")


def matches(value, pattern, label):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        invalid(f"Invalid {label}.")


def version_key(version):
    return tuple(map(int, version.split(".")))


def nonempty(value):
    if not isinstance(value, str) or not value:
        invalid("Tokens must be non-empty strings.")


def array(value, label, minimum=0, maximum=None):
    if not isinstance(value, list) or len(value) < minimum or (
        maximum is not None and len(value) > maximum
    ):
        invalid(f"{label} must be a list of the allowed length.")


def windows(value):
    array(value, "windows", 1, 7)
    for weekday in value:
        integer(weekday, "window", 0, 6)
    if len(set(value)) != len(value):
        invalid("Windows must be distinct.")


def reset_body(body):
    shape(body, "teams deployments feed_token scanner_token ops_token")
    array(body["teams"], "teams")
    array(body["deployments"], "deployments")
    tokens = set()
    ids = set()
    team_ids = set()

    def register_token(token):
        nonempty(token)
        if token in tokens:
            invalid("Tokens must be unique.")
        tokens.add(token)

    def register_id(value, label):
        matches(value, ID, label)
        if value in ids:
            invalid("Ids must be unique.")
        ids.add(value)

    for role in ("feed", "scanner", "ops"):
        register_token(body[f"{role}_token"])
    for team in body["teams"]:
        shape(team, "team_id token")
        register_id(team["team_id"], "team id")
        team_ids.add(team["team_id"])
        register_token(team["token"])
    for deployment in body["deployments"]:
        shape(deployment, "deployment_id team_id criticality windows")
        register_id(deployment["deployment_id"], "deployment id")
        matches(deployment["team_id"], ID, "team id")
        if deployment["team_id"] not in team_ids:
            invalid("Each deployment must refer to a listed team.")
        integer(deployment["criticality"], "criticality", 1, 5)
        windows(deployment["windows"])
    return body


def ranges(value):
    array(value, "ranges", 1, 10)
    for item in value:
        shape(item, "introduced fixed")
        first, last = item["introduced"], item["fixed"]
        for endpoint in (first, last):
            if endpoint is not None:
                matches(endpoint, VERSION, "version")
        if first is not None and last is not None and version_key(first) >= version_key(last):
            invalid("A range's introduced version must be older than its fixed version.")


def request_body(action, raw):
    body = decode(raw)
    if action == "release":
        shape(body, "day package version")
        matches(body["package"], PACKAGE, "package name")
        matches(body["version"], VERSION, "version")
    elif action == "advisory":
        shape(body, "day advisory_id package ranges severity likelihood")
        matches(body["advisory_id"], ID, "advisory id")
        matches(body["package"], PACKAGE, "package name")
        ranges(body["ranges"])
        integer(body["severity"], "severity", 0, 100)
        integer(body["likelihood"], "likelihood", 0, 1000)
    elif action == "exploit":
        shape(body, "day")
    elif action == "scan":
        shape(body, "day packages")
        array(body["packages"], "packages")
        seen = set()
        for package in body["packages"]:
            shape(package, "package version")
            matches(package["package"], PACKAGE, "package name")
            matches(package["version"], VERSION, "version")
            if package["package"] in seen:
                invalid("A scan may list each package only once.")
            seen.add(package["package"])
    elif action == "change":
        shape(body, "day", ("criticality", "windows"))
        if len(body) == 1:
            invalid("A change must include criticality or windows.")
        if "criticality" in body:
            integer(body["criticality"], "criticality", 1, 5)
        if "windows" in body:
            windows(body["windows"])
    elif action == "token":
        shape(body, "day token", ("role", "team_id"))
        if len(body) != 3:
            invalid("Name exactly one role or team.")
        if "role" in body and body["role"] not in ("feed", "scanner"):
            invalid("The role must be feed or scanner.")
        if "team_id" in body:
            matches(body["team_id"], ID, "team id")
        nonempty(body["token"])
    elif action == "plan":
        shape(body, "day slots")
        integer(body["slots"], "slots", 0, 1000)
    integer(body["day"], "day")
    return body
