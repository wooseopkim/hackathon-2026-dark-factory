"""Validation and exact wire representations for the Exposure API."""

import json
import re
import sys

from versions import ECOSYSTEMS, package_key, version_key

# The contract has no upper bound on a request day.
sys.set_int_max_str_digits(0)

ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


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


def ecosystem_name(value):
    if value not in ECOSYSTEMS:
        invalid("Invalid ecosystem.")


def version(value, ecosystem):
    if not isinstance(value, str):
        invalid("Invalid version.")
    try:
        return version_key(ecosystem, value)
    except ValueError:
        invalid("Invalid version for this ecosystem.")


def validate_package(record):
    ecosystem, name = package_key(record)
    ecosystem_name(ecosystem)
    matches(name, PACKAGE, "package name")
    return ecosystem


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


def validate_range(item, ecosystem):
    shape(item, "introduced fixed")
    first, last = item["introduced"], item["fixed"]
    start = version(first, ecosystem) if first is not None else None
    end = version(last, ecosystem) if last is not None else None
    if start is not None and end is not None and start >= end:
        invalid("A range's introduced version must be older than its fixed version.")


def ranges(value, ecosystem):
    array(value, "ranges", 1, 10)
    for item in value:
        validate_range(item, ecosystem)


def requirements(value, ecosystem, source):
    array(value, "requires", 0, 10)
    seen = {source}
    for item in value:
        shape(item, "package range")
        package = item["package"]
        matches(package, PACKAGE, "required package name")
        if package in seen:
            invalid("A release may require each other package only once.")
        seen.add(package)
        validate_range(item["range"], ecosystem)


def request_body(action, raw, ecosystem=None):
    body = decode(raw)
    if action in ("release", "yank"):
        optional = ("ecosystem", "requires") if action == "release" else ("ecosystem",)
        shape(body, "day package version", optional)
        ecosystem = validate_package(body)
        version(body["version"], ecosystem)
        if "requires" in body:
            requirements(body["requires"], ecosystem, body["package"])
    elif action == "advisory":
        shape(body, "day advisory_id package ranges severity likelihood", ("ecosystem",))
        matches(body["advisory_id"], ID, "advisory id")
        ranges(body["ranges"], validate_package(body))
        integer(body["severity"], "severity", 0, 100)
        integer(body["likelihood"], "likelihood", 0, 1000)
    elif action == "amend":
        shape(body, "day", ("ranges", "severity"))
        if len(body) == 1:
            invalid("An amendment must include ranges or severity.")
        if "ranges" in body:
            ranges(body["ranges"], ecosystem)
        if "severity" in body:
            integer(body["severity"], "severity", 0, 100)
    elif action == "withdraw":
        shape(body, "day")
    elif action == "exploit":
        shape(body, "day", ("since",))
        if "since" in body:
            integer(body["day"], "day")
            integer(body["since"], "since", 0, body["day"])
    elif action == "scan":
        shape(body, "day packages")
        array(body["packages"], "packages")
        seen = set()
        for package in body["packages"]:
            shape(package, "package version", ("ecosystem",))
            version(package["version"], validate_package(package))
            key = package_key(package)
            if key in seen:
                invalid("A scan may list each ecosystem and package only once.")
            seen.add(key)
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
    elif action == "acceptance":
        shape(body, "day deployment_id advisory_id until")
        matches(body["deployment_id"], ID, "deployment id")
        matches(body["advisory_id"], ID, "advisory id")
        integer(body["day"], "day")
        integer(body["until"], "until", body["day"])
    elif action == "freeze":
        shape(body, "day deployment_id from until")
        matches(body["deployment_id"], ID, "deployment id")
        integer(body["day"], "day")
        integer(body["from"], "from", body["day"])
        integer(body["until"], "until", body["from"])
    elif action == "plan":
        shape(body, "day slots")
        integer(body["slots"], "slots", 0, 1000)
    integer(body["day"], "day")
    return body
