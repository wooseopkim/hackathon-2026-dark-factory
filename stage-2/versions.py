"""Version identity and ordering for the four Exposure ecosystems."""

from dataclasses import dataclass
from functools import lru_cache, total_ordering
from itertools import zip_longest
import re


ECOSYSTEMS = ("plain", "wren", "heron", "crane")
NUMBER = r"(?:0|[1-9][0-9]{0,8})"
TRIPLE = rf"({NUMBER})\.({NUMBER})\.({NUMBER})"
IDENTIFIERS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
PLAIN = re.compile(TRIPLE)
WREN = re.compile(rf"{TRIPLE}(?:-({IDENTIFIERS}))?(?:\+{IDENTIFIERS})?")
HERON = re.compile(
    rf"(?:({NUMBER})!)?({NUMBER}(?:\.{NUMBER}){{0,4}})(?:(a|b|rc|\.post|\.dev)({NUMBER}))?"
)
CRANE = re.compile(rf"(?:({NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
RUNS = re.compile(r"([^0-9]*)([0-9]*)")
SUFFIX = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}
CRANE_ORDER = {"~": 0, ".": 128, "+": 129}
END_RUN = ((1,), 0)


@total_ordering
@dataclass(frozen=True)
class CranePart:
    runs: tuple

    def __lt__(self, other):
        for left, right in zip_longest(self.runs, other.runs, fillvalue=END_RUN):
            if left != right:
                return left < right
        return False


def crane_part(value):
    runs = []
    for text, digits in RUNS.findall(value):
        if len(digits) > 9:
            raise ValueError("Crane digit run is too long")
        text_key = tuple(CRANE_ORDER.get(char, ord(char)) for char in text) + (1,)
        runs.append((text_key, int(digits or "0")))
    while runs and runs[-1] == END_RUN:
        runs.pop()
    return CranePart(tuple(runs))


@lru_cache(maxsize=32768)
def version_key(ecosystem, value):
    if len(value) > 64:
        raise ValueError("Version is too long")
    if ecosystem == "plain":
        match = PLAIN.fullmatch(value)
        if match:
            return tuple(map(int, match.groups()))
    elif ecosystem == "wren":
        match = WREN.fullmatch(value)
        if match:
            major, minor, patch, pre = match.groups()
            identifiers = []
            if pre is not None:
                for identifier in pre.split("."):
                    if identifier.isdigit():
                        if not re.fullmatch(NUMBER, identifier):
                            raise ValueError("Invalid Wren numeric identifier")
                        identifiers.append((1, int(identifier)))
                    else:
                        identifiers.append((0, identifier))
            return int(major), int(minor), int(patch), pre is None, tuple(identifiers)
    elif ecosystem == "heron":
        match = HERON.fullmatch(value)
        if match:
            epoch, release, suffix, number = match.groups()
            parts = tuple(map(int, release.split(".")))
            return int(epoch or "0"), parts + (0,) * (5 - len(parts)), SUFFIX[suffix], int(number or "0")
    elif ecosystem == "crane":
        match = CRANE.fullmatch(value)
        if match:
            epoch, upstream, revision = match.groups()
            return int(epoch or "0"), crane_part(upstream), crane_part(revision or "0")
    raise ValueError("Invalid version")


def package_key(record):
    return record.get("ecosystem", "plain"), record["package"]


def package_record(key):
    ecosystem, name = key
    return {"ecosystem": ecosystem, "package": name}
