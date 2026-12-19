"""Select feasible upgrades and measure the policy from the specification."""

from bisect import bisect_left
from dataclasses import dataclass

from contract import version_key


def affected(version, ranges):
    return any(
        (start is None or start <= version) and (end is None or version < end)
        for start, end in ranges
    )


def compiled_ranges(advisory):
    return [
        tuple(version_key(item[key]) if item[key] is not None else None
              for key in ("introduced", "fixed"))
        for item in advisory["ranges"]
    ]


def deadline_interval(severity):
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def weight(criticality, advisory, fix_by, day):
    exploited = advisory["exploited_day"]
    return (
        criticality * advisory["severity"]
        * (10 if exploited is not None and exploited <= day else 1)
        * (5 if day > fix_by else 1)
    )


def upgrade(deployment_id, package, version):
    return {"deployment_id": deployment_id, "package": package, "version": version}


@dataclass
class ReleaseIndex:
    versions: list
    positions: dict
    intervals: dict


def release_index(fleet, package):
    ordered = sorted(fleet.releases[package], key=version_key)
    versions = [version_key(version) for version in ordered]
    intervals = {}
    for advisory_id in fleet.by_package.get(package, ()):
        spans = sorted(
            (0 if start is None else bisect_left(versions, start),
             len(ordered) if end is None else bisect_left(versions, end))
            for start, end in fleet.ranges[advisory_id]
        )
        merged = []
        for start, end in spans:
            if start == end:
                continue
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
            else:
                merged.append((start, end))
        intervals[advisory_id] = merged
    return ReleaseIndex(ordered, {v: i for i, v in enumerate(ordered)}, intervals)


def opportunities(fleet, day):
    indexes = {}
    for dep_id, exposures in fleet.exposures.items():
        deployment = fleet.deployments[dep_id]
        if day % 7 not in deployment["windows"]:
            continue
        by_package = {}
        for advisory_id, dates in exposures.items():
            package = fleet.advisories[advisory_id]["package"]
            by_package.setdefault(package, {})[advisory_id] = dates
        for package, open_advisories in by_package.items():
            if package not in indexes:
                indexes[package] = release_index(fleet, package)
            index = indexes[package]
            first = index.positions[fleet.installed[dep_id][package]] + 1
            if first < len(index.versions):
                yield dep_id, package, deployment["criticality"], index, first, open_advisories


def starting_plan(fleet, day, slots):
    """Pick the oldest fix for the highest-weight fixable exposure in each pair."""
    candidates = []
    if not slots:
        return candidates
    for dep_id, package, criticality, index, first, open_advisories in opportunities(fleet, day):
        best = None
        for advisory_id, (_, fix_by) in open_advisories.items():
            fix = first
            for start, end in index.intervals[advisory_id]:
                if fix < start:
                    break
                if fix < end:
                    fix = end
            if fix < len(index.versions):
                advisory = fleet.advisories[advisory_id]
                candidate = (-weight(criticality, advisory, fix_by, day), dep_id,
                             advisory_id, package, index.versions[fix])
                if best is None or candidate < best:
                    best = candidate
        if best is not None:
            candidates.append(best)
    candidates.sort()
    return [upgrade(dep_id, package, version)
            for _, dep_id, _, package, version in candidates[:slots]]


def best_release(fleet, index, first, deadlines, day):
    # Accumulate forecast risk and retained exposures in one sweep. The stride
    # keeps the exposure count in the remainder, below one unit of risk.
    count = len(index.versions)
    open_count = len(deadlines)
    stride = open_count + 1
    deltas = [0] * (count + 1)
    current_projected = 0
    for advisory_id, spans in index.intervals.items():
        advisory = fleet.advisories[advisory_id]
        was_open = advisory_id in deadlines
        if was_open:
            fix_by = deadlines[advisory_id]
        else:
            fix_by = day + deadline_interval(advisory["severity"])
        base = weight(1, advisory, day, day)
        overdue_days = min(7, max(0, day + 6 - fix_by))
        burden = base * (7 + 4 * overdue_days)
        if was_open:
            current_projected += burden
        cost = burden * stride + was_open
        for start, end in spans:
            deltas[start] += cost
            deltas[end] -= cost

    best_cost = None
    cost = sum(deltas[:first])
    for position in range(first, count):
        cost += deltas[position]
        if (best_cost is None or cost < best_cost) and cost % stride < open_count:
            best_cost = cost
            best_position = position
    if best_cost is None:
        return None
    projected, retained = divmod(best_cost, stride)
    return projected - current_projected, retained - open_count, best_position


def production_plan(fleet, day, slots):
    candidates = []
    if not slots:
        return candidates
    choices = {}
    for dep_id, package, criticality, index, first, open_advisories in opportunities(fleet, day):
        # Deadlines outside the forecast have the same effect throughout it.
        deadlines = {
            aid: max(day - 1, min(day + 6, fix_by))
            for aid, (_, fix_by) in open_advisories.items()
        }
        key = (package, first, frozenset(deadlines.items()))
        if key not in choices:
            choices[key] = best_release(fleet, index, first, deadlines, day)
        best = choices[key]
        if best is not None:
            projected, closed, position = best
            candidates.append(
                (projected * criticality, closed, dep_id, package, index.versions[position])
            )
    candidates.sort()
    return [upgrade(dep_id, package, version)
            for _, _, dep_id, package, version in candidates[:slots]]
