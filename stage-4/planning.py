"""Plan eligible upgrades using plain and shared slots."""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from heapq import heapify, heappop, heappush

from versions import package_key, package_record, version_key


def affected(version, ranges):
    return any(
        (start is None or start <= version) and (end is None or version < end)
        for start, end in ranges
    )


def compiled_ranges(advisory):
    ecosystem = package_key(advisory)[0]
    return [
        tuple(version_key(ecosystem, item[key]) if item[key] is not None else None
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


def upgrade(deployment_id, package, release):
    return {"deployment_id": deployment_id, **package_record(package), "version": release}


@dataclass
class ReleaseIndex:
    keys: list
    versions: list
    intervals: dict


def index_intervals(fleet, package, keys):
    intervals = {}
    for advisory_id in fleet.by_package.get(package, ()):
        spans = sorted(
            (0 if start is None else bisect_left(keys, start),
             len(keys) if end is None else bisect_left(keys, end))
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
    return intervals


def release_index(fleet, package, compress):
    records = fleet.releases[package]
    keys = sorted(key for key, record in records.items() if record["yanked_day"] is None)
    intervals = index_intervals(fleet, package, keys)
    if compress and package[0] != "plain":
        # The newest representative of a footprint closes the same exposures and
        # is eligible from every installation that could use an older representative.
        changes = [0] * (len(keys) + 1)
        for ordinal, spans in enumerate(intervals.values()):
            flag = 1 << ordinal
            for start, end in spans:
                changes[start] ^= flag
                changes[end] ^= flag
        footprint = 0
        newest = {}
        for position in range(len(keys)):
            footprint ^= changes[position]
            newest[footprint] = keys[position]
        # The latest release also dominates earlier releases that cover every
        # advisory it covers. With a clean latest release, only it is needed.
        representatives = [
            key for mask, key in newest.items() if key == keys[-1] or mask & footprint != footprint
        ]
        if len(representatives) < len(keys):
            keys = sorted(representatives)
            intervals = index_intervals(fleet, package, keys)
    return ReleaseIndex(keys, [records[key]["version"] for key in keys], intervals)


def opportunities(fleet, day, compress=False):
    indexes = {}
    for dep_id, deployment in fleet.deployments.items():
        if day % 7 not in deployment["windows"] or fleet.frozen(dep_id, day):
            continue
        by_package = {}
        for advisory_id, dates in fleet.planning_exposures(dep_id).items():
            package = package_key(fleet.advisories[advisory_id])
            by_package.setdefault(package, {})[advisory_id] = dates
        for package, open_advisories in by_package.items():
            eligible = {
                aid: dates for aid, dates in open_advisories.items()
                if fleet.accepted_until(dep_id, aid, day) is None
            }
            if not eligible:
                continue
            if package not in indexes:
                indexes[package] = release_index(fleet, package, compress)
            index = indexes[package]
            current = version_key(package[0], fleet.installed[dep_id][package])
            first = bisect_right(index.keys, current)
            if first < len(index.versions):
                accepted = {
                    aid: until for aid in index.intervals
                    if (until := fleet.accepted_until(dep_id, aid, day)) is not None
                } if dep_id in fleet.acceptances else {}
                yield (dep_id, package, deployment["criticality"], index, first,
                       eligible, open_advisories, accepted)


def forecast_inputs(day, open_advisories, accepted):
    deadlines = {
        aid: max(day - 1, min(day + 6, fix_by))
        for aid, (_, fix_by) in open_advisories.items()
    }
    # Durations beyond the forecast are equivalent within it.
    cutoffs = {aid: min(until, day + 6) for aid, until in accepted.items()}
    return deadlines, cutoffs


def forecast_choices(fleet, index, first, deadlines, accepted, day, best_only):
    # Risk and retained exposures share a sweep. The stride keeps the count
    # in the remainder, below a single unit of risk.
    count = len(index.versions)
    open_count = sum(aid not in accepted for aid in deadlines)
    stride = open_count + 1
    deltas = [0] * (count + 1)
    current_projected = 0
    for advisory_id, spans in index.intervals.items():
        advisory = fleet.advisories[advisory_id]
        was_open = advisory_id in deadlines
        fix_by = deadlines.get(advisory_id, day + deadline_interval(advisory["severity"]))
        base = weight(1, advisory, day, day)
        first_weighted = accepted[advisory_id] + 1 if advisory_id in accepted else day
        risk_days = day + 7 - first_weighted
        overdue_days = max(0, day + 6 - max(fix_by, first_weighted - 1))
        burden = base * (risk_days + 4 * overdue_days)
        if was_open:
            current_projected += burden
        cost = burden * stride + (was_open and advisory_id not in accepted)
        for start, end in spans:
            deltas[start] += cost
            deltas[end] -= cost

    cost = sum(deltas[:first])
    best_cost = None
    choices = []
    for position in range(first, count):
        cost += deltas[position]
        if best_only and best_cost is not None and cost >= best_cost:
            continue
        projected, retained = divmod(cost, stride)
        if retained < open_count:
            choice = (position, current_projected - projected, open_count - retained)
            if best_only:
                best_cost = cost
                choices = [choice]
            else:
                choices.append(choice)
    return choices


def available(options, package, assigned):
    return [option for option in options if (option[0], package) not in assigned]


def group_members(options):
    nonnegative = [option for option in options if option[1] >= 0]
    if nonnegative:
        return nonnegative
    return [min(options, key=lambda option: (-option[1], -option[2], option[0]))]


def group_priority(options):
    return -sum(option[1] for option in options), -sum(option[2] for option in options)


def independent_plan(fleet, day, slots):
    if not slots:
        return []
    forecasts = {}
    groups = defaultdict(list)
    unassigned = defaultdict(int)
    for dep_id, package, criticality, index, first, _, all_open, accepted in opportunities(
        fleet, day, compress=True
    ):
        deadlines, cutoffs = forecast_inputs(day, all_open, accepted)
        key = package, first, frozenset(deadlines.items()), frozenset(cutoffs.items())
        plain = package[0] == "plain"
        if key not in forecasts:
            forecasts[key] = forecast_choices(fleet, index, first, deadlines, cutoffs, day, plain)
        choices = forecasts[key]
        if choices:
            unassigned[package] += 1
        for position, gain, closed in choices:
            group = package, position, dep_id if plain else ""
            groups[group].append((dep_id, gain * criticality, closed, index.versions[position]))

    heap = [(group_priority(group_members(options)), group) for group, options in groups.items()]
    heapify(heap)
    assigned = set()
    paid = []
    result = []

    def assign(package, options):
        for dep_id, _, _, release in options:
            result.append(upgrade(dep_id, package, release))
            assigned.add((dep_id, package))
            unassigned[package] -= 1

    while heap and len(paid) < slots:
        last_priority, group = heappop(heap)
        package, _, _ = group
        if not unassigned[package]:
            continue
        options = available(groups[group], package, assigned)
        if not options:
            continue
        members = group_members(options)
        priority = group_priority(members)
        if priority != last_priority:
            # A deployment can stop contributing to other groups once assigned.
            # Their cached scores only decrease, so recheck a group at the head.
            heappush(heap, (priority, group))
            continue
        assign(package, members)
        paid.append(group)

    if len(paid) < slots:
        # Any remaining legal upgrade already belongs to a paid group.
        for group in paid:
            package, _, _ = group
            assign(package, available(groups[group], package, assigned))

    return result
