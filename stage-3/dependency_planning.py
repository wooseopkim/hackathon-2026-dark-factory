"""Schedule atomic deployment upgrades and prove when no further bundle fits."""

from bisect import bisect_left, bisect_right
from collections import defaultdict

from planning import affected, forecast_choices, independent_plan, opportunities, upgrade, weight
from versions import package_key, version_key


def within(version, bounds):
    start, end = bounds
    return (start is None or start <= version) and (end is None or version < end)


def slot_id(dep_id, package, version):
    if package[0] == "plain":
        return package, dep_id
    return package, version


class Plan:
    def __init__(self, fleet, slots):
        self.fleet = fleet
        self.slots = slots
        self.paid = set()
        self.assigned = defaultdict(dict)

    @property
    def remaining(self):
        return self.slots - len(self.paid)

    def add(self, dep_id, upgrades):
        self.assigned[dep_id].update(upgrades)
        self.paid.update(slot_id(dep_id, package, version) for package, version in upgrades.items())

    def result(self):
        return [
            upgrade(dep_id, package, self.fleet.releases[package][version]["version"])
            for dep_id, packages in self.assigned.items()
            for package, version in packages.items()
        ]


class Deployment:
    def __init__(self, fleet, dep_id, available):
        self.dep_id = dep_id
        self.releases = fleet.releases
        self.current = {
            package: version_key(package[0], value)
            for package, value in fleet.installed[dep_id].items()
        }
        self.choices = {}
        self.incoming = defaultdict(list)
        for package, current in self.current.items():
            if package not in available:
                available[package] = sorted(
                    version for version, release in self.releases[package].items()
                    if release["yanked_day"] is None
                )
            keys = available[package]
            self.choices[package] = keys[bisect_right(keys, current):]
            for target, bounds in self.requirements(package, current):
                self.incoming[target].append((package, bounds))

    def requirements(self, package, version):
        return self.releases[package][version]["requirements"]

    def admits(self, source, version, target, target_version):
        return all(
            dependency != target or within(target_version, bounds)
            for dependency, bounds in self.requirements(source, version)
        )

    def in_range(self, package, bounds):
        keys = self.choices[package]
        start, end = bounds
        first = 0 if start is None else bisect_left(keys, start)
        last = len(keys) if end is None else bisect_left(keys, end)
        return keys[first:last]

    def defects(self, assigned):
        """Yield repairs for failed constraints that touch an upgraded endpoint.

        A None package is a failure between fixed choices or on a missing package.
        Unrelated pre-existing defects do not constrain this plan.
        """
        for source, version in assigned.items():
            for target, bounds in self.requirements(source, version):
                if target not in self.current:
                    yield None, None
                elif not within(assigned.get(target, self.current[target]), bounds):
                    if target in assigned:
                        yield None, None
                    else:
                        yield target, self.in_range(target, bounds)
            for dependent, bounds in self.incoming.get(source, ()):
                if dependent not in assigned and not within(version, bounds):
                    yield dependent, (
                        key for key in self.choices[dependent]
                        if self.admits(dependent, key, source, version)
                    )

    def single(self, plan, package, choices):
        base = plan.assigned[self.dep_id]
        for version in choices:
            if not plan.remaining and slot_id(self.dep_id, package, version) not in plan.paid:
                continue
            if next(self.defects({**base, package: version}), None) is None:
                return {package: version}
        return None

    def bundle(self, plan, package, choices, fewest=False):
        base = plan.assigned[self.dep_id]
        if package in base:
            return None
        remaining = plan.remaining
        assigned = base.copy()
        new = {}
        best = None
        seen = set()

        def charge(candidate_package, version):
            return int(slot_id(self.dep_id, candidate_package, version) not in plan.paid)

        def search(budget):
            nonlocal best
            if best is not None and len(new) >= len(best):
                return
            signature = frozenset(new.items())
            if signature in seen:
                return
            seen.add(signature)

            repairs = {}
            for candidate_package, versions in self.defects(assigned):
                if candidate_package is None:
                    return
                eligible = set()
                for version in versions:
                    cost = charge(candidate_package, version)
                    if cost <= budget:
                        eligible.add((cost, version))
                if candidate_package in repairs:
                    eligible &= repairs[candidate_package]
                if not eligible:
                    return
                repairs[candidate_package] = eligible
            if not repairs:
                best = new.copy()
                return

            candidate_package = min(repairs, key=lambda key: len(repairs[key]))
            eligible = repairs[candidate_package]
            for cost, version in sorted(eligible):
                assigned[candidate_package] = new[candidate_package] = version
                search(budget - cost)
                del assigned[candidate_package], new[candidate_package]
                if best is not None and not fewest:
                    return

        for version in choices:
            cost = charge(package, version)
            if cost <= remaining:
                assigned[package] = new[package] = version
                search(remaining - cost)
                if best is not None and (not fewest or len(best) == 1):
                    break
        return best


class PlanningInputs:
    def __init__(self, fleet, day):
        self.fleet = fleet
        self.day = day
        self.available = {}
        self.views = {}

    def view(self, dep_id):
        if dep_id not in self.views:
            self.views[dep_id] = Deployment(self.fleet, dep_id, self.available)
        return self.views[dep_id]

    def ranked_exposures(self):
        ranked = []
        for dep_id, package, criticality, index, first, open_advisories in opportunities(
            self.fleet, self.day
        ):
            for advisory_id, (_, fix_by) in open_advisories.items():
                advisory = self.fleet.advisories[advisory_id]
                priority = -weight(criticality, advisory, fix_by, self.day)
                ranked.append((priority, dep_id, advisory_id, package, index, first))
        return sorted(ranked, key=lambda item: item[:3])

    def closing_versions(self, advisory_id, index, first):
        ranges = self.fleet.ranges[advisory_id]
        return (index.keys[i] for i in range(first, len(index.keys))
                if not affected(index.keys[i], ranges))

    def bundle_candidates(self):
        forecasts = {}
        candidates = []
        for dep_id, package, criticality, index, first, open_advisories in opportunities(
            self.fleet, self.day
        ):
            deadlines = {
                aid: max(self.day - 1, min(self.day + 6, fix_by))
                for aid, (_, fix_by) in open_advisories.items()
            }
            key = package, first, frozenset(deadlines.items())
            if key not in forecasts:
                choices = forecast_choices(self.fleet, index, first, deadlines, self.day, False)
                choices.sort(key=lambda item: (-item[1], -item[2], item[0]))
                forecasts[key] = choices
            choices = forecasts[key]
            if choices:
                _, gain, closed = choices[0]
                candidates.append((-gain * criticality, -closed, dep_id, package, index, choices))
        for _, _, dep_id, package, index, choices in sorted(candidates, key=lambda item: item[:4]):
            yield dep_id, package, [index.keys[position] for position, _, _ in choices]


def starting_plan(fleet, day, slots):
    """The specified ranked single-upgrade walks and minimum-bundle fallback."""
    if not slots:
        return []
    inputs = PlanningInputs(fleet, day)
    ranked = inputs.ranked_exposures()
    plan = Plan(fleet, slots)
    while True:
        changed = False
        for _, dep_id, advisory_id, package, index, first in ranked:
            if package in plan.assigned[dep_id]:
                continue
            choices = inputs.closing_versions(advisory_id, index, first)
            bundle = inputs.view(dep_id).single(plan, package, choices)
            if bundle is not None:
                plan.add(dep_id, bundle)
                changed = True
        if changed:
            continue
        for _, dep_id, advisory_id, package, index, first in ranked:
            if package in plan.assigned[dep_id]:
                continue
            choices = inputs.closing_versions(advisory_id, index, first)
            bundle = inputs.view(dep_id).bundle(plan, package, choices, fewest=True)
            if bundle is not None:
                plan.add(dep_id, bundle)
                break
        else:
            return plan.result()


def production_plan(fleet, day, slots):
    preferred = independent_plan(fleet, day, slots)
    if not fleet.has_requirements or not slots:
        return sorted(preferred, key=lambda item: (item["deployment_id"], package_key(item)))

    inputs = PlanningInputs(fleet, day)
    plan = Plan(fleet, slots)
    # The risk forecast proposes targets. A target is committed only together
    # with a jointly legal set of repairs on the same deployment.
    for item in preferred:
        dep_id = item["deployment_id"]
        package = package_key(item)
        version = version_key(package[0], item["version"])
        bundle = inputs.view(dep_id).bundle(plan, package, [version])
        if bundle is not None:
            plan.add(dep_id, bundle)

    if plan.remaining:
        candidates = list(inputs.bundle_candidates())
        while plan.remaining:
            changed = False
            for dep_id, package, versions in candidates:
                bundle = inputs.view(dep_id).bundle(plan, package, versions)
                if bundle is None:
                    continue
                plan.add(dep_id, bundle)
                changed = True
                if not plan.remaining:
                    break
            if not changed:
                break
    return sorted(plan.result(), key=lambda item: (item["deployment_id"], package_key(item)))
