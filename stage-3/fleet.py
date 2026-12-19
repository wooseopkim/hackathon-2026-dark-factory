"""Fleet state derived from the durable request journal."""

from bisect import bisect_right
from collections import defaultdict

from contract import conflict, not_found
from history import History
from versions import package_key, package_record, version_key
from planning import affected, compiled_ranges, deadline_interval, weight
from dependency_planning import production_plan


class Fleet:
    def __init__(self, reset=None):
        self.day = 0
        self.callers = {}
        self.tokens = {}
        self.used_tokens = set()
        self.deployments = {}
        self.installed = {}
        self.installations = defaultdict(dict)
        self.releases = defaultdict(dict)
        self.advisories = {}
        self.by_package = defaultdict(list)
        self.ranges = {}
        self.exposures = {}
        self.plans = {}
        self.freezes = defaultdict(list)
        self.summary_cache = None
        self.history = History()
        self.has_requirements = False
        if reset is not None:
            for role in ("feed", "scanner", "ops"):
                self.set_token((role, ""), reset[f"{role}_token"])
            for team in reset["teams"]:
                self.set_token(("team", team["team_id"]), team["token"])
            for deployment in reset["deployments"]:
                dep_id = deployment["deployment_id"]
                self.deployments[dep_id] = {**deployment, "last_scan_day": None}
                self.installed[dep_id] = {}
                self.exposures[dep_id] = {}
                self.history.add_deployment(dep_id, self.deployments[dep_id])

    def set_token(self, caller, token):
        if caller in self.tokens:
            del self.callers[self.tokens[caller]]
        self.callers[token] = caller
        self.tokens[caller] = token
        self.used_tokens.add(token)

    def deployment(self, dep_id, caller):
        record = self.deployments.get(dep_id)
        if record is None or (caller[0] == "team" and record["team_id"] != caller[1]):
            not_found()
        return record

    def deployment_view(self, dep_id, day=None):
        record = self.deployments[dep_id]
        installed = self.installed[dep_id]
        scan_day = record["last_scan_day"]
        if day is not None and day != self.day:
            position = self.history.at_day(day)
            record = self.history.configurations[dep_id].at(position)
            scan_day, installed = self.history.scans[dep_id].at(position)
        return {
            **record, "last_scan_day": scan_day,
            "packages": [{**package_record(package), "version": version}
                         for package, version in sorted(installed.items())],
        }

    def advisory(self, advisory_id):
        record = self.advisories.get(advisory_id)
        if record is None:
            not_found()
        return record

    def frozen(self, dep_id, day):
        intervals = self.freezes.get(dep_id, ())
        position = bisect_right(intervals, day, key=lambda interval: interval[0])
        return position > 0 and day <= intervals[position - 1][1]

    def add_freeze(self, dep_id, start, end):
        merged = []
        for left, right in sorted([*self.freezes[dep_id], (start, end)]):
            if merged and left <= merged[-1][1] + 1:
                merged[-1] = merged[-1][0], max(right, merged[-1][1])
            else:
                merged.append((left, right))
        self.freezes[dep_id] = merged

    def dependency_paths(self, installed):
        if not self.has_requirements:
            return {package: [package[1]] for package in installed}
        adjacency = {}
        incoming = set()
        for package, value in installed.items():
            release = self.releases[package][version_key(package[0], value)]
            dependencies = [
                target for target, _ in release["requirements"] if target in installed
            ]
            adjacency[package] = dependencies
            incoming.update(dependencies)
        paths = {package: [] for package in installed}
        for root in sorted(installed.keys() - incoming):
            visited = set()
            pending = [root]
            while pending:
                package = pending.pop()
                if package in visited:
                    continue
                visited.add(package)
                paths[package].append(root[1])
                pending.extend(adjacency[package])
        return paths

    def exposure_dates(self, dep_id, position, ordered=False):
        if position is None:
            entries = self.exposures[dep_id].items()
            yield from (sorted(entries) if ordered else entries)
        else:
            entries = self.history.exposures[dep_id].items()
            for advisory_id, timeline in (sorted(entries) if ordered else entries):
                opening = timeline.at(position)
                if opening:
                    day = self.history.days[opening - 1]
                    fix_by = day + deadline_interval(self.advisories[advisory_id]["severity"])
                    yield advisory_id, (day, fix_by)

    def exposure_page(self, caller, dep_id, after, limit, ecosystem, day=None):
        result = []
        day = self.day if day is None else day
        position = self.history.at_day(day) if day != self.day else None
        dep_ids = (dep_id,) if dep_id is not None else sorted(self.deployments)
        for dep_id in dep_ids:
            if dep_id < after[0]:
                continue
            if caller[0] == "team" and self.deployments[dep_id]["team_id"] != caller[1]:
                continue
            paths = None
            installed = (self.installed[dep_id] if position is None
                         else self.history.scans[dep_id].at(position)[1])
            for advisory_id, (opened_day, fix_by) in self.exposure_dates(dep_id, position, ordered=True):
                if (dep_id, advisory_id) <= after:
                    continue
                advisory = self.advisories[advisory_id]
                package = package_key(advisory)
                if ecosystem is not None and ecosystem != package[0]:
                    continue
                if len(result) == limit:
                    return {"exposures": result, "has_more": True}
                if paths is None:
                    paths = self.dependency_paths(installed)
                exploited_day = advisory["exploited_day"]
                result.append({
                    "deployment_id": dep_id, "advisory_id": advisory_id, **package_record(package),
                    "version": installed[package], "opened_day": opened_day, "fix_by": fix_by,
                    "exploited": exploited_day is not None and exploited_day <= day,
                    "overdue": day > fix_by, "via": paths[package],
                })
        return {"exposures": result, "has_more": False}

    def summary(self, day=None):
        day = self.day if day is None else day
        position = self.history.at_day(day) if day != self.day else None
        cached = (self.summary_cache if position is None else self.history.summaries.get(day))
        if cached is not None:
            return cached
        total = overdue = exploited = risk = 0
        for dep_id in self.deployments:
            record = (self.deployments[dep_id] if position is None
                      else self.history.configurations[dep_id].at(position))
            criticality = record["criticality"]
            for advisory_id, (_, fix_by) in self.exposure_dates(dep_id, position):
                advisory = self.advisories[advisory_id]
                total += 1
                overdue += day > fix_by
                exploited_day = advisory["exploited_day"]
                exploited += exploited_day is not None and exploited_day <= day
                risk += weight(criticality, advisory, fix_by, day)
        response = {
            "day": day, "open_exposures": total, "overdue": overdue,
            "exploited_open": exploited, "risk": risk,
        }
        if position is None:
            self.summary_cache = response
        else:
            if len(self.history.summaries) >= 256:
                self.history.summaries.clear()
            self.history.summaries[day] = response
        return response

    def open_exposure(self, dep_id, advisory_id, day):
        interval = deadline_interval(self.advisories[advisory_id]["severity"])
        self.exposures[dep_id][advisory_id] = (day, day + interval)
        self.history.open(dep_id, advisory_id)

    def decide(self, caller, action, target, body):
        """Validate state and compute the response before changing or journaling it."""
        day = body["day"]
        if day < self.day:
            conflict("stale_time", "The requested day is older than the current day.")
        if action in ("release", "yank"):
            package = package_key(body)
            version = version_key(package[0], body["version"])
            prior = self.releases.get(package, {}).get(version)
            if action == "release":
                if prior is not None:
                    conflict("already_released", "This version has already been released.")
                return 201, {"release": {
                    **body, **package_record(package), "requires": body.get("requires", []),
                }}
            if prior is None:
                conflict("unknown_release", "This version has not been released.")
            if prior["yanked_day"] is not None:
                conflict("already_yanked", "This release has already been yanked.")
            return 200, {"yank": {
                **package_record(package), "version": prior["version"], "day": day,
            }}
        if action == "advisory":
            if body["advisory_id"] in self.advisories:
                conflict("already_exists", "This advisory already exists.")
            advisory = {key: value for key, value in body.items() if key != "day"}
            advisory.update(package_record(package_key(body)), published_day=day, exploited_day=None)
            return 201, {"advisory": advisory}
        if action == "exploit":
            advisory = self.advisories[target]
            if advisory["exploited_day"] is not None:
                conflict("already_exploited", "This advisory has already been flagged.")
            return 200, {"advisory": {**advisory, "exploited_day": day}}
        if action == "scan":
            packages = []
            for item in sorted(body["packages"], key=package_key):
                package = package_key(item)
                if version_key(package[0], item["version"]) not in self.releases.get(package, ()):
                    conflict("unknown_release", "A scanned package version has not been released.")
                packages.append({**item, **package_record(package)})
            return 200, {"deployment": {
                **self.deployments[target], "last_scan_day": day, "packages": packages,
            }}
        if action == "change":
            fields = {key: value for key, value in body.items() if key != "day"}
            return 200, {"deployment": {**self.deployment_view(target), **fields}}
        if action == "token":
            if "team_id" in body and ("team", body["team_id"]) not in self.tokens:
                not_found()
            if body["token"] in self.used_tokens:
                conflict("token_taken", "That token has already been used.")
            return 200, {"token": {key: value for key, value in body.items() if key != "token"}}
        if action == "freeze":
            self.deployment(body["deployment_id"], caller)
            return 201, {"freeze": body}
        if action == "plan":
            if day in self.plans:
                conflict("already_planned", "A plan already exists for that day.")
            return 201, {"plan": {
                "day": day, "slots": body["slots"],
                "upgrades": production_plan(self, day, body["slots"]),
            }}
        raise ValueError(action)

    def apply(self, event):
        _, _, _, action, target, body, status, response = event
        if status not in (200, 201):
            return
        day = body["day"]
        if day != self.day or action in ("advisory", "exploit", "scan", "change"):
            self.summary_cache = None
        self.day = max(day, self.day)
        self.history.advance(day)
        if action in ("release", "yank"):
            package = package_key(body)
            version = version_key(package[0], body["version"])
            if action == "release":
                requirements = []
                for item in body.get("requires", ()):
                    requirement = item["range"]
                    bounds = tuple(
                        version_key(package[0], requirement[key]) if requirement[key] is not None
                        else None for key in ("introduced", "fixed")
                    )
                    requirements.append(((package[0], item["package"]), bounds))
                self.has_requirements |= bool(requirements)
                self.releases[package][version] = {
                    "version": body["version"], "day": day, "yanked_day": None,
                    "requirements": tuple(requirements),
                }
            else:
                self.releases[package][version]["yanked_day"] = day
        elif action == "advisory":
            advisory_id = body["advisory_id"]
            package = package_key(body)
            advisory = {**response["advisory"], **package_record(package)}
            self.advisories[advisory_id] = advisory
            self.by_package[package].append(advisory_id)
            ranges = compiled_ranges(advisory)
            self.ranges[advisory_id] = ranges
            for dep_id, version in self.installations.get(package, {}).items():
                if affected(version, ranges):
                    self.open_exposure(dep_id, advisory_id, day)
        elif action == "exploit":
            advisory = response["advisory"]
            self.advisories[target] = {**advisory, **package_record(package_key(advisory))}
        elif action == "scan":
            self.apply_scan(target, body["packages"], day)
        elif action == "change":
            self.deployments[target] = {
                key: value for key, value in response["deployment"].items() if key != "packages"
            }
            self.history.configurations[target].set(self.history.position, self.deployments[target])
        elif action == "token":
            target_caller = (
                ("team", body["team_id"]) if "team_id" in body else (body["role"], "")
            )
            self.set_token(target_caller, body["token"])
        elif action == "plan":
            plan = response["plan"]
            self.plans[day] = {**plan, "upgrades": [
                {**item, **package_record(package_key(item))} for item in plan["upgrades"]
            ]}
        elif action == "freeze":
            self.add_freeze(body["deployment_id"], body["from"], body["until"])

    def apply_scan(self, dep_id, packages, day):
        previous = self.installed[dep_id]
        current = {package_key(item): item["version"] for item in packages}
        exposures = self.exposures[dep_id]
        for package in previous.keys() | current.keys():
            before, after = previous.get(package), current.get(package)
            if before == after:
                continue
            parsed = version_key(package[0], after) if after is not None else None
            if parsed is None:
                del self.installations[package][dep_id]
            else:
                self.installations[package][dep_id] = parsed
            for advisory_id in self.by_package.get(package, ()):
                if parsed is not None and affected(parsed, self.ranges[advisory_id]):
                    if advisory_id not in exposures:
                        self.open_exposure(dep_id, advisory_id, day)
                elif advisory_id in exposures:
                    del exposures[advisory_id]
                    self.history.close(dep_id, advisory_id)
        self.installed[dep_id] = current
        self.history.scans[dep_id].set(self.history.position, (day, current))
        self.deployments[dep_id] = {**self.deployments[dep_id], "last_scan_day": day}
