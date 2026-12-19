"""Fleet state derived from the durable request journal."""

from collections import defaultdict

from contract import conflict, not_found, version_key
from planning import affected, compiled_ranges, deadline_interval, production_plan, weight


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
        self.summary_cache = None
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

    def deployment_view(self, dep_id):
        packages = sorted(self.installed[dep_id].items())
        return {
            **self.deployments[dep_id],
            "packages": [{"package": package, "version": version} for package, version in packages],
        }

    def advisory(self, advisory_id):
        record = self.advisories.get(advisory_id)
        if record is None:
            not_found()
        return record

    def exposure_page(self, caller, dep_id, after, limit):
        result = []
        dep_ids = (dep_id,) if dep_id is not None else sorted(self.deployments)
        for dep_id in dep_ids:
            if dep_id < after[0]:
                continue
            if caller[0] == "team" and self.deployments[dep_id]["team_id"] != caller[1]:
                continue
            for advisory_id, (opened_day, fix_by) in sorted(self.exposures[dep_id].items()):
                if (dep_id, advisory_id) <= after:
                    continue
                if len(result) == limit:
                    return {"exposures": result, "has_more": True}
                advisory = self.advisories[advisory_id]
                package = advisory["package"]
                result.append({
                    "deployment_id": dep_id, "advisory_id": advisory_id, "package": package,
                    "version": self.installed[dep_id][package], "opened_day": opened_day,
                    "fix_by": fix_by, "exploited": advisory["exploited_day"] is not None,
                    "overdue": self.day > fix_by,
                })
        return {"exposures": result, "has_more": False}

    def summary(self):
        if self.summary_cache is not None:
            return self.summary_cache
        total = overdue = exploited = risk = 0
        for dep_id, exposures in self.exposures.items():
            total += len(exposures)
            criticality = self.deployments[dep_id]["criticality"]
            for advisory_id, (_, fix_by) in exposures.items():
                advisory = self.advisories[advisory_id]
                overdue += self.day > fix_by
                exploited += advisory["exploited_day"] is not None
                risk += weight(criticality, advisory, fix_by, self.day)
        self.summary_cache = {
            "day": self.day, "open_exposures": total, "overdue": overdue,
            "exploited_open": exploited, "risk": risk,
        }
        return self.summary_cache

    def decide(self, action, target, body):
        """Validate state and compute the response before changing or journaling it."""
        day = body["day"]
        if day < self.day:
            conflict("stale_time", "The requested day is older than the current day.")
        if action == "release":
            if body["version"] in self.releases.get(body["package"], ()):
                conflict("already_released", "This version has already been released.")
            return 201, {"release": body}
        if action == "advisory":
            if body["advisory_id"] in self.advisories:
                conflict("already_exists", "This advisory already exists.")
            advisory = {key: value for key, value in body.items() if key != "day"}
            advisory.update(published_day=day, exploited_day=None)
            return 201, {"advisory": advisory}
        if action == "exploit":
            advisory = self.advisories[target]
            if advisory["exploited_day"] is not None:
                conflict("already_exploited", "This advisory has already been flagged.")
            return 200, {"advisory": {**advisory, "exploited_day": day}}
        if action == "scan":
            for item in body["packages"]:
                if item["version"] not in self.releases.get(item["package"], ()):
                    conflict("unknown_release", "A scanned package version has not been released.")
            return 200, {"deployment": {
                **self.deployments[target], "last_scan_day": day,
                "packages": sorted(body["packages"], key=lambda item: item["package"]),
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
        if action == "release":
            self.releases[body["package"]][body["version"]] = day
        elif action == "advisory":
            advisory_id = body["advisory_id"]
            package = body["package"]
            advisory = response["advisory"]
            self.advisories[advisory_id] = advisory
            self.by_package[package].append(advisory_id)
            ranges = compiled_ranges(advisory)
            self.ranges[advisory_id] = ranges
            for dep_id, version in self.installations.get(package, {}).items():
                if affected(version, ranges):
                    self.exposures[dep_id][advisory_id] = (
                        day, day + deadline_interval(advisory["severity"])
                    )
        elif action == "exploit":
            self.advisories[target] = response["advisory"]
        elif action == "scan":
            self.apply_scan(target, body["packages"], day)
        elif action == "change":
            self.deployments[target] = {
                key: value for key, value in response["deployment"].items() if key != "packages"
            }
        elif action == "token":
            target_caller = (
                ("team", body["team_id"]) if "team_id" in body else (body["role"], "")
            )
            self.set_token(target_caller, body["token"])
        elif action == "plan":
            self.plans[day] = response["plan"]

    def apply_scan(self, dep_id, packages, day):
        previous = self.installed[dep_id]
        current = {item["package"]: item["version"] for item in packages}
        exposures = self.exposures[dep_id]
        for package in previous.keys() | current.keys():
            before, after = previous.get(package), current.get(package)
            if before == after:
                continue
            parsed = version_key(after) if after is not None else None
            if parsed is None:
                del self.installations[package][dep_id]
            else:
                self.installations[package][dep_id] = parsed
            for advisory_id in self.by_package.get(package, ()):
                if parsed is not None and affected(parsed, self.ranges[advisory_id]):
                    if advisory_id not in exposures:
                        interval = deadline_interval(self.advisories[advisory_id]["severity"])
                        exposures[advisory_id] = (day, day + interval)
                else:
                    exposures.pop(advisory_id, None)
        self.installed[dep_id] = current
        self.deployments[dep_id] = {**self.deployments[dep_id], "last_scan_day": day}
