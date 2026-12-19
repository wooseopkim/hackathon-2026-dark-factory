"""Fleet state and effective-time views derived from the request journal."""

from bisect import bisect_right
from collections import defaultdict

from contract import conflict, not_found
from dependency_planning import production_plan
from history import AdvisoryLog, CoverageIndex, History, Timeline, exposure_track
from planning import affected, compiled_ranges, deadline_interval
from versions import package_key, package_record, version_key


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
        self.acceptances = defaultdict(dict)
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
            record = self.history.configurations[dep_id].at(day)
            scan_day, installed = self.history.scans[dep_id].at(day, self.history.sequence)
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

    def accepted_until(self, dep_id, advisory_id, day):
        windows = self.acceptances.get(dep_id)
        timeline = windows.get(advisory_id) if windows is not None else None
        until = timeline.at(day) if timeline is not None else None
        return until if until is not None and until >= day else None

    def add_acceptance(self, dep_id, advisory_id, day, until):
        timeline = self.acceptances[dep_id].setdefault(advisory_id, Timeline())
        previous = timeline.at(day)
        if previous is None or until > previous:
            timeline.set(day, until)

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

    def package_scans(self, dep_id, package, day, cutoff):
        previous = None
        for moment, snapshot in self.history.scans[dep_id].through(day, cutoff):
            text = snapshot.get(package)
            version = version_key(package[0], text) if text is not None else None
            if version != previous:
                previous = version
                yield moment, version

    def earlier_openings(self, dep_id, day, cutoff, indexes):
        key = dep_id, day, cutoff
        cached = self.history.previous(key)
        if cached is not None:
            return cached
        _, installed = self.history.scans[dep_id].at(day, cutoff)
        openings = {}
        for package in installed:
            advisory_ids = self.by_package.get(package)
            if not advisory_ids:
                continue
            if package not in indexes:
                indexes[package] = CoverageIndex(advisory_ids, self.history.advisories, day, cutoff)
            scans = list(self.package_scans(dep_id, package, day, cutoff))
            openings.update(indexes[package].open_at(scans, (day, cutoff)))
        return self.history.remember_previous(key, openings)

    def openings(self, dep_id, day, cutoff, indexes, ordered=False):
        if day == self.day:
            items = self.exposures[dep_id].items()
        elif self.history.scans[dep_id].has_later_correction(day, cutoff):
            items = self.earlier_openings(dep_id, day, cutoff, indexes).items()
        else:
            tracks = self.history.exposures[dep_id].items()
            if ordered:
                tracks = sorted(tracks)
            for advisory_id, history in tracks:
                opened = history.at(day)
                if opened is not None:
                    yield advisory_id, opened
            return
        yield from (sorted(items) if ordered else items)

    def exposure_page(self, caller, dep_id, after, limit, ecosystem, day=None, known=None):
        result = []
        day = self.day if day is None else day
        cutoff = self.history.cutoff(known)
        indexes = {}
        dep_ids = (dep_id,) if dep_id is not None else sorted(self.deployments)
        for dep_id in dep_ids:
            if dep_id < after[0]:
                continue
            if caller[0] == "team" and self.deployments[dep_id]["team_id"] != caller[1]:
                continue
            paths = None
            for advisory_id, opened_day in self.openings(dep_id, day, cutoff, indexes, ordered=True):
                if (dep_id, advisory_id) <= after:
                    continue
                advisory = self.advisories[advisory_id]
                package = package_key(advisory)
                if ecosystem is not None and ecosystem != package[0]:
                    continue
                if len(result) == limit:
                    return {"exposures": result, "has_more": True}
                if paths is None:
                    _, installed = self.history.scans[dep_id].at(day, cutoff)
                    paths = self.dependency_paths(installed)
                log = self.history.advisories[advisory_id]
                exploited_day = log.exploited_day(cutoff)
                fix_by = opened_day + deadline_interval(log.severity.at(day))
                accepted_until = self.accepted_until(dep_id, advisory_id, day)
                result.append({
                    "deployment_id": dep_id, "advisory_id": advisory_id, **package_record(package),
                    "version": installed[package], "opened_day": opened_day, "fix_by": fix_by,
                    "exploited": exploited_day is not None and exploited_day <= day,
                    "overdue": day > fix_by and accepted_until is None, "via": paths[package],
                    "accepted_until": accepted_until,
                })
        return {"exposures": result, "has_more": False}

    def summary(self, day=None, known=None):
        day = self.day if day is None else day
        cutoff = self.history.cutoff(known)
        key = day, cutoff
        cached = self.summary_cache if day == self.day else self.history.summaries.get(key)
        if cached is not None:
            return cached
        today = day == self.day
        conditions = {}
        for advisory_id, log in self.history.advisories.items():
            severity = log.severity.at(day)
            if severity is not None:
                exploited_day = log.exploited_day(cutoff)
                flagged = exploited_day is not None and exploited_day <= day
                conditions[advisory_id] = severity * (10 if flagged else 1), flagged, deadline_interval(severity)
        total = overdue = exploited = risk = 0
        indexes = {}
        for dep_id in self.deployments:
            record = self.deployments[dep_id] if today else self.history.configurations[dep_id].at(day)
            criticality = record["criticality"]
            for advisory_id, opened_day in self.openings(dep_id, day, cutoff, indexes):
                base, flagged, interval = conditions[advisory_id]
                total += 1
                exploited += flagged
                if self.accepted_until(dep_id, advisory_id, day) is None:
                    late = day > opened_day + interval
                    overdue += late
                    risk += criticality * base * (5 if late else 1)
        response = {
            "day": day, "open_exposures": total, "overdue": overdue,
            "exploited_open": exploited, "risk": risk,
        }
        if today:
            self.summary_cache = response
        else:
            if len(self.history.summaries) >= 256:
                self.history.summaries.clear()
            self.history.summaries[key] = response
        return response

    def planning_exposures(self, dep_id):
        return {
            advisory_id: (opened, opened + deadline_interval(self.advisories[advisory_id]["severity"]))
            for advisory_id, opened in self.exposures[dep_id].items()
        }

    def set_cover(self, dep_id, advisory_id, day, exposed):
        openings = self.exposures[dep_id]
        if exposed and advisory_id not in openings:
            openings[advisory_id] = day
            self.history.set_exposure(dep_id, advisory_id, day, day)
        elif not exposed and advisory_id in openings:
            del openings[advisory_id]
            self.history.set_exposure(dep_id, advisory_id, day, None)

    def decide(self, caller, action, target, body):
        """Validate state and compute the response before changing or journaling it."""
        day = body["day"]
        oldest = self.day
        if action == "scan":
            oldest = max(self.day - 14, self.history.floors["scan"])
        if day < oldest:
            conflict("stale_time", "The requested day is outside the accepted time range.")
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
            advisory.update(package_record(package_key(body)), published_day=day,
                            exploited_day=None, amended_day=None, withdrawn_day=None)
            return 201, {"advisory": advisory}
        if action in ("amend", "withdraw", "exploit"):
            advisory = self.advisories[target]
            if advisory["withdrawn_day"] is not None:
                conflict("withdrawn", "This advisory has been withdrawn.")
            replacement = advisory.copy()
            if action == "amend":
                replacement.update({key: value for key, value in body.items() if key != "day"})
                replacement["amended_day"] = day
            elif action == "withdraw":
                replacement["withdrawn_day"] = day
            else:
                if advisory["exploited_day"] is not None:
                    conflict("already_exploited", "This advisory has already been flagged.")
                since = body.get("since", day)
                if since < advisory["published_day"]:
                    conflict("before_publication", "Exploitation predates publication.")
                replacement["exploited_day"] = since
            return 200, {"advisory": replacement}
        if action == "scan":
            packages = []
            for item in sorted(body["packages"], key=package_key):
                package = package_key(item)
                if version_key(package[0], item["version"]) not in self.releases.get(package, ()):
                    conflict("unknown_release", "A scanned package version has not been released.")
                packages.append({**item, **package_record(package)})
            latest = self.deployments[target]
            if latest["last_scan_day"] is not None and day < latest["last_scan_day"]:
                return 200, {"deployment": self.deployment_view(target)}
            return 200, {"deployment": {
                **latest, "last_scan_day": day, "packages": packages,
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
        if action in ("freeze", "acceptance"):
            dep_id = body["deployment_id"]
            self.deployment(dep_id, caller)
            if action == "freeze":
                return 201, {"freeze": body}
            advisory_id = body["advisory_id"]
            if advisory_id not in self.exposures[dep_id]:
                conflict("not_exposed", "This deployment has no open exposure to that advisory.")
            return 201, {"acceptance": {
                "deployment_id": dep_id, "advisory_id": advisory_id,
                "from": day, "until": body["until"],
            }}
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
        late = day < self.day
        if day > self.day or action in ("advisory", "amend", "withdraw", "exploit", "scan",
                                        "change", "acceptance"):
            self.summary_cache = None
        self.day = max(day, self.day)
        moment = self.history.accept(day)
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
        elif action in ("advisory", "amend", "withdraw", "exploit"):
            self.apply_advisory(action, response["advisory"], moment)
        elif action == "scan":
            self.apply_scan(target, body["packages"], moment, late)
        elif action == "change":
            self.deployments[target] = {
                key: value for key, value in response["deployment"].items() if key != "packages"
            }
            self.history.configurations[target].set(day, self.deployments[target])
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
        elif action == "acceptance":
            self.add_acceptance(body["deployment_id"], body["advisory_id"], day, body["until"])

    def apply_advisory(self, action, record, moment):
        advisory_id = record["advisory_id"]
        package = package_key(record)
        advisory = {
            "amended_day": None, "withdrawn_day": None, **record, **package_record(package),
        }
        self.advisories[advisory_id] = advisory
        if action == "advisory":
            self.by_package[package].append(advisory_id)
            self.history.advisories[advisory_id] = AdvisoryLog()
        log = self.history.advisories[advisory_id]
        if action == "exploit":
            log.exploit = moment[1], advisory["exploited_day"]
        else:
            ranges = () if action == "withdraw" else tuple(compiled_ranges(advisory))
            previous = self.ranges.get(advisory_id)
            self.ranges[advisory_id] = ranges
            log.revise(moment, advisory["severity"], ranges)
            if previous != ranges:
                for dep_id, version in self.installations.get(package, {}).items():
                    self.set_cover(dep_id, advisory_id, moment[0], affected(version, ranges))

    def apply_scan(self, dep_id, packages, moment, late):
        installed = {package_key(item): item["version"] for item in packages}
        log = self.history.scans[dep_id]
        previous, latest = log.add(moment, installed, late)
        for package in previous.keys() | installed.keys():
            before, after = previous.get(package), installed.get(package)
            if before == after:
                continue
            version = version_key(package[0], after) if after is not None else None
            if latest:
                if version is None:
                    self.installations[package].pop(dep_id, None)
                else:
                    self.installations[package][dep_id] = version
            if late:
                self.rebuild_package(dep_id, package)
            else:
                for advisory_id in self.by_package.get(package, ()):
                    exposed = version is not None and affected(version, self.ranges[advisory_id])
                    self.set_cover(dep_id, advisory_id, moment[0], exposed)
        if latest:
            self.installed[dep_id] = installed
            self.deployments[dep_id] = {**self.deployments[dep_id], "last_scan_day": moment[0]}

    def rebuild_package(self, dep_id, package):
        day, cutoff = self.day, self.history.sequence
        scans = list(self.package_scans(dep_id, package, day, cutoff))
        tracks = self.history.exposures[dep_id]
        openings = self.exposures[dep_id]
        for advisory_id in self.by_package.get(package, ()):
            revisions = self.history.advisories[advisory_id].through(day, cutoff)
            track = exposure_track(iter(scans), revisions)
            if track.days:
                tracks[advisory_id] = track
            else:
                tracks.pop(advisory_id, None)
            opening = track.at(day)
            if opening is None:
                openings.pop(advisory_id, None)
            else:
                openings[advisory_id] = opening
