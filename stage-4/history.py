"""Index effective moments separately from the accepted-request prefix."""

from bisect import bisect_right
from collections import OrderedDict

from planning import affected


class CoverageIndex:
    """Share advisory coverage for the same package and version across deployments."""

    def __init__(self, advisory_ids, logs, day, cutoff):
        self.advisory_ids = advisory_ids
        self.events = sorted(
            (moment, 1 << index, ranges)
            for index, advisory_id in enumerate(advisory_ids)
            for moment, ranges in logs[advisory_id].through(day, cutoff)
        )
        self.versions = {None: ([], [])}

    def for_version(self, version):
        cached = self.versions.get(version)
        if cached is not None:
            return cached
        moments, masks = [], []
        mask = 0
        for moment, bit, ranges in self.events:
            updated = mask | bit if affected(version, ranges) else mask & ~bit
            if updated != mask:
                moments.append(moment)
                masks.append(updated)
                mask = updated
        self.versions[version] = moments, masks
        return moments, masks

    def open_at(self, scans, end):
        """Walk backwards only until each still-open exposure finds its opening."""
        moments, masks = self.for_version(scans[-1][1])
        rank = bisect_right(moments, end)
        pending = masks[rank - 1] if rank else 0
        openings = {}

        def remember(mask, day):
            while mask:
                bit = mask & -mask
                openings[self.advisory_ids[bit.bit_length() - 1]] = day
                mask ^= bit

        for index in range(len(scans) - 1, -1, -1):
            if not pending:
                break
            start, _ = scans[index]
            first = bisect_right(moments, start)
            for position in range(rank - 1, first - 1, -1):
                previous = masks[position - 1] if position else 0
                remember(pending & ~previous, moments[position][0])
                pending &= previous
                if not pending:
                    return openings
            previous_version = scans[index - 1][1] if index else None
            moments, masks = self.for_version(previous_version)
            rank = bisect_right(moments, start)
            previous = masks[rank - 1] if rank else 0
            remember(pending & ~previous, start[0])
            pending &= previous
        return openings


class Timeline:
    """End-of-day values for facts entered in effective-day order."""

    def __init__(self):
        self.days = []
        self.values = []

    def set(self, day, value):
        if self.days and self.days[-1] == day:
            self.values[-1] = value
        else:
            self.days.append(day)
            self.values.append(value)

    def at(self, day, default=None):
        index = bisect_right(self.days, day) - 1
        return self.values[index] if index >= 0 else default


class ScanLog:
    def __init__(self):
        self.moments = []
        self.snapshots = []
        self.late = []

    def add(self, moment, installed, late):
        index = bisect_right(self.moments, moment)
        previous = self.snapshots[index - 1] if index else {}
        self.moments.insert(index, moment)
        self.snapshots.insert(index, installed)
        if late:
            day, sequence = moment
            self.late.append((sequence, day))
        return previous, index == len(self.moments) - 1

    def through(self, day, cutoff):
        end = bisect_right(self.moments, (day, cutoff))
        for index in range(end):
            effective_day, sequence = self.moments[index]
            if sequence <= cutoff:
                yield (effective_day, sequence), self.snapshots[index]

    def at(self, day, cutoff):
        end = bisect_right(self.moments, (day, cutoff))
        for index in range(end - 1, -1, -1):
            effective_day, sequence = self.moments[index]
            if sequence <= cutoff:
                return effective_day, self.snapshots[index]
        return None, {}

    def has_later_correction(self, day, cutoff):
        start = bisect_right(self.late, cutoff, key=lambda item: item[0])
        return any(self.late[index][1] <= day for index in range(start, len(self.late)))


def exposure_track(scans, revisions):
    """Track transitions by merging one package's scans and one advisory's revisions."""
    track = Timeline()
    scan = next(scans, None)
    revision = next(revisions, None)
    installed = None
    ranges = ()
    opened = None
    while scan is not None or revision is not None:
        if revision is None or (scan is not None and scan[0] < revision[0]):
            moment, installed = scan
            scan = next(scans, None)
        else:
            moment, ranges = revision
            revision = next(revisions, None)
        exposed = installed is not None and affected(installed, ranges)
        if exposed and opened is None:
            opened = moment[0]
            track.set(moment[0], opened)
        elif not exposed and opened is not None:
            opened = None
            track.set(moment[0], None)
    return track


class AdvisoryLog:
    def __init__(self):
        self.severity = Timeline()
        self.moments = []
        self.coverage = []
        self.exploit = None

    def revise(self, moment, severity, ranges):
        self.severity.set(moment[0], severity)
        if not self.coverage or ranges != self.coverage[-1]:
            self.moments.append(moment)
            self.coverage.append(ranges)

    def through(self, day, cutoff):
        end = bisect_right(self.moments, (day, cutoff))
        return zip(self.moments[:end], self.coverage[:end])

    def exploited_day(self, cutoff):
        if self.exploit is not None and self.exploit[0] <= cutoff:
            return self.exploit[1]
        return None


class History:
    def __init__(self):
        self.sequence = 0
        self.frontier_days = []
        self.frontier_sequences = []
        self.floors = {"as_of": 0, "known": 0, "scan": 0}
        self.configurations = {}
        self.scans = {}
        self.advisories = {}
        self.exposures = {}
        self.summaries = {}
        self.previous_exposures = OrderedDict()

    def accept(self, day):
        self.sequence += 1
        if not self.frontier_days or day > self.frontier_days[-1]:
            self.frontier_days.append(day)
            self.frontier_sequences.append(self.sequence)
        return day, self.sequence

    def cutoff(self, known):
        if known is None:
            return self.sequence
        index = bisect_right(self.frontier_days, known)
        if index == len(self.frontier_days):
            return self.sequence
        return self.frontier_sequences[index] - 1

    def add_deployment(self, dep_id, record):
        self.configurations[dep_id] = Timeline()
        self.configurations[dep_id].set(0, record)
        self.scans[dep_id] = ScanLog()
        self.exposures[dep_id] = {}

    def set_exposure(self, dep_id, advisory_id, day, opened):
        tracks = self.exposures[dep_id]
        if advisory_id not in tracks:
            tracks[advisory_id] = Timeline()
        tracks[advisory_id].set(day, opened)

    def remember_previous(self, key, value):
        if len(self.previous_exposures) >= 512:
            self.previous_exposures.popitem(last=False)
        self.previous_exposures[key] = value
        return value

    def previous(self, key):
        value = self.previous_exposures.get(key)
        if value is not None:
            self.previous_exposures.move_to_end(key)
        return value
