"""End-of-day indexes rebuilt from the durable journal."""

from array import array
from bisect import bisect_right


class Timeline:
    def __init__(self, initial):
        self.positions = [0]
        self.values = [initial]

    def set(self, position, value):
        if self.positions[-1] == position:
            self.values[-1] = value
        else:
            self.positions.append(position)
            self.values.append(value)

    def at(self, position):
        return self.values[bisect_right(self.positions, position) - 1]


class ExposureTimeline:
    """Store only transitions, using ordinals for arbitrary-sized request days."""

    def __init__(self, position):
        self.positions = array("I", [position])
        self.openings = array("I", [position + 1])

    def set(self, position, opening):
        if self.positions[-1] == position:
            self.openings[-1] = opening
        else:
            self.positions.append(position)
            self.openings.append(opening)

    def at(self, position):
        index = bisect_right(self.positions, position) - 1
        return self.openings[index] if index >= 0 else 0


class History:
    def __init__(self):
        self.days = [0]
        self.floor = 0
        self.configurations = {}
        self.scans = {}
        self.exposures = {}
        self.summaries = {}

    @property
    def position(self):
        return len(self.days) - 1

    def at_day(self, day):
        return bisect_right(self.days, day) - 1

    def advance(self, day):
        if day > self.days[-1]:
            self.days.append(day)

    def add_deployment(self, dep_id, record):
        self.configurations[dep_id] = Timeline(record)
        self.scans[dep_id] = Timeline((None, {}))
        self.exposures[dep_id] = {}

    def open(self, dep_id, advisory_id):
        timelines = self.exposures[dep_id]
        position = self.position
        if advisory_id in timelines:
            timelines[advisory_id].set(position, position + 1)
        else:
            timelines[advisory_id] = ExposureTimeline(position)

    def close(self, dep_id, advisory_id):
        self.exposures[dep_id][advisory_id].set(self.position, 0)
