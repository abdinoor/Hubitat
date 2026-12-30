import unittest
from unittest.mock import Mock, patch

from tools.benchmarking.lan_benchmark import collect, event_metrics, summarize, KLAP


class BenchmarkTests(unittest.TestCase):
    def test_passive_collection(self):
        hub = Mock()
        samples = iter(range(5))

        def read(path):
            if path == "hub2/devicesList":
                return {"devices": [{"data": {"id": 1, "type": KLAP}}]}
            if path == "logs/json":
                i = next(samples)
                return dict(hubCommands=[], runningJobs=[],
                            deviceStats=[dict(id=1, total=10*i, count=i)],
                            jobs=[dict(link="/device/edit/1", methodName=m, nextRunDt="scheduled")
                                  for m in (["poll", "renewKlapSession"] if i else ["poll"])])
            self.assertEqual(path, "device/eventsJson/1")
            return [dict(date="2026-01-01T00:00:10+00:00", name="command-setLevel",
                         descriptionText="setLevel(64)"),
                    dict(date="2026-01-01T00:00:10.250+00:00", name="level", value="64"),
                    dict(date="2026-01-01T00:01:00+00:00", name="command-off")]

        hub.request.side_effect = read
        with patch("tools.benchmarking.lan_benchmark.time.sleep"), patch("tools.benchmarking.lan_benchmark.time.time",
                side_effect=[1767225600+i*15 for i in range(5)]):
            result = collect(hub, 1)
        self.assertEqual(result["runtime_ms_per_min"], 40)
        self.assertEqual(result["samples_without_exactly_one_job"], {"1/renewKlapSession": 1})
        self.assertEqual(result["retained_events"][KLAP],
                         {"command-setLevel": 1, "matched": 1, "median_ms": 250, "p95_ms": 250, "max_ms": 250})

    def test_reset_or_missing_stats_invalidates_results(self):
        def sample(i, stats):
            return dict(end=i, devices=stats, running=0, queued=0, jobs=[])
        for bad in ({}, {"1": [9, 1, 0]}, {"1": [12, 0, 0]}):
            with self.assertRaises(ValueError):
                summarize([sample(0, {"1": [10, 1, 0]}), sample(1, bad)], {"1": KLAP})

    def test_unmatched_superseded_late_and_failed_commands(self):
        rows = [(0, 1, "command-on", None), (20, 1, "command-off", None),
                (40, 1, "switch", "on"), (50, 2, "switch", "off"),
                (60, 1, "switch", "off"), (80, 1, "switch", "off"),
                (90, 1, "command-on", None), (16000, 1, "switch", "on"),
                (17000, 2, "command-on", None), (18000, 2, "commsError", "true"),
                (19000, 2, "switch", "on"), (20000, 1, "command-on", None)]
        result = event_metrics(rows)
        self.assertEqual(result["command-on"], 4)
        self.assertEqual(result["error_events"], 1)
        self.assertEqual(result["matched"], 1)
        self.assertEqual(result["max_ms"], 40)
