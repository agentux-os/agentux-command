import json
import tempfile
import unittest
from pathlib import Path

import compare

HOST = {"cpu": "x", "cores": 4, "memory": "16 GB", "arch": "x86_64"}


def summary(image, scenarios, host=HOST, concurrency=4):
    return {"schemaVersion": compare.SCHEMA, "command": {"image": image}, "host": host,
            "steps": [{"concurrency": concurrency, "scenarios": scenarios}]}


def scenario(name, throughput, p95, errors=0):
    return {"name": name, "throughput": throughput, "p95": p95, "errors": errors}


class CompareTests(unittest.TestCase):
    def test_steady_results_do_not_regress(self):
        result = compare.compare(summary("a", [scenario("ingest", 100, 20)]),
                                 summary("b", [scenario("ingest", 90, 22)]))
        self.assertEqual(result["regressed"], [])
        self.assertTrue(result["sameHardware"])

    def test_throughput_latency_and_new_errors_regress(self):
        result = compare.compare(
            summary("a", [scenario("ingest", 100, 20), scenario("read", 50, 10), scenario("pause", 10, 5)]),
            summary("b", [scenario("ingest", 60, 20), scenario("read", 50, 40), scenario("pause", 10, 5, errors=3)]))
        self.assertEqual(result["regressed"], ["ingest@4: throughput", "pause@4: errors", "read@4: p95"])

    def test_tiny_latency_changes_are_noise(self):
        result = compare.compare(summary("a", [scenario("read", 50, 1.0)]),
                                 summary("b", [scenario("read", 50, 3.0)]))
        self.assertEqual(result["regressed"], [])

    def test_only_points_measured_in_both_are_compared(self):
        result = compare.compare(summary("a", [scenario("read", 50, 1.0)], concurrency=4),
                                 summary("b", [scenario("read", 1, 900.0)], concurrency=64))
        self.assertEqual(result["rows"], [])

    def test_other_hardware_is_reported_and_never_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            a, b = Path(tmp, "a.json"), Path(tmp, "b.json")
            a.write_text(json.dumps(summary("a", [scenario("ingest", 100, 20)])))
            b.write_text(json.dumps(summary("b", [scenario("ingest", 10, 900)], host={**HOST, "cores": 2})))
            self.assertEqual(compare.main([str(a), str(b), "--fail-on-regression"]), 0)
            b.write_text(json.dumps(summary("b", [scenario("ingest", 10, 900)])))
            self.assertEqual(compare.main([str(a), str(b), "--fail-on-regression"]), 1)

    def test_other_documents_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "x.json")
            path.write_text(json.dumps({"schema_version": 1}))
            with self.assertRaises(ValueError):
                compare.load(path)


if __name__ == "__main__":
    unittest.main()
