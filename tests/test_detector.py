from datetime import datetime
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cli import main as cli_main
from detector import run_detections
from parser import AuthEvent, parse_line, parse_log_file


class LogDetectorTests(unittest.TestCase):
    def test_parse_failed_and_accepted_lines(self) -> None:
        failed_line = (
            "Nov 29 02:10:01 server01 sshd[1042]: "
            "Failed password for invalid user root from 198.51.100.23 port 51234 ssh2"
        )
        accepted_line = (
            "Nov 29 09:05:22 server01 sshd[1201]: "
            "Accepted publickey for asnelson from 10.0.1.15 port 59102 ssh2"
        )

        failed_event = parse_line(failed_line, year=2026)
        accepted_event = parse_line(accepted_line, year=2026)

        self.assertIsNotNone(failed_event)
        self.assertEqual(failed_event.event, "FAILED")
        self.assertEqual(failed_event.user, "root")
        self.assertEqual(failed_event.ip, "198.51.100.23")
        self.assertEqual(failed_event.port, 51234)

        self.assertIsNotNone(accepted_event)
        self.assertEqual(accepted_event.event, "ACCEPTED")
        self.assertEqual(accepted_event.user, "asnelson")
        self.assertEqual(accepted_event.auth_method, "publickey")

    def test_sample_log_triggers_expected_alerts(self) -> None:
        events = parse_log_file("samples/auth.log", year=2026)
        alerts = run_detections(events, brute_force_threshold=5, window_seconds=120, lookback_seconds=300)

        rule_ids = [a.rule_id for a in alerts]
        self.assertEqual(len(alerts), 2)
        self.assertIn("RULE-001", rule_ids)
        self.assertIn("RULE-002", rule_ids)

    def test_outside_window_does_not_trigger_brute_force(self) -> None:
        base = datetime(2026, 11, 29, 10, 0, 0)
        events = [
            AuthEvent(base.replace(minute=i), "srv1", "FAILED", "admin", "203.0.113.9", 2200 + i, "password", "line")
            for i in range(5)
        ]
        alerts = run_detections(events, brute_force_threshold=5, window_seconds=120, lookback_seconds=300)
        self.assertEqual([a for a in alerts if a.rule_id == "RULE-001"], [])

    def test_cli_json_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "report.json"
            exit_code = cli_main(["--input", "samples/auth.log", "--output", str(out_file)])
            self.assertEqual(exit_code, 0)
            self.assertTrue(out_file.is_file())

            data = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(data["total_events_analyzed"], 8)
            self.assertEqual(data["alert_count"], 2)


if __name__ == "__main__":
    unittest.main()
