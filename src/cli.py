from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from detector import run_detections
from parser import parse_log_file


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-anomaly-detector",
        description="Analyze SSH authentication logs for brute-force bursts and suspicious logins mapped to MITRE ATT&CK.",
    )
    parser.add_argument(
        "--input",
        required=True,
        help="Path to the SSH log file to analyze (e.g., samples/auth.log)",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Failed login threshold within window to trigger brute-force alert (default: 5)",
    )
    parser.add_argument(
        "--window",
        type=int,
        default=120,
        help="Brute-force sliding window in seconds (default: 120)",
    )
    parser.add_argument(
        "--lookback",
        type=int,
        default=300,
        help="Lookback window in seconds for failure followed by success (default: 300)",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Optional file path to export alerts as formatted JSON",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    input_path = Path(args.input)
    if not input_path.is_file():
        print(f"Error: Log file not found: {input_path}", file=sys.stderr)
        return 1

    events = parse_log_file(str(input_path))
    alerts = run_detections(
        events,
        brute_force_threshold=args.threshold,
        window_seconds=args.window,
        lookback_seconds=args.lookback,
    )

    print(f"Analyzed {len(events)} authentication event(s) from '{input_path}'.")
    print(f"Triggered {len(alerts)} security alert(s):")
    for alert in alerts:
        print(
            f"  [{alert.severity}] {alert.rule_id} | {alert.mitre_technique} | "
            f"ip={alert.source_ip} | {alert.summary}"
        )

    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "source_file": str(input_path),
            "total_events_analyzed": len(events),
            "alert_count": len(alerts),
            "alerts": [item.to_dict() for item in alerts],
        }
        output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"Saved JSON report to '{output_path}'.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
