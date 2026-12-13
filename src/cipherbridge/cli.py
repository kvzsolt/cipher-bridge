"""Command-line interface for reproducible offline detection checks."""

import argparse
import json
import logging
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path

from . import TEST_SIGNATURE_ID, run_offline, write_fixture
from .suricata import DEFAULT_CONFIG, DEFAULT_RULES

logger = logging.getLogger(__name__)


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Check offline IDS behavior with a synthetic flow")
    sub = parser.add_subparsers(dest="command", required=True)

    fixture = sub.add_parser("fixture", help="Generate a deterministic test PCAP")
    fixture.add_argument("--output", type=Path, required=True, help="New PCAP file")
    fixture.add_argument("--negative", action="store_true", help="Request /health instead")

    detect = sub.add_parser("detect", help="Run offline Suricata and check the marker SID")
    detect.add_argument("--pcap", type=Path, required=True)
    detect.add_argument("--rules", type=Path, default=DEFAULT_RULES, help="Override packaged rule")
    detect.add_argument("--output", type=Path, required=True, help="New directory for engine logs")
    detect.add_argument("--config", type=Path, default=DEFAULT_CONFIG, help="Suricata YAML config")
    detect.add_argument("--expect", choices=("alert", "no-alert"), required=True)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """Return 0 on success, 1 on marker mismatch, or 2 on an operational error."""
    args = _parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        if args.command == "fixture":
            write_fixture(args.output, marker=not args.negative)
            logger.info("Synthetic PCAP written to %s", args.output)
            return 0
        alerts = run_offline(
            pcap=args.pcap, rules=args.rules, output=args.output, config=args.config
        )
    except (OSError, ValueError, subprocess.SubprocessError) as err:
        logger.error("Offline operation failed: %s", err)
        return 2

    detected = any(alert.signature_id == TEST_SIGNATURE_ID for alert in alerts)
    summary = {"test_marker_detected": detected, "alerts": [asdict(a) for a in alerts]}
    json.dump(summary, sys.stdout)
    sys.stdout.write("\n")
    return 0 if detected == (args.expect == "alert") else 1
