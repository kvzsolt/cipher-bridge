"""Offline Suricata execution and projection of EVE JSON onto alert metadata."""

import json
import os
import subprocess
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

TEST_SIGNATURE_ID = 4_200_001
DEFAULT_CONFIG = Path(os.environ.get("SURICATA_CONFIG", "/etc/suricata/suricata.yaml"))
DEFAULT_RULES = Path(__file__).with_name("fixture.rules")
ENGINE_TIMEOUT_SECONDS = 120


@dataclass(frozen=True, slots=True, kw_only=True)
class Alert:
    """The subset of a Suricata alert exposed by the CLI."""

    signature_id: int
    signature: str
    timestamp: str
    flow_id: int | None


def _parse_alert(event: dict[str, object]) -> Alert:
    details = event.get("alert")
    if not isinstance(details, dict):
        raise ValueError("Missing alert object")
    sid = details.get("signature_id")
    signature = details.get("signature")
    timestamp = event.get("timestamp")
    flow_id = event.get("flow_id")
    # JSON booleans are integers in Python but invalid as identifiers in EVE.
    if type(sid) is not int or sid <= 0:
        raise ValueError("Invalid signature_id")
    if flow_id is not None and (type(flow_id) is not int or flow_id < 0):
        raise ValueError("Invalid flow_id")
    if not isinstance(signature, str) or not signature:
        raise ValueError("Missing signature")
    if not isinstance(timestamp, str) or not timestamp:
        raise ValueError("Missing timestamp")
    return Alert(signature_id=sid, signature=signature, timestamp=timestamp, flow_id=flow_id)


def read_alerts(path: Path) -> list[Alert]:
    """Read fixture alerts, rejecting incomplete runs with no traffic evidence."""
    alerts: list[Alert] = []
    saw_traffic = False
    with path.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                if not isinstance(event, dict) or not isinstance(event.get("event_type"), str):
                    raise ValueError("Missing event type")
                if event["event_type"] == "alert":
                    alerts.append(_parse_alert(event))
                    saw_traffic = True
                elif event["event_type"] in ("flow", "http"):
                    saw_traffic = True
            except (ValueError, RecursionError) as err:
                raise ValueError(f"Invalid EVE record at line {line_number}") from err
    if not saw_traffic:
        raise ValueError("No traffic evidence in eve.json. Enable alert and flow or HTTP logging.")
    return alerts


def _iter_rules(lines: Iterable[str]) -> Iterator[str]:
    """Yield active Suricata rules, skipping comments and joining continuations."""
    parts: list[str] = []
    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        if not parts:
            stripped = line.lstrip()
            if not stripped or stripped.startswith("#"):
                continue
        if line.endswith("\\"):
            parts.append(line[:-1])
            continue
        parts.append(line)
        yield "".join(parts)
        parts.clear()
    if parts:
        yield "".join(parts)


def _rule_options(rule: str) -> list[str] | None:
    """Extract semicolon-terminated options from one Suricata rule."""
    header, sep, body = rule.partition("(")
    if not sep or not header.strip():
        return None
    options: list[str] = []
    current: list[str] = []
    in_quotes = False
    escaped = False
    for index, char in enumerate(body):
        if escaped:
            current.append(char)
            escaped = False
            continue
        if char == "\\":
            current.append(char)
            escaped = True
            continue
        if char == '"':
            in_quotes = not in_quotes
            current.append(char)
            continue
        if not in_quotes:
            if char == ";":
                options.append("".join(current).strip())
                current.clear()
                continue
            if char == ")":
                if "".join(current).strip() or body[index + 1 :].strip():
                    return None
                return options
        current.append(char)
    return None


def _has_fixture_sid(path: Path, expected_sid: int = TEST_SIGNATURE_ID) -> bool:
    """Return whether a rules file defines an active rule with expected_sid."""
    target = str(expected_sid)
    with path.open(encoding="utf-8") as stream:
        for rule in _iter_rules(stream):
            options = _rule_options(rule)
            if options is None:
                continue
            sids = [
                value.strip()
                for option in options
                for keyword, sep, value in (option.partition(":"),)
                if sep and keyword.strip() == "sid"
            ]
            if sids == [target]:
                return True
    return False


def run_offline(
    *,
    pcap: Path,
    output: Path,
    config: Path = DEFAULT_CONFIG,
    rules: Path = DEFAULT_RULES,
) -> list[Alert]:
    """Replay a fixture once, leaving engine logs in a fresh output directory."""
    for source in (pcap, rules, config):
        if not source.is_file():
            raise FileNotFoundError(f"Expected a regular file at {source}")
    # Suricata can exit successfully with an empty or commented-out rule file.
    if not _has_fixture_sid(rules):
        raise ValueError(f"Expected fixture SID {TEST_SIGNATURE_ID} in {rules}")
    output.mkdir(parents=True, exist_ok=False)
    subprocess.run(
        [
            "suricata",
            "--init-errors-fatal",
            "--set",
            "unix-command.enabled=no",
            "--runmode",
            "single",
            "-c",
            config.resolve(),
            "-r",
            pcap.resolve(),
            "-S",
            rules.resolve(),
            "-l",
            output.resolve(),
        ],
        check=True,
        timeout=ENGINE_TIMEOUT_SECONDS,
        stdout=subprocess.DEVNULL,
    )
    return read_alerts(output / "eve.json")
