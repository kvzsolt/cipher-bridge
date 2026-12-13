"""Exercise the packaged rule and the CLI against a real Suricata installation."""

import json
import shutil
from pathlib import Path

import pytest

from cipherbridge import TEST_SIGNATURE_ID
from cipherbridge.cli import main
from cipherbridge.suricata import DEFAULT_CONFIG


@pytest.mark.skipif(
    not shutil.which("suricata") or not DEFAULT_CONFIG.is_file(),
    reason="Suricata and a lab configuration are required",
)
@pytest.mark.parametrize(
    ("negative", "expectation", "exit_code"),
    [(False, "alert", 0), (True, "no-alert", 0), (False, "no-alert", 1)],
)
def test_offline_detection(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    negative: bool,
    expectation: str,
    exit_code: int,
) -> None:
    pcap = str(tmp_path / "fixture.pcap")
    fixture = ["fixture", "--output", pcap]
    if negative:
        fixture.append("--negative")
    assert main(fixture) == 0

    output = str(tmp_path / "logs")
    detect = ["detect", "--pcap", pcap, "--output", output, "--expect", expectation]
    assert main(detect) == exit_code
    summary = json.loads(capsys.readouterr().out)
    assert summary["test_marker_detected"] is (not negative)
    assert [a["signature_id"] for a in summary["alerts"]] == (
        [] if negative else [TEST_SIGNATURE_ID]
    )
