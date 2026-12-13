import json
from pathlib import Path

import pytest

from cipherbridge import TEST_SIGNATURE_ID, read_alerts
from cipherbridge.cli import main


def test_read_alerts(tmp_path: Path) -> None:
    path = tmp_path / "eve.json"
    alert = {
        "event_type": "alert",
        "timestamp": "2023-11-14T22:13:20Z",
        "flow_id": 42,
        "alert": {"signature_id": TEST_SIGNATURE_ID, "signature": "Fixture"},
    }
    path.write_text('{"event_type":"stats"}\n' + json.dumps(alert), encoding="utf-8")
    alerts = read_alerts(path)
    assert len(alerts) == 1
    assert alerts[0].signature_id == TEST_SIGNATURE_ID
    assert alerts[0].flow_id == 42


@pytest.mark.parametrize("line", ["not json", '{"event_type":"alert","alert":{}}'])
def test_malformed_eve_record(tmp_path: Path, line: str) -> None:
    path = tmp_path / "eve.json"
    path.write_text(line, encoding="utf-8")
    with pytest.raises(ValueError, match="line 1"):
        read_alerts(path)


def test_stats_only_cannot_pass_as_a_negative_control(tmp_path: Path) -> None:
    path = tmp_path / "eve.json"
    path.write_text('{"event_type":"stats"}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="No traffic evidence"):
        read_alerts(path)


def test_disabled_rule_cannot_pass_as_a_negative_control(tmp_path: Path) -> None:
    pcap = str(tmp_path / "fixture.pcap")
    assert main(["fixture", "--negative", "--output", pcap]) == 0
    config = tmp_path / "suricata.yaml"
    config.touch()
    rules = tmp_path / "disabled.rules"
    rules.write_text(f"# sid:{TEST_SIGNATURE_ID};\n", encoding="utf-8")
    output = tmp_path / "logs"
    command = ["detect", "--pcap", pcap, "--rules", str(rules), "--config", str(config)]
    assert main([*command, "--output", str(output), "--expect", "no-alert"]) == 2
    assert not output.exists()
