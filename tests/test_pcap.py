from hashlib import sha256
from pathlib import Path
from struct import unpack_from

import pytest

from cipherbridge import write_fixture
from cipherbridge.pcap import checksum, synthetic_http_flow


def test_fixture_is_deterministic_and_has_valid_checksums(tmp_path: Path) -> None:
    path = tmp_path / "fixture.pcap"
    write_fixture(path)
    data = path.read_bytes()
    assert sha256(data).hexdigest() == (
        "1940a27db3cf3434681e001bfb9974e9b5ceee96108cd2a5186e23691bf12b17"
    )
    assert unpack_from("<IHHIIII", data) == (0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    offset = 24
    packets = []
    while offset < len(data):
        _, _, captured, original = unpack_from("<IIII", data, offset)
        assert captured == original
        offset += 16
        frame = data[offset : offset + captured]
        offset += captured
        assert len(frame) == captured
        assert frame[12:14] == b"\x08\x00"
        ip_length = int.from_bytes(frame[16:18], "big")
        ip = frame[14:34]
        assert checksum(ip) == 0
        tcp = frame[34 : 14 + ip_length]
        pseudo = ip[12:20] + b"\x00\x06" + len(tcp).to_bytes(2, "big")
        assert checksum(pseudo + tcp) == 0
        packets.append(frame)
    assert tuple(packets) == synthetic_http_flow()
    assert len(packets) == 10
    assert offset == len(data)
    assert b"GET /cipherbridge-test HTTP/1.1" in data
    assert (packets[0][47], packets[1][47], packets[2][47]) == (2, 18, 16)


def test_negative_fixture(tmp_path: Path) -> None:
    path = tmp_path / "negative.pcap"
    write_fixture(path, marker=False)
    data = path.read_bytes()
    assert sha256(data).hexdigest() == (
        "907472875f8389d3509666d169f656f94374049de6e486c7fc67196a5368bb64"
    )
    assert b"GET /health HTTP/1.1" in data
    assert b"/cipherbridge-test" not in data


def test_no_overwrite(tmp_path: Path) -> None:
    path = tmp_path / "fixture.pcap"
    write_fixture(path)
    with pytest.raises(FileExistsError):
        write_fixture(path)
