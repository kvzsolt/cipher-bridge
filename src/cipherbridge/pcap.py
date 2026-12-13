"""Deterministic synthetic Ethernet/IPv4/TCP fixtures; no live packet injection."""

from dataclasses import dataclass
from ipaddress import IPv4Address
from pathlib import Path
from struct import pack

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_PSH = 0x08
TCP_ACK = 0x10
PCAP_LINKTYPE_ETHERNET = 1
PCAP_SNAPLEN = 65535
TEST_EPOCH = 1_700_000_000


@dataclass(frozen=True, slots=True, kw_only=True)
class Endpoint:
    ip: IPv4Address
    port: int
    mac: bytes


CLIENT = Endpoint(ip=IPv4Address("192.0.2.10"), port=42000, mac=b"\x02\x00\x00\x00\x00\x01")
SERVER = Endpoint(ip=IPv4Address("198.51.100.20"), port=80, mac=b"\x02\x00\x00\x00\x00\x02")


def checksum(data: bytes) -> int:
    """RFC 1071 Internet checksum."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(int.from_bytes(data[i : i + 2], "big") for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _frame(
    src: Endpoint,
    dst: Endpoint,
    seq: int,
    ack: int,
    flags: int,
    identification: int,
    payload: bytes = b"",
) -> bytes:
    tcp = pack("!HHIIBBHHH", src.port, dst.port, seq, ack, 5 << 4, flags, 65535, 0, 0)
    pseudo = src.ip.packed + dst.ip.packed + pack("!BBH", 0, 6, len(tcp) + len(payload))
    tcp = tcp[:16] + pack("!H", checksum(pseudo + tcp + payload)) + tcp[18:]
    ip = pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(tcp) + len(payload),
        identification,
        0x4000,
        64,
        6,
        0,
        src.ip.packed,
        dst.ip.packed,
    )
    ip = ip[:10] + pack("!H", checksum(ip)) + ip[12:]
    ethernet = dst.mac + src.mac + pack("!H", 0x0800)
    frame = ethernet + ip + tcp + payload
    return frame.ljust(60, b"\x00")


def synthetic_http_flow(*, marker: bool = True) -> tuple[bytes, ...]:
    """One complete TCP connection containing a harmless HTTP test marker."""
    path = b"/cipherbridge-test" if marker else b"/health"
    request = b"GET " + path + b" HTTP/1.1\r\nHost: fixture.example\r\nConnection: close\r\n\r\n"
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
    c, s = 1001, 9001
    c_end, s_end = c + len(request), s + len(response)
    return (
        _frame(CLIENT, SERVER, c - 1, 0, TCP_SYN, 1),
        _frame(SERVER, CLIENT, s - 1, c, TCP_SYN | TCP_ACK, 2),
        _frame(CLIENT, SERVER, c, s, TCP_ACK, 3),
        _frame(CLIENT, SERVER, c, s, TCP_PSH | TCP_ACK, 4, request),
        _frame(SERVER, CLIENT, s, c_end, TCP_ACK, 5),
        _frame(SERVER, CLIENT, s, c_end, TCP_PSH | TCP_ACK, 6, response),
        _frame(CLIENT, SERVER, c_end, s_end, TCP_ACK, 7),
        _frame(SERVER, CLIENT, s_end, c_end, TCP_FIN | TCP_ACK, 8),
        _frame(CLIENT, SERVER, c_end, s_end + 1, TCP_FIN | TCP_ACK, 9),
        _frame(SERVER, CLIENT, s_end + 1, c_end + 1, TCP_ACK, 10),
    )


def write_fixture(path: Path, *, marker: bool = True) -> None:
    """Write a classic PCAP file containing only the fixed synthetic flow."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as out:
        out.write(pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, PCAP_SNAPLEN, PCAP_LINKTYPE_ETHERNET))
        for index, packet in enumerate(synthetic_http_flow(marker=marker)):
            out.write(pack("<IIII", TEST_EPOCH, index * 1000, len(packet), len(packet)))
            out.write(packet)
