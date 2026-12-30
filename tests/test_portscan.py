import socket

import pytest

from recon.portscan import TOP_PORTS, grab_banner, parse_ports, scan_host, scan_port


def test_parse_ports_range_and_list():
    assert parse_ports("22,80,443") == [22, 80, 443]
    assert parse_ports("20-23") == [20, 21, 22, 23]
    assert parse_ports("100-99") == [99, 100]
    assert parse_ports("80, 80,81") == [80, 81]


def test_parse_ports_rejects_empty():
    with pytest.raises(ValueError):
        parse_ports("0,70000")


def test_top_ports_preset_is_sorted_and_unique():
    assert TOP_PORTS == sorted(set(TOP_PORTS))
    assert 443 in TOP_PORTS


@pytest.fixture
def listening_socket():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(5)
    yield server
    server.close()


def test_scan_port_finds_open_port(listening_socket):
    port = listening_socket.getsockname()[1]
    result = scan_port("127.0.0.1", port, timeout=1.0, banner=False)
    assert result is not None
    assert result["state"] == "open"
    assert result["port"] == port
    assert result["response_ms"] >= 0


def test_scan_port_ignores_closed_port(listening_socket):
    port = listening_socket.getsockname()[1]
    listening_socket.close()
    assert scan_port("127.0.0.1", port, timeout=0.5, banner=False) is None


def test_scan_host_sorts_results(listening_socket):
    port = listening_socket.getsockname()[1]
    results = scan_host("127.0.0.1", [port], timeout=1.0, workers=4, banner=False)
    assert [item["port"] for item in results] == [port]


def test_grab_banner_returns_empty_on_silent_service(listening_socket):
    client = socket.create_connection(("127.0.0.1", listening_socket.getsockname()[1]), timeout=1.0)
    assert grab_banner(client, 22, "ssh") == ""
    client.close()
