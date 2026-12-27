"""NetSensor tests: seen connections are reported once, and only when linked to a pid."""

from __future__ import annotations

import os
import socket
import time

import pytest

from agent.schema import Event
from agent.sensors.net_sensor import NetSensor, guess_direction

HOST = "test-host"


def wait_for_dst_port(sensor: NetSensor, dst_port: int, timeout: float = 5.0) -> Event | None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for event in sensor.poll():
            if event.net is not None and event.net.dst_port == dst_port:
                return event
        time.sleep(0.05)
    return None


def test_detects_established_loopback_connection() -> None:
    sensor = NetSensor(HOST)

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    client = socket.create_connection(("127.0.0.1", port), timeout=2)
    try:
        event = wait_for_dst_port(sensor, port)
        second_poll = sensor.poll()  # same open connection: must not be re-reported
    finally:
        client.close()
        server.close()

    assert event is not None, "established connection was not reported"
    net = event.net
    assert net is not None
    assert net.pid == os.getpid()
    assert net.src_ip == "127.0.0.1" and net.dst_ip == "127.0.0.1"
    assert net.dst_port == port
    assert net.proto == "tcp"
    assert net.direction in {"inbound", "outbound", "unknown"}
    # The process start time must match the real one, otherwise the process_key is wrong.
    import psutil

    assert net.process_start_time == round(psutil.Process(os.getpid()).create_time(), 3)
    assert event.source == "psutil"

    assert all(
        e.net is None or (e.net.pid, e.net.dst_port) != (os.getpid(), port)
        for e in second_poll
    )


@pytest.mark.parametrize(
    ("src_port", "dst_port", "expected"),
    [(51234, 443, "outbound"), (443, 51234, "inbound"), (1024, 1024, "unknown")],
)
def test_guess_direction_uses_the_higher_port_as_client(
    src_port: int, dst_port: int, expected: str
) -> None:
    assert guess_direction(src_port, dst_port) == expected
