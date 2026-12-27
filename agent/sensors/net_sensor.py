"""Network sensor: reports established connections that did not exist on the last poll.

psutil.net_connections() is a snapshot, so like the process sensor we diff snapshots by
(pid, local address, remote address). Connections whose owner we cannot see (other
users' processes without root) have pid None and are skipped: without a pid they cannot
be linked to a process_key.
"""

from __future__ import annotations

import socket
from typing import Any

import psutil

from agent.schema import Direction, Event, NetInfo, new_event
from agent.sensors.base import Sensor
from agent.sensors.process_sensor import round_start_time

# psutil's sconn namedtuple lives in a private module, so it is typed loosely here.
_PROTO_BY_SOCKET_TYPE = {
    socket.SOCK_STREAM: "tcp",
    socket.SOCK_DGRAM: "udp",
}

_PSUTIL_MISSES = (psutil.NoSuchProcess, psutil.AccessDenied)


def guess_direction(src_port: int, dst_port: int) -> Direction:
    """Best guess from port numbers: the client side almost always uses the higher one.

    This is a heuristic, not truth: a proxy, or both sides using ports above 1024 with
    unlucky numbers, can flip it. It is enough to separate typical client traffic from
    incoming connections until we have richer evidence.
    """
    if src_port == dst_port:
        return "unknown"
    return "outbound" if src_port > dst_port else "inbound"


class NetSensor(Sensor):
    """Emits one net_connect event per newly established connection."""

    def __init__(self, host: str) -> None:
        super().__init__(host)
        self._seen: set[tuple] = set()

    def poll(self) -> list[Event]:
        try:
            snapshot = psutil.net_connections(kind="inet")
        except psutil.AccessDenied:
            return []  # restricted /proc: skip this round instead of crashing

        events: list[Event] = []
        keys_now: set[tuple] = set()

        for conn in snapshot:
            key = self._connection_key(conn)
            if key is None:
                continue
            keys_now.add(key)
            if key in self._seen:
                continue
            event = self._build_event(conn)
            if event is not None:
                events.append(event)

        # Replace, do not accumulate: a closed connection must be reportable again if
        # the same 4-tuple reappears later (e.g. a client reconnecting from the same port).
        self._seen = keys_now
        return events

    @staticmethod
    def _connection_key(conn: Any) -> tuple | None:
        """Identity of a connection, or None if it is not worth reporting."""
        if conn.status != psutil.CONN_ESTABLISHED:
            return None
        if conn.pid is None:  # not ours to inspect
            return None
        if not conn.laddr or not conn.raddr:  # listening socket or no peer
            return None
        if conn.type not in _PROTO_BY_SOCKET_TYPE:
            return None
        return (conn.pid, conn.laddr.ip, conn.laddr.port, conn.raddr.ip, conn.raddr.port, conn.type)

    def _build_event(self, conn: Any) -> Event | None:
        try:
            start_time = round_start_time(psutil.Process(conn.pid).create_time())
        except _PSUTIL_MISSES:
            return None  # process gone or hidden: no stable process identity

        info = NetInfo(
            pid=conn.pid,
            process_start_time=start_time,
            src_ip=conn.laddr.ip,
            src_port=conn.laddr.port,
            dst_ip=conn.raddr.ip,
            dst_port=conn.raddr.port,
            proto=_PROTO_BY_SOCKET_TYPE[conn.type],
            direction=guess_direction(conn.laddr.port, conn.raddr.port),
        )
        return new_event(self.host, "net_connect", source="psutil", net=info)
