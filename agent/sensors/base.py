"""Common interface for every sensor.

A sensor is pull-based: the runner calls poll() on a fixed interval. Each call must
return quickly, because one slow sensor delays the others.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from agent.schema import Event


class Sensor(ABC):
    """Base class for endpoint telemetry sources.

    Implementations remember what they already reported, so one poll() returns only
    what is new since the previous poll.
    """

    def __init__(self, host: str) -> None:
        if not host:
            raise ValueError("host must not be empty: it is part of every event and process_key")
        self.host = host

    @abstractmethod
    def poll(self) -> list[Event]:
        """Return the events observed since the previous poll (possibly none)."""
