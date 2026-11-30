"""One JSON line per event on stderr (the journal). Never logs token material or bodies."""

from __future__ import annotations

import json
import sys
import threading
import time


class Log:
    def __init__(self, name: str, stream=None):
        self.name = name
        self.stream = stream or sys.stderr
        self.events: list[dict] = []  # kept for tests and `jobctl` "last refusal"
        self._lock = threading.Lock()

    def event(self, kind: str, **fields) -> None:
        rec = {"t": round(time.time(), 3), "svc": self.name, "ev": kind, **fields}
        with self._lock:
            self.events.append(rec)
            if len(self.events) > 1000:
                del self.events[:500]
            try:
                self.stream.write(json.dumps(rec, default=str) + "\n")
                self.stream.flush()
            except (OSError, ValueError):
                pass
