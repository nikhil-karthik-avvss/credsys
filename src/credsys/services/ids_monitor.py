"""Live feed for the log-based IDS (ids/pyids.py): every HTTP request the API
serves becomes one structured access-log entry. UI routes that do the same
job as an API route are mapped onto that route's path, so a password
brute-force through the login page trips the same rule as one against
POST /api/v1/auth/login. Entries are also appended as JSON lines to an
optional log file, which is the format `ids/pyids.py` / Snort-side tooling
consume offline (docs/IDS_SETUP.md).
"""

from __future__ import annotations

import json
import threading
from collections import deque
from pathlib import Path

from credsys.ids.pyids import LOGIN_PATH, VERIFY_PATH_PREFIX, AccessLogEntry, Alert, PyIDS

_UI_ALIASES = {
    "/ui/login": LOGIN_PATH,
    "/ui/verifier/check": VERIFY_PATH_PREFIX + "/document",
    "/ui/verifier/lookup": VERIFY_PATH_PREFIX + "/lookup",
}


class IDSMonitor:
    def __init__(self, ids: PyIDS | None = None, log_path: Path | None = None) -> None:
        self.ids = ids or PyIDS()
        self.recent: deque[AccessLogEntry] = deque(maxlen=200)
        self._log_path = log_path
        self._lock = threading.Lock()

    def record(
        self, timestamp: float, source_ip: str, path: str, status: int, body_size: int
    ) -> None:
        entry = AccessLogEntry(
            timestamp=timestamp, source_ip=source_ip, path=_UI_ALIASES.get(path, path),
            status=status, body_size=body_size,
        )
        with self._lock:
            self.ids.process(entry)
            self.recent.append(entry)
            if self._log_path is not None:
                with self._log_path.open("a") as fh:
                    fh.write(json.dumps(entry.__dict__) + "\n")

    @property
    def alerts(self) -> list[Alert]:
        return list(self.ids.alerts)
