"""Log-based intrusion detection fallback (brief Section 10), for machines
without Snort. Reads structured JSON access-log lines (one dict per line:
{"timestamp": float, "source_ip": str, "path": str, "status": int}) and
raises alerts on sliding-window threshold violations: excessive requests to
/verify*, repeated 401/403 on /auth/login, oversized/malformed payloads.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field

DEFAULT_WINDOW_SECONDS = 60
VERIFY_PATH_PREFIX = "/api/v1/verify"
LOGIN_PATH = "/api/v1/auth/login"


@dataclass(frozen=True)
class AccessLogEntry:
    timestamp: float
    source_ip: str
    path: str
    status: int
    body_size: int = 0


@dataclass(frozen=True)
class Alert:
    rule: str
    source_ip: str
    timestamp: float
    detail: str

    def to_json(self) -> str:
        return json.dumps(
            {
                "rule": self.rule, "source_ip": self.source_ip, "timestamp": self.timestamp,
                "detail": self.detail,
            }
        )


@dataclass
class PyIDS:
    """Sliding-window thresholds, configurable for tests (small windows/limits)
    vs. a real deployment (brief defaults below).
    """

    verify_rate_limit: int = 20
    verify_window_seconds: float = DEFAULT_WINDOW_SECONDS
    login_failure_limit: int = 5
    login_failure_window_seconds: float = DEFAULT_WINDOW_SECONDS
    max_body_size: int = 1_000_000

    _verify_hits: dict[str, list[float]] = field(default_factory=dict)
    _login_failures: dict[str, list[float]] = field(default_factory=dict)
    alerts: list[Alert] = field(default_factory=list)

    def process(self, entry: AccessLogEntry) -> None:
        if entry.body_size > self.max_body_size:
            self._alert(
                "oversized_payload", entry.source_ip, entry.timestamp,
                f"body_size={entry.body_size} exceeds {self.max_body_size}",
            )

        if entry.path.startswith(VERIFY_PATH_PREFIX):
            hits = self._verify_hits.setdefault(entry.source_ip, [])
            hits.append(entry.timestamp)
            cutoff = entry.timestamp - self.verify_window_seconds
            hits[:] = [t for t in hits if t >= cutoff]
            if len(hits) > self.verify_rate_limit:
                self._alert(
                    "verify_brute_force", entry.source_ip, entry.timestamp,
                    f"{len(hits)} requests to {VERIFY_PATH_PREFIX}* in "
                    f"{self.verify_window_seconds}s",
                )

        if entry.path == LOGIN_PATH and entry.status in (401, 403):
            fails = self._login_failures.setdefault(entry.source_ip, [])
            fails.append(entry.timestamp)
            cutoff = entry.timestamp - self.login_failure_window_seconds
            fails[:] = [t for t in fails if t >= cutoff]
            if len(fails) > self.login_failure_limit:
                self._alert(
                    "login_brute_force", entry.source_ip, entry.timestamp,
                    f"{len(fails)} failed logins in {self.login_failure_window_seconds}s",
                )

    def _alert(self, rule: str, source_ip: str, timestamp: float, detail: str) -> None:
        self.alerts.append(
            Alert(rule=rule, source_ip=source_ip, timestamp=timestamp, detail=detail)
        )

    def process_lines(self, lines: list[str]) -> None:
        for line in lines:
            try:
                data = json.loads(line)
                entry = AccessLogEntry(
                    timestamp=data["timestamp"], source_ip=data["source_ip"], path=data["path"],
                    status=data["status"], body_size=data.get("body_size", 0),
                )
            except (json.JSONDecodeError, KeyError):
                continue  # malformed log line: skip, don't crash the detector
            self.process(entry)


def now() -> float:
    return time.time()
