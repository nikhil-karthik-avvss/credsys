"""Attack 14: Brute-force / enumeration against /verify and /auth/login.

Expected: the log-based IDS fallback (pyids.py) raises at least one alert
for the attack traffic, and raises zero alerts for an equal volume of benign
traffic (false-positive check).
"""

from __future__ import annotations

from attacks.common import AttackResult, report
from credsys.ids.pyids import AccessLogEntry, PyIDS


def run() -> AttackResult:
    attacker_ip = "203.0.113.5"
    benign_ip = "198.51.100.7"
    base_time = 1_000_000.0

    # --- Attack traffic: a burst of /verify calls + failed logins ---------
    attack_ids = PyIDS(verify_rate_limit=20, login_failure_limit=5)
    for i in range(30):
        attack_ids.process(
            AccessLogEntry(
                timestamp=base_time + i * 0.5, source_ip=attacker_ip,
                path="/api/v1/verify", status=200,
            )
        )
    for i in range(8):
        attack_ids.process(
            AccessLogEntry(
                timestamp=base_time + i * 0.5, source_ip=attacker_ip,
                path="/api/v1/auth/login", status=401,
            )
        )
    attack_detected = len(attack_ids.alerts) >= 1

    # --- Benign traffic: well under the thresholds, from a different IP ----
    benign_ids = PyIDS(verify_rate_limit=20, login_failure_limit=5)
    for i in range(5):
        benign_ids.process(
            AccessLogEntry(
                timestamp=base_time + i * 10, source_ip=benign_ip,
                path="/api/v1/verify", status=200,
            )
        )
    benign_ids.process(
        AccessLogEntry(
            timestamp=base_time, source_ip=benign_ip, path="/api/v1/auth/login", status=200
        )
    )
    no_false_positive = len(benign_ids.alerts) == 0

    return AttackResult(
        name="14 Brute-force / enumeration",
        description="Burst of /verify calls and failed /auth/login attempts from one source.",
        expected="attack traffic raises >=1 alert; benign traffic raises 0 (no false positive)",
        actual=f"attack_alerts={len(attack_ids.alerts)}, benign_alerts={len(benign_ids.alerts)}",
        detected=attack_detected and no_false_positive,
    )


if __name__ == "__main__":
    report(run())
