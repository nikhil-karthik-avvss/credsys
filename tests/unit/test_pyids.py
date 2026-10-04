from credsys.ids.pyids import AccessLogEntry, PyIDS


def test_verify_brute_force_detected() -> None:
    ids = PyIDS(verify_rate_limit=5)
    for i in range(10):
        ids.process(
            AccessLogEntry(
                timestamp=float(i), source_ip="1.2.3.4", path="/api/v1/verify", status=200
            )
        )
    assert any(a.rule == "verify_brute_force" for a in ids.alerts)


def test_login_brute_force_detected() -> None:
    ids = PyIDS(login_failure_limit=3)
    for i in range(6):
        ids.process(
            AccessLogEntry(
                timestamp=float(i), source_ip="1.2.3.4", path="/api/v1/auth/login", status=401
            )
        )
    assert any(a.rule == "login_brute_force" for a in ids.alerts)


def test_successful_logins_do_not_count_toward_failure_threshold() -> None:
    ids = PyIDS(login_failure_limit=3)
    for i in range(10):
        ids.process(
            AccessLogEntry(
                timestamp=float(i), source_ip="1.2.3.4", path="/api/v1/auth/login", status=200
            )
        )
    assert ids.alerts == []


def test_oversized_payload_detected() -> None:
    ids = PyIDS(max_body_size=1000)
    ids.process(
        AccessLogEntry(
            timestamp=1.0, source_ip="1.2.3.4", path="/api/v1/certificates", status=200,
            body_size=5000,
        )
    )
    assert any(a.rule == "oversized_payload" for a in ids.alerts)


def test_benign_traffic_no_false_positive() -> None:
    ids = PyIDS()
    for i in range(3):
        ids.process(
            AccessLogEntry(
                timestamp=float(i * 10), source_ip="5.6.7.8", path="/api/v1/verify", status=200
            )
        )
    ids.process(
        AccessLogEntry(timestamp=1.0, source_ip="5.6.7.8", path="/api/v1/auth/login", status=200)
    )
    assert ids.alerts == []


def test_window_expiry_resets_counting() -> None:
    ids = PyIDS(verify_rate_limit=3, verify_window_seconds=10)
    for i in range(3):
        ids.process(
            AccessLogEntry(
                timestamp=float(i), source_ip="9.9.9.9", path="/api/v1/verify", status=200
            )
        )
    assert ids.alerts == []  # exactly at limit, not over
    # Far later request: old hits should have expired out of the window.
    ids.process(
        AccessLogEntry(timestamp=1000.0, source_ip="9.9.9.9", path="/api/v1/verify", status=200)
    )
    assert ids.alerts == []


def test_malformed_log_line_does_not_crash() -> None:
    ids = PyIDS()
    valid_line = (
        '{"timestamp": 1.0, "source_ip": "x", "path": "/api/v1/verify", "status": 200}'
    )
    ids.process_lines(["not json", '{"timestamp": 1.0}', valid_line])
    # should not raise; the malformed/incomplete lines are skipped
