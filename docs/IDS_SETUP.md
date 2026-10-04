# IDS Setup (ICS1711 Experiment 10)

credsys ships two IDS paths that watch the same attack surface:

1. **Snort 3** (`src/credsys/ids/snort/local.rules`) -- the "real" network IDS,
   for machines where Snort is installed.
2. **`pyids.py`** (`src/credsys/ids/pyids.py`) -- a log-based fallback that
   implements the same four rules by reading the API's structured JSON access
   log, for machines without Snort (including most CI/grading environments).

Both are deliberately tuned for a demo/lab environment: short windows, low
thresholds. A production deployment would raise these substantially.

## Running Snort against the API

```sh
# 1. Start the credsys API (binds to 127.0.0.1:8000 by default):
credsys serve --port 8000

# 2. In another terminal, run Snort against the loopback interface:
sudo snort -c src/credsys/ids/snort/local.rules -i lo -A alert_fast
```

Snort will print an `alert_fast`-format line to stdout for each rule that
fires. Rule IDs 1000001-1000004 are reserved for this project (see the rules
file for what each one watches).

## Running the fallback (no Snort required)

`pyids.py` reads a list of JSON lines (or a `.jsonl` log file) of the shape:

```json
{"timestamp": 1735689600.0, "source_ip": "203.0.113.5", "path": "/api/v1/verify", "status": 200, "body_size": 512}
```

```python
from credsys.ids.pyids import PyIDS, AccessLogEntry

ids = PyIDS()
ids.process(AccessLogEntry(timestamp=..., source_ip="203.0.113.5", path="/api/v1/verify", status=200))
# ids.alerts now holds any Alert objects raised
```

`attacks/14_brute_force_enumeration.py` demonstrates this end to end: it
synthesizes a burst of `/verify` and `/auth/login` requests from one source
and asserts at least one alert fires, alongside a false-positive check that
ordinary traffic produces zero alerts.

## Caveat

Neither path has been validated against a live Snort install during this
project's development (no Snort binary was available in the dev/CI
environment) -- the rules file follows standard Snort 3 rule syntax but has
only been reviewed, not run against a real packet capture. The log-based
fallback (`pyids.py`) IS exercised by `tests/attacks/test_ids.py`, including
the false-positive check. See docs/LIMITATIONS.md.
