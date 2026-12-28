# Kali WSL attack harnesses (authorized local testing only)

These scripts exercise **only** a disposable Vantage Go API listening on `127.0.0.1:8890` inside Kali WSL. Never point them at a production router or change the host/port to a remote system.

Prerequisites inside Kali: Python 3 standard library only for the two scripts. The HTTP suite expects `/tmp/vantage-kali-target/lab.env` containing the strong, per-run test credentials used to start the native Linux `vantage-api` binary in demo mode:

```sh
VYOS_MODE=demo HOST=127.0.0.1 PORT=8890 DATA_DIR=/tmp/vantage-kali-target/data
VANTAGE_WEB_DIR=/tmp/vantage-kali-target/web DEMO_SIMULATION=true DEMO_SEED_FLOWS=true
DEMO_ADMIN_PASSWORD=<random test-only>
DEMO_OPERATOR_PASSWORD=<random test-only>
DEMO_VIEWER_PASSWORD=<random test-only>
VANTAGE_DATA_KEY=<64 hex test-only>
INGEST_TOKEN=<64 hex test-only>
INGEST_MAX_RECORDS_PER_SECOND=100 CONFIRM_SECONDS=90
```

Start the built `go/bin/linux-amd64/vantage-api` with that env file from a fresh `/tmp` data directory, then run:

```sh
python3 security/kali/attack-http.py   # HTTP auth/RBAC/CSRF/injection/limits/brute-force checks
python3 security/kali/attack-mfa.py    # TOTP/recovery/replay, logout, at-rest, HTTP parser checks
```

`attack-mfa.py` temporarily enables TOTP for the test admin, consumes one recovery code, tests replay and then disables MFA again. Both scripts write sanitized JSON reports under `/tmp/vantage-kali-target/reports/`. Destroy the temporary data directory, generated env file and running process afterwards. Test credentials are never printed by the scripts and must never be reused in production.

The separate validation summary and scope are in [KALI-SECURITY-EXERCISE.md](../../docs/KALI-SECURITY-EXERCISE.md).
