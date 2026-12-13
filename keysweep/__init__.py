"""Key sweep: credentials the operator's user can read outside the framework's doors and sealed stores.

scan.py runs gitleaks as the operator's user (read-only, no network) and writes one JSON line per finding, with a
fingerprint instead of the value. report.py runs as job class key-sweep and turns those lines into the report and a
Telegram summary. units.py renders the scan's system units. docs/key-sweep.md has the whole picture.
"""
