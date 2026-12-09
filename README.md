# Home Network Intrusion Dashboard v1 — BIG

**Something is knocking on your home server at 2am. This dashboard shows you what it tried.**

A defensive Python platform that reads **your own logs** (auth.log, DHCP,
firewall connection lines) and turns them into a security dashboard:
alerts, device inventory, event timeline, network health score and reports.

![KADIM Mohamed signature](static/signature.svg)

BY: KADIM Mohamed

> ⚠️ **Legal warning — read this first.**
> Analyse **your own logs only** (your home server, your router, your
> office). This tool only reads log lines — it never touches the network,
> never scans anyone and contains no exploit code.

## What it detects

| Alert | Severity | Rule |
|---|---|---|
| SSH brute force | HIGH | ≥ 5 failed logins from one IP in 10 minutes |
| Known-bad IP | HIGH | IP on the bundled suspicious list (documentation ranges) |
| Port scan | HIGH | ≥ 8 different ports probed by one IP in 5 minutes |
| New unknown device | MEDIUM | DHCP lease for a MAC not in your inventory |
| Odd-hours login | MEDIUM | Successful login between 00:00 and 05:00 |
| Sudo abuse | MEDIUM | ≥ 3 failed sudo attempts |
| Password spraying | MEDIUM | Same user failing from ≥ 3 different IPs |

Network score: 100 − 20 per HIGH alert − 10 per MEDIUM alert (0–100, grade A–F).

## Run it

```bash
cd home-network-intrusion-dashboard
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
# Open http://127.0.0.1:3131
```

Click **Ingest the demo log** — a night of attacks on a home server
(brute force, port scan, unknown phone, 2am login: 7 alerts, score 0/100) —
or upload / paste your own log. Acknowledge or resolve alerts, trust
devices you recognise, and download a Markdown report per ingestion.

## CLI

```bash
python intrusion_tool.py --demo        # ingest the demo log
python intrusion_tool.py auth.log      # ingest your own log file
python intrusion_tool.py --alerts      # list open alerts
python intrusion_tool.py --report      # write intrusion-report.md
```

## Data

Everything lives in SQLite (`intrusion.db`): devices, events, alerts and
ingestion runs. No data leaves your machine.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest tests/ -v
```

19 tests, all offline and deterministic — including an end-to-end ingest
and a full Flask dashboard test.
