#!/usr/bin/env python3
"""CLI for the Home Network Intrusion Dashboard (your OWN logs only).

Usage:
    python intrusion_tool.py --demo              ingest the demo log
    python intrusion_tool.py auth.log            ingest a log file
    python intrusion_tool.py --alerts            list open alerts
    python intrusion_tool.py --report            write intrusion-report.md
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import db as dbmod  # noqa: E402
import intrusion  # noqa: E402


def ingest(lines, source, path=None):
    events = intrusion.parse_log_lines(lines)
    known = dbmod.known_macs(path=path)
    if not known:
        for d in intrusion.load_known_devices():
            dbmod.upsert_device(d["mac"], d.get("ip", ""), d.get("hostname", ""),
                                trusted=1, path=path)
        known = dbmod.known_macs(path=path)
    alerts = intrusion.detect_anomalies(events, known)
    score = intrusion.score_network(alerts)
    iid = dbmod.save_ingestion(source, len(events), len(alerts), score, path=path)
    dbmod.save_events(iid, events, path=path)
    dbmod.save_alerts(iid, alerts, path=path)
    # Register DHCP devices in the inventory
    for e in events:
        if e["type"] == "dhcp" and e.get("mac"):
            dbmod.upsert_device(e["mac"], e.get("ip", ""), e.get("hostname", ""),
                                trusted=1 if e["mac"] in known else 0, path=path)
    return {"ingestion_id": iid, "source": source,
            "events_parsed": len(events),
            "unparsed": sum(1 for e in events if e["type"] == "unparsed"),
            "alerts": alerts, "score": score,
            "grade": intrusion.grade_for(score),
            "high": sum(1 for a in alerts if a["severity"] == "HIGH"),
            "medium": sum(1 for a in alerts if a["severity"] == "MEDIUM"),
            "low": sum(1 for a in alerts if a["severity"] == "LOW"),
            "devices_known": len(known)}


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Analyse YOUR OWN home/office logs for intrusions.")
    parser.add_argument("logfile", nargs="?", help="Log file to ingest")
    parser.add_argument("--demo", action="store_true",
                        help="Ingest the bundled demo log")
    parser.add_argument("--alerts", action="store_true",
                        help="List open alerts")
    parser.add_argument("--report", action="store_true",
                        help="Write intrusion-report.md from the latest ingestion")
    args = parser.parse_args(argv)

    if args.alerts:
        open_alerts = dbmod.list_alerts(status="open")
        if not open_alerts:
            print("No open alerts.")
            return 0
        for a in open_alerts:
            print(f"[{a['severity']}] #{a['id']} {a['title']}")
            print(f"    {a['detail']}")
        return 0

    if args.report:
        ingestions = dbmod.list_ingestions(limit=1)
        if not ingestions:
            print("Nothing ingested yet. Run --demo first.")
            return 1
        ing = ingestions[0]
        alerts = dbmod.list_alerts(limit=100)
        result = {"source": ing["source"], "events_parsed": ing["events_parsed"],
                  "unparsed": 0, "alerts": alerts, "score": ing["score"],
                  "grade": intrusion.grade_for(ing["score"]),
                  "high": sum(1 for a in alerts if a["severity"] == "HIGH"),
                  "medium": sum(1 for a in alerts if a["severity"] == "MEDIUM"),
                  "low": sum(1 for a in alerts if a["severity"] == "LOW"),
                  "devices_known": dbmod.stats()["total_devices"]}
        out = Path("intrusion-report.md")
        out.write_text(intrusion.render_report_markdown(result), encoding="utf-8")
        print(f"Report written to {out} ({ing['score']}/100)")
        return 0

    if args.demo:
        result = ingest(intrusion.load_demo_log(), "demo_data/sample_auth.log")
    elif args.logfile:
        lines = Path(args.logfile).read_text(encoding="utf-8",
                                             errors="ignore").splitlines()
        result = ingest(lines, args.logfile)
    else:
        parser.print_help()
        return 1

    print(f"Ingested {result['events_parsed']} events from {result['source']} "
          f"— {len(result['alerts'])} alerts, network score "
          f"{result['score']}/100 (grade {result['grade']})  [ingestion #{result['ingestion_id']}]")
    for a in result["alerts"]:
        print(f"  [{a['severity']}] {a['title']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
