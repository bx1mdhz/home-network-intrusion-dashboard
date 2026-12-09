#!/usr/bin/env python3
"""Home Network Intrusion Dashboard v1 — Flask web UI.

Defensive / legal only. Analyses YOUR OWN logs for intrusions:
brute force, new devices, port scans, odd-hours logins, sudo abuse.
Read-only — it never touches the network.
"""
from pathlib import Path

from flask import Flask, redirect, render_template, request, url_for

import db as dbmod
import intrusion
from intrusion_tool import ingest

app = Flask(__name__)
app.secret_key = "home-network-intrusion-dashboard-local-only-change-me"
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB

BASE = Path(__file__).parent


@app.route("/", methods=["GET"])
def index():
    return render_template("index.html",
                           stats=dbmod.stats(),
                           alerts=dbmod.list_alerts(status="open"),
                           devices=dbmod.list_devices(),
                           ingestions=dbmod.list_ingestions(),
                           events=dbmod.list_events(limit=30),
                           event_counts=dbmod.count_events_by_type(),
                           message=None)


@app.route("/ingest", methods=["POST"])
def ingest_route():
    if request.form.get("demo"):
        result = ingest(intrusion.load_demo_log(), "demo_data/sample_auth.log")
        message = "Demo log ingested — a night of attacks on a home server."
    else:
        uploaded = request.files.get("logfile")
        pasted = (request.form.get("logtext") or "").strip()
        if uploaded and uploaded.filename:
            lines = uploaded.read().decode("utf-8", errors="ignore").splitlines()
            result = ingest(lines, f"upload: {uploaded.filename}")
            message = None
        elif pasted:
            result = ingest(pasted.splitlines(), "pasted text")
            message = None
        else:
            return redirect(url_for("index"))
    return render_template("index.html",
                           stats=dbmod.stats(),
                           alerts=dbmod.list_alerts(status="open"),
                           devices=dbmod.list_devices(),
                           ingestions=dbmod.list_ingestions(),
                           events=dbmod.list_events(limit=30),
                           event_counts=dbmod.count_events_by_type(),
                           message=message, result=result)


@app.route("/alert/<int:alert_id>", methods=["GET"])
def alert_detail(alert_id):
    alert = dbmod.get_alert(alert_id)
    if not alert:
        return "Alert not found.", 404
    return render_template("report.html", alert=alert)


@app.route("/alert/<int:alert_id>/ack", methods=["POST"])
def ack_alert(alert_id):
    dbmod.set_alert_status(alert_id, "acknowledged")
    return redirect(url_for("index"))


@app.route("/alert/<int:alert_id>/resolve", methods=["POST"])
def resolve_alert(alert_id):
    dbmod.set_alert_status(alert_id, "resolved")
    return redirect(url_for("index"))


@app.route("/device/<mac>/trust", methods=["POST"])
def trust_device(mac):
    dbmod.set_device_trusted(mac, True)
    return redirect(url_for("index"))


@app.route("/device/<mac>/untrust", methods=["POST"])
def untrust_device(mac):
    dbmod.set_device_trusted(mac, False)
    return redirect(url_for("index"))


@app.route("/report/<int:ingestion_id>", methods=["GET"])
def report(ingestion_id):
    ing = dbmod.get_ingestion(ingestion_id)
    if not ing:
        return "Ingestion not found.", 404
    alerts = dbmod.list_alerts(limit=100)
    alerts = [a for a in alerts if a["ingestion_id"] == ingestion_id]
    result = {"source": ing["source"], "events_parsed": ing["events_parsed"],
              "unparsed": 0, "alerts": alerts, "score": ing["score"],
              "grade": intrusion.grade_for(ing["score"]),
              "high": sum(1 for a in alerts if a["severity"] == "HIGH"),
              "medium": sum(1 for a in alerts if a["severity"] == "MEDIUM"),
              "low": sum(1 for a in alerts if a["severity"] == "LOW"),
              "devices_known": dbmod.stats()["total_devices"]}
    md = intrusion.render_report_markdown(result)
    return md, 200, {
        "Content-Type": "text/markdown; charset=utf-8",
        "Content-Disposition":
            f"attachment; filename=intrusion-report-{ingestion_id}.md",
    }


if __name__ == "__main__":
    print("Home Network Intrusion Dashboard v1 — http://127.0.0.1:3131")
    print("Your own logs only. Read-only analysis.")
    app.run(host="127.0.0.1", port=3131, debug=False)
