#!/usr/bin/env python3
"""SQLite store for the Home Network Intrusion Dashboard.

Tables: devices (inventory), events (parsed log lines),
alerts (detections), ingestions (log-import runs).
"""
import json
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "intrusion.db"


def get_db(path=None):
    db_path = Path(path) if path else DB_PATH
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """CREATE TABLE IF NOT EXISTS devices (
               mac TEXT PRIMARY KEY, ip TEXT, hostname TEXT,
               trusted INTEGER DEFAULT 0,
               first_seen TEXT DEFAULT (datetime('now')),
               last_seen TEXT DEFAULT (datetime('now')))""")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS events (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               ingestion_id INTEGER, ts TEXT, type TEXT,
               ip TEXT, user TEXT, mac TEXT, port INTEGER, raw TEXT)""")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS alerts (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               ingestion_id INTEGER, type TEXT, severity TEXT,
               title TEXT, detail TEXT, ip TEXT, mac TEXT,
               status TEXT DEFAULT 'open',
               created_at TEXT DEFAULT (datetime('now')))""")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS ingestions (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               source TEXT, events_parsed INTEGER, alerts_found INTEGER,
               score INTEGER,
               created_at TEXT DEFAULT (datetime('now')))""")
    conn.commit()
    return conn


# ------------------------------------------------------------------ devices
def upsert_device(mac, ip="", hostname="", trusted=0, path=None):
    conn = get_db(path)
    conn.execute(
        """INSERT INTO devices (mac, ip, hostname, trusted, last_seen)
           VALUES (?, ?, ?, ?, datetime('now'))
           ON CONFLICT(mac) DO UPDATE SET
               ip=excluded.ip, hostname=excluded.hostname,
               last_seen=datetime('now')""",
        (mac.lower(), ip, hostname, trusted))
    conn.commit()
    conn.close()


def set_device_trusted(mac, trusted, path=None):
    conn = get_db(path)
    conn.execute("UPDATE devices SET trusted=? WHERE mac=?",
                 (1 if trusted else 0, mac.lower()))
    conn.commit()
    conn.close()


def list_devices(path=None):
    conn = get_db(path)
    rows = conn.execute("SELECT * FROM devices ORDER BY last_seen DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def known_macs(path=None):
    return [d["mac"] for d in list_devices(path=path)]


# ------------------------------------------------------------------- events
def save_events(ingestion_id, events, path=None):
    conn = get_db(path)
    for e in events:
        conn.execute(
            "INSERT INTO events (ingestion_id, ts, type, ip, user, mac, port, raw)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (ingestion_id,
             e["ts"].isoformat() if e.get("ts") else None,
             e["type"], e.get("ip"), e.get("user"), e.get("mac"),
             e.get("port"), e.get("raw", "")))
    conn.commit()
    conn.close()


def list_events(limit=200, path=None):
    conn = get_db(path)
    rows = conn.execute(
        "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def count_events_by_type(path=None):
    conn = get_db(path)
    rows = conn.execute(
        "SELECT type, COUNT(*) c FROM events GROUP BY type").fetchall()
    conn.close()
    return {r["type"]: r["c"] for r in rows}


# ------------------------------------------------------------------- alerts
def save_alerts(ingestion_id, alerts, path=None):
    conn = get_db(path)
    ids = []
    for a in alerts:
        cur = conn.execute(
            "INSERT INTO alerts (ingestion_id, type, severity, title, detail, ip, mac)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (ingestion_id, a["type"], a["severity"], a["title"],
             a["detail"], a.get("ip"), a.get("mac")))
        ids.append(cur.lastrowid)
    conn.commit()
    conn.close()
    return ids


def list_alerts(status=None, limit=100, path=None):
    conn = get_db(path)
    if status:
        rows = conn.execute(
            "SELECT * FROM alerts WHERE status=? ORDER BY id DESC LIMIT ?",
            (status, limit)).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_alert(alert_id, path=None):
    conn = get_db(path)
    row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def set_alert_status(alert_id, status, path=None):
    conn = get_db(path)
    conn.execute("UPDATE alerts SET status=? WHERE id=?", (status, alert_id))
    conn.commit()
    conn.close()


def alert_counts(path=None):
    conn = get_db(path)
    rows = conn.execute(
        "SELECT severity, COUNT(*) c FROM alerts WHERE status='open' GROUP BY severity"
    ).fetchall()
    conn.close()
    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for r in rows:
        counts[r["severity"]] = r["c"]
    return counts


# --------------------------------------------------------------- ingestions
def save_ingestion(source, events_parsed, alerts_found, score, path=None):
    conn = get_db(path)
    cur = conn.execute(
        "INSERT INTO ingestions (source, events_parsed, alerts_found, score)"
        " VALUES (?, ?, ?, ?)",
        (source, events_parsed, alerts_found, score))
    conn.commit()
    iid = cur.lastrowid
    conn.close()
    return iid


def list_ingestions(limit=20, path=None):
    conn = get_db(path)
    rows = conn.execute(
        "SELECT * FROM ingestions ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_ingestion(ingestion_id, path=None):
    conn = get_db(path)
    row = conn.execute("SELECT * FROM ingestions WHERE id=?",
                       (ingestion_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def stats(path=None):
    counts = alert_counts(path=path)
    conn = get_db(path)
    total_events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    total_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    total_devices = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
    last = conn.execute(
        "SELECT score FROM ingestions ORDER BY id DESC LIMIT 1").fetchone()
    conn.close()
    return {"open_high": counts["HIGH"], "open_medium": counts["MEDIUM"],
            "open_low": counts["LOW"], "total_events": total_events,
            "total_alerts": total_alerts, "total_devices": total_devices,
            "last_score": last[0] if last else None}
