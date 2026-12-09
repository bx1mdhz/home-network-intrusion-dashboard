#!/usr/bin/env python3
"""Home / small-office network intrusion & anomaly detection.

Defensive / legal only. Parses YOUR OWN logs (auth.log, DHCP, firewall
connection lines) and flags: SSH brute force, new unknown devices,
port-scan patterns, odd-hours logins, sudo abuse and known-bad IPs.
Read-only analysis — it never touches the network, never attacks anything.
"""
import re
from datetime import datetime, timedelta
from pathlib import Path

# Demo year for syslog timestamps without a year
LOG_YEAR = 2026

SSH_FAIL_RE = re.compile(
    r"^(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*sshd\[\d+\]: Failed password for "
    r"(?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+) port (\d+)")
SSH_OK_RE = re.compile(
    r"^(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*sshd\[\d+\]: Accepted (?:password|publickey) for "
    r"(\S+) from (\d+\.\d+\.\d+\.\d+) port (\d+)")
SUDO_FAIL_RE = re.compile(
    r"^(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*sudo:.*?(\d+) incorrect password attempts")
DHCP_RE = re.compile(
    r"^(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*DHCPACK on (\d+\.\d+\.\d+\.\d+) to "
    r"([0-9a-fA-F:]{17}) \((\S+)\)")
CONN_RE = re.compile(
    r"^(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*Connection from "
    r"(\d+\.\d+\.\d+\.\d+) to port (\d+)")
# Bundled list of obviously-bad example IPs (documentation ranges only)
KNOWN_BAD_IPS = {"203.0.113.45", "198.51.100.23", "192.0.2.99"}

BRUTE_FORCE_THRESHOLD = 5      # failed logins from one IP
BRUTE_FORCE_WINDOW = timedelta(minutes=10)
PORT_SCAN_THRESHOLD = 8        # distinct ports from one IP
PORT_SCAN_WINDOW = timedelta(minutes=5)
SUDO_THRESHOLD = 3
ODD_HOURS = range(0, 5)        # 00:00-04:59


def parse_timestamp(text):
    try:
        return datetime.strptime(f"{LOG_YEAR} {text}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def parse_log_lines(lines):
    """Parse log lines into events. Unknown lines are kept as 'unparsed'."""
    events = []
    for line in lines:
        line = line.rstrip("\n")
        if not line.strip():
            continue
        m = SSH_FAIL_RE.match(line)
        if m:
            events.append({"ts": parse_timestamp(m.group(1)), "type": "ssh_failed",
                           "user": m.group(2), "ip": m.group(3),
                           "port": int(m.group(4)), "raw": line})
            continue
        m = SSH_OK_RE.match(line)
        if m:
            events.append({"ts": parse_timestamp(m.group(1)), "type": "ssh_ok",
                           "user": m.group(2), "ip": m.group(3),
                           "port": int(m.group(4)), "raw": line})
            continue
        m = SUDO_FAIL_RE.match(line)
        if m:
            events.append({"ts": parse_timestamp(m.group(1)), "type": "sudo_failed",
                           "user": None, "ip": None,
                           "count": int(m.group(2)), "raw": line})
            continue
        m = DHCP_RE.match(line)
        if m:
            events.append({"ts": parse_timestamp(m.group(1)), "type": "dhcp",
                           "ip": m.group(2), "mac": m.group(3).lower(),
                           "hostname": m.group(4), "raw": line})
            continue
        m = CONN_RE.match(line)
        if m:
            events.append({"ts": parse_timestamp(m.group(1)), "type": "connection",
                           "ip": m.group(2), "port": int(m.group(3)), "raw": line})
            continue
        events.append({"ts": None, "type": "unparsed", "raw": line})
    return events


def _sliding_window_max(times, window):
    """Max number of events inside any `window`."""
    times = sorted(t for t in times if t)
    best = 0
    for i, start in enumerate(times):
        count = sum(1 for t in times[i:] if t - start <= window)
        best = max(best, count)
    return best


def _distinct_ports_in_window(events, window):
    """Max distinct ports from one IP inside any `window`."""
    events = sorted((e for e in events if e.get("ts")), key=lambda e: e["ts"])
    best = 0
    for i, start in enumerate(events):
        ports = {e["port"] for e in events[i:] if e["ts"] - start["ts"] <= window}
        best = max(best, len(ports))
    return best


def detect_anomalies(events, known_macs):
    """Run all detection rules. Returns a list of alert dicts."""
    alerts = []
    known_macs = {m.lower() for m in known_macs}

    # --- brute force: >= 5 failed SSH logins from one IP in 10 minutes
    fails_by_ip = {}
    for e in events:
        if e["type"] == "ssh_failed" and e.get("ip"):
            fails_by_ip.setdefault(e["ip"], []).append(e["ts"])
    for ip, times in fails_by_ip.items():
        count = _sliding_window_max(times, BRUTE_FORCE_WINDOW)
        if count >= BRUTE_FORCE_THRESHOLD:
            alerts.append({"type": "brute_force", "severity": "HIGH",
                           "ip": ip,
                           "title": f"Possible SSH brute force from {ip}",
                           "detail": f"{count} failed logins in 10 minutes. "
                                     "Block the IP at the router and check that SSH uses keys, not passwords."})

    # --- known-bad IP seen at all
    for e in events:
        if e.get("ip") in KNOWN_BAD_IPS:
            alerts.append({"type": "known_bad_ip", "severity": "HIGH",
                           "ip": e["ip"],
                           "title": f"Connection from known-bad IP {e['ip']}",
                           "detail": "This IP is on the bundled suspicious list. "
                                     "Block it and check what it tried to reach."})
            break

    # --- new device: DHCP lease for a MAC not in the inventory
    seen_macs = set()
    for e in events:
        if e["type"] == "dhcp" and e.get("mac") not in known_macs:
            if e["mac"] not in seen_macs:
                seen_macs.add(e["mac"])
                alerts.append({"type": "new_device", "severity": "MEDIUM",
                               "ip": e.get("ip"), "mac": e["mac"],
                               "title": f"New unknown device: {e.get('hostname', '?')} ({e['mac']})",
                               "detail": f"First seen on {e.get('ip')}. If you do not recognise it, "
                                         "disconnect it and change the Wi-Fi password."})

    # --- port scan: >= 8 distinct ports from one IP in 5 minutes
    conns_by_ip = {}
    for e in events:
        if e["type"] == "connection" and e.get("ip"):
            conns_by_ip.setdefault(e["ip"], []).append(e)
    for ip, evs in conns_by_ip.items():
        ports = _distinct_ports_in_window(evs, PORT_SCAN_WINDOW)
        if ports >= PORT_SCAN_THRESHOLD:
            alerts.append({"type": "port_scan", "severity": "HIGH",
                           "ip": ip,
                           "title": f"Possible port scan from {ip}",
                           "detail": f"{ports} different ports probed in 5 minutes. "
                                     "Block the IP and check which services are exposed."})

    # --- odd-hours successful login
    for e in events:
        if e["type"] == "ssh_ok" and e.get("ts") and e["ts"].hour in ODD_HOURS:
            alerts.append({"type": "odd_hours_login", "severity": "MEDIUM",
                           "ip": e.get("ip"),
                           "title": f"Login at {e['ts'].strftime('%H:%M')} by {e.get('user')}",
                           "detail": "Successful login between midnight and 05:00. "
                                     "If that was not you, change passwords and check for new accounts."})
            break

    # --- sudo abuse: >= 3 failed sudo attempts
    sudo_total = sum(e.get("count", 0) for e in events if e["type"] == "sudo_failed")
    if sudo_total >= SUDO_THRESHOLD:
        alerts.append({"type": "sudo_abuse", "severity": "MEDIUM",
                       "ip": None,
                       "title": f"{sudo_total} failed sudo attempts",
                       "detail": "Someone (or something) tried to become root several times. "
                                 "Check who was at the keyboard."})

    # --- one user failing from many IPs (password spraying)
    users = {}
    for e in events:
        if e["type"] == "ssh_failed" and e.get("user"):
            users.setdefault(e["user"], set()).add(e["ip"])
    for user, ips in users.items():
        if len(ips) >= 3:
            alerts.append({"type": "password_spraying", "severity": "MEDIUM",
                           "ip": None,
                           "title": f"User '{user}' failed from {len(ips)} different IPs",
                           "detail": "The same account was tried from several places — "
                                     "password spraying. Rename the account or require SSH keys."})
    return alerts


def score_network(alerts):
    """0-100 network health score from open alerts."""
    score = 100
    for a in alerts:
        if a["severity"] == "HIGH":
            score -= 20
        elif a["severity"] == "MEDIUM":
            score -= 10
        else:
            score -= 5
    return max(0, score)


def grade_for(score):
    return ("A" if score >= 90 else "B" if score >= 75 else "C"
            if score >= 60 else "D" if score >= 40 else "F")


def load_demo_log():
    return (Path(__file__).parent / "demo_data" / "sample_auth.log").read_text(
        encoding="utf-8").splitlines()


def load_known_devices():
    import json
    path = Path(__file__).parent / "demo_data" / "known_devices.json"
    if not path.exists():
        return []
    return json.loads(path.read_text(encoding="utf-8"))


def render_report_markdown(result):
    lines = [
        "# Home Network Intrusion Report",
        "",
        f"- **Log source:** {result['source']}",
        f"- **Events parsed:** {result['events_parsed']} "
        f"({result.get('unparsed', 0)} unparsed)",
        f"- **Alerts:** {len(result['alerts'])} "
        f"(HIGH {result['high']}, MEDIUM {result['medium']}, LOW {result['low']})",
        f"- **Network score:** {result['score']}/100 (grade {result['grade']})",
        f"- **Devices known:** {result.get('devices_known', 0)}",
        "",
    ]
    if result["alerts"]:
        lines += ["## Alerts", "",
                  "| Severity | Alert | Detail |",
                  "|---|---|---|"]
        for a in result["alerts"]:
            lines.append(f"| {a['severity']} | {a['title']} | {a['detail']} |")
    else:
        lines += ["No alerts — nothing suspicious in this log.",
                  "Keep ingesting logs regularly; silence is good news only if you keep looking."]
    lines += ["",
              "> This tool only reads YOUR OWN logs. It never touches the network.",
              "If an alert is real, block the IP at the router, change passwords and check for new accounts."]
    return "\n".join(lines)
