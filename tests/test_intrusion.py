#!/usr/bin/env python3
"""Tests for Home Network Intrusion Dashboard v1 (BIG).
All deterministic, offline. Demo IPs are documentation ranges only."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import db as dbmod  # noqa: E402
import intrusion  # noqa: E402
from intrusion_tool import ingest  # noqa: E402


def _fail_line(ip, minute=0, user="root"):
    return (f"Dec  9 02:{minute:02d}:00 server sshd[1]: Failed password for "
            f"{user} from {ip} port 50000 ssh2")


def test_parse_ssh_fail():
    events = intrusion.parse_log_lines([_fail_line("203.0.113.45", 14)])
    assert len(events) == 1
    assert events[0]["type"] == "ssh_failed"
    assert events[0]["ip"] == "203.0.113.45"
    assert events[0]["user"] == "root"


def test_parse_ssh_ok_and_dhcp_and_connection():
    lines = [
        "Dec  9 12:00:00 server sshd[1]: Accepted password for mohamed from 192.168.1.10 port 50001 ssh2",
        "Dec  9 08:12:00 router dhcpd: DHCPACK on 192.168.1.25 to aa:bb:cc:dd:ee:ff (phone) via eth0",
        "Dec  9 09:00:00 firewall: Connection from 198.51.100.23 to port 22",
    ]
    events = intrusion.parse_log_lines(lines)
    assert [e["type"] for e in events] == ["ssh_ok", "dhcp", "connection"]
    assert events[1]["mac"] == "aa:bb:cc:dd:ee:ff"
    assert events[2]["port"] == 22


def test_parse_unknown_line_is_unparsed():
    events = intrusion.parse_log_lines(["some random log line"])
    assert events[0]["type"] == "unparsed"


def test_brute_force_detected():
    lines = [_fail_line("203.0.113.45", m) for m in range(0, 6)]
    alerts = intrusion.detect_anomalies(intrusion.parse_log_lines(lines), [])
    assert any(a["type"] == "brute_force" and a["severity"] == "HIGH"
               for a in alerts)


def test_four_fails_is_not_brute_force():
    lines = [_fail_line("203.0.113.45", m) for m in range(0, 4)]
    alerts = intrusion.detect_anomalies(intrusion.parse_log_lines(lines), [])
    assert not any(a["type"] == "brute_force" for a in alerts)


def test_brute_force_spread_over_hours_is_not_one_attack():
    # 6 fails but 2 hours apart — outside the 10-minute window
    lines = [_fail_line("203.0.113.45", 0),
             "Dec  9 04:00:00 server sshd[1]: Failed password for root from 203.0.113.45 port 50001 ssh2",
             "Dec  9 06:00:00 server sshd[1]: Failed password for root from 203.0.113.45 port 50002 ssh2",
             "Dec  9 08:00:00 server sshd[1]: Failed password for root from 203.0.113.45 port 50003 ssh2",
             "Dec  9 10:00:00 server sshd[1]: Failed password for root from 203.0.113.45 port 50004 ssh2",
             "Dec  9 12:00:00 server sshd[1]: Failed password for root from 203.0.113.45 port 50005 ssh2"]
    alerts = intrusion.detect_anomalies(intrusion.parse_log_lines(lines), [])
    assert not any(a["type"] == "brute_force" for a in alerts)


def test_new_device_detected_and_known_device_not():
    lines = ["Dec  9 08:12:00 router dhcpd: DHCPACK on 192.168.1.25 to aa:bb:cc:dd:ee:ff (phone) via eth0"]
    events = intrusion.parse_log_lines(lines)
    alerts = intrusion.detect_anomalies(events, known_macs=["00:11:22:33:44:55"])
    assert any(a["type"] == "new_device" for a in alerts)
    alerts2 = intrusion.detect_anomalies(events, known_macs=["aa:bb:cc:dd:ee:ff"])
    assert not any(a["type"] == "new_device" for a in alerts2)


def test_port_scan_detected():
    lines = [f"Dec  9 09:00:{i:02d} firewall: Connection from 198.51.100.23 to port {p}"
             for i, p in enumerate([22, 80, 443, 21, 25, 3306, 8080, 53])]
    alerts = intrusion.detect_anomalies(intrusion.parse_log_lines(lines), [])
    assert any(a["type"] == "port_scan" and a["severity"] == "HIGH" for a in alerts)


def test_seven_ports_is_not_a_scan():
    lines = [f"Dec  9 09:00:{i:02d} firewall: Connection from 198.51.100.23 to port {p}"
             for i, p in enumerate([22, 80, 443, 21, 25, 3306, 8080])]
    alerts = intrusion.detect_anomalies(intrusion.parse_log_lines(lines), [])
    assert not any(a["type"] == "port_scan" for a in alerts)


def test_odd_hours_login():
    lines = ["Dec  9 02:30:11 server sshd[1]: Accepted password for mohamed from 192.168.1.10 port 50000 ssh2"]
    alerts = intrusion.detect_anomalies(intrusion.parse_log_lines(lines), [])
    assert any(a["type"] == "odd_hours_login" for a in alerts)


def test_daytime_login_is_fine():
    lines = ["Dec  9 12:00:00 server sshd[1]: Accepted password for mohamed from 192.168.1.10 port 50000 ssh2"]
    alerts = intrusion.detect_anomalies(intrusion.parse_log_lines(lines), [])
    assert alerts == []


def test_sudo_abuse():
    lines = ["Dec  9 03:05:00 server sudo: mohamed : 3 incorrect password attempts ; TTY=pts/0 ; USER=root ; COMMAND=/bin/bash"]
    alerts = intrusion.detect_anomalies(intrusion.parse_log_lines(lines), [])
    assert any(a["type"] == "sudo_abuse" for a in alerts)


def test_password_spraying():
    lines = [_fail_line("203.0.113.45", 0), _fail_line("198.51.100.23", 1),
             _fail_line("192.0.2.99", 2)]
    alerts = intrusion.detect_anomalies(intrusion.parse_log_lines(lines), [])
    assert any(a["type"] == "password_spraying" for a in alerts)


def test_score_network():
    assert intrusion.score_network([]) == 100
    assert intrusion.score_network([{"severity": "HIGH"}]) == 80
    assert intrusion.score_network([{"severity": "MEDIUM"}]) == 90
    assert intrusion.score_network([{"severity": "HIGH"}] * 10) == 0


def test_demo_log_produces_all_alert_types():
    events = intrusion.parse_log_lines(intrusion.load_demo_log())
    alerts = intrusion.detect_anomalies(events, ["00:11:22:33:44:55"])
    types = {a["type"] for a in alerts}
    assert {"brute_force", "known_bad_ip", "new_device", "port_scan",
            "odd_hours_login", "sudo_abuse", "password_spraying"} <= types
    assert intrusion.score_network(alerts) == 0


def test_ingest_end_to_end(tmp_path):
    path = tmp_path / "test.db"
    result = ingest(intrusion.load_demo_log(), "demo", path=path)
    assert result["events_parsed"] == 23
    assert len(result["alerts"]) == 7
    assert result["score"] == 0
    assert dbmod.stats(path=path)["total_alerts"] == 7
    assert dbmod.stats(path=path)["total_devices"] == 4  # 3 known + 1 new
    assert len(dbmod.list_alerts(status="open", path=path)) == 7
    dbmod.set_alert_status(1, "resolved", path=path)
    assert len(dbmod.list_alerts(status="open", path=path)) == 6
    assert dbmod.stats(path=path)["open_high"] == 2


def test_device_trust_toggle(tmp_path):
    path = tmp_path / "test.db"
    dbmod.upsert_device("aa:bb:cc:dd:ee:ff", "192.168.1.25", "phone", path=path)
    devices = dbmod.list_devices(path=path)
    assert devices[0]["trusted"] == 0
    dbmod.set_device_trusted("aa:bb:cc:dd:ee:ff", True, path=path)
    assert dbmod.list_devices(path=path)[0]["trusted"] == 1


def test_report_markdown(tmp_path):
    path = tmp_path / "test.db"
    result = ingest(intrusion.load_demo_log(), "demo", path=path)
    md = intrusion.render_report_markdown(result)
    assert "brute force" in md.lower()
    assert "0/100" in md
    assert "203.0.113.45" in md


def test_flask_dashboard(tmp_path, monkeypatch):
    import app as appmod
    monkeypatch.setattr(dbmod, "DB_PATH", tmp_path / "web.db")
    monkeypatch.setattr(appmod.dbmod, "DB_PATH", tmp_path / "web.db")
    ingest(intrusion.load_demo_log(), "demo", path=tmp_path / "web.db")
    client = appmod.app.test_client()
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"brute force" in resp.data.lower()
    assert b"KADIM Mohamed" in resp.data
    assert b"aa:bb:cc:dd:ee:ff" in resp.data
    # Acknowledge an alert
    resp = client.post("/alert/1/ack", follow_redirects=True)
    assert resp.status_code == 200
    assert dbmod.get_alert(1, path=tmp_path / "web.db")["status"] == "acknowledged"
    # Report download
    resp = client.get("/report/1")
    assert resp.status_code == 200
    assert b"Network score" in resp.data
    # Demo ingest through the web form
    resp = client.post("/ingest", data={"demo": "1"}, follow_redirects=True)
    assert resp.status_code == 200
    assert len(dbmod.list_ingestions(path=tmp_path / "web.db")) == 2
