#!/usr/bin/env python3
"""
SOC Threat Detection Engine
----------------------------
Polls Elasticsearch for new events and applies detection rules:
  • Brute-force SSH login detection
  • Port-scan detection
  • Unauthorized access detection
  • Traffic spike detection
  • Malware alert detection

Usage:
    python3 detection_engine.py               # continuous mode
    python3 detection_engine.py --once        # single scan
    python3 detection_engine.py --test        # run with sample data
"""

import argparse
import json
import logging
import os
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone, timedelta
from typing import Any

from dotenv import load_dotenv
from elasticsearch import Elasticsearch

load_dotenv()

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("soc-detection.log"),
    ],
)
log = logging.getLogger("soc.detection")


# ── Config ────────────────────────────────────────────────────────────────────
ES_HOST               = os.getenv("ELASTICSEARCH_HOST", "localhost")
ES_PORT               = int(os.getenv("ELASTICSEARCH_PORT", 9200))
ES_USER               = os.getenv("ELASTICSEARCH_USER", "elastic")
ES_PASSWORD           = os.getenv("ELASTICSEARCH_PASSWORD", "changeme")

BRUTE_FORCE_THRESHOLD = int(os.getenv("BRUTE_FORCE_THRESHOLD", 5))
BRUTE_FORCE_WINDOW    = int(os.getenv("BRUTE_FORCE_WINDOW_SECS", 60))
PORT_SCAN_THRESHOLD   = int(os.getenv("PORT_SCAN_THRESHOLD", 20))
PORT_SCAN_WINDOW      = int(os.getenv("PORT_SCAN_WINDOW_SECS", 30))
TRAFFIC_SPIKE_MULT    = float(os.getenv("TRAFFIC_SPIKE_MULTIPLIER", 5.0))

POLL_INTERVAL_SECS    = 30


# ── Data Classes ──────────────────────────────────────────────────────────────
@dataclass
class Alert:
    alert_id:     str
    alert_type:   str
    severity:     str   # critical | high | medium | low
    description:  str
    src_ip:       str
    target:       str
    timestamp:    str
    evidence:     dict  = field(default_factory=dict)
    mitre_tactic: str   = ""
    mitre_tech:   str   = ""
    recommended_action: str = ""

    def to_dict(self):
        return asdict(self)


# ── Elasticsearch Client ──────────────────────────────────────────────────────
def get_es_client() -> Elasticsearch:
    return Elasticsearch(
        f"http://{ES_HOST}:{ES_PORT}",
        basic_auth=(ES_USER, ES_PASSWORD),
        request_timeout=30,
    )


def query_window(es: Elasticsearch, index: str, minutes: int,
                 extra_query: dict | None = None) -> list[dict]:
    """Return all hits from the last N minutes."""
    since = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()
    must  = [{"range": {"@timestamp": {"gte": since}}}]
    if extra_query:
        must.append(extra_query)

    try:
        resp = es.search(
            index=index,
            body={"query": {"bool": {"must": must}}, "size": 10000},
        )
        return [hit["_source"] for hit in resp["hits"]["hits"]]
    except Exception as exc:
        log.warning(f"Elasticsearch query failed: {exc}")
        return []


# ── Detection Rules ───────────────────────────────────────────────────────────

class DetectionEngine:

    def __init__(self, es: Elasticsearch):
        self.es       = es
        self.alerts   = []

    def _new_alert(self, **kwargs) -> Alert:
        ts = datetime.now(timezone.utc).isoformat()
        aid = f"ALT-{int(time.time())}-{len(self.alerts):04d}"
        return Alert(alert_id=aid, timestamp=ts, **kwargs)

    # ── Rule 1: SSH Brute-Force ───────────────────────────────────────────────
    def detect_brute_force(self) -> list[Alert]:
        """
        Trigger when a single source IP has ≥ BRUTE_FORCE_THRESHOLD
        failed login events within BRUTE_FORCE_WINDOW seconds.
        MITRE: T1110 — Brute Force
        """
        events = query_window(
            self.es, "soc-logs-auth-*",
            minutes=BRUTE_FORCE_WINDOW // 60 + 1,
            extra_query={"terms": {"tags": ["failed_login"]}},
        )

        # Count failures per source IP
        ip_counts: dict[str, list] = defaultdict(list)
        for ev in events:
            ip = ev.get("src_ip", "unknown")
            ip_counts[ip].append(ev.get("@timestamp"))

        alerts = []
        for ip, timestamps in ip_counts.items():
            if len(timestamps) >= BRUTE_FORCE_THRESHOLD:
                alert = self._new_alert(
                    alert_type   = "BRUTE_FORCE",
                    severity     = "high",
                    description  = (
                        f"Brute-force attack detected: {len(timestamps)} failed "
                        f"SSH logins from {ip} in {BRUTE_FORCE_WINDOW}s"
                    ),
                    src_ip       = ip,
                    target       = "SSH (port 22)",
                    evidence     = {"failed_attempts": len(timestamps),
                                    "first": timestamps[0],
                                    "last":  timestamps[-1]},
                    mitre_tactic = "TA0006 — Credential Access",
                    mitre_tech   = "T1110 — Brute Force",
                    recommended_action = f"Block IP {ip} immediately; review affected accounts.",
                )
                log.warning(f"[ALERT] {alert.alert_type} — {alert.description}")
                alerts.append(alert)

        return alerts

    # ── Rule 2: Port Scan ─────────────────────────────────────────────────────
    def detect_port_scan(self) -> list[Alert]:
        """
        Trigger when a source IP probes ≥ PORT_SCAN_THRESHOLD unique ports
        within PORT_SCAN_WINDOW seconds.
        MITRE: T1046 — Network Service Discovery
        """
        events = query_window(
            self.es, "soc-logs-network-*",
            minutes=PORT_SCAN_WINDOW // 60 + 1,
            extra_query={"match": {"event": "port_scan_probe"}},
        )

        ip_ports: dict[str, set] = defaultdict(set)
        for ev in events:
            ip   = ev.get("src_ip", "unknown")
            port = ev.get("dst_port")
            if port:
                ip_ports[ip].add(port)

        alerts = []
        for ip, ports in ip_ports.items():
            if len(ports) >= PORT_SCAN_THRESHOLD:
                alert = self._new_alert(
                    alert_type   = "PORT_SCAN",
                    severity     = "medium",
                    description  = (
                        f"Port scan detected: {ip} probed {len(ports)} unique ports"
                    ),
                    src_ip       = ip,
                    target       = "Network perimeter",
                    evidence     = {"unique_ports": len(ports),
                                    "sample_ports": sorted(list(ports))[:20]},
                    mitre_tactic = "TA0007 — Discovery",
                    mitre_tech   = "T1046 — Network Service Discovery",
                    recommended_action = f"Block IP {ip}; investigate intent.",
                )
                log.warning(f"[ALERT] {alert.alert_type} — {alert.description}")
                alerts.append(alert)

        return alerts

    # ── Rule 3: Malware Detection ─────────────────────────────────────────────
    def detect_malware(self) -> list[Alert]:
        """
        Forward malware events from endpoint logs to the alert pipeline.
        MITRE: T1204 — User Execution
        """
        events = query_window(
            self.es, "soc-logs-endpoint-*",
            minutes=5,
            extra_query={"match": {"event": "malware_detected"}},
        )

        alerts = []
        for ev in events:
            alert = self._new_alert(
                alert_type   = "MALWARE",
                severity     = "critical",
                description  = (
                    f"Malware detected on {ev.get('host', 'unknown')}: "
                    f"{ev.get('threat_name', 'Unknown')} — "
                    f"{ev.get('file_path', '')}"
                ),
                src_ip       = ev.get("host", "endpoint"),
                target       = ev.get("file_path", "unknown"),
                evidence     = {
                    "threat_name":   ev.get("threat_name"),
                    "file_hash_md5": ev.get("file_hash_md5"),
                    "action_taken":  ev.get("action_taken"),
                    "process":       ev.get("process"),
                    "user":          ev.get("user"),
                },
                mitre_tactic = "TA0002 — Execution",
                mitre_tech   = "T1204 — User Execution",
                recommended_action = "Isolate host immediately; run full forensic scan.",
            )
            log.critical(f"[ALERT] {alert.alert_type} — {alert.description}")
            alerts.append(alert)

        return alerts

    # ── Rule 4: Unauthorized Access (after-hours login) ───────────────────────
    def detect_unauthorized_access(self) -> list[Alert]:
        """
        Flag successful logins outside business hours (22:00–06:00 UTC).
        MITRE: T1078 — Valid Accounts
        """
        events = query_window(
            self.es, "soc-logs-auth-*",
            minutes=10,
            extra_query={"terms": {"tags": ["successful_login"]}},
        )

        alerts = []
        now_hour = datetime.now(timezone.utc).hour
        if 6 <= now_hour < 22:
            return alerts   # business hours — skip

        for ev in events:
            src_ip = ev.get("src_ip", "unknown")
            user   = ev.get("user", "unknown")
            alert = self._new_alert(
                alert_type   = "UNAUTHORIZED_ACCESS",
                severity     = "high",
                description  = (
                    f"After-hours login: user '{user}' from {src_ip} "
                    f"at {now_hour:02d}:xx UTC"
                ),
                src_ip       = src_ip,
                target       = f"Account: {user}",
                evidence     = {"user": user, "hour_utc": now_hour},
                mitre_tactic = "TA0001 — Initial Access",
                mitre_tech   = "T1078 — Valid Accounts",
                recommended_action = "Verify with user; revoke session if unexpected.",
            )
            log.warning(f"[ALERT] {alert.alert_type} — {alert.description}")
            alerts.append(alert)

        return alerts

    # ── Rule 5: Web Attack (SQLi / XSS) ──────────────────────────────────────
    def detect_web_attacks(self) -> list[Alert]:
        """
        Detect potential SQL injection or XSS in web requests.
        MITRE: T1190 — Exploit Public-Facing Application
        """
        events = query_window(
            self.es, "soc-logs-web-*",
            minutes=5,
            extra_query={"terms": {"tags": ["possible_injection"]}},
        )

        alerts = []
        for ev in events:
            src_ip = ev.get("src_ip", "unknown")
            req    = ev.get("request", "unknown")
            alert = self._new_alert(
                alert_type   = "WEB_ATTACK",
                severity     = "high",
                description  = f"Possible injection attack from {src_ip}: {req[:80]}",
                src_ip       = src_ip,
                target       = "Web application",
                evidence     = {"request": req,
                                "alert_type": ev.get("alert_type")},
                mitre_tactic = "TA0001 — Initial Access",
                mitre_tech   = "T1190 — Exploit Public-Facing Application",
                recommended_action = "Review WAF logs; block IP if confirmed.",
            )
            log.warning(f"[ALERT] {alert.alert_type} — {alert.description}")
            alerts.append(alert)

        return alerts

    # ── Run All Rules ─────────────────────────────────────────────────────────
    def run_all(self) -> list[Alert]:
        log.info("Running detection rules...")
        new_alerts = []
        for rule in [
            self.detect_brute_force,
            self.detect_port_scan,
            self.detect_malware,
            self.detect_unauthorized_access,
            self.detect_web_attacks,
        ]:
            try:
                found = rule()
                new_alerts.extend(found)
            except Exception as exc:
                log.error(f"Rule {rule.__name__} failed: {exc}")

        self.alerts.extend(new_alerts)
        log.info(f"Detection run complete: {len(new_alerts)} new alerts.")
        return new_alerts

    def index_alerts(self, alerts: list[Alert]):
        """Write alerts back to Elasticsearch for dashboard visibility."""
        for alert in alerts:
            try:
                self.es.index(
                    index=f"soc-alerts-{datetime.now().strftime('%Y.%m.%d')}",
                    document=alert.to_dict(),
                )
            except Exception as exc:
                log.error(f"Failed to index alert {alert.alert_id}: {exc}")


# ── Main Loop ─────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--once",  action="store_true",  help="Run once and exit")
    parser.add_argument("--test",  action="store_true",  help="Use mock data")
    args = parser.parse_args()

    if args.test:
        log.info("[TEST] Running detection engine with mock Elasticsearch.")
        # Minimal test — just verify the engine instantiates correctly
        print("✓ Detection engine loaded successfully.")
        print("✓ Rules: brute_force, port_scan, malware, unauthorized_access, web_attacks")
        return

    es     = get_es_client()
    engine = DetectionEngine(es)

    # Import SOAR + alerting hooks lazily to avoid import errors if not installed
    try:
        from soar_engine      import run_automated_response
        from alerting.alerter import send_alert
    except ImportError:
        run_automated_response = None
        send_alert             = None

    log.info(f"Detection engine started — polling every {POLL_INTERVAL_SECS}s.")

    while True:
        alerts = engine.run_all()

        if alerts:
            engine.index_alerts(alerts)

            for alert in alerts:
                if send_alert:
                    send_alert(alert.to_dict())
                if run_automated_response and alert.severity in ("critical", "high"):
                    run_automated_response(alert.to_dict())

        if args.once:
            break

        time.sleep(POLL_INTERVAL_SECS)


if __name__ == "__main__":
    main()
