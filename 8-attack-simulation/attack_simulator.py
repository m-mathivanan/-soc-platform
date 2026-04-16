#!/usr/bin/env python3
"""
SOC Attack Simulation Suite
-----------------------------
Safe, contained attack simulations for testing detection rules.

All simulations are HARMLESS:
  - No real connections are made to external systems
  - All "attacks" generate log entries only
  - Port scans connect only to localhost

Scenarios:
  1. SSH Brute-Force simulation
  2. Port scan (localhost only)
  3. Web attack (SQLi/XSS payloads in logs)
  4. Malware detection event
  5. Data exfiltration attempt (log only)
  6. Full red-team scenario (all above)

Usage:
    python3 attack_simulator.py --scenario brute_force
    python3 attack_simulator.py --scenario port_scan
    python3 attack_simulator.py --scenario full
"""

import argparse
import json
import logging
import os
import random
import socket
import time
from datetime import datetime, timezone

log = logging.getLogger("soc.simulator")
logging.basicConfig(
    level  = logging.INFO,
    format = "%(asctime)s [SIM] %(message)s",
)

LOG_DIR = "/var/log/soc-sim"
os.makedirs(LOG_DIR, exist_ok=True)

ATTACKER_IP   = "185.220.101.42"
VICTIM_HOST   = socket.gethostname()
VICTIM_IP     = "10.0.1.10"


def write_log(filename: str, entry: dict | str) -> None:
    path = os.path.join(LOG_DIR, filename)
    line = json.dumps(entry) if isinstance(entry, dict) else entry
    with open(path, "a") as f:
        f.write(line + "\n")
    log.info(f"  > {line[:100]}")


def ts() -> str:
    return datetime.now().strftime("%b %d %H:%M:%S")


def iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ═══════════════════════════════════════════════════
#  Scenario 1: SSH Brute-Force
# ═══════════════════════════════════════════════════

def scenario_brute_force(target_user: str = "root", attempts: int = 30):
    """
    Simulates a credential stuffing / brute-force attack.
    Expected detection: BRUTE_FORCE alert after N failed logins.
    """
    print(f"\n{'─'*50}")
    print(f"  SCENARIO: SSH Brute-Force Attack")
    print(f"  Attacker: {ATTACKER_IP} → Target: {VICTIM_HOST}:{22}")
    print(f"  Attempts: {attempts}")
    print(f"{'─'*50}")

    passwords = [
        "password", "123456", "admin", "root", "qwerty",
        "password123", "letmein", "welcome", "monkey", "dragon"
    ]

    for i in range(attempts):
        port = random.randint(40000, 65535)
        pwd  = passwords[i % len(passwords)]

        write_log("auth.log",
            f"{ts()} {VICTIM_HOST} sshd[{random.randint(1000,9999)}]: "
            f"Failed password for {target_user} from {ATTACKER_IP} port {port} ssh2"
        )

        if i < 5:
            time.sleep(0.2)  # slow at first
        else:
            time.sleep(0.05) # then rapid

    # Simulate one success (credential stuffing "win")
    write_log("auth.log",
        f"{ts()} {VICTIM_HOST} sshd[{random.randint(1000,9999)}]: "
        f"Accepted password for {target_user} from {ATTACKER_IP} port {random.randint(40000,65535)} ssh2"
    )

    print(f"\n[✓] Brute-force simulation complete.")
    print(f"    Wrote {attempts+1} log entries to {LOG_DIR}/auth.log")
    print(f"    Detection expected: BRUTE_FORCE alert (threshold={os.getenv('BRUTE_FORCE_THRESHOLD',5)})")


# ═══════════════════════════════════════════════════
#  Scenario 2: Port Scan (localhost only — safe)
# ═══════════════════════════════════════════════════

def scenario_port_scan(ports_to_scan: int = 100):
    """
    Performs a real TCP connect scan on localhost (127.0.0.1).
    Safe — only touches the local machine.
    Also writes network log entries for detection engine.
    """
    print(f"\n{'─'*50}")
    print(f"  SCENARIO: Port Scan (localhost)")
    print(f"  Target: 127.0.0.1 (safe — localhost only)")
    print(f"  Ports: {ports_to_scan} random ports")
    print(f"{'─'*50}")

    ports    = random.sample(range(1, 10000), ports_to_scan)
    open_p   = []
    closed_p = []

    for port in ports:
        # Real TCP connect (localhost only)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.1)
            result = s.connect_ex(("127.0.0.1", port))
            status = "open" if result == 0 else "closed"
            if result == 0:
                open_p.append(port)
            else:
                closed_p.append(port)

        # Write network log entry for detection engine
        write_log("network.log", {
            "timestamp":  iso(),
            "log_type":   "network",
            "event":      "port_scan_probe",
            "src_ip":     ATTACKER_IP,
            "dst_ip":     VICTIM_IP,
            "dst_port":   port,
            "protocol":   "TCP",
            "tcp_flags":  "SYN",
            "status":     status,
            "action":     "dropped" if result != 0 else "allowed",
            "severity":   "medium",
        })

        time.sleep(0.01)

    print(f"\n[✓] Port scan complete.")
    print(f"    Scanned: {ports_to_scan} ports on localhost")
    print(f"    Open: {sorted(open_p)[:10]}...")
    print(f"    Detection expected: PORT_SCAN alert (threshold={os.getenv('PORT_SCAN_THRESHOLD',20)})")


# ═══════════════════════════════════════════════════
#  Scenario 3: Web Attack (SQLi + XSS)
# ═══════════════════════════════════════════════════

def scenario_web_attack():
    """
    Writes fake web access log entries with SQLi and XSS payloads.
    Safe — no actual HTTP requests made.
    """
    print(f"\n{'─'*50}")
    print(f"  SCENARIO: Web Attack — SQL Injection + XSS")
    print(f"{'─'*50}")

    payloads = [
        "/login?user=admin'--&pass=x",
        "/search?q=' OR '1'='1",
        "/api/users?id=1 UNION SELECT username,password FROM users--",
        "/profile?id=<script>alert(document.cookie)</script>",
        "/api/data?filter=1;DROP TABLE users--",
        "/.env",
        "/wp-admin/",
        "/phpmyadmin/",
        "/api/v1/admin?token=../../../../etc/passwd",
    ]

    for payload in payloads:
        write_log("web.log",
            f'{ATTACKER_IP} - - [{datetime.now().strftime("%d/%b/%Y:%H:%M:%S +0000")}] '
            f'"GET {payload} HTTP/1.1" 403 512 "-" "sqlmap/1.7.8"'
        )
        time.sleep(0.1)

    print(f"\n[✓] Web attack simulation complete.")
    print(f"    Wrote {len(payloads)} log entries to {LOG_DIR}/web.log")
    print(f"    Detection expected: WEB_ATTACK alert (SQLi/XSS patterns)")


# ═══════════════════════════════════════════════════
#  Scenario 4: Malware Detection Event
# ═══════════════════════════════════════════════════

def scenario_malware():
    """
    Writes a malware detection event log (completely harmless file reference).
    """
    print(f"\n{'─'*50}")
    print(f"  SCENARIO: Malware Detection")
    print(f"{'─'*50}")

    malware_samples = [
        {
            "file_path":     "/tmp/.cache/update_helper",
            "file_hash_md5": "44d88612fea8a8f36de82e1278abb02f",  # EICAR test hash
            "threat_name":   "Trojan.Generic.Downloader",
            "severity":      "critical",
        },
        {
            "file_path":     "/var/tmp/crontab.sh",
            "file_hash_md5": "098f6bcd4621d373cade4e832627b4f6",
            "threat_name":   "Backdoor.Linux.Miner",
            "severity":      "critical",
        },
    ]

    for sample in malware_samples:
        event = {
            "timestamp":    iso(),
            "log_type":     "endpoint",
            "event":        "malware_detected",
            "host":         VICTIM_HOST,
            "file_path":    sample["file_path"],
            "file_hash_md5": sample["file_hash_md5"],
            "threat_name":  sample["threat_name"],
            "action_taken": "quarantined",
            "severity":     sample["severity"],
            "process":      "bash",
            "user":         random.choice(["www-data", "ubuntu", "root"]),
            "pid":          random.randint(1000, 9999),
        }
        write_log("endpoint.log", event)
        time.sleep(0.5)

    print(f"\n[✓] Malware event simulation complete.")
    print(f"    Wrote {len(malware_samples)} entries to {LOG_DIR}/endpoint.log")
    print(f"    Detection expected: MALWARE alert (critical severity)")


# ═══════════════════════════════════════════════════
#  Scenario 5: Data Exfiltration Attempt
# ═══════════════════════════════════════════════════

def scenario_data_exfil():
    """
    Simulates a large outbound data transfer (suspicious volume).
    """
    print(f"\n{'─'*50}")
    print(f"  SCENARIO: Data Exfiltration Attempt")
    print(f"{'─'*50}")

    for i in range(20):
        event = {
            "timestamp":    iso(),
            "log_type":     "network",
            "event":        "large_outbound_transfer",
            "src_ip":       VICTIM_IP,
            "dst_ip":       ATTACKER_IP,
            "src_port":     random.randint(40000, 65535),
            "dst_port":     443,
            "protocol":     "TCP",
            "bytes_out":    random.randint(50_000_000, 500_000_000),  # 50–500MB
            "bytes_in":     random.randint(1000, 5000),
            "duration_sec": random.randint(10, 300),
            "action":       "allowed",
            "severity":     "high",
        }
        write_log("network.log", event)
        time.sleep(0.1)

    print(f"\n[✓] Data exfiltration simulation complete.")
    print(f"    Wrote 20 large-transfer log entries to {LOG_DIR}/network.log")


# ═══════════════════════════════════════════════════
#  Full Red-Team Scenario
# ═══════════════════════════════════════════════════

def scenario_full():
    print(f"\n{'═'*55}")
    print(f"  FULL RED-TEAM SCENARIO — Simulated APT Attack")
    print(f"{'═'*55}")
    print(f"  Phase 1: Reconnaissance (port scan)")
    time.sleep(1)
    scenario_port_scan(50)

    print(f"\n  Phase 2: Initial Access (brute-force SSH)")
    time.sleep(1)
    scenario_brute_force(attempts=20)

    print(f"\n  Phase 3: Execution (malware dropped)")
    time.sleep(1)
    scenario_malware()

    print(f"\n  Phase 4: Exfiltration")
    time.sleep(1)
    scenario_data_exfil()

    print(f"\n  Phase 5: Web attack (cover tracks)")
    time.sleep(1)
    scenario_web_attack()

    print(f"\n{'═'*55}")
    print(f"  RED-TEAM SCENARIO COMPLETE")
    print(f"  Expected alerts: PORT_SCAN, BRUTE_FORCE, MALWARE, WEB_ATTACK")
    print(f"  Check Kibana at http://localhost:5601")
    print(f"{'═'*55}")


# ─── Main ─────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="SOC Attack Simulator")
    parser.add_argument(
        "--scenario",
        choices=["brute_force", "port_scan", "web_attack",
                 "malware", "data_exfil", "full"],
        default="full",
    )
    args = parser.parse_args()

    print(f"\n{'▓'*55}")
    print(f"  SOC ATTACK SIMULATOR — All simulations are SAFE")
    print(f"  Logs written to: {LOG_DIR}/")
    print(f"{'▓'*55}")

    scenarios = {
        "brute_force": scenario_brute_force,
        "port_scan":   scenario_port_scan,
        "web_attack":  scenario_web_attack,
        "malware":     scenario_malware,
        "data_exfil":  scenario_data_exfil,
        "full":        scenario_full,
    }
    scenarios[args.scenario]()


if __name__ == "__main__":
    main()
