#!/usr/bin/env python3
"""
SOC Log Generator
-----------------
Generates realistic sample logs: auth events, web traffic, network scans.
Writes to /var/log/soc-sim/ for Filebeat to pick up.

Usage:
    python3 log_generator.py --mode normal      # background normal traffic
    python3 log_generator.py --mode brute_force # simulate brute-force attack
    python3 log_generator.py --mode port_scan   # simulate port scan
    python3 log_generator.py --mode all         # run all scenarios
"""

import argparse
import json
import os
import random
import socket
import sys
import time
from datetime import datetime, timezone

# ── Config ──────────────────────────────────────────────────────────────────
LOG_DIR   = "logs"
AUTH_LOG  = os.path.join(LOG_DIR, "auth.log")
WEB_LOG   = os.path.join(LOG_DIR, "web.log")
NET_LOG   = os.path.join(LOG_DIR, "network.log")

USERNAMES       = ["admin", "root", "ubuntu", "ec2-user", "user", "test", "guest", "oracle"]
BENIGN_IPS      = ["10.0.1.10", "10.0.1.11", "192.168.1.50", "192.168.1.100"]
ATTACKER_IP     = "185.220.101.42"   # well-known Tor exit (harmless in simulation)
HOSTNAME        = socket.gethostname()

WEB_PATHS       = ["/", "/login", "/api/users", "/admin", "/wp-admin", "/api/data",
                   "/static/main.js", "/health", "/.env", "/config.php"]
USER_AGENTS     = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "curl/7.68.0",
    "python-requests/2.28.1",
    "sqlmap/1.7.8#stable (https://sqlmap.org)",
]


def ts() -> str:
    """Return current timestamp in syslog format."""
    return datetime.now().strftime("%b %d %H:%M:%S")


def iso() -> str:
    """Return current ISO 8601 timestamp."""
    return datetime.now(timezone.utc).isoformat()


def write(path: str, line: str) -> None:
    """Append a line to a log file, creating the file if needed."""
    os.makedirs(LOG_DIR, exist_ok=True)
    with open(path, "a") as f:
        f.write(line + "\n")
    print(f"[LOG] {line[:120]}")


# ── Normal Traffic ───────────────────────────────────────────────────────────

def generate_normal_auth():
    """Simulate legitimate SSH logins."""
    user = random.choice(USERNAMES[:3])
    ip   = random.choice(BENIGN_IPS)
    port = random.randint(40000, 65535)
    # Successful login
    write(AUTH_LOG, f"{ts()} {HOSTNAME} sshd[{random.randint(1000,9999)}]: "
                    f"Accepted publickey for {user} from {ip} port {port} ssh2")


def generate_normal_web():
    """Simulate normal web requests."""
    ip     = random.choice(BENIGN_IPS)
    path   = random.choice(WEB_PATHS[:6])
    code   = random.choice([200, 200, 200, 304, 404])
    size   = random.randint(500, 50000)
    ua     = USER_AGENTS[0]
    write(WEB_LOG, f'{ip} - - [{datetime.now().strftime("%d/%b/%Y:%H:%M:%S +0000")}] '
                   f'"GET {path} HTTP/1.1" {code} {size} "-" "{ua}"')


def generate_normal_traffic(duration_secs: int = 60, interval: float = 1.0):
    print(f"\n[*] Generating normal traffic for {duration_secs}s...")
    deadline = time.time() + duration_secs
    while time.time() < deadline:
        generate_normal_auth()
        for _ in range(random.randint(2, 8)):
            generate_normal_web()
        time.sleep(interval)
    print("[+] Normal traffic generation complete.")


# ── Brute Force Attack ────────────────────────────────────────────────────────

def generate_brute_force(target_user: str = "root", attempts: int = 50,
                          attacker: str = ATTACKER_IP):
    """Simulate an SSH brute-force attack."""
    print(f"\n[!] Simulating brute-force: {attempts} failed logins from {attacker}")
    for i in range(attempts):
        port = random.randint(40000, 65535)
        write(AUTH_LOG, f"{ts()} {HOSTNAME} sshd[{random.randint(1000,9999)}]: "
                        f"Failed password for {target_user} from {attacker} port {port} ssh2")
        time.sleep(0.1)   # 10 attempts/second

    # One final "success" to simulate credential stuffing win
    write(AUTH_LOG, f"{ts()} {HOSTNAME} sshd[{random.randint(1000,9999)}]: "
                    f"Accepted password for {target_user} from {attacker} port {random.randint(40000,65535)} ssh2")
    print("[!] Brute-force simulation complete. DETECTION EXPECTED.")


# ── Port Scan ────────────────────────────────────────────────────────────────

def generate_port_scan(attacker: str = ATTACKER_IP, port_count: int = 100):
    """Simulate a port-scan event via network log entries."""
    print(f"\n[!] Simulating port scan from {attacker} ({port_count} ports)...")
    ports = random.sample(range(1, 65535), port_count)
    for port in ports:
        event = {
            "timestamp":    iso(),
            "log_type":     "network",
            "event":        "port_scan_probe",
            "src_ip":       attacker,
            "dst_ip":       "10.0.1.1",
            "dst_port":     port,
            "protocol":     "TCP",
            "tcp_flags":    "SYN",
            "action":       "dropped",
            "severity":     "medium",
        }
        write(NET_LOG, json.dumps(event))
        time.sleep(0.02)
    print("[!] Port-scan simulation complete. DETECTION EXPECTED.")


# ── Malware Simulation (harmless) ─────────────────────────────────────────────

def generate_malware_event():
    """Write a fake malware detection log (completely harmless)."""
    print("\n[!] Writing simulated malware detection event...")
    event = {
        "timestamp":     iso(),
        "log_type":      "endpoint",
        "event":         "malware_detected",
        "host":          HOSTNAME,
        "file_path":     "/tmp/update_tool_v2",
        "file_hash_md5": "d41d8cd98f00b204e9800998ecf8427e",
        "threat_name":   "Trojan.FakeUpdate.A",
        "action_taken":  "quarantined",
        "severity":      "critical",
        "process":       "bash",
        "user":          "www-data",
        "pid":           random.randint(1000, 9999),
    }
    write(os.path.join(LOG_DIR, "endpoint.log"), json.dumps(event))
    print("[!] Malware event written. DETECTION EXPECTED.")


# ── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="SOC Log Generator")
    parser.add_argument("--mode",
                        choices=["normal", "brute_force", "port_scan",
                                 "malware", "all"],
                        default="normal",
                        help="Log generation mode")
    parser.add_argument("--duration", type=int, default=60,
                        help="Duration for 'normal' mode (seconds)")
    args = parser.parse_args()

    os.makedirs(LOG_DIR, exist_ok=True)
    print(f"\n{'='*60}")
    print(f"  SOC Log Generator — mode: {args.mode}")
    print(f"  Log directory: {LOG_DIR}")
    print(f"{'='*60}")

    if args.mode == "normal":
        generate_normal_traffic(args.duration)

    elif args.mode == "brute_force":
        generate_brute_force()

    elif args.mode == "port_scan":
        generate_port_scan()

    elif args.mode == "malware":
        generate_malware_event()

    elif args.mode == "all":
        generate_normal_traffic(duration_secs=30, interval=0.5)
        generate_brute_force()
        generate_port_scan()
        generate_malware_event()
        print("\n[+] All simulation scenarios complete.")


if __name__ == "__main__":
    main()
