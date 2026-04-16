#!/usr/bin/env python3
"""
SOC SOAR Engine — Security Orchestration, Automation & Response
----------------------------------------------------------------
Automated response actions triggered by the detection engine:
  • Block malicious IPs (iptables / AWS WAF)
  • Quarantine endpoints
  • Trigger incident playbooks
  • Log all actions with evidence

Usage (standalone):
    python3 soar_engine.py --alert-file /tmp/alert.json
"""

import argparse
import json
import logging
import os
import subprocess
import sys
import time
from datetime import datetime, timezone

from dotenv import load_dotenv

load_dotenv()

log = logging.getLogger("soc.soar")
if not log.handlers:
    logging.basicConfig(
        level   = logging.INFO,
        format  = "%(asctime)s [%(levelname)s] SOAR — %(message)s",
        handlers= [logging.StreamHandler(sys.stdout),
                   logging.FileHandler("/var/log/soc-soar.log")],
    )

# ── Config ─────────────────────────────────────────────────────────────────
BLOCK_METHOD     = os.getenv("BLOCK_IP_METHOD", "iptables")
AWS_REGION       = os.getenv("AWS_REGION", "us-east-1")
AWS_WAF_SET_ID   = os.getenv("AWS_WAF_IP_SET_ID", "")
DRY_RUN          = os.getenv("SOAR_DRY_RUN", "false").lower() == "true"

# IPs that should never be blocked (whitelist)
WHITELIST = {
    "127.0.0.1", "::1",
    "10.0.0.1",  "10.0.1.1",   # internal gateways
}

# Track what we've already blocked this session
_blocked_ips: set[str] = set()


# ── IP Blocking ─────────────────────────────────────────────────────────────

def block_ip_iptables(ip: str) -> bool:
    """Block an IP using iptables (requires root)."""
    if DRY_RUN:
        log.info(f"[DRY RUN] Would block {ip} via iptables")
        return True

    cmds = [
        ["iptables", "-I", "INPUT",   "1", "-s", ip, "-j", "DROP"],
        ["iptables", "-I", "OUTPUT",  "1", "-d", ip, "-j", "DROP"],
        ["iptables", "-I", "FORWARD", "1", "-s", ip, "-j", "DROP"],
    ]
    for cmd in cmds:
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            log.error(f"iptables failed: {result.stderr}")
            return False

    # Persist rules
    subprocess.run(["iptables-save"], check=False, capture_output=True)
    log.warning(f"[BLOCKED] {ip} via iptables")
    return True


def block_ip_aws_waf(ip: str) -> bool:
    """Add IP to AWS WAF IP Set (requires AWS CLI + boto3)."""
    try:
        import boto3
        client = boto3.client("wafv2", region_name=AWS_REGION)

        # Get current token + addresses
        resp  = client.get_ip_set(
            Scope="REGIONAL",
            Id=AWS_WAF_SET_ID,
            Name="SOC-Blocklist",
        )
        token    = resp["LockToken"]
        existing = resp["IPSet"]["Addresses"]

        cidr = f"{ip}/32"
        if cidr not in existing:
            existing.append(cidr)
            client.update_ip_set(
                Scope="REGIONAL",
                Id=AWS_WAF_SET_ID,
                Name="SOC-Blocklist",
                LockToken=token,
                Addresses=existing,
            )
        log.warning(f"[BLOCKED] {ip} via AWS WAF")
        return True

    except Exception as exc:
        log.error(f"AWS WAF block failed for {ip}: {exc}")
        return False


def block_ip(ip: str) -> dict:
    """
    Block a malicious IP using the configured method.
    Returns an action record for audit logging.
    """
    action = {
        "action":     "block_ip",
        "target_ip":  ip,
        "method":     BLOCK_METHOD,
        "timestamp":  datetime.now(timezone.utc).isoformat(),
        "success":    False,
        "dry_run":    DRY_RUN,
    }

    if ip in WHITELIST:
        log.warning(f"IP {ip} is whitelisted — skipping block.")
        action["skipped"] = True
        return action

    if ip in _blocked_ips:
        log.info(f"IP {ip} already blocked this session — skipping.")
        action["already_blocked"] = True
        return action

    success = False
    if BLOCK_METHOD in ("iptables", "both"):
        success = block_ip_iptables(ip) or success
    if BLOCK_METHOD in ("aws_waf", "both"):
        success = block_ip_aws_waf(ip) or success

    if success:
        _blocked_ips.add(ip)
        action["success"] = True

    return action


# ── Endpoint Isolation ───────────────────────────────────────────────────────

def isolate_endpoint(host: str) -> dict:
    """
    Simulate endpoint isolation (in production: call EDR API).
    """
    log.warning(f"[ISOLATE] Endpoint isolation triggered for {host}")
    action = {
        "action":    "isolate_endpoint",
        "target":    host,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "success":   DRY_RUN,   # only "succeeds" in dry run without real EDR
        "note":      "Integrate with CrowdStrike/Carbon Black EDR API in production",
    }
    if DRY_RUN:
        log.info(f"[DRY RUN] Would isolate {host} via EDR API")

    return action


# ── Playbook Execution ────────────────────────────────────────────────────────

PLAYBOOKS = {
    "BRUTE_FORCE": {
        "name":    "SSH Brute-Force Response",
        "steps": [
            "Block source IP immediately",
            "Reset passwords for targeted accounts",
            "Enable MFA on affected accounts",
            "Review audit logs for successful logins from same IP",
            "File incident report",
        ],
    },
    "PORT_SCAN": {
        "name":    "Port Scan Response",
        "steps": [
            "Block source IP at perimeter firewall",
            "Review firewall logs for other suspicious activity from subnet",
            "Notify network team",
            "Update IDS signatures if needed",
        ],
    },
    "MALWARE": {
        "name":    "Malware Incident Response",
        "steps": [
            "Isolate infected host from network",
            "Preserve forensic image before remediation",
            "Submit sample hash to VirusTotal",
            "Eradicate: remove malicious file, restore from clean backup",
            "Recovery: patch vulnerabilities, verify AV definitions",
            "Post-incident review within 48 hours",
        ],
    },
    "UNAUTHORIZED_ACCESS": {
        "name":    "Unauthorized Access Response",
        "steps": [
            "Immediately revoke active session",
            "Lock affected user account pending investigation",
            "Collect login artefacts (IP, UA, commands run)",
            "Notify account owner and HR",
            "Review for lateral movement",
        ],
    },
    "WEB_ATTACK": {
        "name":    "Web Attack Response",
        "steps": [
            "Block source IP at WAF",
            "Review request payload — confirm SQLi/XSS",
            "Check for successful data exfiltration",
            "Patch vulnerable endpoint",
            "Update WAF rules to catch variant patterns",
        ],
    },
}


def run_playbook(alert_type: str, alert: dict) -> dict:
    """Execute the playbook for the given alert type."""
    playbook = PLAYBOOKS.get(alert_type, {
        "name":  "Generic Response",
        "steps": ["Investigate alert", "Contain if confirmed", "Document findings"],
    })

    log.info(f"[PLAYBOOK] Running '{playbook['name']}' for alert {alert.get('alert_id')}")
    for i, step in enumerate(playbook["steps"], 1):
        log.info(f"  Step {i}: {step}")

    return {
        "action":       "playbook_executed",
        "alert_id":     alert.get("alert_id"),
        "playbook_name": playbook["name"],
        "steps":         playbook["steps"],
        "timestamp":    datetime.now(timezone.utc).isoformat(),
    }


# ── Main Response Orchestrator ────────────────────────────────────────────────

def run_automated_response(alert: dict) -> list[dict]:
    """
    Main entry point called by the detection engine.
    Receives an alert dict and dispatches appropriate actions.
    Returns list of action records for audit logging.
    """
    actions  = []
    atype    = alert.get("alert_type", "UNKNOWN")
    severity = alert.get("severity", "low")
    src_ip   = alert.get("src_ip", "")

    log.info(f"[SOAR] Handling {atype} (severity={severity}) from {src_ip}")

    # Always run playbook
    actions.append(run_playbook(atype, alert))

    # Auto-block for high+ severity
    if severity in ("critical", "high") and src_ip:
        actions.append(block_ip(src_ip))

    # Endpoint isolation for malware
    if atype == "MALWARE":
        host = alert.get("src_ip", "unknown-host")
        actions.append(isolate_endpoint(host))

    # Log audit trail
    audit_path = "/var/log/soc-soar-audit.jsonl"
    try:
        with open(audit_path, "a") as f:
            for action in actions:
                f.write(json.dumps(action) + "\n")
    except IOError as exc:
        log.error(f"Failed to write audit log: {exc}")

    return actions


# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="SOC SOAR Engine")
    parser.add_argument("--alert-file", help="Path to alert JSON file")
    parser.add_argument("--block-ip",   help="Manually block an IP")
    parser.add_argument("--dry-run",    action="store_true",
                        help="Simulate actions without executing them")
    args = parser.parse_args()

    if args.dry_run:
        os.environ["SOAR_DRY_RUN"] = "true"

    if args.block_ip:
        result = block_ip(args.block_ip)
        print(json.dumps(result, indent=2))

    elif args.alert_file:
        with open(args.alert_file) as f:
            alert = json.load(f)
        actions = run_automated_response(alert)
        print(json.dumps(actions, indent=2))

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
