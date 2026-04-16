#!/usr/bin/env python3
"""
SOC Alert Manager
-----------------
Sends security alerts via Email, Slack, and SMS.
Called by the detection engine for every new alert.

Usage (standalone):
    python3 alerter.py --test          # send test alert on all channels
    python3 alerter.py --severity high # send test alert, high severity
"""

import argparse
import json
import logging
import os
import smtplib
import sys
import time
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text      import MIMEText
from typing               import Optional

import requests
from dotenv import load_dotenv

load_dotenv()

log = logging.getLogger("soc.alerter")
if not log.handlers:
    logging.basicConfig(
        level  = logging.INFO,
        format = "%(asctime)s [%(levelname)s] ALERT — %(message)s",
        stream = sys.stdout,
    )

# ── Config ─────────────────────────────────────────────────────────────────
SMTP_HOST       = os.getenv("SMTP_HOST",      "smtp.gmail.com")
SMTP_PORT       = int(os.getenv("SMTP_PORT",  587))
SMTP_USER       = os.getenv("SMTP_USER",      "")
SMTP_PASSWORD   = os.getenv("SMTP_PASSWORD",  "")
ALERT_RECIPIENT = os.getenv("ALERT_RECIPIENT","")

SLACK_WEBHOOK   = os.getenv("SLACK_WEBHOOK_URL", "")
SLACK_CHANNEL   = os.getenv("SLACK_CHANNEL",     "#soc-alerts")

TWILIO_SID      = os.getenv("TWILIO_ACCOUNT_SID", "")
TWILIO_TOKEN    = os.getenv("TWILIO_AUTH_TOKEN",  "")
TWILIO_FROM     = os.getenv("TWILIO_FROM_NUMBER", "")
TWILIO_TO       = os.getenv("TWILIO_TO_NUMBER",   "")

# Severity → colour (for Slack)
SEVERITY_COLORS = {
    "critical": "#8B0000",
    "high":     "#E25822",
    "medium":   "#E2B022",
    "low":      "#22A7E2",
}

SEVERITY_EMOJI = {
    "critical": ":red_circle:",
    "high":     ":orange_circle:",
    "medium":   ":yellow_circle:",
    "low":      ":blue_circle:",
}

# Only send SMS for critical/high
SMS_SEVERITIES = {"critical", "high"}


# ── Email ─────────────────────────────────────────────────────────────────────

def _build_html_email(alert: dict) -> str:
    sev = alert.get("severity", "low")
    color = SEVERITY_COLORS.get(sev, "#888")
    return f"""
<html><body style="font-family: Arial, sans-serif; padding: 24px; background: #f8f8f8;">
  <div style="max-width: 600px; margin: 0 auto; background: white;
              border-radius: 8px; border: 1px solid #ddd; overflow: hidden;">

    <div style="background: {color}; padding: 16px 24px; color: white;">
      <h2 style="margin: 0; font-size: 18px;">
        🚨 SOC Alert — {alert.get('alert_type', 'UNKNOWN')}
      </h2>
      <p style="margin: 4px 0 0; font-size: 13px; opacity: 0.85;">
        Severity: {sev.upper()} &nbsp;|&nbsp; ID: {alert.get('alert_id', 'N/A')}
      </p>
    </div>

    <div style="padding: 24px;">
      <table style="width: 100%; border-collapse: collapse; font-size: 14px;">
        <tr>
          <td style="color: #666; padding: 8px 0; width: 160px;">Description</td>
          <td style="font-weight: bold;">{alert.get('description', '')}</td>
        </tr>
        <tr>
          <td style="color: #666; padding: 8px 0;">Source IP</td>
          <td>{alert.get('src_ip', 'N/A')}</td>
        </tr>
        <tr>
          <td style="color: #666; padding: 8px 0;">Target</td>
          <td>{alert.get('target', 'N/A')}</td>
        </tr>
        <tr>
          <td style="color: #666; padding: 8px 0;">MITRE Technique</td>
          <td>{alert.get('mitre_tech', 'N/A')}</td>
        </tr>
        <tr>
          <td style="color: #666; padding: 8px 0;">Timestamp</td>
          <td>{alert.get('timestamp', 'N/A')}</td>
        </tr>
        <tr>
          <td style="color: #666; padding: 8px 0;">Recommended Action</td>
          <td style="color: {color}; font-weight: bold;">
            {alert.get('recommended_action', 'Investigate immediately.')}
          </td>
        </tr>
      </table>

      <hr style="border: none; border-top: 1px solid #eee; margin: 20px 0;">

      <h4 style="color: #333; margin-bottom: 8px;">Evidence</h4>
      <pre style="background: #f4f4f4; padding: 12px; border-radius: 4px;
                  font-size: 12px; overflow-x: auto;">{json.dumps(alert.get('evidence', {}), indent=2)}</pre>
    </div>

    <div style="background: #f8f8f8; padding: 12px 24px; font-size: 12px; color: #888;
                border-top: 1px solid #eee;">
      SOC Platform — Auto-generated alert. Do not reply to this email.
    </div>
  </div>
</body></html>
"""


def send_email(alert: dict) -> bool:
    if not all([SMTP_USER, SMTP_PASSWORD, ALERT_RECIPIENT]):
        log.warning("Email config incomplete — skipping email alert.")
        return False

    msg = MIMEMultipart("alternative")
    msg["Subject"] = (
        f"[SOC {alert.get('severity','?').upper()}] "
        f"{alert.get('alert_type','ALERT')} — {alert.get('src_ip','?')}"
    )
    msg["From"] = SMTP_USER
    msg["To"]   = ALERT_RECIPIENT

    msg.attach(MIMEText(_build_html_email(alert), "html"))

    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
            server.ehlo()
            server.starttls()
            server.login(SMTP_USER, SMTP_PASSWORD)
            server.sendmail(SMTP_USER, ALERT_RECIPIENT, msg.as_string())
        log.info(f"Email alert sent to {ALERT_RECIPIENT}")
        return True
    except Exception as exc:
        log.error(f"Email send failed: {exc}")
        return False


# ── Slack ─────────────────────────────────────────────────────────────────────

def send_slack(alert: dict) -> bool:
    if not SLACK_WEBHOOK:
        log.warning("Slack webhook not configured — skipping Slack alert.")
        return False

    sev   = alert.get("severity", "low")
    color = SEVERITY_COLORS.get(sev, "#888")
    emoji = SEVERITY_EMOJI.get(sev, ":white_circle:")

    payload = {
        "channel":    SLACK_CHANNEL,
        "username":   "SOC Bot",
        "icon_emoji": ":shield:",
        "attachments": [
            {
                "color": color,
                "blocks": [
                    {
                        "type": "header",
                        "text": {
                            "type": "plain_text",
                            "text": f"{emoji} {alert.get('alert_type')} — {sev.upper()}",
                        },
                    },
                    {
                        "type": "section",
                        "fields": [
                            {"type": "mrkdwn", "text": f"*Description*\n{alert.get('description')}"},
                            {"type": "mrkdwn", "text": f"*Source IP*\n`{alert.get('src_ip')}`"},
                            {"type": "mrkdwn", "text": f"*Target*\n{alert.get('target')}"},
                            {"type": "mrkdwn", "text": f"*MITRE*\n{alert.get('mitre_tech')}"},
                        ],
                    },
                    {
                        "type": "section",
                        "text": {
                            "type": "mrkdwn",
                            "text": f"*Recommended Action:* {alert.get('recommended_action')}",
                        },
                    },
                    {
                        "type": "context",
                        "elements": [
                            {"type": "mrkdwn",
                             "text": f"Alert ID: `{alert.get('alert_id')}` | {alert.get('timestamp')}"},
                        ],
                    },
                ],
            }
        ],
    }

    try:
        resp = requests.post(SLACK_WEBHOOK, json=payload, timeout=10)
        resp.raise_for_status()
        log.info(f"Slack alert sent to {SLACK_CHANNEL}")
        return True
    except Exception as exc:
        log.error(f"Slack alert failed: {exc}")
        return False


# ── SMS (Twilio) ──────────────────────────────────────────────────────────────

def send_sms(alert: dict) -> bool:
    if alert.get("severity") not in SMS_SEVERITIES:
        return False   # only critical/high get SMS
    if not all([TWILIO_SID, TWILIO_TOKEN, TWILIO_FROM, TWILIO_TO]):
        log.warning("Twilio config incomplete — skipping SMS alert.")
        return False

    body = (
        f"SOC ALERT [{alert.get('severity','?').upper()}] "
        f"{alert.get('alert_type')} from {alert.get('src_ip')}. "
        f"Action: {alert.get('recommended_action','Investigate.')[:80]}"
    )

    try:
        resp = requests.post(
            f"https://api.twilio.com/2010-04-01/Accounts/{TWILIO_SID}/Messages.json",
            auth=(TWILIO_SID, TWILIO_TOKEN),
            data={"From": TWILIO_FROM, "To": TWILIO_TO, "Body": body},
            timeout=10,
        )
        resp.raise_for_status()
        log.info(f"SMS alert sent to {TWILIO_TO}")
        return True
    except Exception as exc:
        log.error(f"SMS send failed: {exc}")
        return False


# ── Main dispatcher ───────────────────────────────────────────────────────────

def send_alert(alert: dict) -> dict:
    """Send alert on all configured channels. Returns channel success status."""
    results = {
        "email": send_email(alert),
        "slack": send_slack(alert),
        "sms":   send_sms(alert),
    }
    log.info(f"Alert {alert.get('alert_id')} dispatch: {results}")
    return results


# ── CLI ───────────────────────────────────────────────────────────────────────

def _make_test_alert(severity: str = "high") -> dict:
    return {
        "alert_id":    "ALT-TEST-0001",
        "alert_type":  "BRUTE_FORCE",
        "severity":    severity,
        "description": f"TEST: 42 failed SSH logins from 185.220.101.42 in 60s",
        "src_ip":      "185.220.101.42",
        "target":      "SSH (port 22)",
        "timestamp":   datetime.utcnow().isoformat() + "Z",
        "evidence":    {"failed_attempts": 42},
        "mitre_tactic": "TA0006 — Credential Access",
        "mitre_tech":   "T1110 — Brute Force",
        "recommended_action": "Block IP 185.220.101.42 immediately.",
    }


def main():
    parser = argparse.ArgumentParser(description="SOC Alert Manager")
    parser.add_argument("--test",     action="store_true")
    parser.add_argument("--severity", default="high",
                        choices=["critical", "high", "medium", "low"])
    args = parser.parse_args()

    if args.test:
        alert   = _make_test_alert(args.severity)
        results = send_alert(alert)
        print(json.dumps(results, indent=2))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
