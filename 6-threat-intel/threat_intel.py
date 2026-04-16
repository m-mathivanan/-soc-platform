#!/usr/bin/env python3
"""
SOC Threat Intelligence Enrichment
------------------------------------
Enriches IP addresses and file hashes using:
  • AbuseIPDB  — IP reputation & abuse confidence score
  • VirusTotal — File hash & URL reputation

Usage:
    python3 threat_intel.py --ip 185.220.101.42
    python3 threat_intel.py --hash d41d8cd98f00b204e9800998ecf8427e
    python3 threat_intel.py --url https://suspicious-site.example.com
"""

import argparse
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from functools import lru_cache

import requests
from dotenv import load_dotenv

load_dotenv()

log = logging.getLogger("soc.threat_intel")
if not log.handlers:
    logging.basicConfig(
        level  = logging.INFO,
        format = "%(asctime)s [%(levelname)s] TI — %(message)s",
        stream = sys.stdout,
    )

# ── Config ─────────────────────────────────────────────────────────────────
VT_API_KEY        = os.getenv("VIRUSTOTAL_API_KEY", "")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY",  "")
REQUEST_TIMEOUT   = 15
RATE_LIMIT_SLEEP  = 1.0   # seconds between API calls (free tier)

VT_BASE       = "https://www.virustotal.com/api/v3"
ABUSEIPDB_BASE = "https://api.abuseipdb.com/api/v2"


# ── AbuseIPDB ─────────────────────────────────────────────────────────────────

def enrich_ip_abuseipdb(ip: str) -> dict:
    """
    Query AbuseIPDB for IP reputation.
    Returns a standardised enrichment dict.
    """
    if not ABUSEIPDB_API_KEY:
        return {"source": "abuseipdb", "error": "API key not configured"}

    try:
        resp = requests.get(
            f"{ABUSEIPDB_BASE}/check",
            headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": True},
            timeout=REQUEST_TIMEOUT,
        )
        resp.raise_for_status()
        data = resp.json().get("data", {})

        result = {
            "source":               "abuseipdb",
            "ip":                   ip,
            "abuse_confidence_pct": data.get("abuseConfidenceScore", 0),
            "country":              data.get("countryCode", "Unknown"),
            "isp":                  data.get("isp", "Unknown"),
            "domain":               data.get("domain", ""),
            "total_reports":        data.get("totalReports", 0),
            "last_reported":        data.get("lastReportedAt", ""),
            "usage_type":           data.get("usageType", ""),
            "is_tor":               data.get("isTor", False),
            "is_malicious":         data.get("abuseConfidenceScore", 0) >= 50,
            "queried_at":           datetime.now(timezone.utc).isoformat(),
        }

        time.sleep(RATE_LIMIT_SLEEP)
        log.info(f"AbuseIPDB [{ip}]: confidence={result['abuse_confidence_pct']}%, "
                 f"country={result['country']}, reports={result['total_reports']}")
        return result

    except requests.HTTPError as exc:
        log.error(f"AbuseIPDB HTTP error for {ip}: {exc}")
        return {"source": "abuseipdb", "ip": ip, "error": str(exc)}
    except Exception as exc:
        log.error(f"AbuseIPDB query failed for {ip}: {exc}")
        return {"source": "abuseipdb", "ip": ip, "error": str(exc)}


# ── VirusTotal ────────────────────────────────────────────────────────────────

def enrich_ip_virustotal(ip: str) -> dict:
    """Query VirusTotal for IP address reputation."""
    if not VT_API_KEY:
        return {"source": "virustotal", "error": "API key not configured"}

    try:
        resp = requests.get(
            f"{VT_BASE}/ip_addresses/{ip}",
            headers={"x-apikey": VT_API_KEY},
            timeout=REQUEST_TIMEOUT,
        )
        resp.raise_for_status()
        attrs  = resp.json().get("data", {}).get("attributes", {})
        stats  = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        total     = sum(stats.values()) or 1

        result = {
            "source":         "virustotal",
            "ip":             ip,
            "malicious":      malicious,
            "suspicious":     stats.get("suspicious", 0),
            "harmless":       stats.get("harmless", 0),
            "undetected":     stats.get("undetected", 0),
            "total_engines":  total,
            "detection_rate": f"{malicious}/{total}",
            "country":        attrs.get("country", "Unknown"),
            "asn":            attrs.get("asn", ""),
            "as_owner":       attrs.get("as_owner", ""),
            "is_malicious":   malicious >= 3,
            "queried_at":     datetime.now(timezone.utc).isoformat(),
        }

        time.sleep(RATE_LIMIT_SLEEP)
        log.info(f"VirusTotal [{ip}]: {result['detection_rate']} engines flagged malicious")
        return result

    except requests.HTTPError as exc:
        log.error(f"VirusTotal HTTP error for {ip}: {exc}")
        return {"source": "virustotal", "ip": ip, "error": str(exc)}
    except Exception as exc:
        log.error(f"VirusTotal query failed for {ip}: {exc}")
        return {"source": "virustotal", "ip": ip, "error": str(exc)}


def enrich_hash_virustotal(file_hash: str) -> dict:
    """Query VirusTotal for file hash reputation."""
    if not VT_API_KEY:
        return {"source": "virustotal", "error": "API key not configured"}

    try:
        resp = requests.get(
            f"{VT_BASE}/files/{file_hash}",
            headers={"x-apikey": VT_API_KEY},
            timeout=REQUEST_TIMEOUT,
        )
        resp.raise_for_status()
        attrs  = resp.json().get("data", {}).get("attributes", {})
        stats  = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        total     = sum(stats.values()) or 1

        result = {
            "source":         "virustotal",
            "hash":           file_hash,
            "name":           (attrs.get("meaningful_name") or
                               attrs.get("names", ["unknown"])[0]),
            "malicious":      malicious,
            "suspicious":     stats.get("suspicious", 0),
            "harmless":       stats.get("harmless", 0),
            "total_engines":  total,
            "detection_rate": f"{malicious}/{total}",
            "file_type":      attrs.get("type_description", ""),
            "file_size":      attrs.get("size", 0),
            "first_seen":     attrs.get("first_submission_date", ""),
            "last_seen":      attrs.get("last_analysis_date", ""),
            "is_malicious":   malicious >= 5,
            "queried_at":     datetime.now(timezone.utc).isoformat(),
        }

        time.sleep(RATE_LIMIT_SLEEP)
        log.info(f"VirusTotal [hash {file_hash[:16]}...]: {result['detection_rate']} malicious")
        return result

    except requests.HTTPError as exc:
        if exc.response.status_code == 404:
            log.info(f"Hash {file_hash} not found in VirusTotal")
            return {"source": "virustotal", "hash": file_hash, "known": False}
        log.error(f"VirusTotal HTTP error for hash: {exc}")
        return {"source": "virustotal", "hash": file_hash, "error": str(exc)}
    except Exception as exc:
        log.error(f"VirusTotal query failed for hash: {exc}")
        return {"source": "virustotal", "hash": file_hash, "error": str(exc)}


# ── Combined enrichment ────────────────────────────────────────────────────────

def enrich_ip(ip: str) -> dict:
    """
    Enrich an IP using all available sources.
    Returns a combined report with a threat_score (0–100).
    """
    report = {
        "ip":         ip,
        "sources":    {},
        "summary":    {},
        "queried_at": datetime.now(timezone.utc).isoformat(),
    }

    # Query both sources
    abuse = enrich_ip_abuseipdb(ip)
    vt    = enrich_ip_virustotal(ip)
    report["sources"]["abuseipdb"]  = abuse
    report["sources"]["virustotal"] = vt

    # Build summary
    abuse_score = abuse.get("abuse_confidence_pct", 0)
    vt_malicious = vt.get("malicious", 0)

    threat_score = min(100, int(abuse_score * 0.6 + vt_malicious * 10))
    is_malicious = abuse.get("is_malicious", False) or vt.get("is_malicious", False)

    report["summary"] = {
        "threat_score":   threat_score,
        "is_malicious":   is_malicious,
        "country":        abuse.get("country") or vt.get("country", "Unknown"),
        "isp":            abuse.get("isp", ""),
        "is_tor":         abuse.get("is_tor", False),
        "recommendation": (
            "BLOCK immediately" if threat_score >= 70
            else "MONITOR closely"  if threat_score >= 30
            else "LOW risk"
        ),
    }

    log.info(f"Enrichment complete for {ip}: "
             f"threat_score={threat_score}, malicious={is_malicious}")
    return report


# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="SOC Threat Intelligence")
    parser.add_argument("--ip",   help="IP address to enrich")
    parser.add_argument("--hash", help="File hash (MD5/SHA256) to check")
    parser.add_argument("--demo", action="store_true",
                        help="Show demo output with known-bad IP")
    args = parser.parse_args()

    if args.demo:
        # Demo with Cloudflare DNS (benign) — shows the schema
        demo_ip = "1.1.1.1"
        print(f"\nDemo enrichment for {demo_ip} (Cloudflare DNS — expect benign):\n")
        result = enrich_ip(demo_ip)
        print(json.dumps(result, indent=2))
        return

    if args.ip:
        result = enrich_ip(args.ip)
        print(json.dumps(result, indent=2))

    elif args.hash:
        result = enrich_hash_virustotal(args.hash)
        print(json.dumps(result, indent=2))

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
