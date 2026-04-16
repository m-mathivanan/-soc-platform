# 🚨 SOC Incident Response Playbooks

Structured playbooks for all major incident types. Each follows the
NIST 5-phase framework: Preparation → Detection → Containment → Eradication → Recovery.

---

## Playbook 1: SSH Brute-Force Attack

### Severity: HIGH

### Detection Criteria
- ≥ 5 failed SSH logins from a single IP in 60 seconds
- MITRE: T1110 — Brute Force

### Phase 1 — Preparation
- [ ] SSH login alerting configured in detection engine
- [ ] Firewall rules in place for rate-limiting SSH connections
- [ ] Fail2ban deployed (or equivalent)

### Phase 2 — Detection & Analysis
- [ ] Confirm alert in Kibana: index `soc-alerts-*`, filter `alert_type: BRUTE_FORCE`
- [ ] Identify source IP and targeted username
- [ ] Query AbuseIPDB/VirusTotal for IP reputation
  ```bash
  python3 6-threat-intel/threat_intel.py --ip <ATTACKER_IP>
  ```
- [ ] Check if any login SUCCEEDED after failures (lateral movement risk)
  ```
  Kibana query: tags: "successful_login" AND src_ip: "<ATTACKER_IP>"
  ```
- [ ] Determine targeted account(s)

### Phase 3 — Containment
- [ ] Block source IP immediately
  ```bash
  python3 4-soar/soar_engine.py --block-ip <ATTACKER_IP>
  ```
- [ ] If login succeeded: immediately lock affected account
  ```bash
  passwd -l <username>           # lock account
  pkill -u <username>            # kill active sessions
  ```
- [ ] Revoke any SSH keys associated with the attacker's session

### Phase 4 — Eradication
- [ ] Reset password for targeted account(s)
- [ ] Review `/home/<user>/.ssh/authorized_keys` for unauthorized keys
- [ ] Check for new cron jobs, scripts, or user accounts
  ```bash
  crontab -l -u <username>
  ls -la /home/<username>/
  last <username>
  ```
- [ ] Review bash history
  ```bash
  cat /home/<username>/.bash_history
  ```

### Phase 5 — Recovery
- [ ] Enable MFA for SSH (Google Authenticator / YubiKey)
- [ ] Lower SSH rate limiting threshold
- [ ] Force password rotation for affected accounts
- [ ] File incident report → `5-incident-response/reports/`

### Post-Incident
- [ ] Update detection threshold if needed
- [ ] Share attacker IP with threat intel feed
- [ ] Review last 7 days of auth logs for similar patterns

---

## Playbook 2: Malware Detection

### Severity: CRITICAL

### Detection Criteria
- Endpoint security triggers on file execution or download
- MITRE: T1204 — User Execution

### Phase 1 — Preparation
- [ ] EDR solution deployed on all endpoints
- [ ] Malware hash feed ingested into Elasticsearch
- [ ] Incident response retainer in place

### Phase 2 — Detection & Analysis
- [ ] Confirm alert in Kibana: `event: malware_detected`
- [ ] Identify: host, file path, hash, process, user
- [ ] Submit hash to VirusTotal
  ```bash
  python3 6-threat-intel/threat_intel.py --hash <FILE_HASH>
  ```
- [ ] Determine: delivery method (email attachment? drive-by download? supply chain?)
- [ ] Assess blast radius: check other hosts for same hash

### Phase 3 — Containment
- [ ] **Immediately isolate host from network** (pull cable / disable NIC / EDR isolation)
- [ ] Block C2 IP/domain at firewall
- [ ] Preserve forensic image BEFORE any changes
  ```bash
  # On an isolated host:
  dd if=/dev/sda | gzip > /mnt/evidence/$(hostname)-$(date +%Y%m%d).img.gz
  ```
- [ ] Collect volatile data (running processes, network connections)
  ```bash
  ps aux > /mnt/evidence/processes.txt
  netstat -antp > /mnt/evidence/connections.txt
  ```

### Phase 4 — Eradication
- [ ] Remove malicious file(s)
- [ ] Identify and remove persistence mechanisms
  - Crontabs, systemd services, ~/.bashrc, /etc/rc.local
- [ ] Patch the vulnerability that allowed execution
- [ ] Full AV scan with updated definitions

### Phase 5 — Recovery
- [ ] Restore host from known-good backup (preferred) OR rebuild
- [ ] Verify system integrity (AIDE / Tripwire)
- [ ] Monitor host for 72 hours post-recovery
- [ ] Validate AV signature update

---

## Playbook 3: Port Scan / Reconnaissance

### Severity: MEDIUM

### Detection Criteria
- Single IP probes ≥ 20 unique ports in 30 seconds
- MITRE: T1046 — Network Service Discovery

### Phase 2 — Detection & Analysis
- [ ] Confirm alert in Kibana: `event: port_scan_probe`
- [ ] Identify scan type: SYN scan? Full connect? UDP?
- [ ] Check if scanner IP has existing failed logins (combined recon + brute-force)
- [ ] Query AbuseIPDB for IP reputation

### Phase 3 — Containment
- [ ] Block source IP at perimeter firewall
  ```bash
  python3 4-soar/soar_engine.py --block-ip <SCANNER_IP>
  ```
- [ ] Enable port-scan detection on IDS (Snort/Suricata rule 1:469)

### Phase 4 — Eradication
- [ ] Review which ports are open and close any unnecessary services
  ```bash
  ss -tlnp    # listening ports
  ```
- [ ] Update firewall default-deny policy

---

## Playbook 4: Unauthorized Web Access (SQLi / XSS)

### Severity: HIGH

### Detection Criteria
- SQL injection patterns in request URL/body
- MITRE: T1190 — Exploit Public-Facing Application

### Phase 2 — Detection & Analysis
- [ ] Review full request in Kibana (URL, payload, response code)
- [ ] Check if attack was successful (response_code: 200 with large response body)
- [ ] Identify if attacker retrieved any data (check DB query logs)

### Phase 3 — Containment
- [ ] Block IP at WAF
  ```bash
  python3 4-soar/soar_engine.py --block-ip <ATTACKER_IP>
  ```
- [ ] If data breach: follow GDPR/HIPAA notification procedures

### Phase 4 — Eradication
- [ ] Patch vulnerable parameter (parameterised queries / input validation)
- [ ] Update WAF rules to catch variants
- [ ] Remove any web shells that may have been uploaded

---

## Incident Report Template

File reports at `5-incident-response/reports/INC-YYYY-MM-DD-NNN.md`

```markdown
# Incident Report: INC-2024-01-15-001

**Date/Time:**     2024-01-15 14:32 UTC
**Detected By:**   SOC Detection Engine (BRUTE_FORCE rule)
**Severity:**      HIGH
**Status:**        RESOLVED

## Summary
SSH brute-force attack from 185.220.101.42 targeting 'root' account.
42 failed attempts in 60 seconds; one successful login detected.

## Timeline
- 14:32 UTC — First failed login attempt
- 14:33 UTC — BRUTE_FORCE alert triggered
- 14:33 UTC — SOAR blocked 185.220.101.42 via iptables
- 14:35 UTC — Root account locked
- 14:40 UTC — Forensic review commenced
- 15:00 UTC — No evidence of lateral movement
- 15:30 UTC — Password reset, MFA enabled

## Impact
- Account 'root' temporarily compromised (10 minutes)
- No data exfiltration detected

## Root Cause
Root SSH login enabled with password authentication.

## Remediation
1. Disabled root SSH login (PermitRootLogin no)
2. Required key-based auth only
3. Enabled MFA for all SSH

## Lessons Learned
- Root SSH with password should be disabled at provisioning
- Add MFA enforcement to hardening checklist
```
