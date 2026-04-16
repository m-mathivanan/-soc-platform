# 📘 SOC Platform — Complete Setup Guide

## Table of Contents
1. Prerequisites
2. Quick Start (Docker — 10 minutes)
3. Manual Installation (ELK + Python)
4. AWS EC2 Deployment
5. Configuring Alert Channels
6. Running Attack Simulations
7. Using the Dashboard
8. Troubleshooting

---

## 1. Prerequisites

| Item | Minimum | Recommended |
|------|---------|-------------|
| RAM  | 4 GB    | 8 GB        |
| CPU  | 2 cores | 4 cores     |
| Disk | 20 GB   | 50 GB       |
| OS   | Ubuntu 20.04+ | Ubuntu 22.04 |

**Software required:**
- Docker 24+ and Docker Compose v2+
- Python 3.9+
- Git

```bash
# Install Docker
curl -fsSL https://get.docker.com | sh

# Install Python deps
pip3 install -r 9-deployment/docker/requirements.txt
```

---

## 2. Quick Start (Docker)

```bash
# Step 1: Clone the project
git clone <repo-url>
cd soc-project

# Step 2: Set up environment
cp .env.example .env
nano .env          # Add your API keys (Slack, email, VirusTotal, AbuseIPDB)

# Step 3: Set kernel parameter (required for Elasticsearch)
sudo sysctl -w vm.max_map_count=262144

# Step 4: Start all services
cd 9-deployment/docker
docker-compose up -d

# Step 5: Verify services are running
docker-compose ps

# Step 6: Open Kibana
open http://localhost:5601
# Username: elastic
# Password: changeme (or value in .env)
```

**Expected output after `docker-compose ps`:**
```
NAME                   STATUS          PORTS
soc-elasticsearch      healthy         0.0.0.0:9200->9200/tcp
soc-kibana             healthy         0.0.0.0:5601->5601/tcp
soc-logstash           running         0.0.0.0:5044->5044/tcp
soc-filebeat           running
soc-detection-engine   running
```

---

## 3. Manual Installation (No Docker)

### 3.1 Install Elasticsearch

```bash
# Import GPG key
wget -qO - https://artifacts.elastic.co/GPG-KEY-elasticsearch | sudo gpg --dearmor -o /usr/share/keyrings/elasticsearch-keyring.gpg

# Add repo
echo "deb [signed-by=/usr/share/keyrings/elasticsearch-keyring.gpg] https://artifacts.elastic.co/packages/8.x/apt stable main" | sudo tee /etc/apt/sources.list.d/elastic-8.x.list

# Install
sudo apt-get update
sudo apt-get install elasticsearch kibana logstash filebeat -y

# Start services
sudo systemctl enable --now elasticsearch kibana logstash
```

### 3.2 Configure Logstash

```bash
# Copy pipeline
sudo cp 1-log-collection/logstash/pipeline.conf /etc/logstash/conf.d/soc.conf
sudo systemctl restart logstash
```

### 3.3 Configure Filebeat

```bash
sudo cp 1-log-collection/filebeat/filebeat.yml /etc/filebeat/filebeat.yml
sudo systemctl restart filebeat
```

### 3.4 Start Detection Engine

```bash
cd soc-project
pip3 install -r 9-deployment/docker/requirements.txt

# Test first
python3 3-detection/detection_engine.py --test

# Run continuously
python3 3-detection/detection_engine.py
```

---

## 4. AWS EC2 Deployment

### Recommended Instance: t3.large (2 vCPU, 8 GB RAM)

```bash
# 1. Launch EC2 with Ubuntu 22.04 AMI
# 2. Security Group: open ports 22, 5601, 9200, 5044

# 3. Copy project to EC2
scp -r soc-project/ ubuntu@<EC2_IP>:/tmp/

# 4. SSH in and run setup
ssh ubuntu@<EC2_IP>
sudo bash /tmp/soc-project/9-deployment/aws/setup_aws_ec2.sh
```

See `9-deployment/aws/setup_aws_ec2.sh` for the full automated setup.

---

## 5. Configuring Alert Channels

### Email (Gmail)

1. Enable 2FA on your Gmail account
2. Generate an App Password at https://myaccount.google.com/apppasswords
3. Set in `.env`:
   ```
   SMTP_USER=you@gmail.com
   SMTP_PASSWORD=your_app_password
   ALERT_RECIPIENT=soc-team@company.com
   ```

### Slack

1. Create a Slack app at https://api.slack.com/apps
2. Add "Incoming Webhooks" feature
3. Copy webhook URL to `.env`:
   ```
   SLACK_WEBHOOK_URL=https://hooks.slack.com/services/XXX/YYY/ZZZ
   ```

### Test alerts

```bash
python3 7-alerting/alerter.py --test --severity critical
```

---

## 6. Running Attack Simulations

All simulations are **completely safe** — they only write log entries.

```bash
# Generate logs for ALL scenarios
python3 8-attack-simulation/attack_simulator.py --scenario full

# Individual scenarios
python3 8-attack-simulation/attack_simulator.py --scenario brute_force
python3 8-attack-simulation/attack_simulator.py --scenario port_scan
python3 8-attack-simulation/attack_simulator.py --scenario malware
python3 8-attack-simulation/attack_simulator.py --scenario web_attack
```

**What to expect:**
- Logs appear in `/var/log/soc-sim/`
- Filebeat ships logs to Elasticsearch (within ~30s)
- Detection engine triggers alerts (within 30s poll cycle)
- Kibana dashboard updates in real time
- Slack/email alerts sent for HIGH/CRITICAL events

---

## 7. Using the Dashboard

### Import the Dashboard

1. Open Kibana: http://localhost:5601
2. Go to **Stack Management → Saved Objects**
3. Click **Import** → select `2-siem/kibana/soc_dashboard.ndjson`

### Create Index Patterns (if needed)

1. Go to **Stack Management → Data Views**
2. Create:
   - `soc-logs-*` (timestamp: `@timestamp`)
   - `soc-alerts-*` (timestamp: `@timestamp`)

### Useful Kibana Queries

```
# All failed logins in last hour
tags: "failed_login" AND @timestamp >= "now-1h"

# High/critical alerts
severity: "high" OR severity: "critical"

# Events from a specific IP
src_ip: "185.220.101.42"

# Brute-force attacks only
alert_type: "BRUTE_FORCE"

# All web attacks with SQLi pattern
tags: "possible_injection"
```

---

## 8. Troubleshooting

### Elasticsearch won't start

```bash
# Check logs
docker logs soc-elasticsearch

# Common fix: vm.max_map_count
sudo sysctl -w vm.max_map_count=262144

# Check memory
free -m    # Need at least 2GB free
```

### Logstash not parsing logs

```bash
# Test pipeline config
/usr/share/logstash/bin/logstash -t -f /etc/logstash/conf.d/soc.conf

# Check Logstash logs
docker logs soc-logstash
```

### Detection engine not finding events

```bash
# Verify data in Elasticsearch
curl -u elastic:changeme http://localhost:9200/soc-logs-auth-*/_count

# Check detection engine logs
tail -f /var/log/soc-detection.log

# Run in test mode
python3 3-detection/detection_engine.py --test
```

### Kibana login issues

Default credentials: `elastic` / `changeme`

To reset the password:
```bash
docker exec -it soc-elasticsearch \
  /usr/share/elasticsearch/bin/elasticsearch-reset-password -u elastic -i
```

---

## Architecture Notes

```
Logs → Filebeat → Logstash (parse/enrich) → Elasticsearch (index)
                                                ↓
                                       Detection Engine (poll every 30s)
                                                ↓
                                     Alert Manager (Email/Slack/SMS)
                                                ↓
                                       SOAR Engine (block IP / playbook)
                                                ↓
                                    Kibana Dashboard (visualise)
```

Each component is independently deployable and replaceable.
The Python services communicate with Elasticsearch via REST API,
making it easy to swap Splunk or OpenSearch as the backend.
