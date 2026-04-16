# 🛡️ SOC Platform — Security Operations Center

A complete, production-grade Security Operations Center built with ELK Stack,
Python automation, and real-world threat detection. Beginner-friendly setup
with industry-level implementation.

---

## 📁 Project Structure

```
soc-project/
├── 1-log-collection/       # Filebeat, Logstash configs + log generators
├── 2-siem/                 # Elasticsearch & Kibana configuration
├── 3-detection/            # Python threat detection engine
├── 4-soar/                 # Automation & response scripts
├── 5-incident-response/    # IR playbooks & workflows
├── 6-threat-intel/         # VirusTotal & AbuseIPDB integration
├── 7-alerting/             # Email, Slack, SMS alert scripts
├── 8-attack-simulation/    # Safe attack simulation scripts
├── 9-deployment/           # Docker & AWS deployment
└── 10-docs/                # Architecture, guides, screenshots
```

---

## 🚀 Quick Start (Docker — 10 minutes)

```bash
# 1. Clone the project
git clone <your-repo-url>
cd soc-project

# 2. Set your API keys
cp .env.example .env
nano .env   # fill in your keys

# 3. Launch everything
cd 9-deployment/docker
docker-compose up -d

# 4. Open the SOC Dashboard
open http://localhost:5601
```

---

## 📦 Requirements

- Docker + Docker Compose
- Python 3.9+
- 4 GB RAM minimum (8 GB recommended)
- Linux/macOS/WSL2

---

## 🔑 API Keys Needed

| Service     | Purpose                 | Free Tier |
|-------------|-------------------------|-----------|
| VirusTotal  | File/IP reputation      | Yes       |
| AbuseIPDB   | Malicious IP lookup     | Yes       |
| SendGrid    | Email alerts            | Yes       |
| Slack       | Slack alerts (webhook)  | Yes       |

---

## 📘 Documentation

See `10-docs/SETUP_GUIDE.md` for full walkthrough.
