#!/bin/bash
# ─────────────────────────────────────────────────────────────────────────────
#  SOC Platform — AWS EC2 Deployment Script
#  Tested on Ubuntu 22.04 LTS (t3.large or larger recommended)
#
#  Usage:
#    chmod +x setup_aws_ec2.sh
#    ./setup_aws_ec2.sh
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

COLOR_GREEN='\033[0;32m'
COLOR_YELLOW='\033[1;33m'
COLOR_RED='\033[0;31m'
NC='\033[0m'

info()    { echo -e "${COLOR_GREEN}[INFO]${NC} $*"; }
warning() { echo -e "${COLOR_YELLOW}[WARN]${NC} $*"; }
error()   { echo -e "${COLOR_RED}[ERROR]${NC} $*"; exit 1; }

# ── Preflight ─────────────────────────────────────────────────────────────────
info "SOC Platform — EC2 Setup Starting"
[[ "$(id -u)" -eq 0 ]] || error "Run as root: sudo bash setup_aws_ec2.sh"
[[ $(free -m | awk '/^Mem:/{print $2}') -ge 3500 ]] || warning "Low RAM. t3.large (8GB) recommended."

# ── System Update ─────────────────────────────────────────────────────────────
info "Updating system packages..."
apt-get update -qq
apt-get upgrade -y -qq
apt-get install -y -qq \
    curl wget git unzip \
    python3 python3-pip python3-venv \
    iptables iptables-persistent \
    net-tools htop jq

# ── Docker ────────────────────────────────────────────────────────────────────
if ! command -v docker &>/dev/null; then
    info "Installing Docker..."
    curl -fsSL https://get.docker.com | sh
    usermod -aG docker ubuntu || true
    systemctl enable --now docker
else
    info "Docker already installed: $(docker --version)"
fi

if ! command -v docker-compose &>/dev/null; then
    info "Installing Docker Compose..."
    curl -SL https://github.com/docker/compose/releases/latest/download/docker-compose-linux-x86_64 \
         -o /usr/local/bin/docker-compose
    chmod +x /usr/local/bin/docker-compose
fi

# ── Kernel tuning for Elasticsearch ──────────────────────────────────────────
info "Tuning kernel parameters for Elasticsearch..."
sysctl -w vm.max_map_count=262144
echo "vm.max_map_count=262144" >> /etc/sysctl.conf
ulimit -n 65536

# ── Firewall ──────────────────────────────────────────────────────────────────
info "Configuring firewall rules..."
# Allow SSH, Kibana, Elasticsearch (restrict ES to localhost in prod!)
iptables -I INPUT -p tcp --dport 22   -j ACCEPT
iptables -I INPUT -p tcp --dport 5601 -j ACCEPT    # Kibana
iptables -I INPUT -p tcp --dport 9200 -j ACCEPT    # Elasticsearch (open for lab)
iptables -I INPUT -p tcp --dport 5044 -j ACCEPT    # Logstash beats
iptables-save > /etc/iptables/rules.v4

warning "In production: restrict port 9200 to localhost only!"

# ── Clone / Copy Project ──────────────────────────────────────────────────────
PROJECT_DIR="/opt/soc-platform"
if [[ ! -d "$PROJECT_DIR" ]]; then
    info "Setting up project directory at $PROJECT_DIR..."
    mkdir -p "$PROJECT_DIR"
    cp -r /tmp/soc-project/* "$PROJECT_DIR/" 2>/dev/null || true
else
    info "Project directory already exists at $PROJECT_DIR"
fi

cd "$PROJECT_DIR"

# ── Environment Variables ─────────────────────────────────────────────────────
if [[ ! -f "$PROJECT_DIR/.env" ]]; then
    info "Creating .env from template..."
    cp .env.example .env
    warning "Edit $PROJECT_DIR/.env to add your API keys before starting!"
    warning "  nano $PROJECT_DIR/.env"
fi

# ── Python Virtual Environment ────────────────────────────────────────────────
info "Setting up Python virtual environment..."
python3 -m venv /opt/soc-venv
/opt/soc-venv/bin/pip install -q --upgrade pip
/opt/soc-venv/bin/pip install -q -r 9-deployment/docker/requirements.txt

# ── Systemd Services ──────────────────────────────────────────────────────────
info "Creating systemd service for SOC detection engine..."
cat > /etc/systemd/system/soc-detection.service << 'EOF'
[Unit]
Description=SOC Detection Engine
After=network.target docker.service
Requires=docker.service

[Service]
Type=simple
WorkingDirectory=/opt/soc-platform
EnvironmentFile=/opt/soc-platform/.env
ExecStart=/opt/soc-venv/bin/python3 3-detection/detection_engine.py
Restart=on-failure
RestartSec=10
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
info "SOC Detection Engine service created. Start with: systemctl start soc-detection"

# ── Launch ELK Stack ──────────────────────────────────────────────────────────
info "Starting ELK Stack via Docker Compose..."
cd "$PROJECT_DIR/9-deployment/docker"
docker-compose up -d elasticsearch kibana logstash

info "Waiting for Elasticsearch to be ready..."
for i in {1..30}; do
    if curl -s -u "elastic:changeme" "http://localhost:9200/_cluster/health" | grep -q '"status"'; then
        info "Elasticsearch is up!"
        break
    fi
    sleep 10
    [[ $i -eq 30 ]] && error "Elasticsearch did not start in time."
done

# ── Kibana Index Patterns ─────────────────────────────────────────────────────
info "Creating Kibana data views (index patterns)..."
sleep 30  # give Kibana time to fully initialise

for pattern in "soc-logs-*" "soc-alerts-*"; do
    curl -s -X POST "http://localhost:5601/api/data_views/data_view" \
         -H "Content-Type: application/json" \
         -H "kbn-xsrf: true" \
         -u "elastic:changeme" \
         -d "{\"data_view\": {\"title\": \"${pattern}\", \"timeFieldName\": \"@timestamp\"}}" \
         > /dev/null && info "Created data view: $pattern"
done

# ── Done ──────────────────────────────────────────────────────────────────────
PUBLIC_IP=$(curl -s http://169.254.169.254/latest/meta-data/public-ipv4 || echo "your-ec2-ip")

echo ""
echo "════════════════════════════════════════════════════════"
echo "  SOC Platform — Setup Complete!"
echo "════════════════════════════════════════════════════════"
echo ""
echo "  Kibana Dashboard:     http://${PUBLIC_IP}:5601"
echo "  Elasticsearch:        http://${PUBLIC_IP}:9200"
echo "  Default credentials:  elastic / changeme"
echo ""
echo "  Next steps:"
echo "  1. Edit /opt/soc-platform/.env with your API keys"
echo "  2. systemctl start soc-detection"
echo "  3. Run attack simulation:"
echo "     cd /opt/soc-platform"
echo "     python3 1-log-collection/scripts/log_generator.py --mode all"
echo ""
echo "  WARNING: Change the default password in production!"
echo "════════════════════════════════════════════════════════"
