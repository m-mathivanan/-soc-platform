# ─────────────────────────────────────────────────────────────────────────────
#  SOC Platform — Makefile
#  Shortcuts for common operations
# ─────────────────────────────────────────────────────────────────────────────

.PHONY: help up down status logs test-alert simulate detect clean

# Default target
help:
	@echo ""
	@echo "  SOC Platform — Available Commands"
	@echo "  ──────────────────────────────────────────────"
	@echo "  make up           Start all SOC services (Docker)"
	@echo "  make down         Stop all services"
	@echo "  make status       Show service health"
	@echo "  make logs         Tail all service logs"
	@echo "  make simulate     Run all attack simulations"
	@echo "  make brute-force  Simulate brute-force only"
	@echo "  make port-scan    Simulate port scan only"
	@echo "  make malware      Simulate malware detection"
	@echo "  make test-alert   Send test alert on all channels"
	@echo "  make detect       Run detection engine once"
	@echo "  make enrich IP=1.2.3.4  Enrich an IP address"
	@echo "  make es-setup     Initialize Elasticsearch indexes"
	@echo "  make clean        Remove all data volumes"
	@echo ""

# ── Docker Compose ────────────────────────────────────────────────────────────
up:
	sudo sysctl -w vm.max_map_count=262144
	cd 9-deployment/docker && docker-compose up -d
	@echo ""
	@echo "  Kibana:          http://localhost:5601"
	@echo "  Elasticsearch:   http://localhost:9200"
	@echo "  Login:           elastic / changeme"
	@echo ""

down:
	cd 9-deployment/docker && docker-compose down

status:
	cd 9-deployment/docker && docker-compose ps
	@echo ""
	@echo "Elasticsearch health:"
	@curl -s -u elastic:changeme http://localhost:9200/_cluster/health | python3 -m json.tool

logs:
	cd 9-deployment/docker && docker-compose logs -f --tail=50

# ── SOC Services ─────────────────────────────────────────────────────────────
es-setup:
	bash 2-siem/elasticsearch/setup_elasticsearch.sh

detect:
	python3 3-detection/detection_engine.py --once

test-alert:
	python3 7-alerting/alerter.py --test --severity high

enrich:
	python3 6-threat-intel/threat_intel.py --ip $(IP)

# ── Attack Simulations ────────────────────────────────────────────────────────
simulate:
	python3 8-attack-simulation/attack_simulator.py --scenario full

brute-force:
	python3 8-attack-simulation/attack_simulator.py --scenario brute_force

port-scan:
	python3 8-attack-simulation/attack_simulator.py --scenario port_scan

malware:
	python3 8-attack-simulation/attack_simulator.py --scenario malware

web-attack:
	python3 8-attack-simulation/attack_simulator.py --scenario web_attack

# ── Maintenance ───────────────────────────────────────────────────────────────
clean:
	cd 9-deployment/docker && docker-compose down -v
	sudo rm -rf /var/log/soc-sim/
	@echo "All SOC data volumes and simulation logs removed."
