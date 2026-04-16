#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  Elasticsearch Setup Script
#  Creates: index templates, ILM policy, index patterns
#  Run ONCE after Elasticsearch starts.
# ─────────────────────────────────────────────────────────────────────────────

ES_HOST="${ELASTICSEARCH_HOST:-localhost}"
ES_PORT="${ELASTICSEARCH_PORT:-9200}"
ES_USER="${ELASTICSEARCH_USER:-elastic}"
ES_PASS="${ELASTICSEARCH_PASSWORD:-changeme}"
ES_URL="http://${ES_HOST}:${ES_PORT}"
AUTH="-u ${ES_USER}:${ES_PASS}"

echo "[*] Setting up Elasticsearch for SOC Platform..."

# ── Wait for ES ────────────────────────────────────────────────────────────
echo "[*] Waiting for Elasticsearch..."
until curl -s $AUTH "${ES_URL}/_cluster/health" | grep -q '"status"'; do
    sleep 5
done
echo "[+] Elasticsearch is up."

# ── ILM Policy: rotate after 7 days, delete after 90 days ─────────────────
echo "[*] Creating ILM policy..."
curl -s -X PUT $AUTH "${ES_URL}/_ilm/policy/soc-log-policy" \
  -H "Content-Type: application/json" -d '{
  "policy": {
    "phases": {
      "hot": {
        "min_age": "0ms",
        "actions": {
          "rollover": {
            "max_age": "7d",
            "max_size": "10gb"
          }
        }
      },
      "warm": {
        "min_age": "7d",
        "actions": {
          "readonly": {},
          "shrink": { "number_of_shards": 1 }
        }
      },
      "delete": {
        "min_age": "90d",
        "actions": { "delete": {} }
      }
    }
  }
}'
echo ""

# ── Index Template: soc-logs ───────────────────────────────────────────────
echo "[*] Creating index template for soc-logs-*..."
curl -s -X PUT $AUTH "${ES_URL}/_index_template/soc-logs-template" \
  -H "Content-Type: application/json" -d '{
  "index_patterns": ["soc-logs-*"],
  "priority": 200,
  "template": {
    "settings": {
      "number_of_shards": 1,
      "number_of_replicas": 0,
      "index.lifecycle.name": "soc-log-policy",
      "index.lifecycle.rollover_alias": "soc-logs"
    },
    "mappings": {
      "properties": {
        "@timestamp":      { "type": "date" },
        "src_ip":          { "type": "ip" },
        "dst_ip":          { "type": "ip" },
        "dst_port":        { "type": "integer" },
        "src_port":        { "type": "integer" },
        "log_type":        { "type": "keyword" },
        "severity":        { "type": "keyword" },
        "event_category":  { "type": "keyword" },
        "user":            { "type": "keyword" },
        "hostname":        { "type": "keyword" },
        "response_code":   { "type": "integer" },
        "bytes":           { "type": "long" },
        "bytes_out":       { "type": "long" },
        "http_method":     { "type": "keyword" },
        "tags":            { "type": "keyword" },
        "alert_type":      { "type": "keyword" },
        "message":         { "type": "text" },
        "request": {
          "type": "text",
          "fields": { "keyword": { "type": "keyword", "ignore_above": 512 } }
        },
        "geoip": {
          "properties": {
            "country_iso_code": { "type": "keyword" },
            "city_name":        { "type": "keyword" },
            "location":         { "type": "geo_point" }
          }
        }
      }
    }
  }
}'
echo ""

# ── Index Template: soc-alerts ────────────────────────────────────────────
echo "[*] Creating index template for soc-alerts-*..."
curl -s -X PUT $AUTH "${ES_URL}/_index_template/soc-alerts-template" \
  -H "Content-Type: application/json" -d '{
  "index_patterns": ["soc-alerts-*"],
  "priority": 200,
  "template": {
    "settings": {
      "number_of_shards": 1,
      "number_of_replicas": 0
    },
    "mappings": {
      "properties": {
        "alert_id":         { "type": "keyword" },
        "alert_type":       { "type": "keyword" },
        "severity":         { "type": "keyword" },
        "description":      { "type": "text" },
        "src_ip":           { "type": "ip" },
        "target":           { "type": "keyword" },
        "timestamp":        { "type": "date" },
        "mitre_tactic":     { "type": "keyword" },
        "mitre_tech":       { "type": "keyword" },
        "recommended_action": { "type": "text" },
        "evidence":         { "type": "object" }
      }
    }
  }
}'
echo ""

# ── Verify ────────────────────────────────────────────────────────────────
echo "[*] Verifying setup..."
echo "ILM policies:"
curl -s $AUTH "${ES_URL}/_ilm/policy/soc-log-policy" | python3 -m json.tool 2>/dev/null | head -5

echo ""
echo "[+] Elasticsearch setup complete."
echo ""
echo "  Index templates: soc-logs-*, soc-alerts-*"
echo "  ILM policy: rotate daily, delete after 90d"
echo ""
echo "  Next: import Kibana dashboards from 2-siem/kibana/soc_dashboard.ndjson"
