#!/bin/bash
# ============================================================
# configure_forwarder.sh
# Installs & Configures Splunk Universal Forwarder on Linux
# Usage: sudo bash configure_forwarder.sh -s <splunk_server_ip>
# ============================================================

set -euo pipefail

# ── Parse Arguments ──────────────────────────────────────────
SPLUNK_SERVER=""
SPLUNK_PORT=9997
SUF_VERSION="9.3.0"
SUF_BUILD="51ccf43db5bd"

while [[ "$#" -gt 0 ]]; do
    case $1 in
        -s|--server) SPLUNK_SERVER="$2"; shift ;;
        -p|--port)   SPLUNK_PORT="$2"; shift ;;
        *) echo "Unknown: $1"; exit 1 ;;
    esac
    shift
done

[[ -z "$SPLUNK_SERVER" ]] && { echo "Usage: $0 -s <splunk_ip> [-p <port>]"; exit 1; }
[[ $EUID -ne 0 ]] && { echo "Run as root."; exit 1; }

log()  { echo -e "\033[0;32m[+]\033[0m $1"; }
warn() { echo -e "\033[1;33m[!]\033[0m $1"; }

SUF_HOME="/opt/splunkforwarder"
SUF_DEB="splunkforwarder-${SUF_VERSION}-${SUF_BUILD}-linux-2.6-amd64.deb"
SUF_URL="https://download.splunk.com/products/universalforwarder/releases/${SUF_VERSION}/linux/${SUF_DEB}"

# ── Install Splunk UF ────────────────────────────────────────
if [[ ! -d "$SUF_HOME" ]]; then
    log "Downloading Splunk Universal Forwarder..."
    wget -q --show-progress -O "/tmp/${SUF_DEB}" "${SUF_URL}" || {
        warn "Download failed. Get it from: https://www.splunk.com/en_us/download/universal-forwarder.html"
        exit 1
    }

    log "Installing..."
    dpkg -i "/tmp/${SUF_DEB}"

    log "Accepting license..."
    ${SUF_HOME}/bin/splunk start --accept-license --answer-yes --no-prompt \
      --seed-passwd "SplunkUF@2024" 2>/dev/null || true
    ${SUF_HOME}/bin/splunk stop 2>/dev/null || true
else
    log "Splunk UF already installed at $SUF_HOME"
fi

# ── Configure outputs.conf ───────────────────────────────────
log "Configuring forwarding to ${SPLUNK_SERVER}:${SPLUNK_PORT}..."
mkdir -p ${SUF_HOME}/etc/system/local

cat > ${SUF_HOME}/etc/system/local/outputs.conf << EOF
[tcpout]
defaultGroup = splunk_indexer

[tcpout:splunk_indexer]
server = ${SPLUNK_SERVER}:${SPLUNK_PORT}
EOF

# ── Configure inputs.conf ────────────────────────────────────
log "Configuring log inputs..."

# Detect OS and set correct auth log path
if [[ -f /var/log/auth.log ]]; then
    AUTH_LOG="/var/log/auth.log"       # Debian/Ubuntu
elif [[ -f /var/log/secure ]]; then
    AUTH_LOG="/var/log/secure"         # RHEL/CentOS
else
    AUTH_LOG="/var/log/auth.log"
    warn "Could not detect auth log path. Using default: $AUTH_LOG"
fi

cat > ${SUF_HOME}/etc/system/local/inputs.conf << EOF
# Splunk UF Linux Inputs — SOC Lab

[monitor://${AUTH_LOG}]
index = linux_auth
sourcetype = linux_secure
disabled = false

[monitor:///var/log/syslog]
index = linux_auth
sourcetype = syslog
disabled = false

[monitor:///var/log/kern.log]
index = linux_auth
sourcetype = linux:syslog
disabled = false

[monitor:///var/log/cron.log]
index = linux_auth
sourcetype = cron
disabled = false

# Snort IDS alerts (enable if Snort is installed)
# [monitor:///var/log/snort/alert]
# index = ids_alerts
# sourcetype = snort
# disabled = false
EOF

# ── Enable Boot Start ────────────────────────────────────────
log "Enabling boot start..."
${SUF_HOME}/bin/splunk enable boot-start 2>/dev/null || true

# ── Start Forwarder ──────────────────────────────────────────
log "Starting Splunk Universal Forwarder..."
${SUF_HOME}/bin/splunk start 2>/dev/null || \
    systemctl start SplunkForwarder 2>/dev/null || true

sleep 3

# ── Verify ───────────────────────────────────────────────────
if pgrep -x "splunkd" > /dev/null; then
    log "Splunk UF is RUNNING"
else
    warn "Splunk UF may not be running. Check: ${SUF_HOME}/var/log/splunk/splunkd.log"
fi

log "============================================"
log " Linux Forwarder Configured!"
log " Forwarding to: ${SPLUNK_SERVER}:${SPLUNK_PORT}"
log " Auth Log:      ${AUTH_LOG}"
log " Inputs:        ${SUF_HOME}/etc/system/local/inputs.conf"
log "============================================"
log "Verify in Splunk: index=linux_auth | head 20"
