#!/bin/bash
# ============================================================
# install_splunk.sh
# Splunk Enterprise Setup Script — SOC Lab
# Ubuntu 22.04 LTS
# Usage: sudo bash install_splunk.sh
# ============================================================

set -euo pipefail

# ── CONFIGURATION ──────────────────────────────────────────
SPLUNK_VERSION="9.3.0"
SPLUNK_BUILD="51ccf43db5bd"
SPLUNK_ADMIN_PASSWORD="SOClab@2024!"       # Change this
SPLUNK_INSTALL_DIR="/opt/splunk"
SPLUNK_PORT_WEB=8000
SPLUNK_PORT_MGMT=8089
SPLUNK_PORT_RECV=9997
# ───────────────────────────────────────────────────────────

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log() { echo -e "${GREEN}[+]${NC} $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; }
error() { echo -e "${RED}[ERROR]${NC} $1"; exit 1; }

# Check root
[[ $EUID -ne 0 ]] && error "Run as root: sudo bash $0"

log "Starting Splunk Enterprise installation..."

# ── 1. System Prerequisites ─────────────────────────────────
log "Installing prerequisites..."
apt-get update -qq
apt-get install -y -qq wget curl net-tools gnupg2

# ── 2. Download Splunk ──────────────────────────────────────
SPLUNK_DEB="splunk-${SPLUNK_VERSION}-${SPLUNK_BUILD}-linux-2.6-amd64.deb"
SPLUNK_URL="https://download.splunk.com/products/splunk/releases/${SPLUNK_VERSION}/linux/${SPLUNK_DEB}"

if [[ ! -f "/tmp/${SPLUNK_DEB}" ]]; then
  log "Downloading Splunk Enterprise ${SPLUNK_VERSION}..."
  warn "If download fails, download manually from: https://www.splunk.com/en_us/download/splunk-enterprise.html"
  wget -q --show-progress -O "/tmp/${SPLUNK_DEB}" "${SPLUNK_URL}" || \
    error "Download failed. Download manually and re-run."
else
  log "Splunk package already downloaded."
fi

# ── 3. Install Splunk ───────────────────────────────────────
log "Installing Splunk..."
dpkg -i "/tmp/${SPLUNK_DEB}"

# ── 4. Accept License & Set Admin Password ──────────────────
log "Accepting license and setting admin password..."
cat > /tmp/splunk_user_seed.conf << EOF
[user_info]
USERNAME = admin
PASSWORD = ${SPLUNK_ADMIN_PASSWORD}
EOF
cp /tmp/splunk_user_seed.conf ${SPLUNK_INSTALL_DIR}/etc/system/local/user-seed.conf

# ── 5. Start Splunk ─────────────────────────────────────────
log "Starting Splunk..."
${SPLUNK_INSTALL_DIR}/bin/splunk start --accept-license --answer-yes --no-prompt \
  --seed-passwd "${SPLUNK_ADMIN_PASSWORD}"

# ── 6. Enable Boot Start ────────────────────────────────────
log "Enabling Splunk at boot..."
${SPLUNK_INSTALL_DIR}/bin/splunk enable boot-start

# ── 7. Configure Receiving Port ─────────────────────────────
log "Enabling receiving port ${SPLUNK_PORT_RECV}..."
${SPLUNK_INSTALL_DIR}/bin/splunk enable listen ${SPLUNK_PORT_RECV} \
  -auth "admin:${SPLUNK_ADMIN_PASSWORD}"

# ── 8. Create SOC Lab Indexes ───────────────────────────────
log "Creating SOC indexes..."
for INDEX in sysmon wineventlog linux_auth ids_alerts; do
  ${SPLUNK_INSTALL_DIR}/bin/splunk add index ${INDEX} \
    -auth "admin:${SPLUNK_ADMIN_PASSWORD}" 2>/dev/null || \
    warn "Index '${INDEX}' may already exist."
done

# ── 9. Firewall Rules ───────────────────────────────────────
if command -v ufw &>/dev/null; then
  log "Configuring UFW firewall..."
  ufw allow ${SPLUNK_PORT_WEB}/tcp comment "Splunk Web UI"
  ufw allow ${SPLUNK_PORT_MGMT}/tcp comment "Splunk Management"
  ufw allow ${SPLUNK_PORT_RECV}/tcp comment "Splunk Forwarder Receiving"
fi

# ── 10. Final Status ────────────────────────────────────────
SERVER_IP=$(hostname -I | awk '{print $1}')
log "============================================"
log "Splunk Enterprise installed successfully!"
log "Web UI:       http://${SERVER_IP}:${SPLUNK_PORT_WEB}"
log "Username:     admin"
log "Password:     ${SPLUNK_ADMIN_PASSWORD}"
log "Recv Port:    ${SPLUNK_PORT_RECV}"
log "============================================"
log "NEXT: Install Universal Forwarders on endpoints"
log "      See: scripts/windows/configure_forwarder.ps1"
log "      See: scripts/linux/configure_forwarder.sh"
