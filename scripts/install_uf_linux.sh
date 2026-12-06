#!/usr/bin/env bash
# Install and configure a Splunk Universal Forwarder on Ubuntu.
# Usage: sudo ./install_uf_linux.sh <indexer_ip> <path_to_uf.deb>
# Safe to run more than once.
set -euo pipefail

INDEXER="${1:?indexer IP required}"
DEB="${2:?path to splunkforwarder .deb required}"
UF=/opt/splunkforwarder
LOCAL="$UF/etc/system/local"

[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }

# Install only if it is missing
[[ -x "$UF/bin/splunk" ]] || dpkg -i "$DEB"

# The package creates this service account. It needs the adm group to read /var/log
usermod -aG adm splunkfwd
mkdir -p "$LOCAL"

# First run only: random local admin password, never printed or stored elsewhere
if [[ ! -f "$UF/etc/passwd" ]]; then
  printf '[user_info]\nUSERNAME = admin\nPASSWORD = %s\n' "$(openssl rand -hex 16)" > "$LOCAL/user-seed.conf"
fi

# Where to send data
cat > "$LOCAL/outputs.conf" <<EOF
[tcpout]
defaultGroup = lab
[tcpout:lab]
server = ${INDEXER}:9997
EOF

# What to read
cat > "$LOCAL/inputs.conf" <<EOF
[default]
host = $(hostname)
[monitor:///var/log/auth.log]
index = linux
sourcetype = linux_secure
[monitor:///var/log/syslog]
index = linux
sourcetype = syslog
EOF

chown -R splunkfwd:splunkfwd "$UF"
[[ -f /etc/systemd/system/SplunkForwarder.service ]] || \
  "$UF/bin/splunk" enable boot-start -systemd-managed 1 -user splunkfwd --accept-license --answer-yes --no-prompt
systemctl restart SplunkForwarder

# Prove the indexer port is reachable
if timeout 3 bash -c "</dev/tcp/${INDEXER}/9997"; then
  echo "indexer reachable"
else
  echo "WARNING: cannot reach ${INDEXER}:9997"; exit 1
fi
