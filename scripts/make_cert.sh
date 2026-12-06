#!/usr/bin/env bash
# Self-signed cert for LAN use. Usage: ./make_cert.sh <server-hostname-or-ip>
set -e; H="${1:?server hostname or IP}"; mkdir -p data
SAN="DNS:$H"; [[ "$H" =~ ^[0-9.]+$ ]] && SAN="IP:$H"
openssl req -x509 -newkey rsa:2048 -nodes -days 825 -keyout data/server.key -out data/server.crt \
  -subj "/CN=$H" -addext "subjectAltName=$SAN"
chmod 600 data/server.key; echo "Created data/server.crt (copy it to agents as the CA bundle)"
