#!/bin/bash

set -euo pipefail

# Abschnitt 1 - Startinformationen
echo "========================================"
echo " Security-Scanner"
echo " Container startup"
echo "========================================"

# Abschnitt 2 - Verzeichnisse vorbereiten
echo "[INFO] Preparing directories..."

mkdir -p /config
mkdir -p /data
mkdir -p /reports
mkdir -p /logs

# Abschnitt 3 - Konfiguration erstellen
echo "[INFO] Checking configuration..."

if [ ! -f /config/config.csv ]; then
    cp /opt/security-scanner/config/config-example.csv \
       /config/config.csv

    echo "[OK] Default configuration created."
else
    echo "[OK] Existing configuration preserved."
fi

# Abschnitt 4 - Python kontrollieren
echo "[INFO] Checking Python..."
python3 --version

# Abschnitt 5 - Nmap kontrollieren
echo "[INFO] Checking Nmap..."

if command -v nmap >/dev/null 2>&1; then
    nmap --version
else
    echo "[WARNING] Nmap not available."
fi

# Abschnitt 6 - SQLite kontrollieren
echo "[INFO] Checking SQLite..."

python3 -c "import sqlite3; print('SQLite:', sqlite3.sqlite_version)"

# Abschnitt 7 - Webserver vorbereiten
WEBUI_PORT="${WEBUI_PORT:-8087}"

echo "[INFO] Starting Security-Scanner WebUI..."
echo "[INFO] WebUI port: ${WEBUI_PORT}"

# Abschnitt 8 - Webserver starten
cd /opt/security-scanner

exec python3 -m uvicorn app.main:app \
    --host 0.0.0.0 \
    --port "${WEBUI_PORT}"
