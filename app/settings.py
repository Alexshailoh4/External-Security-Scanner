# Abschnitt 1 - Bibliotheken
import csv
import os
import logging

from pathlib import Path


# Abschnitt 2 - Dateipfade
CONFIG_FILE = Path("/config/config.csv")
DEFAULT_CONFIG_FILE = Path(
    "/opt/security-scanner/config/config-example.csv"
)

logger = logging.getLogger("security-scanner")


# Abschnitt 3 - CSV-Datei einlesen
def read_csv(path):
    config = {}

    if not path.exists():
        return config

    with path.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        for row in reader:
            key = row["KEY"].strip()
            value = row["VALUE"].strip()

            if key:
                config[key] = value

    return config


# Abschnitt 4 - Datentypen konvertieren
def convert_value(value):
    if value.lower() == "true":
        return True

    if value.lower() == "false":
        return False

    try:
        return int(value)
    except ValueError:
        return value


# Abschnitt 5 - Konfiguration laden
def load_config():
    config = read_csv(DEFAULT_CONFIG_FILE)

    # Bestehende Benutzerkonfiguration übernehmen
    config.update(read_csv(CONFIG_FILE))

    # Docker-Umgebungsvariablen haben Vorrang
    for key in config:
        if key in os.environ:
            config[key] = os.environ[key]

    config = {
        key: convert_value(value)
        for key, value in config.items()
    }

    logger.info("Configuration loaded successfully.")

    return config
