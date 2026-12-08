# Abschnitt 1 - Bibliotheken
import csv
import os
import logging
import tempfile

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


# Abschnitt 4.1 - Konfigurationsmigration

def migrate_config():

    defaults = read_csv(DEFAULT_CONFIG_FILE)
    existing = read_csv(CONFIG_FILE)

    if not defaults:
        raise RuntimeError(
            "Default configuration missing or empty."
        )

    missing = {
        key: value
        for key, value in defaults.items()
        if key not in existing
    }

    version_changed = (
        existing.get("APP_VERSION")
        != defaults.get("APP_VERSION")
    )

    if not missing and not version_changed:
        return

    existing.update(missing)

    # Anwendungsversionsnummer aktualisieren
    existing["APP_VERSION"] = defaults["APP_VERSION"]

    CONFIG_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    temporary_path = None

    try:

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="",
            dir=CONFIG_FILE.parent,
            delete=False
        ) as file:

            temporary_path = Path(file.name)

            writer = csv.writer(file)

            writer.writerow(["KEY", "VALUE"])

            for key, value in existing.items():

                writer.writerow([key, value])

        os.replace(
            temporary_path,
            CONFIG_FILE
        )

    finally:

        if temporary_path is not None:

            temporary_path.unlink(missing_ok=True)

    logger.info(
        "Configuration migrated: %s new settings.",
        len(missing)
    )

    if version_changed:

        logger.info(
            "Application version updated to %s.",
            defaults["APP_VERSION"]
        )


# Abschnitt 5 - Konfiguration laden

def load_config():

    # Neue Konfigurationswerte übernehmen
    migrate_config()

    config = read_csv(DEFAULT_CONFIG_FILE)

    # Bestehende Benutzerkonfiguration übernehmen
    config.update(read_csv(CONFIG_FILE))

    # Docker-Umgebungsvariablen haben Vorrang
    for key in config:

        if key in os.environ:

            config[key] = os.environ[key]

    # Anwendungsversionsnummer aus dem Image übernehmen
    config["APP_VERSION"] = read_csv(
        DEFAULT_CONFIG_FILE
    )["APP_VERSION"]

    # Datentypen konvertieren
    config = {
        key: convert_value(value)
        for key, value in config.items()
    }

    logger.info("Configuration loaded successfully.")

    return config
