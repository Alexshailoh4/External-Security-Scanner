# Abschnitt 1 - Bibliotheken
import sqlite3
import logging

from pathlib import Path
from contextlib import contextmanager

from app.settings import load_config


# Abschnitt 2 - Konfiguration
config = load_config()

DATABASE_PATH = Path(config["DATABASE_PATH"])

logger = logging.getLogger("security-scanner")


# Abschnitt 3 - Datenbankverbindung
@contextmanager
def get_connection():
    connection = sqlite3.connect(
        DATABASE_PATH,
        timeout=30
    )

    connection.row_factory = sqlite3.Row

    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 30000")

    try:
        yield connection
        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# Abschnitt 4 - Datenbank initialisieren
def init_database():
    DATABASE_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with get_connection() as connection:

        connection.execute("PRAGMA journal_mode = WAL")

        # Tabelle 1 - Benutzer
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Tabelle 2 - Autorisierte Scan-Ziele
        connection.execute("""
            CREATE TABLE IF NOT EXISTS targets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                address TEXT NOT NULL UNIQUE,
                description TEXT,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Tabelle 3 - Scanaufträge
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_id INTEGER NOT NULL,
                profile TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                progress INTEGER NOT NULL DEFAULT 0,
                started_at TEXT,
                finished_at TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (target_id)
                    REFERENCES targets(id)
            )
        """)

        # Tabelle 4 - Erkannte Netzwerkdienste
        connection.execute("""
            CREATE TABLE IF NOT EXISTS services (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                state TEXT NOT NULL,
                service_name TEXT,
                product TEXT,
                version TEXT,
                cpe TEXT,
                FOREIGN KEY (scan_id)
                    REFERENCES scans(id)
                    ON DELETE CASCADE
            )
        """)

        # Tabelle 5 - Erkannte Schwachstellen
        connection.execute("""
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                service_id INTEGER,
                cve_id TEXT,
                title TEXT NOT NULL,
                description TEXT,
                severity TEXT,
                cvss_score REAL,
                epss_score REAL,
                known_exploited INTEGER DEFAULT 0,
                validation_status TEXT DEFAULT 'unverified',
                evidence TEXT,
                remediation TEXT,
                source TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (scan_id)
                    REFERENCES scans(id)
                    ON DELETE CASCADE,
                FOREIGN KEY (service_id)
                    REFERENCES services(id)
                    ON DELETE SET NULL
            )
        """)

        # Tabelle 6 - Datenbankaktualisierungen
        connection.execute("""
            CREATE TABLE IF NOT EXISTS database_updates (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source TEXT NOT NULL,
                status TEXT NOT NULL,
                records_updated INTEGER DEFAULT 0,
                message TEXT,
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Abschnitt 5 - Datenbankindizes
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_services_scan
            ON services(scan_id)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_vulnerabilities_scan
            ON vulnerabilities(scan_id)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_vulnerabilities_cve
            ON vulnerabilities(cve_id)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_scans_target
            ON scans(target_id)
        """)

    logger.info("Database initialized successfully.")


# Abschnitt 6 - Datenbankstatus kontrollieren
def check_database():
    try:
        with get_connection() as connection:
            connection.execute("SELECT 1").fetchone()

        return True

    except sqlite3.Error as error:
        logger.error("Database error: %s", error)
        return False
