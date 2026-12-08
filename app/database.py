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

        # Abschnitt 5.1 - Datenbankmigration V0.2

        columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(scans)"
            ).fetchall()
        }

        new_columns = {
            "scan_uuid": "TEXT",
            "resolved_address": "TEXT",
            "error": "TEXT",
            "phase": "TEXT",
            "remaining_seconds": "INTEGER",
            "raw_output": "TEXT",
        }

        for column, definition in new_columns.items():

            if column not in columns:

                connection.execute(
                    f"ALTER TABLE scans "
                    f"ADD COLUMN {column} {definition}"
                )

                logger.info(
                    "Database column added: %s",
                    column
                )

        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_scans_uuid
            ON scans(scan_uuid)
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


# Abschnitt 7 - Scanauftrag speichern

def create_scan_record(scan: dict) -> int:

    with get_connection() as connection:

        connection.execute("""
            INSERT INTO targets (
                name,
                address
            )
            VALUES (?, ?)
            ON CONFLICT(address) DO NOTHING
        """, (
            scan["target"],
            scan["target"],
        ))

        target = connection.execute("""
            SELECT id
            FROM targets
            WHERE address = ?
        """, (
            scan["target"],
        )).fetchone()

        cursor = connection.execute("""
            INSERT INTO scans (
                target_id,
                scan_uuid,
                resolved_address,
                profile,
                status,
                progress,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            target["id"],
            scan["id"],
            scan["address"],
            scan["profile"],
            scan["status"],
            scan["progress"],
            scan["created_at"],
        ))

        return cursor.lastrowid


# Abschnitt 8 - Scanstatus aktualisieren

def update_scan_record(scan: dict):

    with get_connection() as connection:

        connection.execute("""
            UPDATE scans
            SET
                status = ?,
                progress = ?,
                phase = ?,
                remaining_seconds = ?,
                started_at = ?,
                finished_at = ?,
                error = ?
            WHERE scan_uuid = ?
        """, (
            scan["status"],
            scan["progress"],
            scan.get("phase"),
            scan.get("remaining_seconds"),
            scan.get("started_at"),
            scan.get("finished_at"),
            scan.get("error"),
            scan["id"],
        ))


# Abschnitt 9 - Scanergebnisse speichern

def save_scan_results(
    scan_uuid: str,
    services: list[dict],
    raw_output: str | None = None
):

    with get_connection() as connection:

        scan = connection.execute("""
            SELECT id
            FROM scans
            WHERE scan_uuid = ?
        """, (
            scan_uuid,
        )).fetchone()

        if scan is None:
            raise ValueError(
                "Scan record not found."
            )

        scan_id = scan["id"]

        existing = connection.execute("""
            SELECT 1
            FROM services
            WHERE scan_id = ?
            LIMIT 1
        """, (
            scan_id,
        )).fetchone()

        if existing is not None:

            logger.warning(
                "Scan results already exist: %s",
                scan_uuid
            )

            return

        connection.executemany("""
            INSERT INTO services (
                scan_id,
                port,
                protocol,
                state,
                service_name,
                product,
                version,
                cpe
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, [
            (
                scan_id,
                service["port"],
                service["protocol"],
                service["state"],
                service.get("service_name"),
                service.get("product"),
                service.get("version"),
                service.get("cpe"),
            )
            for service in services
        ])

        connection.execute("""
            UPDATE scans
            SET raw_output = ?
            WHERE id = ?
        """, (
            raw_output,
            scan_id,
        ))

        logger.info(
            "Scan results saved: %s (%s services)",
            scan_uuid,
            len(services)
        )


# Abschnitt 10 - Unterbrochene Scans behandeln

def recover_interrupted_scans() -> int:

    with get_connection() as connection:

        cursor = connection.execute("""
            UPDATE scans
            SET
                status = 'interrupted',
                phase = NULL,
                remaining_seconds = NULL,
                finished_at = CURRENT_TIMESTAMP,
                error = 'Scan durch Container-Neustart unterbrochen.'
            WHERE status IN (
                'pending',
                'queued',
                'running'
            )
        """)

        recovered = cursor.rowcount

        if recovered:

            logger.warning(
                "Interrupted scans recovered: %s",
                recovered
            )

        return recovered


# Abschnitt 11 - Gespeicherte Scans laden

def load_scan_records() -> list[dict]:

    with get_connection() as connection:

        rows = connection.execute("""
            SELECT
                scans.*,
                targets.address AS target
            FROM scans
            INNER JOIN targets
                ON targets.id = scans.target_id
            WHERE scans.scan_uuid IS NOT NULL
            ORDER BY scans.id ASC
        """).fetchall()

        records = []

        for row in rows:

            services = connection.execute("""
                SELECT
                    port,
                    protocol,
                    state,
                    service_name,
                    product,
                    version,
                    cpe
                FROM services
                WHERE scan_id = ?
                ORDER BY port ASC
            """, (
                row["id"],
            )).fetchall()

            records.append({
                "id": row["scan_uuid"],
                "database_id": row["id"],
                "target": row["target"],
                "address": row["resolved_address"],
                "profile": row["profile"],
                "status": row["status"],
                "progress": row["progress"],
                "phase": row["phase"],
                "remaining_seconds": row["remaining_seconds"],
                "created_at": row["created_at"],
                "started_at": row["started_at"],
                "finished_at": row["finished_at"],
                "error": row["error"],
                "results": [
                    dict(service)
                    for service in services
                ],
            })

        return records
