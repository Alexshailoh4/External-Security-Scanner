# Abschnitt 1 - Bibliotheken

import asyncio
import logging
import uuid

from datetime import datetime, timezone

from app.targets import validate_target
from app.scanners.scan_profiles import get_scan_profile
from app.scanners.nmap_scanner import run_nmap_scan

from app.database import (
    create_scan_record,
    update_scan_record,
    save_scan_results,
    recover_interrupted_scans,
    load_scan_records,
)

# Abschnitt 2 - Logging

logger = logging.getLogger("security-scanner.manager")


# Abschnitt 3 - Scanverwaltung

class ScanManager:

    def __init__(self):

        self.scans = {}
        self.tasks = {}
        self.lock = asyncio.Lock()

    # Abschnitt 3.1 - Scanverlauf wiederherstellen

    async def restore_scans(self):

        await asyncio.to_thread(
            recover_interrupted_scans
        )

        records = await asyncio.to_thread(
            load_scan_records
        )

        async with self.lock:

            for scan in records:

                self.scans[scan["id"]] = scan

        logger.info(
            "Restored %s scan records",
            len(records)
        )


    # Abschnitt 4 - Scan erstellen

    async def start_scan(
        self,
        target: str,
        profile: str = "standard"
    ) -> dict:

        get_scan_profile(profile)

        target_info = await asyncio.to_thread(
            validate_target,
            target
        )

        async with self.lock:

            if any(
                not task.done()
                for task in self.tasks.values()
            ):
                raise RuntimeError(
                    "Es läuft bereits ein Scan."
                )

            scan_id = str(uuid.uuid4())

            scan = {
                "id": scan_id,
                "target": target_info["target"],
                "address": target_info["addresses"][0],
                "profile": profile,
                "status": "queued",
                "progress": 0,
                "phase": None,
                "remaining_seconds": None,
                "created_at": self.get_timestamp(),
                "started_at": None,
                "finished_at": None,
                "error": None,
                "results": [],
            }

            scan["database_id"] = await asyncio.to_thread(
                create_scan_record,
                scan
            )

            self.scans[scan_id] = scan

            self.tasks[scan_id] = asyncio.create_task(
                self.execute_scan(scan_id)
            )

            logger.info(
                "Scan created: %s",
                scan_id
            )

            return scan.copy()


    # Abschnitt 5 - Scan ausführen

    async def execute_scan(self, scan_id: str):

        scan = self.scans[scan_id]

        try:

            scan["status"] = "running"
            scan["started_at"] = self.get_timestamp()

            await asyncio.to_thread(
                update_scan_record,
                scan.copy()
            )

            result = await run_nmap_scan(
                scan["address"],
                scan["profile"],
                progress_callback=lambda data:
                    self.update_progress(
                        scan_id,
                        data
                    )
            )

            await asyncio.to_thread(
                save_scan_results,
                scan_id,
                result["services"],
                result["raw_output"]
            )

            scan["results"] = result["services"]
            scan["progress"] = 100
            scan["status"] = "completed"

        except asyncio.CancelledError:

            scan["status"] = "cancelled"

            logger.info(
                "Scan cancelled: %s",
                scan_id
            )

            raise

        except asyncio.TimeoutError:

            scan["status"] = "timeout"
            scan["error"] = "Scan-Zeitlimit erreicht."

        except Exception as error:

            scan["status"] = "failed"
            scan["error"] = str(error)

            logger.exception(
                "Scan failed: %s",
                scan_id
            )

        finally:

            scan["remaining_seconds"] = None
            scan["phase"] = None
            scan["finished_at"] = self.get_timestamp()

            try:

                await asyncio.to_thread(
                    update_scan_record,
                    scan.copy()
                )

            except Exception:

                logger.exception(
                    "Failed to save scan status: %s",
                    scan_id
                )


    # Abschnitt 5.1 - Scanfortschritt aktualisieren

    def update_progress(
        self,
        scan_id: str,
        progress_data: dict
    ):

        if scan_id not in self.scans:
            return

        scan = self.scans[scan_id]

        if scan["status"] != "running":
            return

        scan["phase"] = progress_data.get("phase")

        scan["progress"] = max(
            0.0,
            min(
                100.0,
                float(progress_data.get("progress", 0))
            )
        )

        scan["remaining_seconds"] = progress_data.get(
            "remaining_seconds"
        )


    # Abschnitt 6 - Scanstatus abrufen

    def get_scan(self, scan_id: str) -> dict:

        if scan_id not in self.scans:
            raise ValueError("Scan nicht gefunden.")

        return self.scans[scan_id].copy()


    # Abschnitt 7 - Alle Scans abrufen

    def get_scans(self) -> list[dict]:

        return [
            scan.copy()
            for scan in reversed(
                list(self.scans.values())
            )
        ]


    # Abschnitt 8 - Scan abbrechen

    async def cancel_scan(self, scan_id: str) -> dict:

        if scan_id not in self.tasks:
            raise ValueError("Scan nicht gefunden.")

        task = self.tasks[scan_id]

        if not task.done():

            task.cancel()

            try:
                await task

            except asyncio.CancelledError:
                pass

            scan = self.scans[scan_id]

            if scan["status"] in ("queued", "running"):
                scan["status"] = "cancelled"
                scan["finished_at"] = self.get_timestamp()
                scan["phase"] = None
                scan["remaining_seconds"] = None

                await asyncio.to_thread(
                    update_scan_record,
                    scan.copy()
                )

        return self.get_scan(scan_id)


    # Abschnitt 9 - Container herunterfahren

    async def shutdown(self):

        for scan_id, task in list(self.tasks.items()):

            if not task.done():
                await self.cancel_scan(scan_id)


    # Abschnitt 10 - Zeitstempel

    @staticmethod
    def get_timestamp() -> str:

        return datetime.now(timezone.utc).isoformat()


# Abschnitt 11 - Globale Scanverwaltung

scan_manager = ScanManager()
