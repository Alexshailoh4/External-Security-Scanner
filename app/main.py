# Abschnitt 1 - Bibliotheken
import logging
import shutil
import asyncio

from fastapi import Depends, HTTPException
from pydantic import BaseModel, Field

from app.scan_manager import scan_manager
from app.scanners.scan_profiles import get_scan_profiles
from app.security import validate_api_request

from pathlib import Path
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.settings import load_config
from app.database import init_database, check_database


# Abschnitt 2 - Konfiguration
config = load_config()

logging.basicConfig(
    level=getattr(
        logging,
        str(config.get("LOG_LEVEL", "INFO")).upper(),
        logging.INFO
    )
)

logger = logging.getLogger("security-scanner")

BASE_DIR = Path(__file__).resolve().parent


# Abschnitt 3 - Start und Shutdown
@asynccontextmanager
async def lifespan(app: FastAPI):

    logger.info("Starting Security-Scanner...")

    await asyncio.to_thread(init_database)

    logger.info("SQLite online.")

    await scan_manager.restore_scans()

    logger.info("Scan history restored.")

    if shutil.which("nmap"):
        logger.info("Nmap available.")
    else:
        logger.warning("Nmap unavailable.")

    logger.info("Security-Scanner ready.")

    try:

        yield

    finally:

        logger.info("Stopping Security-Scanner...")

        await scan_manager.shutdown()

        logger.info("Security-Scanner stopped.")



# Abschnitt 4 - FastAPI initialisieren
app = FastAPI(
    title=config["APP_NAME"],
    version=config["APP_VERSION"],
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None
)


# Abschnitt 5 - Weboberfläche
app.mount(
    "/static",
    StaticFiles(directory=BASE_DIR / "static"),
    name="static"
)

templates = Jinja2Templates(
    directory=BASE_DIR / "templates"
)


# Abschnitt 6 - Startseite
@app.get("/")
async def index(request: Request):

    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "app_name": config["APP_NAME"],
            "version": config["APP_VERSION"],
            "database_online": check_database(),
            "nmap_available": bool(shutil.which("nmap"))
        }
    )


# Abschnitt 7 - Healthcheck
@app.get("/health")
async def health():

    database_online = check_database()

    return JSONResponse(
        status_code=200 if database_online else 503,
        content={
            "status": (
                "online" if database_online
                else "degraded"
            )
        }
    )


# Abschnitt 8 - Systemstatus
@app.get("/api/status")
async def system_status():

    return {
        "application": config["APP_NAME"],
        "version": config["APP_VERSION"],
        "database": check_database(),
        "scanners": {
            "nmap": bool(shutil.which("nmap")),
            "nuclei": bool(shutil.which("nuclei")),
            "nikto": bool(shutil.which("nikto")),
            "testssl": bool(shutil.which("testssl.sh"))
        }
    }


# Abschnitt 9 - API-Datenmodelle

class ScanRequest(BaseModel):

    target: str = Field(
        min_length=1,
        max_length=253
    )

    profile: str = Field(
        default="standard",
        max_length=32
    )


# Abschnitt 10 - Scanprofile abrufen

@app.get(
    "/api/scan/profiles",
    dependencies=[Depends(validate_api_request)]
)
async def scan_profiles():

    return {
        "profiles": get_scan_profiles()
    }


# Abschnitt 11 - Scanverlauf abrufen

@app.get(
    "/api/scans",
    dependencies=[Depends(validate_api_request)]
)
async def scan_history():

    return {
        "scans": scan_manager.get_scans()
    }


# Abschnitt 12 - Einzelnen Scan abrufen

@app.get(
    "/api/scans/{scan_id}",
    dependencies=[Depends(validate_api_request)]
)
async def scan_status(scan_id: str):

    try:

        return scan_manager.get_scan(scan_id)

    except ValueError as error:

        raise HTTPException(
            status_code=404,
            detail=str(error)
        ) from error


# Abschnitt 13 - Scan starten

@app.post(
    "/api/scans",
    status_code=202,
    dependencies=[Depends(validate_api_request)]
)
async def start_scan(scan_request: ScanRequest):

    try:

        scan = await scan_manager.start_scan(
            target=scan_request.target,
            profile=scan_request.profile
        )

        return scan

    except ValueError as error:

        raise HTTPException(
            status_code=400,
            detail=str(error)
        ) from error

    except RuntimeError as error:

        raise HTTPException(
            status_code=409,
            detail=str(error)
        ) from error


# Abschnitt 14 - Scan abbrechen

@app.post(
    "/api/scans/{scan_id}/cancel",
    dependencies=[Depends(validate_api_request)]
)
async def cancel_scan(scan_id: str):

    try:

        scan = await scan_manager.cancel_scan(
            scan_id
        )

        return scan

    except ValueError as error:

        raise HTTPException(
            status_code=404,
            detail=str(error)
        ) from error

    except RuntimeError as error:

        raise HTTPException(
            status_code=409,
            detail=str(error)
        ) from error
