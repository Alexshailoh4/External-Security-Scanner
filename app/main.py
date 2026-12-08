# Abschnitt 1 - Bibliotheken
import logging
import shutil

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

    init_database()

    logger.info("SQLite online.")

    if shutil.which("nmap"):
        logger.info("Nmap available.")
    else:
        logger.warning("Nmap unavailable.")

    logger.info("Security-Scanner ready.")

    yield

    logger.info("Stopping Security-Scanner...")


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
