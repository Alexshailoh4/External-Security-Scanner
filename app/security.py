# Abschnitt 1 - Bibliotheken

from urllib.parse import urlsplit

from fastapi import Request, HTTPException

from app.settings import load_config


# Abschnitt 2 - Konfiguration

config = load_config()


# Abschnitt 3 - Konfigurationslisten auslesen

def get_config_list(key: str) -> set[str]:

    return {
        value.strip().lower()
        for value in str(
            config.get(key, "")
        ).split(";")
        if value.strip()
    }


# Abschnitt 4 - Host prüfen

def validate_host(request: Request):

    allowed_hosts = get_config_list(
        "WEBUI_ALLOWED_HOSTS"
    )

    host = request.url.hostname

    if not host or host.lower() not in allowed_hosts:

        raise HTTPException(
            status_code=403,
            detail="Host not allowed."
        )


# Abschnitt 5 - Origin prüfen

def validate_origin(request: Request):

    origin = request.headers.get("origin")

    if not origin:

        raise HTTPException(
            status_code=403,
            detail="Missing request origin."
        )

    parsed = urlsplit(origin)

    allowed_origins = get_config_list(
        "WEBUI_ALLOWED_ORIGINS"
    )

    expected_origin = (
        f"{request.url.scheme}://"
        f"{request.url.netloc}"
    ).lower()

    if (
        origin.lower() != expected_origin
        and origin.lower() not in allowed_origins
    ):

        raise HTTPException(
            status_code=403,
            detail="Origin not allowed."
        )

    if parsed.scheme not in ("http", "https"):

        raise HTTPException(
            status_code=403,
            detail="Invalid origin."
        )


# Abschnitt 6 - API-Zugriff prüfen

def validate_api_request(request: Request):

    if config.get("WEBUI_DNS_REBINDING_PROTECTION") is True:

        validate_host(request)

    if request.method not in (
        "GET",
        "HEAD",
        "OPTIONS"
    ):

        if config.get("WEBUI_CSRF_PROTECTION") is True:

            validate_origin(request)

        content_type = request.headers.get(
            "content-type", ""
        )

        if (
            content_type.split(";")[0].strip().lower()
            != "application/json"
        ):

            raise HTTPException(
                status_code=415,
                detail="JSON content required."
            )