# Abschnitt 1 - Basisimage
FROM python:3.12-slim-bookworm

# Abschnitt 2 - Umgebungsvariablen
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    DEBIAN_FRONTEND=noninteractive \
    WEBUI_PORT=8087 \
    TZ=Europe/Zurich

# Abschnitt 3 - Systempakete
RUN apt-get update && apt-get install -y \
    ca-certificates \
    curl \
    git \
    nmap \
    openssl \
    tini \
    tzdata \
    && rm -rf /var/lib/apt/lists/*

# Abschnitt 4 - Container-Benutzer
ARG PUID=99
ARG PGID=100

RUN if ! getent group "${PGID}" >/dev/null; then \
        groupadd --gid "${PGID}" scanner; \
    fi \
    && useradd \
        --uid "${PUID}" \
        --gid "${PGID}" \
        --create-home \
        --shell /usr/sbin/nologin \
        scanner


# Abschnitt 5 - Verzeichnisse
RUN mkdir -p \
    /opt/security-scanner \
    /config \
    /data \
    /reports \
    /logs

WORKDIR /opt/security-scanner

# Abschnitt 6 - Python-Abhängigkeiten
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Abschnitt 7 - Projektdateien
COPY app/ ./app/
COPY config/ ./config/
COPY scripts/ ./scripts/

# Abschnitt 8 - Berechtigungen
RUN chmod +x ./scripts/startup.sh \
    && chown -R scanner:${PGID} \
    /config \
    /data \
    /reports \
    /logs \
    && chmod 750 \
    /config \
    /data \
    /reports \
    /logs


# Abschnitt 9 - Persistenter Speicher
VOLUME ["/config", "/data", "/reports", "/logs"]

# Abschnitt 10 - Netzwerk
EXPOSE 8087

# Abschnitt 11 - Container-Benutzer aktivieren
USER scanner

# Abschnitt 12 - Healthcheck
HEALTHCHECK --interval=30s \
    --timeout=5s \
    --start-period=30s \
    --retries=3 \
    CMD curl --fail --silent \
    "http://127.0.0.1:${WEBUI_PORT}/health" \
    || exit 1

# Abschnitt 13 - Containerstart
STOPSIGNAL SIGTERM

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/opt/security-scanner/scripts/startup.sh"]
