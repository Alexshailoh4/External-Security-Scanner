# Abschnitt 1 - Bibliotheken

import ipaddress
import socket
import re


# Abschnitt 2 - IP-Adresse prüfen

def validate_ip(address: str) -> str:

    ip = ipaddress.ip_address(address)

    if not ip.is_global or ip.is_multicast:
        raise ValueError(
            "Nur öffentliche IP-Adressen sind erlaubt."
        )

    if ip.version != 4:
        raise ValueError(
            "Aktuell werden nur IPv4-Adressen unterstützt."
        )

    return str(ip)


# Abschnitt 3 - Domain prüfen

def validate_hostname(hostname: str) -> str:

    hostname = hostname.lower().rstrip(".")

    if len(hostname) > 253:
        raise ValueError("Domain ist zu lang.")

    pattern = (
        r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}"
        r"[a-z0-9])?\.)+"
        r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$"
    )

    if not re.fullmatch(pattern, hostname):
        raise ValueError("Ungültige Domain.")

    return hostname


# Abschnitt 4 - DNS-Auflösung

def resolve_hostname(hostname: str) -> list[str]:

    try:
        results = socket.getaddrinfo(
            hostname,
            None,
            socket.AF_INET,
            socket.SOCK_STREAM,
        )

    except socket.gaierror as error:
        raise ValueError(
            "Domain konnte nicht aufgelöst werden."
        ) from error

    addresses = sorted({
        result[4][0]
        for result in results
    })

    if not addresses:
        raise ValueError(
            "Keine IPv4-Adresse gefunden."
        )

    return [
        validate_ip(address)
        for address in addresses
    ]


# Abschnitt 5 - Scan-Ziel vorbereiten

def validate_target(target: str) -> dict:

    target = target.strip()

    if not target:
        raise ValueError("Kein Scan-Ziel angegeben.")

    try:
        ipaddress.ip_address(target)

    except ValueError:
        hostname = validate_hostname(target)
        addresses = resolve_hostname(hostname)

        return {
            "target": hostname,
            "type": "hostname",
            "addresses": addresses,
        }

    return {
        "target": target,
        "type": "ipv4",
        "addresses": [validate_ip(target)],
    }
