# Abschnitt 1 - Bibliotheken

import asyncio
import logging
import xml.etree.ElementTree as ET
import re

from collections.abc import Callable

from app.targets import validate_ip
from app.scanners.scan_profiles import get_scan_profile


# Abschnitt 2 - Logging

logger = logging.getLogger("security-scanner.nmap")


# Abschnitt 3 - Nmap-Befehl vorbereiten

def build_nmap_command(
    address: str,
    profile_name: str
) -> list[str]:

    address = validate_ip(address)
    profile = get_scan_profile(profile_name)

    command = [
        "nmap",
        "-sT",
        "-Pn",
        "-n",
        "-oX", "-",
        "--stats-every", "2s",
    ]

    if profile["all_tcp_ports"]:
        command.extend(["-p", "1-65535"])

    else:
        command.extend([
            "--top-ports",
            str(profile["tcp_ports"])
        ])

    if profile["version_detection"]:
        command.append("-sV")

    command.append(address)

    return command


# Abschnitt 4 - XML-Ergebnisse auslesen

def parse_nmap_results(xml_output: str) -> list[dict]:

    root = ET.fromstring(xml_output)

    results = []

    for port in root.findall("./host/ports/port"):

        state = port.find("state")
        service = port.find("service")

        result = {
            "port": int(port.get("portid")),
            "protocol": port.get("protocol"),
            "state": (
                state.get("state", "unknown")
                if state is not None else "unknown"
            ),
            "service_name": (
                service.get("name", "")
                if service is not None else ""
            ),
            "product": (
                service.get("product", "")
                if service is not None else ""
            ),
            "version": (
                service.get("version", "")
                if service is not None else ""
            ),
            "cpe": (
                service.findtext("cpe", default="")
                if service is not None else ""
            ),
        }

        results.append(result)

    return results

# Abschnitt 4.1 - Fortschrittsdaten auswerten

def parse_nmap_progress(line: str) -> dict | None:

    match = re.search(
        r"<taskprogress\b[^>]*>",
        line
    )

    if not match:
        return None

    try:

        element = ET.fromstring(match.group(0))

        return {
            "phase": element.get("task", ""),
            "progress": float(
                element.get("percent", "0")
            ),
            "remaining_seconds": int(
                element.get("remaining", "0")
            ),
        }

    except (ET.ParseError, ValueError):

        return None


# Abschnitt 5 - Nmap ausführen

async def run_nmap_scan(
    address: str,
    profile_name: str = "standard",
    progress_callback: Callable | None = None
) -> dict:

    profile = get_scan_profile(profile_name)

    command = build_nmap_command(
        address,
        profile_name
    )

    logger.info(
        "Starting Nmap scan: %s (%s)",
        address,
        profile_name
    )

    process = await asyncio.create_subprocess_exec(
        *command,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    output_lines = []
    error_lines = []

    async def read_stdout():

        async for raw_line in process.stdout:

            line = raw_line.decode(
                "utf-8",
                errors="replace"
            )

            output_lines.append(line)

            progress = parse_nmap_progress(line)

            if progress and progress_callback:
                progress_callback(progress)

    async def read_stderr():

        async for raw_line in process.stderr:

            line = raw_line.decode(
                "utf-8",
                errors="replace"
            )

            error_lines.append(line)

    readers = [
        asyncio.create_task(read_stdout()),
        asyncio.create_task(read_stderr()),
    ]

    try:

        await asyncio.wait_for(
            asyncio.gather(
                *readers,
                process.wait()
            ),
            timeout=profile["timeout"],
        )

    except BaseException:

        if process.returncode is None:

            try:
                process.kill()

            except ProcessLookupError:
                pass

        for reader in readers:
            reader.cancel()

        await asyncio.gather(
            *readers,
            return_exceptions=True
        )

        await process.wait()

        logger.warning(
            "Nmap scan stopped: %s",
            address
        )

        raise

    xml_output = "".join(output_lines)
    error_output = "".join(error_lines)

    if process.returncode != 0:

        raise RuntimeError(
            f"Nmap failed: {error_output}"
        )

    results = parse_nmap_results(xml_output)

    logger.info(
        "Nmap scan completed: %s",
        address
    )

    return {
        "target": address,
        "profile": profile_name,
        "status": "completed",
        "services": results,
        "raw_output": xml_output,
    }

