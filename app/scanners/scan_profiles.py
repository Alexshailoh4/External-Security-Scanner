# Abschnitt 1 - Scanprofile

SCAN_PROFILES = {
    "quick": {
        "name": "Schnellscan",
        "description": "Überprüfung der 100 häufigsten TCP-Ports",
        "tcp_ports": 100,
        "udp_ports": 0,
        "all_tcp_ports": False,
        "service_detection": True,
        "version_detection": True,
        "timeout": 600,
    },

    "standard": {
        "name": "Standardscan",
        "description": "Überprüfung der 1000 häufigsten TCP-Ports",
        "tcp_ports": 1000,
        "udp_ports": 20,
        "all_tcp_ports": False,
        "service_detection": True,
        "version_detection": True,
        "timeout": 3600,
    },

    "full": {
        "name": "Vollständiger Scan",
        "description": "Überprüfung aller TCP-Ports",
        "tcp_ports": 65535,
        "udp_ports": 100,
        "all_tcp_ports": True,
        "service_detection": True,
        "version_detection": True,
        "timeout": 7200,
    },
}


# Abschnitt 2 - Scanprofil abrufen

def get_scan_profile(profile_name: str) -> dict:

    if profile_name not in SCAN_PROFILES:
        raise ValueError(
            f"Unknown scan profile: {profile_name}"
        )

    return SCAN_PROFILES[profile_name].copy()


# Abschnitt 3 - Verfügbare Scanprofile abrufen

def get_scan_profiles() -> dict:

    return {
        name: profile.copy()
        for name, profile in SCAN_PROFILES.items()
    }
