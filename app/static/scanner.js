 // Abschnitt 1 - HTML-Elemente

const elements = {
    target: document.getElementById("target"),
    profile: document.getElementById("profile"),
    profileDescription: document.getElementById("profile-description"),

    startButton: document.getElementById("start-scan"),
    cancelButton: document.getElementById("cancel-scan"),
    message: document.getElementById("scan-message"),

    activeTarget: document.getElementById("active-target"),
    activeStatus: document.getElementById("active-status"),
    activePhase: document.getElementById("active-phase"),
    activeRemaining: document.getElementById("active-remaining"),

    progress: document.getElementById("scan-progress"),
    percentage: document.getElementById("scan-percentage"),

    history: document.getElementById("scan-history"),
    results: document.getElementById("scan-results"),
    resultInformation: document.getElementById("result-information")
};


// Abschnitt 2 - Variablen

let activeScanId = null;
let selectedScanId = null;
let requestRunning = false;
let refreshRunning = false;

const refreshInterval = 2000;

const activeStates = [
    "pending",
    "queued",
    "running"
];


// Abschnitt 3 - Scanprofile

const profileDescriptions = {
    quick: "100 TCP-Ports mit Diensterkennung",
    standard: "1000 TCP-Ports mit Diensterkennung",
    full: "Alle 65535 TCP-Ports mit Diensterkennung"
};

function updateProfileDescription() {

    elements.profileDescription.textContent =
        profileDescriptions[elements.profile.value] || "–";
}


// Abschnitt 4 - Statusbezeichnungen

const statusNames = {
    pending: "Ausstehend",
    queued: "Warteschlange",
    running: "Scan läuft",
    completed: "Abgeschlossen",
    cancelled: "Abgebrochen",
    failed: "Fehlgeschlagen",
    timeout: "Zeitlimit erreicht",
    interrupted: "Unterbrochen"
};

function formatStatus(status) {

    return statusNames[status] || status;
}


// Abschnitt 5 - API-Kommunikation

async function apiRequest(path, method = "GET", data = null) {

    const options = {
        method: method,
        cache: "no-store",
        headers: {
            "Accept": "application/json"
        }
    };

    if (method !== "GET") {

        options.headers["Content-Type"] =
            "application/json";

        options.body = JSON.stringify(data || {});
    }

    const response = await fetch(path, options);

    const result = await response.json();

    if (!response.ok) {

        const detail = result.detail;

        throw new Error(
            typeof detail === "string"
                ? detail
                : JSON.stringify(detail || "API-Fehler")
        );
    }

    return result;
}


// Abschnitt 6 - Meldungen

function showMessage(message, error = false) {

    elements.message.textContent = message;

    elements.message.classList.toggle(
        "error",
        error
    );
}


// Abschnitt 7 - Schaltflächen

function updateButtons() {

    const running = activeScanId !== null;

    elements.startButton.disabled =
        running || requestRunning;

    elements.cancelButton.disabled =
        !running || requestRunning;

    elements.target.disabled =
        running || requestRunning;

    elements.profile.disabled =
        running || requestRunning;
}


// Abschnitt 8 - Zeitformatierung

function formatRemaining(seconds) {

    if (
        seconds === null ||
        seconds === undefined
    ) {
        return "–";
    }

    seconds = Math.max(0, Math.floor(seconds));

    const hours = Math.floor(seconds / 3600);

    const minutes = Math.floor(
        (seconds % 3600) / 60
    );

    const remainingSeconds = seconds % 60;

    if (hours > 0) {

        return `${hours} Std. ${minutes} Min.`;
    }

    return `${minutes} Min. ${remainingSeconds} Sek.`;
}

function formatDate(value) {

    if (!value) {
        return "–";
    }

    const date = new Date(value);

    if (Number.isNaN(date.getTime())) {
        return value;
    }

    return date.toLocaleString("de-CH");
}


// Abschnitt 9 - Fortschrittsanzeige

function updateProgress(scan) {

    elements.activeTarget.textContent =
        scan.target || "–";

    elements.activeStatus.textContent =
        formatStatus(scan.status);

    elements.activePhase.textContent =
        scan.phase || "–";

    elements.activeRemaining.textContent =
        formatRemaining(scan.remaining_seconds);

    const progress = Math.min(
        100,
        Math.max(0, Number(scan.progress) || 0)
    );

    elements.progress.value = progress;

    elements.percentage.textContent =
        `${progress.toFixed(1)} %`;
}


// Abschnitt 10 - Scan starten

async function startScan() {

    const target = elements.target.value.trim();

    if (!target) {

        showMessage(
            "Bitte eine Zieladresse eingeben.",
            true
        );

        return;
    }

    if (activeScanId || requestRunning) {
        return;
    }

    requestRunning = true;
    updateButtons();

    showMessage("Scan wird gestartet...");

    try {

        const scan = await apiRequest(
            "/api/scans",
            "POST",
            {
                target: target,
                profile: elements.profile.value
            }
        );

        activeScanId = scan.id;
        selectedScanId = scan.id;

        updateProgress(scan);

        renderResults(scan);

        showMessage("Scan gestartet.");

    } catch (error) {

        showMessage(error.message, true);

    } finally {

        requestRunning = false;

        updateButtons();
    }
}


// Abschnitt 11 - Scan abbrechen

async function cancelScan() {

    if (!activeScanId || requestRunning) {
        return;
    }

    requestRunning = true;
    updateButtons();

    try {

        const scan = await apiRequest(
            `/api/scans/${encodeURIComponent(activeScanId)}/cancel`,
            "POST",
            {}
        );

        updateProgress(scan);

        renderResults(scan);

        activeScanId = null;

        showMessage("Scan abgebrochen.");

    } catch (error) {

        showMessage(error.message, true);

    } finally {

        requestRunning = false;

        updateButtons();
    }
}


// Abschnitt 12 - Tabellenfunktionen

function addCell(row, value) {

    const cell = document.createElement("td");

    cell.textContent =
        value === null ||
        value === undefined ||
        value === ""
            ? "–"
            : String(value);

    row.appendChild(cell);

    return cell;
}

function showEmptyTable(table, columns, message) {

    table.replaceChildren();

    const row = document.createElement("tr");

    const cell = document.createElement("td");

    cell.colSpan = columns;
    cell.className = "empty";
    cell.textContent = message;

    row.appendChild(cell);
    table.appendChild(row);
}


// Abschnitt 13 - Scanergebnisse

function renderResults(scan) {

    const services = scan.results || [];

    elements.resultInformation.textContent =
        `${scan.target} | ${formatStatus(scan.status)} | ` +
        `${services.length} Porteinträge`;

    elements.results.replaceChildren();

    if (services.length === 0) {

        showEmptyTable(
            elements.results,
            7,
            "Keine Ergebnisse vorhanden."
        );

        return;
    }

    for (const service of services) {

        const row = document.createElement("tr");

        addCell(row, service.port);
        addCell(row, service.protocol);
        addCell(row, service.state);
        addCell(row, service.service_name);
        addCell(row, service.product);
        addCell(row, service.version);
        addCell(row, service.cpe);

        elements.results.appendChild(row);
    }
}


// Abschnitt 14 - Gespeicherten Scan anzeigen

async function selectScan(scanId) {

    selectedScanId = scanId;

    try {

        const scan = await apiRequest(
            `/api/scans/${encodeURIComponent(scanId)}`
        );

        if (selectedScanId === scanId) {

            renderResults(scan);
        }

    } catch (error) {

        showMessage(error.message, true);
    }
}


// Abschnitt 15 - Scanverlauf

function renderHistory(scans) {

    elements.history.replaceChildren();

    if (scans.length === 0) {

        showEmptyTable(
            elements.history,
            6,
            "Noch keine Scans vorhanden."
        );

        return;
    }

    for (const scan of scans) {

        const row = document.createElement("tr");

        addCell(row, scan.database_id);
        addCell(row, scan.target);
        addCell(row, scan.profile);
        addCell(row, formatStatus(scan.status));
        addCell(row, formatDate(scan.created_at));

        const action = document.createElement("td");

        const button = document.createElement("button");

        button.type = "button";
        button.textContent = "Anzeigen";

        button.addEventListener(
            "click",
            () => selectScan(scan.id)
        );

        action.appendChild(button);

        row.appendChild(action);

        elements.history.appendChild(row);
    }
}


// Abschnitt 16 - Automatische Aktualisierung

async function refreshDashboard() {

    if (refreshRunning || requestRunning) {
        return;
    }

    refreshRunning = true;

    try {

        const response = await apiRequest(
            "/api/scans"
        );

        const scans = response.scans || [];

        if (requestRunning) {
            return;
        }

        renderHistory(scans);

        const runningScan = scans.find(
            scan => activeStates.includes(scan.status)
        );

        if (runningScan) {

            activeScanId = runningScan.id;

            updateProgress(runningScan);

        } else if (activeScanId) {

            const finishedScan = scans.find(
                scan => scan.id === activeScanId
            );

            if (finishedScan) {

                updateProgress(finishedScan);

                showMessage(
                    finishedScan.error ||
                    formatStatus(finishedScan.status),
                    Boolean(finishedScan.error)
                );
            }

            activeScanId = null;
        }

        if (!selectedScanId && scans.length > 0) {

            selectedScanId =
                runningScan?.id || scans[0].id;
        }

        const selectedScan = scans.find(
            scan => scan.id === selectedScanId
        );

        if (selectedScan) {

            renderResults(selectedScan);
        }

        updateButtons();

    } catch (error) {

        showMessage(
            `Verbindungsfehler: ${error.message}`,
            true
        );

    } finally {

        refreshRunning = false;
    }
}


// Abschnitt 17 - Initialisierung

elements.profile.addEventListener(
    "change",
    updateProfileDescription
);

elements.startButton.addEventListener(
    "click",
    startScan
);

elements.cancelButton.addEventListener(
    "click",
    cancelScan
);

updateProfileDescription();

updateButtons();

refreshDashboard();

setInterval(
    refreshDashboard,
    refreshInterval
);
