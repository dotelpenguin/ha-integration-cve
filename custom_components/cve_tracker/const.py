"""Constants for the CVE Tracker integration."""

from __future__ import annotations

from typing import Final

DOMAIN: Final = "cve_tracker"

NVD_API_URL: Final = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_DETAIL_URL: Final = "https://nvd.nist.gov/vuln/detail/{cve_id}"
NVD_HOME_URL: Final = "https://nvd.nist.gov/"
KEV_CATALOG_URL: Final = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"

# Config entry data (secret, changed via reconfigure).
CONF_API_KEY: Final = "api_key"

# Options (changed via the options flow).
CONF_SCAN_INTERVAL: Final = "scan_interval"
CONF_TOP_N: Final = "top_n"
CONF_MIN_SCORE: Final = "min_score"
CONF_LOOKBACK_DAYS: Final = "lookback_days"
CONF_KEV_ONLY: Final = "known_exploited_only"
CONF_KEYWORD: Final = "keyword"
CONF_SORT: Final = "sort_by"

# Refresh interval (minutes).
DEFAULT_SCAN_INTERVAL: Final = 120
MIN_SCAN_INTERVAL: Final = 30
MAX_SCAN_INTERVAL: Final = 1440
SCAN_INTERVAL_STEP: Final = 30

# How many CVEs to expose in attributes.
DEFAULT_TOP_N: Final = 10
MIN_TOP_N: Final = 1
MAX_TOP_N: Final = 50

# Newest matching CVEs exposed for the card's "latest" mode.
LATEST_POOL: Final = 50

# Minimum CVSS base score (the "risk rating" filter).
DEFAULT_MIN_SCORE: Final = 7.0

# How far back to look (days). NVD allows 120; KEV date filter allows 90.
DEFAULT_LOOKBACK_DAYS: Final = 7
MIN_LOOKBACK_DAYS: Final = 1
MAX_LOOKBACK_DAYS: Final = 30

SORT_RISK: Final = "risk"
SORT_NEWEST: Final = "newest"
SORT_OPTIONS: Final = (SORT_RISK, SORT_NEWEST)
DEFAULT_SORT: Final = SORT_RISK

# NVD asks for ~6 s between requests without a key (5 requests / 30 s) and
# allows 50 requests / 30 s with one.
REQUEST_DELAY_NO_KEY: Final = 6.5
REQUEST_DELAY_WITH_KEY: Final = 0.7
REQUEST_TIMEOUT: Final = 60
RESULTS_PER_PAGE: Final = 2000
MAX_PAGES_PER_QUERY: Final = 5

# CVSS v3/v4 qualitative bands: severity -> (lowest, highest) base score.
SEVERITY_BANDS: Final = {
    "LOW": (0.1, 3.9),
    "MEDIUM": (4.0, 6.9),
    "HIGH": (7.0, 8.9),
    "CRITICAL": (9.0, 10.0),
}

EVENT_NEW_CVE: Final = f"{DOMAIN}_new_cve"

# Bundled Lovelace card, served by the integration.
CARD_URL_BASE: Final = "/cve_tracker_static"
CARD_FILENAME: Final = "cve-tracker-card.js"
