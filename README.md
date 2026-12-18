# CVE Tracker for Home Assistant

Tracks the **top N recent, high-risk CVEs** from the [NIST National Vulnerability Database](https://nvd.nist.gov/) (NVD), filtered by a **CVSS risk rating** you choose, with CISA's [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (KEV) flag so actively exploited ones rise to the top.

| Entity | What it is |
|---|---|
| `sensor.cve_tracker_top_cves` | **State:** how many CVEs in the look-back window pass your filter. **Attributes:** the top N ranked CVEs, plus a summary of the #1. |
| `sensor.cve_tracker_known_exploited_cves` | **State:** how many of those are in CISA KEV (exploited in the wild). **Attributes:** the top N of them. |
| `sensor.cve_tracker_highest_cvss_score` | **State:** highest CVSS base score among matches, with the CVE it belongs to. |
| `button.cve_tracker_refresh_now` | Fetches immediately. |

The integration also fires a `cve_tracker_new_cve` event whenever a CVE enters the top N (not on the first refresh after a restart), for notifications.

## Settings

Everything except the API key can be changed later under **Settings → Devices & services → CVE Tracker → Configure**. The API key is changed with **⋮ → Reconfigure**.

| Option | Default | Notes |
|---|---|---|
| Number of CVEs to list (top N) | 10 | 1 to 50 |
| Minimum CVSS score (risk rating) | 7.0 | 0 to 10. 7.0 = High + Critical, 9.0 = Critical only |
| Look back | 7 days | 1 to 30 days |
| Known exploited only | off | Only CVEs in CISA KEV |
| Keyword filter | empty | All words must appear in the description, e.g. `fortinet`, `home assistant` |
| Rank by | Risk | **Risk:** known-exploited first, then score, then newest. **Newest:** most recently published or KEV-added first |
| Refresh interval | 120 min | 30 min to 24 h |
| NVD API key | empty | Optional; [request one free](https://nvd.nist.gov/developers/request-an-api-key) |

You can add the integration more than once (for example "Critical, last 7 days" and "Known exploited, last 30 days"); each gets its own device and entities, named after what you type in **Name**.

## Data source and how it works

Everything comes from the **NVD CVE API 2.0**, which already includes CISA's KEV fields (`cisaExploitAdd`, `cisaActionDue`, ...), so one source covers both the risk score and the exploited-in-the-wild signal. No extra Python packages are needed.

Each refresh runs:

1. One query per CVSS v3 and v4 severity band that can reach your minimum score (e.g. `HIGH` and `CRITICAL` for 7.0), for CVEs **published** in the look-back window.
2. One `hasKev` query for CVEs **added to CISA KEV** in the window, so an older CVE that just started being exploited also shows up.

Results are de-duplicated, then filtered by exact score and keyword. Each CVE uses its newest CVSS version (4.0 → 3.1 → 3.0 → 2.0), preferring NVD's own score over the CNA's. CVEs that have no score yet (common for brand-new ones while NVD catches up) are left out, because they can't be compared with your threshold. They appear once NVD or the CNA scores them.

**Rate limits:** without an API key NVD allows about 5 requests per 30 seconds, so the integration waits ~6.5 s between requests and a refresh takes 30 to 60 seconds. With a key it takes a few seconds. If a single query fails (for example NVD changes a parameter) the others still run and the failure appears in diagnostics.

### CVE attributes

```yaml
top_cve: CVE-2026-12345
top_score: 9.8
top_severity: CRITICAL
top_known_exploited: true
top_description: "Heap-based buffer overflow in ..."
top_url: https://nvd.nist.gov/vuln/detail/CVE-2026-12345
known_exploited_count: 3
severity_counts: {critical: 12, high: 41}
min_score: 7.0
lookback_days: 7
fetched_at: "2026-12-18T12:00:00+00:00"
cves:                          # top N, ranked
  - cve_id: CVE-2026-12345
    published: "2026-12-15T17:15:08.123"
    last_modified: "2026-12-17T09:01:44.020"
    status: Analyzed
    score: 9.8
    severity: CRITICAL
    cvss_version: "3.1"
    vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
    description: "Heap-based buffer overflow in ..."
    known_exploited: true
    kev_added: "2026-12-16"
    kev_due: "2027-01-06"
    kev_name: "Example Vendor Product Heap Overflow"
    kev_action: "Apply mitigations per vendor instructions ..."
    cwes: [CWE-787]
    vendor: fortinet
    product: fortios
    url: https://nvd.nist.gov/vuln/detail/CVE-2026-12345
```

The sensor also has `top_n` and `latest` (the 50 newest matching CVEs, same shape as `cves`, used by the card's latest mode). `cves`, `latest` and `top_description` aren't written to the recorder database, to keep it small.

## Install (HACS custom repository)

1. HACS → ⋮ → **Custom repositories** → add `https://github.com/dotelpenguin/ha-integration-cve`, type **Integration**.
2. Install **CVE Tracker**, restart Home Assistant.
3. **Settings → Devices & services → Add integration → CVE Tracker**.

Requires Home Assistant 2025.2 or newer.

## Dashboard card

The integration ships its own card and loads it on every dashboard automatically, so you don't need to add a resource. After installing and restarting, edit a dashboard, choose **Add card**, and pick **CVE Tracker** (or use **Manual**):

```yaml
type: custom:cve-tracker-card
# All optional:
entity: sensor.cve_tracker_top_cves   # which tracker; defaults to the first one
title: Security watch
mode: top                             # top, latest (newest first) or exploited (CISA KEV only)
min_score: 9.0                        # only show CVEs at or above this CVSS score
max_rows: 10                          # defaults to the tracker's top N
show_stats: true                      # Matching / Known exploited / Highest CVSS tiles
show_description: false               # description under each product
show_refresh: true                    # refresh button in the header
wide_layout: true                     # extra columns when the card is wide
```

In the visual editor, **Show** picks both the tracker and the view in one list ("Top CVEs", "Latest CVEs", "Known exploited CVEs"; prefixed with the tracker's name if you have more than one). It writes `entity` and `mode` in the YAML.

### Latest CVEs above a score

`mode: latest` lists the newest CVEs first (by publish date, or the date CISA added it to KEV if that's later), ignoring the tracker's ranking. Add `min_score` to only show ones at or above a CVSS score. For example, a "newest criticals" card next to your main one:

```yaml
type: custom:cve-tracker-card
title: Newest critical CVEs
mode: latest
min_score: 9.0
max_rows: 5
```

`mode: exploited` lists only CVEs in CISA's Known Exploited catalog, in the tracker's ranking. `min_score` also works in `top` and `exploited` modes. The card can only narrow what the tracker found: a card `min_score` lower than the tracker's own minimum has no effect. The stat tiles always show the tracker's totals. The card draws from the tracker's top N plus its 50 newest matching CVEs (the sensor's `latest` attribute).

### Making the card wider

The card fills the whole width of its section. In a **Sections** dashboard, make the section wider: edit the section → **Appearance** → **Width** (or set `column_span: 2`, `3` or `4` on the section in YAML; the view's `max_columns` caps it). In a **Panel** view the card takes the full page.

With `wide_layout` on (the default), the table adds a **Description** column once the card is about 760 px wide, and a **Weakness** (CWE) column from about 1000 px. On narrow cards nothing changes.

![CVE Tracker card in a wide section (example data)](docs/card-wide.png)

### Font sizes and colours

All optional; anything left out follows your Home Assistant theme. Sizes are pixels when you give a number, or any CSS size as text (`"1.2em"`, `"120%"`). Colours are any CSS colour (`"#c62828"`, `"rgb(30,30,30)"`, `red`, `"var(--primary-color)"`). Everything is also in the card's visual editor under **Font sizes** and **Colours**.

```yaml
type: custom:cve-tracker-card
title: Security watch
# Font sizes
font_size: 17            # base size; everything else scales from it
title_font_size: 24
stat_font_size: 40       # the big numbers in the tiles
table_font_size: 15
# Colours
background_color: "#1c1f26"
text_color: "#e8eaed"
secondary_text_color: "#9aa0a6"
accent_color: "#4fc3f7"   # header icon and CVE links
tile_color: "#262a33"     # stat tile background
kev_color: "#ff5252"      # KEV badge and the Known exploited number
divider_color: "#333842"
# CVSS score pills (text colour on the pill is picked automatically)
critical_color: "#ab47bc"
high_color: "#ff7043"
medium_color: "#ffee58"
low_color: "#66bb6a"
```

![CVE Tracker card with custom fonts and colours (example data)](docs/card-custom-style.png)

The card also exposes CSS variables (`--cvt-font-size`, `--cvt-title-size`, `--cvt-stat-size`, `--cvt-table-size`, `--cvt-bg`, `--cvt-text`, `--cvt-muted`, `--cvt-accent`, `--cvt-tile-bg`, `--cvt-kev`, `--cvt-divider`) so you can set them from a theme instead.

![CVE Tracker card (example data)](docs/card-preview.png)

It shows three stat tiles, a ranked table (CVE with link to NVD, product, colour-coded CVSS score, KEV badge with the CISA due date on hover), the active filter and when the data was last fetched. Clicking a row opens the sensor's details; the header button runs **Refresh now**. If you've added several trackers, add one card per tracker with `entity:`.

The product column comes from NVD's CPE data (vendor and product); CVEs that NVD hasn't analysed yet fall back to the CISA vulnerability name or the start of the description.

Prefer plain YAML? [`examples/dashboard-card.yaml`](examples/dashboard-card.yaml) is a markdown-card version that needs no custom card.

## Automation: new exploited CVE

```yaml
alias: New known-exploited CVE
triggers:
  - trigger: event
    event_type: cve_tracker_new_cve
    event_data:
      known_exploited: true
actions:
  - action: notify.notify
    data:
      title: "{{ trigger.event.data.cve_id }} ({{ trigger.event.data.score }} {{ trigger.event.data.severity }})"
      message: >
        {{ trigger.event.data.kev_name or trigger.event.data.description }}
        {{ trigger.event.data.url }}
```

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install pytest pytest-asyncio aiohttp
.venv/bin/python -m pytest tests            # api tests, no network
# Optional: config flow + setup tests against a test HA core
.venv/bin/pip install pytest-homeassistant-custom-component
.venv/bin/python -m pytest tests
```

If refreshes fail, download diagnostics from the integration page. They include the last HTTP status, the last request URL (no API key), and any per-query warnings.

## Disclaimer

Not affiliated with NIST or CISA. This product uses data from the NVD API but is not endorsed or certified by the NVD.
