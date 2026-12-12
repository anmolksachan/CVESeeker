![Banner](https://github.com/anmolksachan/CVESeeker/assets/60771253/338996fe-de1b-4402-9e47-cb4951423b52)

# CVESeeker 3.0 - Unveiling Cyber Threats: From Assets to Vulnerability Insights

**Passive vulnerability intelligence platform.** Give it domains and IPs; it
collects, enriches, correlates and prioritises vulnerability intelligence that
already exists in public sources, then produces a professional report.

> **Passive-only by design.** CVESeeker performs DNS resolution and talks to
> documented provider APIs only. It does **not** scan, probe, fingerprint or
> interact with target infrastructure, and it **never downloads or executes**
> proof-of-concept code. A provider-reported port is not proof a port is open; a
> provider-associated CVE is not proof an asset is vulnerable; a public POC is
> not proof of exploitability. CVESeeker keeps those distinctions explicit.

Coded with ❤️ by Anmol K Sachan ([@FR13ND0x7F](https://twitter.com/fr13nd0x7f)).

---

## Screenshots

Command line: section-by-section progress and an nmap-style per-host view of the
provider-reported ports and CVE counts (state is "reported", never "open", since
nothing is actively probed).

![CLI](docs/img/cli.png)

Findings stream to the terminal as they are enriched: severity, CVSS, EPSS, KEV
and the asset each CVE was observed on.

![CVE findings](docs/img/findings.png)

Interactive HTML dashboard: search, sort and filter, with dark and light themes.
The assets column also shows the inferred service and port for a CVE where a host
CPE matches, clearly marked unconfirmed.

![Dashboard](docs/img/dashboard.png)

Asset tree: explore Asset -> IP -> CVE -> POC references, with an explainable
priority breakdown and the inferred service/port per finding.

![Asset tree](docs/img/tree.png)

---

## Philosophy

> "Collect existing intelligence. Understand exposure. Correlate vulnerabilities.
> Discover exploit references. Prioritise risk. Deliver actionable insights."

---

## Features

- **Asset intake** - domains, subdomains (as supplied), IPv4, IPv6, CIDR ranges and mixed files, with real validation (`ipaddress`), de-duplication and normalisation.
- **DNS resolution** - A/AAAA via the standard library, optional CNAME (dnspython). No active subdomain discovery.
- **Shodan InternetDB** - previously observed ports, hostnames, CPEs and CVE associations (free, unauthenticated), with proactive request pacing so large scans stay a good API citizen (`CVESEEKER_SHODAN_MIN_INTERVAL`).
- **nmap-style host view** - a per-host port table on the command line, with state shown as "reported" (provider observation), never "open", because nothing is probed.
- **CVE enrichment** - NVD (CVSS v3.1/3.0/2, CWE, products/vendors, references), CISA KEV (known exploited), FIRST EPSS (exploit probability).
- **Inferred service/port** - a CVE's NVD-affected product matched against the host's observed CPEs suggests the likely service and reported port, always labelled inferred and unconfirmed (InternetDB does not link a CVE to a port).
- **POC intelligence** - public reference discovery via poc-in-github (optional GitHub code search), **metadata only**, with a relevance classification.
- **Explainable prioritisation** - Critical/High/Medium/Low/Informational/Needs-verification, with a per-finding reason breakdown. Not CVSS-alone.
- **Evidence & confidence** - tracked separately from severity; nothing is marked "confirmed" off passive data.
- **Reverse CVE lookup** - single, multiple or bulk CVE -> enrichment + POC references.
- **Reports** - self-contained interactive HTML dashboard (dark/light, search/sort/filter), plus JSON and CSV.
- **History** - SQLite persistence, response caching and run-to-run comparison that distinguishes a real change from missing/unavailable intelligence.
- **Resilience** - timeouts, retries, exponential backoff, rate-limit handling, bounded concurrency; one unavailable provider never crashes a run.
- **Safety** - HTML-injection/XSS escaping, CSV-formula-injection protection, URL scheme validation, path-traversal-safe project names, secrets via env only.

---

## Architecture

```
cve_seeker/
├── cli.py            # CLI (modern subcommands + legacy flags)
├── config.py         # centralised config (env/.env, no secrets in code)
├── logging.py        # structured coloured logging
├── core/             # engine, asset_manager, normalizer, resolver, database, cache, models
├── intelligence/     # shodan, nvd, cisa_kev, epss, enrichment
├── exploits/         # poc_in_github, github (optional), scoring, manager
├── analysis/         # prioritization, correlation, confidence, comparison
├── reporting/        # html_report, json_report, csv_report
└── utils/            # http (resilient client), validators, helpers
```

Workflow:

```
assets -> normalise -> DNS resolve -> Shodan InternetDB (ports + CVE assoc)
       -> NVD + CISA KEV + EPSS enrichment -> GitHub POC discovery
       -> correlate -> evidence/confidence -> prioritise -> persist -> reports
```

---

## Requirements

- Python 3.9+
- `requests`, `colorama` (only two runtime dependencies)
- Optional: `dnspython` (CNAME lookups)

---

## Installation

**Linux / macOS / Windows**

```sh
git clone https://github.com/anmolksachan/CVESeeker && cd CVESeeker
python3 -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip3 install -r requirements.txt
python3 cveSeeker.py --help
```

Or install as a package (adds the `cve-seeker` command):

```sh
pip3 install -e .
cve-seeker --help
```

---

## Configuration

All configuration is optional. Copy `.env.example` to `.env` to set it:

```sh
cp .env.example .env
```

| Variable | Purpose |
|---|---|
| `NVD_API_KEY` | Optional; raises the NVD rate limit. NVD works without it. |
| `GITHUB_TOKEN` | Only for the optional GitHub code-search POC provider. |
| `CVESEEKER_OUTPUT_DIR` | Output directory (default `LastScans`). |
| `CVESEEKER_CACHE_TTL` | Cache lifetime in seconds (default 86400). |
| `CVESEEKER_MAX_WORKERS` | Bounded concurrency (default 8). |
| `CVESEEKER_ENABLE_*` | Toggle NVD / KEV / EPSS / GitHub POC / GitHub search. |
| `CVESEEKER_MAX_CIDR_HOSTS` | Refuse to expand ranges larger than this (default 1024). |

A missing API key only disables the feature that strictly needs it. Secrets live
in `.env` (git-ignored) and are never printed in reports.

---

## Usage

### Backward-compatible (v2.x) commands still work

```sh
python3 cveSeeker.py --file scope.txt --project client-a
python3 cveSeeker.py --cve CVE-2021-44228
```

### Modern interface

```sh
cve-seeker scan    --file scope.txt --project client-a
cve-seeker scan    --target 1.1.1.1 --target example.com --project client-a
cve-seeker lookup  --cve CVE-2021-44228 --cve CVE-2024-3400
cve-seeker lookup  --file cves.txt --project research
cve-seeker report  --project client-a
cve-seeker compare --project client-a
cve-seeker enrich  --project client-a
cve-seeker projects

# Manage API keys / settings (writes .env; values never echoed)
cve-seeker config  --nvd-key YOUR_KEY --github-token YOUR_TOKEN
cve-seeker config  --show
cve-seeker config  --remove-nvd-key --unset GITHUB_TOKEN
```

Common flags: `--formats json,html,tree,csv`, `--json` (print report to stdout),
`-q/--quiet`, `-v/--verbose`, `--no-cache`, `--output-dir DIR`.

Report formats (default `json,html,tree`):

- `html` - interactive dashboard (search, sort, filter; dark/light).
- `tree` - `report_tree.html`, a collapsible **Asset -> IP -> CVE -> POC**
  tree for exploring what sits on which host. Self-contained, no external JS.
- `json` - canonical machine-readable snapshot. `csv` - flat export.

`scan` collects passive intelligence and performs DNS resolution only. Slow
stages (Shodan, NVD enrichment, POC discovery) show a live progress bar in a
terminal, and notable findings (KEV, Criticals) stream as they are confirmed,
each naming the asset it was observed on. Every run refreshes `report.*` as the
latest and is also kept as a timestamped copy under
`LastScans/<project>/history/`, so no prior report is overwritten.

`report` rebuilds a project's reports from stored data only (no network, asset
associations preserved); `enrich` refreshes intelligence for the stored CVEs and
records a new snapshot.

### Input file (`scope.txt`)

```
example.com
8.8.8.8
2001:4860:4860::8888
10.0.0.0/30
# comments and blank lines are ignored
```

---

## Vulnerability prioritisation (explainable)

Prioritisation combines multiple passive signals into a transparent 0-100 score
and a reason list - never CVSS alone, and a public POC never implies successful
exploitation.

```
CVE-2021-44228
CVSS: 10.0 (CRITICAL)      -> +40.0
EPSS: 0.9400               -> +23.5
CISA KEV: known exploited  -> +20
Public POC reference(s)    -> +10
Associated asset(s)        -> +5
Priority: Critical    Verification: Required
```

Evidence **confidence** (provider-reported -> strong supporting evidence) is tracked
separately from **severity**. Passive data is never auto-marked "confirmed".

---

## Reporting

- **HTML** - self-contained dashboard (no server, no external JS/CSS): summary
  cards, searchable/sortable/filterable CVE table, asset inventory, POC
  intelligence, evidence notes, historical diff, dark/light themes.
- **JSON** - complete machine-readable snapshot (also drives history/compare).
- **CSV** - spreadsheet export with formula-injection protection.

Reports are written to `LastScans/<project>/report.{json,html,csv}`.

---

## Database, caching and history

A SQLite database (`LastScans/cveseeker.db`) stores projects, runs, assets,
ports, CVEs and POC references, and backs the response cache. `cve-seeker compare`
diffs the latest two runs and clearly separates genuine changes from missing or
unavailable provider data.

---

## Security considerations

- **Passive only** - no active scanning, probing, fingerprinting or exploitation anywhere in the codebase.
- **No POC execution** - POC repositories are catalogued as metadata; never cloned, downloaded or run. Treat all third-party repositories as untrusted.
- **Output safety** - HTML is fully escaped (XSS-safe), URLs are scheme-validated, CSV fields are neutralised against formula injection, project names cannot traverse the filesystem.
- **Secrets** - provided only via environment/`.env`; never hardcoded or printed.
- **Supply chain** - two well-established runtime dependencies; see [`docs/SECURITY.md`](docs/SECURITY.md) for the dependency review and checks.

---

## Troubleshooting

**NVD returns HTTP 429 / enrichment is slow.** NVD's public limit is ~5 requests
per 30 seconds, so enriching many CVEs without a key is slow (CVESeeker paces
itself to stay within the limit and avoid a 429 storm). Get a free key and save
it - enrichment speeds up ~10x and results are cached for subsequent runs:

```sh
cve-seeker config --nvd-key YOUR_KEY     # https://nvd.nist.gov/developers/request-an-api-key
```

You can also disable NVD for a quick run: `CVESEEKER_ENABLE_NVD=false`. KEV and
EPSS still work and are fast.

**Nothing found for an IP.** Shodan InternetDB only has data for previously
observed hosts; an empty result is normal and does not mean the host is safe.

## Development

```sh
pip3 install -e ".[dev]"
pytest            # 46 tests, fully mocked, no network, no recon
ruff check .
mypy cve_seeker
pip-audit
```

Tests use mocked HTTP responses and deterministic fixtures; they never contact
real services or perform any reconnaissance.

---

## Contributing

Contributions are welcome. Please keep CVESeeker **passive-only** - no active
scanning, probing or POC execution, and no new heavyweight or unvetted
dependencies (see `docs/SECURITY.md`). Add tests for new behaviour.

---

## License

Licensed under the terms in the [LICENSE](LICENSE) file.

## Support

Star the repo or follow [@FR13ND0x7F](https://twitter.com/fr13nd0x7f) - that's enough for me :P
DMs open: [@FR13ND0x7F](https://twitter.com/fr13nd0x7f)

Coded with ❤️ by Anmol K Sachan (@FR13ND0x7F)
