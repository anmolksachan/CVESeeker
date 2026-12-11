# Security & Dependency Review

CVESeeker is a passive vulnerability-intelligence tool. This document records the
security posture of the project and the dependency review performed for 3.0.

## Passive-only guarantee

The application performs only:

- DNS resolution of names the user explicitly supplied (A/AAAA via the standard
  library; optional CNAME via dnspython).
- HTTPS requests to documented provider APIs: Shodan InternetDB, NVD, CISA KEV,
  FIRST EPSS, poc-in-github, and (optionally, token-gated) the GitHub Search API.

It does **not**, anywhere in the codebase:

- Port scan, SYN/TCP/UDP probe, banner-grab, or detect services/versions.
- Make HTTP(S) requests to target services, fingerprint TLS, or discover
  directories/endpoints/subdomains.
- Brute force, validate exploits, run POC code, or retrieve/execute binaries.

No `nmap`, `masscan`, `naabu`, `rustscan`, `nuclei` or similar is present or
imported.

## POC handling

POC discovery returns **metadata only** (URL, owner, stars, dates, relevance).
CVESeeker never clones repositories, downloads files, installs dependencies or
executes any proof-of-concept code. All third-party repositories are treated as
untrusted.

## Output safety

| Risk | Mitigation |
|---|---|
| HTML injection / XSS | All dynamic content escaped with `html.escape`; URLs restricted to http/https (`safe_url`); no external JS/CSS loaded |
| CSV formula injection | `sanitize_csv_field` prefixes values starting with `= + - @` |
| Path traversal | `safe_project_name` strips separators and traversal sequences |
| Resource exhaustion | CIDR expansion bounded by `CVESEEKER_MAX_CIDR_HOSTS`; bounded concurrency; HTTP timeouts |
| Malformed API responses | All provider parsers defensive; failures isolated per provider |
| Secret exposure | API keys read from env/`.env` only; `Config.redacted()` masks them; `.env` is git-ignored |

## Dependency review (3.0)

Runtime dependencies are intentionally minimal and standard-library-first.

| Package | Why | Review |
|---|---|---|
| `requests` (>=2.28,<3) | HTTP client for provider APIs | Long-established PSF-ecosystem package; widely used; pinned to a major range |
| `colorama` (>=0.4,<0.5) | Cross-platform coloured terminal output | Mature, tiny, no transitive network behaviour |
| `dnspython` (optional) | CNAME lookups only | Not installed by default; feature degrades gracefully without it |

Everything else (validation, caching, DB, HTML/CSV/JSON generation, `.env`
parsing, concurrency) uses the Python standard library to avoid extra supply-chain
surface.

### Rules followed

- No remote shell installers, no `curl | sh`, no executing downloaded scripts.
- No unverified Git-based dependencies, no unverified binaries.
- Versions pinned to major ranges for reproducibility; `pip-audit` is wired into
  the dev extras and CI for advisory scanning.
- New dependencies require: existence on PyPI, known ownership/history, no
  typosquatting, and justification that the standard library cannot do the job.

## Reporting

Found a security issue? Open a private report via the repository's security
advisory feature, or DM [@FR13ND0x7F](https://twitter.com/fr13nd0x7f).
