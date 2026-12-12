"""Centralised configuration for CVESeeker.

Configuration is resolved from (in order of precedence):
1. Explicit keyword arguments to ``Config.load``.
2. Environment variables.
3. A local ``.env`` file (parsed with a tiny built-in parser, no dependency).
4. Documented defaults.

No secret is ever hardcoded. API keys are optional: a missing key only disables
the features that strictly require it, never the rest of the application.
"""
from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Optional

# Provider base URLs (documented, public APIs).
SHODAN_INTERNETDB_URL = "https://internetdb.shodan.io"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
POC_IN_GITHUB_URL = "https://poc-in-github.motikan2010.net/api/v1/"
GITHUB_API_URL = "https://api.github.com"


def _parse_env_file(path: Path) -> Dict[str, str]:
    """Parse a minimal ``KEY=VALUE`` .env file. Lines starting with ``#`` and
    blank lines are ignored. Surrounding quotes are stripped. This intentionally
    avoids a third-party dotenv dependency."""
    data: Dict[str, str] = {}
    if not path.is_file():
        return data
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            data[key] = value
    return data


def update_env_file(path: str | os.PathLike[str], updates: Dict[str, str]) -> Path:
    """Create or update a ``.env`` file, preserving existing lines/comments.

    Keys already present are updated in place; new keys are appended. Returns the
    path written. Values are not quoted unless they contain spaces.
    """
    p = Path(path)
    lines = p.read_text(encoding="utf-8", errors="replace").splitlines() if p.is_file() else []
    remaining = dict(updates)
    out: list[str] = []
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            key = stripped.split("=", 1)[0].strip()
            if key in remaining:
                out.append(f"{key}={_quote_env(remaining.pop(key))}")
                continue
        out.append(line)
    for key, value in remaining.items():
        out.append(f"{key}={_quote_env(value)}")
    p.write_text("\n".join(out) + "\n", encoding="utf-8")
    try:
        p.chmod(0o600)  # keys are secrets; restrict permissions
    except OSError:
        pass
    return p


def remove_env_keys(path: str | os.PathLike[str], keys: list[str]) -> tuple[Path, list[str]]:
    """Remove the given keys from a ``.env`` file. Returns (path, removed_keys)."""
    p = Path(path)
    if not p.is_file():
        return p, []
    keyset = {k.strip() for k in keys}
    out: list[str] = []
    removed: list[str] = []
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            key = stripped.split("=", 1)[0].strip()
            if key in keyset:
                removed.append(key)
                continue
        out.append(line)
    p.write_text(("\n".join(out) + "\n") if out else "", encoding="utf-8")
    return p, removed


def _quote_env(value: str) -> str:
    value = "" if value is None else str(value)
    return f'"{value}"' if (" " in value or "#" in value) else value


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _as_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_float(value: Any, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


@dataclass
class Config:
    """Runtime configuration. All fields have safe defaults."""

    # Storage
    output_dir: Path = Path("LastScans")
    db_path: Optional[Path] = None  # defaults to <output_dir>/cveseeker.db
    cache_dir: Optional[Path] = None  # defaults to <output_dir>/.cache

    # HTTP behaviour
    http_timeout: float = 20.0
    max_retries: int = 3
    backoff_factor: float = 0.8
    rate_limit_sleep: float = 1.0  # base pause when a provider asks us to slow down
    user_agent: str = "CVESeeker/3.0 (+https://github.com/anmolksachan/CVESeeker)"

    # Concurrency (bounded, to never overwhelm providers)
    max_workers: int = 8

    # Proactive pacing for the unauthenticated Shodan InternetDB endpoint:
    # a minimum interval (seconds) between real network calls, shared across
    # worker threads. Keeps large scans a good API citizen so InternetDB does
    # not start returning 429s. Set 0 to disable (reactive backoff still applies).
    shodan_min_interval: float = 0.1

    # Caching
    cache_enabled: bool = True
    cache_ttl: int = 86_400  # seconds; KEV/EPSS/NVD responses are cached for a day

    # Optional API credentials
    nvd_api_key: Optional[str] = None
    github_token: Optional[str] = None

    # Feature toggles
    enable_nvd: bool = True
    enable_kev: bool = True
    enable_epss: bool = True
    enable_github_poc: bool = True
    enable_github_search: bool = False  # off by default (needs token + stricter limits)

    # Logging / output
    log_level: str = "INFO"
    quiet: bool = False
    verbose: bool = False

    # Safety limits
    max_cidr_hosts: int = 1024  # refuse to expand a range larger than this

    extra: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def load(cls, env_file: str | os.PathLike[str] | None = ".env", **overrides: Any) -> "Config":
        file_env = _parse_env_file(Path(env_file)) if env_file else {}

        def get(name: str, default: Any = None) -> Any:
            # overrides win, then real environment, then .env file, then default
            if name.lower() in overrides and overrides[name.lower()] is not None:
                return overrides[name.lower()]
            return os.environ.get(name, file_env.get(name, default))

        output_dir = Path(get("CVESEEKER_OUTPUT_DIR", "LastScans"))
        cfg = cls(
            output_dir=output_dir,
            # Only pin db/cache paths if explicitly provided; otherwise leave them
            # None so _finalise() derives them from the FINAL output_dir (which may
            # be changed below by an override such as --output-dir).
            db_path=Path(get("CVESEEKER_DB")) if get("CVESEEKER_DB") else None,
            cache_dir=Path(get("CVESEEKER_CACHE_DIR")) if get("CVESEEKER_CACHE_DIR") else None,
            http_timeout=_as_float(get("CVESEEKER_HTTP_TIMEOUT"), 20.0),
            max_retries=_as_int(get("CVESEEKER_MAX_RETRIES"), 3),
            backoff_factor=_as_float(get("CVESEEKER_BACKOFF"), 0.8),
            max_workers=_as_int(get("CVESEEKER_MAX_WORKERS"), 8),
            shodan_min_interval=_as_float(get("CVESEEKER_SHODAN_MIN_INTERVAL"), 0.1),
            cache_enabled=_as_bool(get("CVESEEKER_CACHE_ENABLED"), True),
            cache_ttl=_as_int(get("CVESEEKER_CACHE_TTL"), 86_400),
            nvd_api_key=get("NVD_API_KEY") or None,
            github_token=get("GITHUB_TOKEN") or None,
            enable_nvd=_as_bool(get("CVESEEKER_ENABLE_NVD"), True),
            enable_kev=_as_bool(get("CVESEEKER_ENABLE_KEV"), True),
            enable_epss=_as_bool(get("CVESEEKER_ENABLE_EPSS"), True),
            enable_github_poc=_as_bool(get("CVESEEKER_ENABLE_GITHUB_POC"), True),
            enable_github_search=_as_bool(get("CVESEEKER_ENABLE_GITHUB_SEARCH"), False),
            log_level=str(get("CVESEEKER_LOG_LEVEL", "INFO")),
            max_cidr_hosts=_as_int(get("CVESEEKER_MAX_CIDR_HOSTS"), 1024),
        )
        for key, value in overrides.items():
            if value is None:
                continue
            if hasattr(cfg, key):
                setattr(cfg, key, value)
        cfg._finalise()
        return cfg

    def _finalise(self) -> None:
        self.output_dir = Path(self.output_dir)
        self.db_path = Path(self.db_path) if self.db_path else self.output_dir / "cveseeker.db"
        self.cache_dir = Path(self.cache_dir) if self.cache_dir else self.output_dir / ".cache"
        if self.verbose:
            self.log_level = "DEBUG"
        if self.quiet:
            self.log_level = "ERROR"

    def ensure_dirs(self) -> None:
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)

    def redacted(self) -> Dict[str, Any]:
        """Config as a dict with secrets masked, safe for logging/reports."""
        data = asdict(self)
        for secret in ("nvd_api_key", "github_token"):
            if data.get(secret):
                data[secret] = "***redacted***"
        return {k: (str(v) if isinstance(v, Path) else v) for k, v in data.items()}
