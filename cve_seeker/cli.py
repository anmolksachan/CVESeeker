"""Command-line interface for CVESeeker.

Supports a modern subcommand interface (scan/lookup/report/compare/enrich/
projects) and preserves the original backward-compatible flags
(``--file``/``--project`` and ``--cve``).
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from . import BANNER, __version__
from .config import Config
from .core.engine import Engine
from .logging import get_logger, setup_logging

log = get_logger("cli")


def _print_banner(quiet: bool) -> None:
    if not quiet:
        print(BANNER, file=sys.stderr)


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("-q", "--quiet", action="store_true", help="Only errors and final paths")
    p.add_argument("-v", "--verbose", action="store_true", help="Debug logging")
    p.add_argument("--json", action="store_true", dest="json_out", help="Print the report JSON to stdout")
    p.add_argument("--no-cache", action="store_true", help="Disable response caching")
    p.add_argument("--output-dir", help="Base output directory (default: LastScans)")
    p.add_argument("--formats", help="Comma-separated report formats: json,html,tree,csv (default json,html,tree)")


_EXAMPLES = """
examples:
  # Scan a scope file (domains / IPs / CIDRs), write JSON + HTML
  cve-seeker scan --file scope.txt --project client-a

  # Scan inline targets
  cve-seeker scan --target 1.1.1.1 --target example.com --project client-a

  # Reverse CVE lookup (metadata + public POC references)
  cve-seeker lookup --cve CVE-2021-44228
  cve-seeker lookup --file cves.txt --project research --formats json,html,csv

  # Compare the latest two runs of a project
  cve-seeker compare --project client-a

  # List stored projects
  cve-seeker projects

  # Save API keys into .env (NVD key gives a ~10x enrichment speed-up)
  cve-seeker config --nvd-key YOUR_NVD_KEY
  cve-seeker config --show

  # Inspect or clear the cached provider responses
  cve-seeker cache
  cve-seeker cache --clear

  # Legacy (v2.x) invocation still works
  python3 cveSeeker.py --file scope.txt --project client-a
  python3 cveSeeker.py --cve CVE-2021-44228

Get a free NVD API key: https://nvd.nist.gov/developers/request-an-api-key
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cve-seeker",
        description="CVESeeker - passive vulnerability intelligence (no active scanning).",
        epilog=_EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"CVESeeker {__version__}")
    # Legacy flags (kept for backward compatibility with v2.x).
    parser.add_argument("--file", help="[legacy] Input file of domains/IPs")
    parser.add_argument("--project", help="[legacy] Project name")
    parser.add_argument("--cve", help="[legacy] Single CVE reverse lookup")
    # Common flags on the top-level parser too, so legacy mode accepts them.
    _add_common(parser)

    sub = parser.add_subparsers(dest="command")

    sp = sub.add_parser("scan", help="Collect passive intelligence for assets")
    sp.add_argument("--file", help="Input file of domains/IPs/CIDRs")
    sp.add_argument("--target", action="append", default=[], help="Inline target (repeatable)")
    sp.add_argument("--project", required=True, help="Project name")
    _add_common(sp)

    lp = sub.add_parser("lookup", help="Reverse CVE lookup (metadata + POC references)")
    lp.add_argument("--cve", action="append", default=[], help="CVE id (repeatable)")
    lp.add_argument("--file", help="File of CVE ids, one per line")
    lp.add_argument("--project", default="cve-lookup", help="Project name for stored output")
    _add_common(lp)

    rp = sub.add_parser("report", help="Rebuild reports from the latest stored run")
    rp.add_argument("--project", required=True)
    _add_common(rp)

    cp = sub.add_parser("compare", help="Compare the latest two runs of a project")
    cp.add_argument("--project", required=True)
    _add_common(cp)

    ep = sub.add_parser("enrich", help="Re-run enrichment on the latest stored run's CVEs")
    ep.add_argument("--project", required=True)
    _add_common(ep)

    pp = sub.add_parser("projects", help="List stored projects")
    _add_common(pp)

    cap = sub.add_parser("cache", help="Show or clear the cached provider responses")
    cap.add_argument("--clear", action="store_true", help="Delete cached responses")
    cap.add_argument("--namespace", help="Limit --clear to one namespace (e.g. nvd, epss, kev)")
    _add_common(cap)

    cfgp = sub.add_parser("config", help="Save API keys/settings into .env, or show current config")
    cfgp.add_argument("--nvd-key", help="Set NVD_API_KEY (raises NVD rate limit ~10x)")
    cfgp.add_argument("--github-token", help="Set GITHUB_TOKEN (for optional GitHub POC search)")
    cfgp.add_argument("--set", action="append", default=[], metavar="KEY=VALUE",
                      help="Set any config variable (repeatable), e.g. --set CVESEEKER_MAX_WORKERS=4")
    cfgp.add_argument("--remove-nvd-key", action="store_true", help="Remove NVD_API_KEY from .env")
    cfgp.add_argument("--remove-github-token", action="store_true", help="Remove GITHUB_TOKEN from .env")
    cfgp.add_argument("--unset", action="append", default=[], metavar="KEY",
                      help="Remove any config variable from .env (repeatable)")
    cfgp.add_argument("--env-file", default=".env", help="Path to the .env file (default: .env)")
    cfgp.add_argument("--show", action="store_true", help="Show the effective config (secrets masked)")
    cfgp.add_argument("-q", "--quiet", action="store_true", help=argparse.SUPPRESS)
    cfgp.add_argument("-v", "--verbose", action="store_true", help=argparse.SUPPRESS)
    return parser


def _config_from_args(args: argparse.Namespace) -> Config:
    overrides = {}
    if getattr(args, "output_dir", None):
        overrides["output_dir"] = args.output_dir
    if getattr(args, "no_cache", False):
        overrides["cache_enabled"] = False
    overrides["quiet"] = getattr(args, "quiet", False)
    overrides["verbose"] = getattr(args, "verbose", False)
    return Config.load(**overrides)


_KNOWN_FORMATS = {"json", "html", "tree", "csv"}


def _formats(args: argparse.Namespace) -> Optional[List[str]]:
    raw = getattr(args, "formats", None)
    if not raw:
        return None
    requested = [f.strip().lower() for f in raw.split(",") if f.strip()]
    known = [f for f in requested if f in _KNOWN_FORMATS]
    unknown = [f for f in requested if f not in _KNOWN_FORMATS]
    if unknown:
        print(f"[!] Ignoring unknown report format(s): {', '.join(unknown)} "
              f"(valid: {', '.join(sorted(_KNOWN_FORMATS))})")
    return known or None


def _emit(result, args) -> None:
    if getattr(args, "json_out", False):
        print(json.dumps(result.report, indent=2, ensure_ascii=False))
    paths = result.paths or {}
    for fmt, path in paths.items():
        if fmt.endswith("_archived"):
            continue
        print(f"[+] {fmt.upper()} report: {path}")
    archived = [p for k, p in paths.items() if k.endswith("_archived")]
    if archived:
        from pathlib import Path as _P
        print(f"[+] Archived copy: {_P(archived[0]).parent}/ ({len(archived)} file(s))")
    s = result.report.get("summary", {})
    if not getattr(args, "quiet", False):
        print(
            f"[=] CVEs: {s.get('total_cves',0)} | Critical: {s.get('critical',0)} "
            f"High: {s.get('high',0)} | KEV: {s.get('kev_findings',0)} | "
            f"POC refs: {s.get('public_poc_references',0)} | "
            f"Needs verification: {s.get('needs_verification',0)}",
            file=sys.stderr,
        )


def _read_cves(args: argparse.Namespace) -> List[str]:
    cves = list(getattr(args, "cve", []) or [])
    if getattr(args, "file", None):
        with open(args.file, "r", encoding="utf-8") as fh:
            cves.extend(line.strip() for line in fh if line.strip())
    return cves


def _cmd_config(args: argparse.Namespace) -> int:
    from .config import remove_env_keys, update_env_file

    if getattr(args, "show", False):
        cfg = Config.load(env_file=args.env_file)
        print(json.dumps(cfg.redacted(), indent=2))
        return 0

    # Removals
    to_remove: list = list(getattr(args, "unset", []) or [])
    if getattr(args, "remove_nvd_key", False):
        to_remove.append("NVD_API_KEY")
    if getattr(args, "remove_github_token", False):
        to_remove.append("GITHUB_TOKEN")

    # Additions / updates
    updates: dict = {}
    if getattr(args, "nvd_key", None):
        updates["NVD_API_KEY"] = args.nvd_key
    if getattr(args, "github_token", None):
        updates["GITHUB_TOKEN"] = args.github_token
    for pair in getattr(args, "set", []) or []:
        if "=" not in pair:
            print(f"[-] Ignoring malformed --set '{pair}' (expected KEY=VALUE)", file=sys.stderr)
            continue
        key, _, value = pair.partition("=")
        updates[key.strip()] = value.strip()

    if not updates and not to_remove:
        print("[-] Nothing to do. Use --nvd-key/--github-token/--set to add, "
              "--remove-nvd-key/--remove-github-token/--unset to remove, or --show.", file=sys.stderr)
        return 1

    secrets = {"NVD_API_KEY", "GITHUB_TOKEN"}
    if updates:
        path = update_env_file(args.env_file, updates)
        masked = ", ".join((f"{k}=***" if k in secrets else k) for k in updates)
        print(f"[+] Set in {path}: {masked}")
    if to_remove:
        path, removed = remove_env_keys(args.env_file, to_remove)
        if removed:
            print(f"[+] Removed from {path}: {', '.join(removed)}")
        else:
            print(f"[=] Nothing to remove in {path} for: {', '.join(to_remove)}")
    print("    Changes apply on the next run. The .env file is git-ignored.")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    setup_logging("DEBUG" if getattr(args, "verbose", False) else ("ERROR" if getattr(args, "quiet", False) else "INFO"))
    _print_banner(getattr(args, "quiet", False))
    try:
        return _dispatch(args, parser)
    except KeyboardInterrupt:
        from .utils import progress
        bar = progress.active_bar()
        if bar is not None:
            bar.close()
        print("\n[!] Interrupted. Nothing was saved for this run; cached responses are kept "
              "so a re-run resumes quickly.", file=sys.stderr)
        return 130


def _dispatch(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    # ---- legacy mode (no subcommand) -------------------------------------
    if not args.command:
        if args.cve:
            with Engine(_config_from_args(args)) as engine:
                result = engine.lookup([args.cve], project=args.project or "cve-lookup", formats=_formats(args))
                for cve, v in result.report.get("cves", {}).items():
                    print(f"\n[+] {cve}  (priority: {v.get('priority')}, CVSS: {v.get('cvss_score')}, KEV: {v.get('kev')})")
                    for poc in v.get("pocs", []):
                        print(f"    {poc.get('url')}")
                _emit(result, args)
            return 0
        if args.file and args.project:
            with Engine(_config_from_args(args)) as engine:
                result = engine.scan(project=args.project, file=args.file, formats=_formats(args))
                _emit(result, args)
            return 0
        parser.print_help()
        return 1

    # ---- subcommands ------------------------------------------------------
    cmd = args.command
    if cmd == "config":
        return _cmd_config(args)

    if cmd == "projects":
        with Engine(_config_from_args(args)) as engine:
            for p in engine.list_projects():
                print(f"{p['name']:<40} runs={p['runs']:<4} created={p['created_at']}")
        return 0

    if cmd == "cache":
        with Engine(_config_from_args(args)) as engine:
            if args.clear:
                removed = engine.db.clear_cache(args.namespace or None)
                scope = f" (namespace '{args.namespace}')" if args.namespace else ""
                print(f"[+] Cleared {removed} cached response(s){scope}.")
                return 0
            stats = engine.db.cache_stats()
            print(f"[=] Cache: {stats['entries']} entr{'y' if stats['entries'] == 1 else 'ies'}"
                  f" at {engine.config.db_path}")
            for ns, n in stats["by_namespace"].items():
                print(f"      {ns:<16} {n}")
            if stats["entries"]:
                print("    Use 'cve-seeker cache --clear' to delete all cached responses.")
        return 0

    if cmd == "scan":
        with Engine(_config_from_args(args)) as engine:
            result = engine.scan(project=args.project, file=args.file, inputs=args.target, formats=_formats(args))
            _emit(result, args)
        return 0

    if cmd == "lookup":
        cves = _read_cves(args)
        if not cves:
            print("[-] No CVEs supplied (use --cve or --file)", file=sys.stderr)
            return 1
        with Engine(_config_from_args(args)) as engine:
            result = engine.lookup(cves, project=args.project, formats=_formats(args) or ["json", "html", "tree"])
            _emit(result, args)
        return 0

    if cmd == "compare":
        with Engine(_config_from_args(args)) as engine:
            diff = engine.compare(args.project)
        if diff is None:
            print("[-] Need at least two finished runs to compare.", file=sys.stderr)
            return 1
        print(json.dumps(diff, indent=2, ensure_ascii=False))
        return 0

    if cmd == "enrich":
        with Engine(_config_from_args(args)) as engine:
            result = engine.enrich_stored(
                args.project, formats=_formats(args) or ["json", "html", "tree"]
            )
            if result is None:
                print("[-] No stored run to enrich.", file=sys.stderr)
                return 1
            _emit(result, args)
        return 0

    if cmd == "report":
        with Engine(_config_from_args(args)) as engine:
            result = engine.rebuild_report(
                args.project, formats=_formats(args) or ["json", "html", "tree"]
            )
            if result is None:
                print("[-] No stored run for this project.", file=sys.stderr)
                return 1
            _emit(result, args)
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
