"""The CVESeeker passive-intelligence engine.

Orchestrates the full workflow:

    assets -> normalise -> DNS resolve -> Shodan InternetDB (ports + CVE assoc)
    -> NVD/KEV/EPSS enrichment -> GitHub POC discovery -> correlate
    -> confidence + prioritisation -> persist -> reports

Every stage is passive. The engine performs DNS resolution and talks to
documented provider APIs only; it never probes targets and never executes POC
code.
"""
from __future__ import annotations

import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..analysis import comparison as comparison_mod
from ..analysis.correlation import correlate
from ..config import Config
from ..exploits.github import GithubSearch
from ..exploits.manager import PocManager
from ..exploits.poc_in_github import PocInGithub
from ..intelligence.cisa_kev import CisaKev
from ..intelligence.enrichment import Enricher
from ..intelligence.epss import EPSS
from ..intelligence.nvd import NVD
from ..intelligence.shodan import ShodanInternetDB
from ..logging import get_logger
from ..reporting import csv_report, html_report, json_report, tree_report
from ..utils import findings as ffind
from ..utils.helpers import safe_project_name
from ..utils.http import HTTPClient
from ..utils.progress import make_bar
from .asset_manager import AssetManager
from .cache import NullCache, SqliteCache
from .database import Database
from .models import Asset, PocReference, Vulnerability
from .normalizer import parse_file, parse_lines

log = get_logger("engine")


@dataclass
class RunResult:
    project: str
    report: Dict[str, Any]
    paths: Dict[str, str] = field(default_factory=dict)
    run_id: Optional[int] = None


class Engine:
    def __init__(self, config: Config) -> None:
        self.config = config
        config.ensure_dirs()
        self.db = Database(config.db_path)
        cache = SqliteCache(self.db, ttl=config.cache_ttl, enabled=config.cache_enabled) \
            if config.cache_enabled else NullCache()
        self.http = HTTPClient(
            timeout=config.http_timeout,
            max_retries=config.max_retries,
            backoff_factor=config.backoff_factor,
            rate_limit_sleep=config.rate_limit_sleep,
            user_agent=config.user_agent,
            cache=cache,
            cache_enabled=config.cache_enabled,
        )
        # Providers
        self.shodan = ShodanInternetDB(self.http, min_interval=config.shodan_min_interval)
        self.nvd = NVD(self.http, api_key=config.nvd_api_key) if config.enable_nvd else None
        self.kev = CisaKev(self.http) if config.enable_kev else None
        self.epss = EPSS(self.http) if config.enable_epss else None
        self.enricher = Enricher(nvd=self.nvd, kev=self.kev, epss=self.epss, max_workers=config.max_workers)
        poc_providers: List[object] = []
        if config.enable_github_poc:
            poc_providers.append(PocInGithub(self.http))
        if config.enable_github_search:
            poc_providers.append(GithubSearch(self.http, token=config.github_token, enabled=True))
        self.poc_manager = PocManager(poc_providers, max_workers=config.max_workers)
        self.provider_status: Dict[str, str] = {}

    def close(self) -> None:
        self.http.close()
        self.db.close()

    def __enter__(self) -> "Engine":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # ---- public operations -----------------------------------------------
    def scan(
        self,
        *,
        project: str,
        file: Optional[str] = None,
        inputs: Optional[List[str]] = None,
        formats: Optional[List[str]] = None,
    ) -> RunResult:
        project = safe_project_name(project)
        if file:
            assets, skipped = parse_file(file, max_cidr_hosts=self.config.max_cidr_hosts)
        else:
            assets, skipped = parse_lines(inputs or [], max_cidr_hosts=self.config.max_cidr_hosts)
        log.info("parsed %d assets (%d skipped)", len(assets), len(skipped))

        project_id = self.db.get_or_create_project(project)
        prior_runs = self.db.run_count(project_id)
        if prior_runs:
            log.warning(
                "Project '%s' already exists (%d previous run(s)). report.* is refreshed to "
                "the latest; every run is also kept as a timestamped copy in history/.",
                project, prior_runs,
            )
        run_id = self.db.start_run(project_id)

        manager = AssetManager(assets, max_workers=self.config.max_workers).resolve_all()
        stats = manager.stats()
        log.debug("resolution stats: %s", stats)
        if not self.config.quiet and manager.assets:
            self._section("Assets resolved")
            for line in ffind.asset_table(manager.assets):
                print(line, file=sys.stderr)

        unique_ips = manager.unique_ips()
        self._section("Shodan InternetDB  (passive port & CVE lookup)")
        ports_by_ip, cpes_by_ip, ip_to_cves = self._collect_shodan(unique_ips)

        all_cves = sorted({c for cves in ip_to_cves.values() for c in cves})
        log.info("collected %d unique CVEs across %d IPs", len(all_cves), len(unique_ips))

        if not self.config.quiet and (ports_by_ip or ip_to_cves):
            print("", file=sys.stderr)  # gap after the "collected ..." log line
            for line in ffind.host_report(manager.assets, ports_by_ip, ip_to_cves):
                print(line, file=sys.stderr)

        # Map each CVE to the asset(s) it was observed on, for asset-aware output.
        cve_to_assets: Dict[str, List[str]] = {}
        for ip, cves in ip_to_cves.items():
            labels = [ip] + manager.ip_to_domains.get(ip, [])
            for c in cves:
                bucket = cve_to_assets.setdefault(c.upper(), [])
                for label in labels:
                    if label not in bucket:
                        bucket.append(label)

        show = not self.config.quiet
        self._section("Enrichment  (NVD / KEV / EPSS)")
        enrich_bar = make_bar(len(all_cves), "  enriching", enabled=show)
        enriched = self.enricher.enrich(
            all_cves,
            on_nvd_progress=enrich_bar.update,
            on_finding=(enrich_bar.log if show else None),
            asset_labels=cve_to_assets,
        )
        enrich_bar.close()

        self._section("Proof-of-concept references  (catalogue metadata only)")
        poc_bar = make_bar(len(all_cves), "  discovering", enabled=show)
        pocs = self.poc_manager.discover(all_cves, on_progress=poc_bar.update)
        poc_bar.close()

        vulns = correlate(ip_to_cves, enriched, pocs, ip_to_domains=manager.ip_to_domains)
        self._infer_services(vulns, ip_to_cves, cpes_by_ip, ports_by_ip)

        self._record_provider_status()
        report = json_report.build_report(
            project=project,
            assets=manager.assets,
            vulns=vulns,
            ports_by_ip=ports_by_ip,
            asset_stats=stats,
            skipped_inputs=skipped,
            provider_status=self.provider_status,
        )

        self._persist(project_id, run_id, manager.assets, ports_by_ip, vulns)
        self.db.finish_run(run_id, report["summary"])

        paths = self._write_reports(project, report, formats, archive=True, run_id=run_id)
        return RunResult(project=project, report=report, paths=paths, run_id=run_id)

    def lookup(self, cves: List[str], *, project: str = "cve-lookup", formats: Optional[List[str]] = None) -> RunResult:
        project = safe_project_name(project)
        valid = sorted({c.upper() for c in cves if c})
        show = not self.config.quiet
        self._section("Enrichment  (NVD / KEV / EPSS)")
        eb = make_bar(len(valid), "  enriching", enabled=show)
        enriched = self.enricher.enrich(
            valid, on_nvd_progress=eb.update, on_finding=(eb.log if show else None)
        )
        eb.close()
        self._section("Proof-of-concept references  (catalogue metadata only)")
        pb = make_bar(len(valid), "  discovering", enabled=show)
        pocs = self.poc_manager.discover(valid, on_progress=pb.update)
        pb.close()
        vulns: Dict[str, Vulnerability] = {}
        for cve in valid:
            vuln = enriched.get(cve) or Vulnerability(cve=cve)
            vuln.pocs = pocs.get(cve, [])
            from ..analysis import confidence as conf
            from ..analysis import prioritization as prio
            vuln.confidence = conf.assess(vuln)
            prio.prioritize(vuln)
            vulns[cve] = vuln

        self._record_provider_status()
        report = json_report.build_report(
            project=project, assets=[], vulns=vulns, ports_by_ip={},
            asset_stats={}, skipped_inputs=[], provider_status=self.provider_status,
        )
        paths = self._write_reports(project, report, formats) if formats is not None else {}
        return RunResult(project=project, report=report, paths=paths)

    @staticmethod
    def _asset_stats(assets: List[Asset]) -> Dict[str, int]:
        return {
            "assets": len(assets),
            "unique_ips": len({ip for a in assets for ip in a.ips}),
            "domains": sum(1 for a in assets if a.asset_type == "domain"),
        }

    def _load_run_models(self, run: int):
        """Reconstruct (assets, vulns, ports_by_ip) for a stored run from the DB."""
        import dataclasses

        def _mk(cls, data: Dict[str, Any]):
            names = {f.name for f in dataclasses.fields(cls)}
            return cls(**{k: v for k, v in data.items() if k in names and k != "pocs"})

        assets = [_mk(Asset, d) for d in self.db.assets_for_run(run)]
        vulns: Dict[str, Vulnerability] = {}
        for cve, d in self.db.cves_for_run(run).items():
            v = _mk(Vulnerability, d)
            v.pocs = [_mk(PocReference, p) for p in d.get("pocs", [])]
            vulns[cve] = v
        return assets, vulns, self.db.ports_for_run(run)

    def rebuild_report(self, project: str, *, formats: Optional[List[str]] = None) -> Optional[RunResult]:
        """Regenerate reports for the latest stored run from the database only.

        Unlike lookup(), this does no network I/O and preserves the asset->CVE
        associations captured during the original scan. It does not create a new
        run or archive history (it reproduces an existing run's output).
        """
        project = safe_project_name(project)
        pid = self.db.get_or_create_project(project)
        run = self.db.latest_finished_run_id(pid)
        if run is None:
            return None
        assets, vulns, ports = self._load_run_models(run)
        self._record_provider_status()
        report = json_report.build_report(
            project=project, assets=assets, vulns=vulns, ports_by_ip=ports,
            asset_stats=self._asset_stats(assets), skipped_inputs=[], provider_status=self.provider_status,
        )
        paths = self._write_reports(project, report, formats, archive=False)
        return RunResult(project=project, report=report, paths=paths, run_id=run)

    def enrich_stored(self, project: str, *, formats: Optional[List[str]] = None) -> Optional[RunResult]:
        """Refresh intelligence (NVD/KEV/EPSS/POC) for a project's stored CVEs,
        preserving their asset associations, and save the result as a new run."""
        from ..analysis import confidence as conf
        from ..analysis import prioritization as prio

        project = safe_project_name(project)
        pid = self.db.get_or_create_project(project)
        run = self.db.latest_finished_run_id(pid)
        if run is None:
            return None
        assets, stored_vulns, ports = self._load_run_models(run)
        cve_list = sorted(stored_vulns)
        stored_assets = {cve: v.assets for cve, v in stored_vulns.items()}

        show = not self.config.quiet
        eb = make_bar(len(cve_list), "  enriching (NVD/KEV/EPSS)", enabled=show)
        enriched = self.enricher.enrich(
            cve_list, on_nvd_progress=eb.update, on_finding=(eb.log if show else None),
            asset_labels=stored_assets,
        )
        eb.close()
        pb = make_bar(len(cve_list), "  discovering POC refs    ", enabled=show)
        pocs = self.poc_manager.discover(cve_list, on_progress=pb.update)
        pb.close()

        vulns: Dict[str, Vulnerability] = {}
        for cve in cve_list:
            v = enriched.get(cve) or Vulnerability(cve=cve)
            v.pocs = pocs.get(cve, [])
            v.assets = stored_assets.get(cve, [])  # keep the asset association
            v.confidence = conf.assess(v)
            prio.prioritize(v)
            vulns[cve] = v

        self._record_provider_status()
        new_run = self.db.start_run(pid)
        self._persist(pid, new_run, assets, ports, vulns)
        report = json_report.build_report(
            project=project, assets=assets, vulns=vulns, ports_by_ip=ports,
            asset_stats=self._asset_stats(assets), skipped_inputs=[], provider_status=self.provider_status,
        )
        self.db.finish_run(new_run, report["summary"])
        paths = self._write_reports(project, report, formats, archive=True, run_id=new_run)
        return RunResult(project=project, report=report, paths=paths, run_id=new_run)

    def compare(self, project: str) -> Optional[Dict[str, Any]]:
        project = safe_project_name(project)
        project_id = self.db.get_or_create_project(project)
        latest = self.db.latest_finished_run_id(project_id)
        if latest is None:
            return None
        previous = self.db.previous_run_id(project_id, latest)
        if previous is None:
            return None
        prev_snap = {"assets": self.db.assets_for_run(previous), "cves": self.db.cves_for_run(previous)}
        latest_snap = {"assets": self.db.assets_for_run(latest), "cves": self.db.cves_for_run(latest)}
        return comparison_mod.compare(prev_snap, latest_snap).to_dict()

    def list_projects(self) -> List[Dict[str, Any]]:
        return self.db.list_projects()

    # ---- internals --------------------------------------------------------
    def _section(self, title: str) -> None:
        if not self.config.quiet:
            print(ffind.section(title), file=sys.stderr)

    def _collect_shodan(self, ips: List[str]):
        ports_by_ip: Dict[str, List[int]] = {}
        cpes_by_ip: Dict[str, List[str]] = {}
        ip_to_cves: Dict[str, List[str]] = {}
        if not ips:
            return ports_by_ip, cpes_by_ip, ip_to_cves
        workers = min(self.config.max_workers, len(ips))
        bar = make_bar(len(ips), "  querying", enabled=not self.config.quiet)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for ip, record in zip(ips, pool.map(self.shodan.lookup, ips)):
                if not record.available:
                    self.provider_status["shodan_internetdb"] = "partial (some lookups failed)"
                if record.ports:
                    ports_by_ip[ip] = record.ports
                if record.cpes:
                    cpes_by_ip[ip] = record.cpes
                if record.vulns:
                    ip_to_cves[ip] = record.vulns
                bar.update()
        bar.close()
        return ports_by_ip, cpes_by_ip, ip_to_cves

    @staticmethod
    def _infer_services(vulns, ip_to_cves, cpes_by_ip, ports_by_ip) -> None:
        """Attach a heuristic, unconfirmed service/port hint to each CVE by
        matching its NVD-affected products against the host CPEs it appears on."""
        from ..analysis import inference as infer_mod

        cve_to_ips: Dict[str, List[str]] = {}
        for ip, cves in ip_to_cves.items():
            for c in cves:
                cve_to_ips.setdefault(c.upper(), []).append(ip)
        for cve, vuln in vulns.items():
            host_cpes: List[str] = []
            host_ports: List[int] = []
            for ip in cve_to_ips.get(cve.upper(), []):
                host_cpes.extend(cpes_by_ip.get(ip, []))
                host_ports.extend(ports_by_ip.get(ip, []))
            if not host_cpes:
                continue
            products, ports = infer_mod.infer(vuln.products, vuln.vendors, host_cpes, host_ports)
            vuln.inferred_products = products
            vuln.inferred_ports = ports

    def _record_provider_status(self) -> None:
        self.provider_status.setdefault("shodan_internetdb", "ok")
        self.provider_status["nvd"] = "enabled" if self.nvd else "disabled"
        self.provider_status["cisa_kev"] = (
            "unavailable" if (self.kev and not self.kev.available) else ("enabled" if self.kev else "disabled")
        )
        self.provider_status["epss"] = "enabled" if self.epss else "disabled"
        self.provider_status["poc_in_github"] = "enabled" if self.config.enable_github_poc else "disabled"
        self.provider_status["github_search"] = "enabled" if self.config.enable_github_search else "disabled"

    def _persist(self, project_id, run_id, assets: List[Asset], ports_by_ip, vulns) -> None:
        for asset in assets:
            self.db.save_asset(project_id, run_id, asset.to_dict())
        for ip, ports in ports_by_ip.items():
            for port in ports:
                self.db.save_port(project_id, run_id, ip, port, "shodan_internetdb")
        for cve, vuln in vulns.items():
            self.db.save_cve(project_id, run_id, cve, vuln.to_dict())
            for poc in vuln.pocs:
                self.db.save_poc(project_id, run_id, cve, poc.url, poc.to_dict())

    def _write_reports(
        self, project: str, report: Dict[str, Any], formats: Optional[List[str]],
        *, archive: bool = True, run_id: Optional[int] = None,
    ) -> Dict[str, str]:
        formats = formats or ["json", "html", "tree"]
        out_dir = self.config.output_dir / project
        out_dir.mkdir(parents=True, exist_ok=True)

        comparison = self.compare(project) if ("html" in formats or "json" in formats) else None
        # Per-format "latest" filenames and their writers.
        latest_paths: Dict[str, Path] = {}
        if "json" in formats:
            report_for_json = {**report, "comparison": comparison} if comparison else report
            latest_paths["json"] = json_report.write_json(report_for_json, out_dir / "report.json")
        if "html" in formats:
            latest_paths["html"] = html_report.write_html(report, out_dir / "report.html", comparison=comparison)
        if "csv" in formats:
            latest_paths["csv"] = csv_report.write_csv(report, out_dir / "report.csv")
        if "tree" in formats:
            latest_paths["tree"] = tree_report.write_tree(report, out_dir / "report_tree.html")

        paths: Dict[str, str] = {k: str(v) for k, v in latest_paths.items()}

        # Archive EVERY run with a unique timestamp so no prior report is lost;
        # report.* always stays as the convenient latest pointer.
        ts = report.get("meta", {}).get("generated_at", "").replace(":", "").replace("-", "").replace("T", "_").rstrip("Z")
        if archive and ts:
            archive_dir = out_dir / "history"
            archive_dir.mkdir(parents=True, exist_ok=True)
            # run_id guarantees uniqueness; without one (e.g. lookup) fall back to a
            # numeric suffix so two runs in the same second never overwrite each other.
            tag = f"{ts}_run{run_id}" if run_id is not None else ts
            for fmt, latest in latest_paths.items():
                dest = archive_dir / f"{latest.stem}_{tag}{latest.suffix}"
                if run_id is None:
                    n = 2
                    while dest.exists():
                        dest = archive_dir / f"{latest.stem}_{ts}-{n}{latest.suffix}"
                        n += 1
                try:
                    dest.write_bytes(latest.read_bytes())
                    paths[f"{fmt}_archived"] = str(dest)
                except OSError as exc:  # pragma: no cover
                    log.warning("could not archive %s report: %s", fmt, exc)
        return paths
