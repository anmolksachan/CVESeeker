"""Historical comparison between two collection runs.

Critically, this distinguishes a genuine *change* from *missing or unavailable
intelligence*. A CVE absent from the latest run because a provider was
unreachable is reported as "unavailable", never as "the vulnerability
disappeared".
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass
class RunDiff:
    new_assets: List[str] = field(default_factory=list)
    removed_assets: List[str] = field(default_factory=list)
    new_cves: List[str] = field(default_factory=list)
    removed_cves: List[str] = field(default_factory=list)
    new_pocs: Dict[str, List[str]] = field(default_factory=dict)
    epss_changes: List[Dict[str, Any]] = field(default_factory=list)
    kev_changes: List[Dict[str, Any]] = field(default_factory=list)
    priority_changes: List[Dict[str, Any]] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "new_assets": self.new_assets,
            "removed_assets": self.removed_assets,
            "new_cves": self.new_cves,
            "removed_cves": self.removed_cves,
            "new_pocs": self.new_pocs,
            "epss_changes": self.epss_changes,
            "kev_changes": self.kev_changes,
            "priority_changes": self.priority_changes,
            "notes": self.notes,
        }


def _asset_labels(assets: List[Dict[str, Any]]) -> List[str]:
    labels: List[str] = []
    for a in assets:
        label = a.get("normalized") or a.get("original")
        if label and label not in labels:
            labels.append(label)
    return labels


def compare(
    previous: Dict[str, Any],
    latest: Dict[str, Any],
) -> RunDiff:
    """Compare two run snapshots.

    Each snapshot is a dict with keys ``assets`` (list of asset dicts) and
    ``cves`` (map of cve -> record dict).
    """
    diff = RunDiff()

    prev_assets = set(_asset_labels(previous.get("assets", [])))
    new_assets = set(_asset_labels(latest.get("assets", [])))
    diff.new_assets = sorted(new_assets - prev_assets)
    diff.removed_assets = sorted(prev_assets - new_assets)
    if diff.removed_assets:
        diff.notes.append(
            "Removed assets reflect the supplied scope/resolution for each run, "
            "not confirmation that infrastructure was decommissioned."
        )

    prev_cves = previous.get("cves", {})
    latest_cves = latest.get("cves", {})
    prev_ids = set(prev_cves)
    latest_ids = set(latest_cves)
    diff.new_cves = sorted(latest_ids - prev_ids)
    diff.removed_cves = sorted(prev_ids - latest_ids)
    if diff.removed_cves:
        diff.notes.append(
            "CVEs absent from the latest run may indicate changed provider data or "
            "an unavailable provider - not necessarily a remediated vulnerability."
        )

    for cve in sorted(latest_ids & prev_ids):
        prev = prev_cves[cve]
        cur = latest_cves[cve]

        prev_pocs = {p.get("url") for p in prev.get("pocs", []) if p.get("url")}
        cur_pocs = {p.get("url") for p in cur.get("pocs", []) if p.get("url")}
        added_pocs = sorted(cur_pocs - prev_pocs)
        if added_pocs:
            diff.new_pocs[cve] = added_pocs

        if prev.get("epss_score") != cur.get("epss_score"):
            diff.epss_changes.append(
                {"cve": cve, "from": prev.get("epss_score"), "to": cur.get("epss_score")}
            )
        if bool(prev.get("kev")) != bool(cur.get("kev")):
            diff.kev_changes.append(
                {"cve": cve, "from": bool(prev.get("kev")), "to": bool(cur.get("kev"))}
            )
        if prev.get("priority") != cur.get("priority"):
            diff.priority_changes.append(
                {"cve": cve, "from": prev.get("priority"), "to": cur.get("priority")}
            )
    return diff
