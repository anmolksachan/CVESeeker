"""Explainable vulnerability prioritisation.

Combines several passive signals into a transparent score and a human-readable
reason list. It does NOT rely on CVSS alone, and it never claims a public POC
proves successful exploitation - a POC only raises attention, not certainty.

Scoring model (0-100), additive and fully explainable:

    CVSS base ........ up to 40  (score/10 * 40)
    EPSS probability . up to 25  (epss * 25)
    CISA KEV ......... +20       (known exploited in the wild)
    Public POC ....... +10       (public exploit reference exists)
    Asset exposure ... +5        (associated with a supplied asset)

Category thresholds then fold in hard signals (KEV always >= High).
"""
from __future__ import annotations

from typing import List, Tuple

from ..core.models import Vulnerability

CRITICAL = "Critical"
HIGH = "High"
MEDIUM = "Medium"
LOW = "Low"
INFO = "Informational"
NEEDS_VERIFICATION = "Needs verification"


def _score(vuln: Vulnerability) -> Tuple[float, List[str]]:
    score = 0.0
    reasons: List[str] = []

    if vuln.cvss_score is not None:
        contrib = (vuln.cvss_score / 10.0) * 40.0
        score += contrib
        reasons.append(f"CVSS {vuln.cvss_score} ({vuln.severity}) -> +{contrib:.1f}")
    else:
        reasons.append("CVSS unavailable")

    if vuln.epss_score is not None:
        contrib = vuln.epss_score * 25.0
        score += contrib
        reasons.append(f"EPSS {vuln.epss_score:.4f} -> +{contrib:.1f}")

    if vuln.kev:
        score += 20.0
        reasons.append("CISA KEV: known exploited in the wild -> +20")

    if vuln.pocs:
        score += 10.0
        reasons.append(f"Public POC reference(s): {len(vuln.pocs)} -> +10")

    if vuln.assets:
        score += 5.0
        reasons.append(f"Associated with {len(vuln.assets)} supplied asset(s) -> +5")

    return min(score, 100.0), reasons


def _category(vuln: Vulnerability, score: float) -> str:
    # Hard signals raise the floor.
    if vuln.kev:
        base = CRITICAL if score >= 70 else HIGH
    elif score >= 80:
        base = CRITICAL
    elif score >= 55:
        base = HIGH
    elif score >= 30:
        base = MEDIUM
    elif score > 0:
        base = LOW
    else:
        base = INFO

    # If we have essentially no enrichment, flag for verification rather than
    # pretending to a confident Low/Informational.
    if vuln.cvss_score is None and vuln.epss_score is None and not vuln.kev:
        return NEEDS_VERIFICATION
    return base


def prioritize(vuln: Vulnerability) -> Vulnerability:
    """Populate priority, priority_score and priority_reasons on the record."""
    score, reasons = _score(vuln)
    vuln.priority_score = round(score, 1)
    vuln.priority = _category(vuln, score)
    vuln.priority_reasons = reasons
    # Everything here is passive intelligence, so verification is always advised.
    vuln.verification = "Required"
    return vuln
