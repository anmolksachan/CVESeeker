"""Evidence confidence assessment.

Confidence is kept deliberately separate from severity. Severity says how bad a
CVE is in general; confidence says how sure we are that it actually applies to
this asset, based only on passive evidence. CVESeeker never marks a CVE
"confirmed" just because a provider associates it with an IP.
"""
from __future__ import annotations

from ..core.models import Vulnerability

PROVIDER_REPORTED = "Provider-reported association"
PRODUCT_SUPPORTED = "Product or version supported by provider data"
STRONG_EVIDENCE = "Strong supporting evidence"
UNCONFIRMED = "Unconfirmed association"
NEEDS_MANUAL = "Requires manual verification"


def assess(vuln: Vulnerability) -> str:
    """Return an evidence-confidence label for a vulnerability record.

    All associations here originate from passive providers, so nothing is ever
    returned as fully "confirmed". The strongest tier is reserved for cases where
    multiple independent signals agree (e.g. KEV + product data + POC), which
    still warrants manual verification.
    """
    has_product = bool(vuln.products or vuln.vendors)
    has_poc = bool(vuln.pocs)
    corroborating = sum(
        [
            vuln.kev,
            has_product,
            has_poc,
            vuln.epss_score is not None,
        ]
    )

    if vuln.kev and has_product and corroborating >= 3:
        return STRONG_EVIDENCE
    if has_product:
        return PRODUCT_SUPPORTED
    if corroborating == 0:
        return UNCONFIRMED
    return PROVIDER_REPORTED
