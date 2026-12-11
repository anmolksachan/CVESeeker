#!/usr/bin/env python3
"""CVESeeker - backward-compatible entry point.

The original monolithic script has been refactored into the ``cve_seeker``
package (CVESeeker 3.0). This shim preserves the historical command-line
interface so existing usage keeps working:

    python3 cveSeeker.py --file scope.txt --project client-a
    python3 cveSeeker.py --cve CVE-2024-1234

The modern interface is available via the ``cve-seeker`` console command (see the
README) or:

    python3 -m cve_seeker scan --file scope.txt --project client-a

CVESeeker remains a passive vulnerability-intelligence tool. It performs DNS
resolution and queries documented provider APIs only. It never scans or probes
target infrastructure, and it never downloads or executes proof-of-concept code.

Coded with love by Anmol K Sachan (@FR13ND0x7F).
"""
import sys

try:
    from cve_seeker.cli import main
except ModuleNotFoundError as exc:  # pragma: no cover - import guidance
    missing = getattr(exc, "name", "") or str(exc)
    sys.stderr.write(
        f"[-] Missing dependency or package: {missing}\n"
        "    Install requirements first:  pip3 install -r requirements.txt\n"
        "    (or install the package:      pip3 install -e .)\n"
    )
    sys.exit(1)


if __name__ == "__main__":
    sys.exit(main())
