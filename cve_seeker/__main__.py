"""Enable ``python -m cve_seeker ...``."""
import sys

try:
    from .cli import main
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
