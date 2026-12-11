"""Structured, coloured logging for CVESeeker.

Uses the Python standard library ``logging`` module (imported as ``_logging`` to
avoid shadowing). Colour is applied only when writing to a TTY and is provided by
``colorama`` which is already a project dependency.
"""
from __future__ import annotations

import logging as _logging
import sys
from typing import Optional

try:  # colorama is a declared dependency; degrade gracefully if absent
    from colorama import Fore, Style
    from colorama import init as _color_init

    _color_init(autoreset=True)
    _HAVE_COLOR = True
except Exception:  # pragma: no cover - colour is cosmetic
    _HAVE_COLOR = False

    class _Dummy:
        def __getattr__(self, _name: str) -> str:
            return ""

    Fore = Style = _Dummy()  # type: ignore

_LEVEL_COLORS = {
    "DEBUG": getattr(Fore, "BLUE", ""),
    "INFO": getattr(Fore, "GREEN", ""),
    "WARNING": getattr(Fore, "YELLOW", ""),
    "ERROR": getattr(Fore, "RED", ""),
    "CRITICAL": getattr(Fore, "RED", "") + getattr(Style, "BRIGHT", ""),
}

_ROOT_NAME = "cve_seeker"


class _BarAwareStreamHandler(_logging.StreamHandler):
    """A stream handler that cooperates with an active progress bar: it clears the
    bar's carriage-returned line, prints the record, then redraws the bar, so log
    output never smears onto the progress line."""

    def emit(self, record: _logging.LogRecord) -> None:
        from .utils import progress

        bar = progress.active_bar()
        if bar is not None and bar.enabled and getattr(bar, "_stream", None) is self.stream:
            try:
                bar.log(self.format(record))
            except Exception:  # pragma: no cover - never let logging crash a run
                self.handleError(record)
            return
        super().emit(record)


class _ColourFormatter(_logging.Formatter):
    def __init__(self, use_colour: bool) -> None:
        super().__init__("%(asctime)s %(levelname)-7s %(name)s: %(message)s", "%H:%M:%S")
        self.use_colour = use_colour and _HAVE_COLOR

    def format(self, record: _logging.LogRecord) -> str:
        msg = super().format(record)
        if self.use_colour:
            colour = _LEVEL_COLORS.get(record.levelname, "")
            reset = getattr(Style, "RESET_ALL", "")
            return f"{colour}{msg}{reset}"
        return msg


def setup_logging(level: str = "INFO", *, stream=None) -> _logging.Logger:
    """Configure and return the root CVESeeker logger (idempotent)."""
    logger = _logging.getLogger(_ROOT_NAME)
    stream = stream or sys.stderr
    logger.handlers.clear()
    handler = _BarAwareStreamHandler(stream)
    handler.setFormatter(_ColourFormatter(use_colour=stream.isatty() if hasattr(stream, "isatty") else False))
    logger.addHandler(handler)
    logger.setLevel(getattr(_logging, str(level).upper(), _logging.INFO))
    logger.propagate = False
    return logger


def get_logger(name: Optional[str] = None) -> _logging.Logger:
    """Return a child logger under the ``cve_seeker`` namespace."""
    if not name:
        return _logging.getLogger(_ROOT_NAME)
    return _logging.getLogger(f"{_ROOT_NAME}.{name}")
