"""A tiny dependency-free progress bar that writes to a stream (stderr).

Style: a braille spinner plus a Unicode block bar with sub-cell (eighths)
precision, e.g.::

    ⠹ enriching (NVD/KEV/EPSS)  ███████▍░░░░░░░░░░  40/138 · 29% · eta 1m04s

A background ticker advances the spinner even while a slow provider call blocks,
so the line never looks frozen. It is a no-op when disabled or when the stream is
not a TTY, so piped/quiet runs stay clean. Thread-safe so provider threads can
advance it concurrently.
"""
from __future__ import annotations

import sys
import threading
import time

try:  # colour is cosmetic; degrade gracefully if colorama is absent
    from colorama import Fore, Style
    _HAVE_COLOR = True
except Exception:  # pragma: no cover
    _HAVE_COLOR = False

    class _Dummy:
        def __getattr__(self, _name: str) -> str:
            return ""

    Fore = Style = _Dummy()  # type: ignore

# The currently live, enabled bar (if any). The logging layer consults this so
# log lines can clear the bar before printing and redraw it afterwards, instead
# of smearing onto the bar's carriage-returned line.
_active_bar = None
_active_lock = threading.Lock()

_SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
_EIGHTHS = "▏▎▍▌▋▊▉"  # 1/8 .. 7/8 partial block
_FULL = "█"
_EMPTY = "░"
# ASCII fallbacks for terminals whose encoding can't render the Unicode glyphs.
_SPINNER_ASCII = "|/-\\"
_FULL_ASCII = "#"
_EMPTY_ASCII = "-"
_TICK_INTERVAL = 0.12  # seconds between spinner animation frames


def _stream_handles_unicode(stream) -> bool:
    enc = getattr(stream, "encoding", None) or "ascii"
    try:
        (_SPINNER + _EIGHTHS + _FULL + _EMPTY).encode(enc)
        return True
    except (UnicodeEncodeError, LookupError):  # pragma: no cover - rare locales
        return False


def active_bar():
    with _active_lock:
        return _active_bar


def _fmt_eta(seconds: float) -> str:
    seconds = int(max(0, seconds))
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m{seconds % 60:02d}s"
    return f"{seconds // 3600}h{(seconds % 3600) // 60:02d}m"


class ProgressBar:
    def __init__(
        self,
        total: int,
        label: str = "",
        *,
        enabled: bool = True,
        stream=None,
        width: int = 18,
    ) -> None:
        self.total = max(0, total)
        self.label = label
        self.width = width
        self.count = 0
        self._lock = threading.Lock()
        self._start = time.monotonic()
        self._last_len = 0  # length of the last rendered line, to erase cleanly
        self._spin = 0
        self._stop = threading.Event()
        self._ticker = None
        stream = stream if stream is not None else sys.stderr
        self._stream = stream
        self._colour = _HAVE_COLOR
        self._unicode = _stream_handles_unicode(stream)
        self._spinner = _SPINNER if self._unicode else _SPINNER_ASCII
        self.enabled = bool(enabled) and self.total > 0 and hasattr(stream, "isatty") and stream.isatty()
        if self.enabled:
            global _active_bar
            with _active_lock:
                _active_bar = self
            self._ticker = threading.Thread(target=self._animate, daemon=True)
            self._ticker.start()

    def _animate(self) -> None:
        while not self._stop.wait(_TICK_INTERVAL):
            with self._lock:
                if self._stop.is_set():
                    return
                self._spin = (self._spin + 1) % len(_SPINNER)
                self._render()

    def update(self, n: int = 1) -> None:
        if not self.enabled:
            return
        with self._lock:
            self.count = min(self.total, self.count + n)
            self._render()

    def log(self, message: str) -> None:
        """Print a finding/log line above the bar without corrupting it.

        On a TTY: clears the current line, writes the message, then redraws the
        bar. When disabled (piped/non-TTY), just writes the line so output still
        streams into logs/pipes.
        """
        with self._lock:
            if not self.enabled:
                self._stream.write(message.rstrip("\n") + "\n")
                self._stream.flush()
                return
            self._stream.write("\r" + " " * self._last_len + "\r")  # fully clear line
            self._last_len = 0
            self._stream.write(message.rstrip("\n") + "\n")
            self._render()

    def _render(self) -> None:
        frac = self.count / self.total if self.total else 1.0
        frac = min(1.0, max(0.0, frac))
        exact = frac * self.width
        full = int(exact)
        rem = exact - full
        pidx = int(rem * 8)
        partial = _EIGHTHS[pidx - 1] if pidx > 0 and full < self.width else ""
        empty = self.width - full - (1 if partial else 0)
        bar = _FULL * full + partial + _EMPTY * empty

        elapsed = time.monotonic() - self._start
        rate = self.count / elapsed if elapsed > 0 else 0
        eta = (self.total - self.count) / rate if rate > 0 else 0
        spin = _SPINNER[self._spin]

        if self._colour:
            spin = f"{Fore.CYAN}{spin}{Style.RESET_ALL}"
            bar = f"{Fore.GREEN}{bar}{Style.RESET_ALL}"
        line = (
            f"{spin} {self.label}  {bar}  {self.count}/{self.total} "
            f"· {frac * 100:3.0f}% · eta {_fmt_eta(eta)}"
        )
        pad = max(0, self._last_len - len(line))
        self._stream.write("\r" + line + " " * pad)
        self._last_len = len(line)
        self._stream.flush()

    def close(self) -> None:
        global _active_bar
        self._stop.set()
        if self._ticker is not None:
            self._ticker.join(timeout=0.5)
        with _active_lock:
            if _active_bar is self:
                _active_bar = None
        if not self.enabled:
            return
        with self._lock:
            self._render()
            self._stream.write("\n")
            self._stream.flush()

    def __enter__(self) -> "ProgressBar":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def make_bar(total: int, label: str, *, enabled: bool = True, stream=None) -> ProgressBar:
    return ProgressBar(total, label, enabled=enabled, stream=stream)
