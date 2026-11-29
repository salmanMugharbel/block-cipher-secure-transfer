"""Console output helpers: colours, hex dumps, thread-safe logger."""
from __future__ import annotations

import datetime
import io
import os
import sys
import threading
from pathlib import Path

if os.name == "nt":
    os.system("")  # enables ANSI escape processing in classic Windows consoles

for _stream in (sys.stdout, sys.stderr):
    if isinstance(_stream, io.TextIOWrapper):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            pass

USE_COLOR = bool(getattr(sys.stdout, "isatty", lambda: False)()) and not os.environ.get("NO_COLOR")

_CODES = {
    "reset": "\033[0m", "bold": "\033[1m", "dim": "\033[2m",
    "red": "\033[91m", "green": "\033[92m", "yellow": "\033[93m",
    "blue": "\033[94m", "magenta": "\033[95m", "cyan": "\033[96m",
}

# Semantic styles used by client_core.format_event
STYLE_MAP = {
    "head": ("bold",),
    "plain": ("green",),
    "cipher": ("yellow",),
    "info": (),
    "ok": ("green", "bold"),
    "error": ("red", "bold"),
}


def colour(text: str, *styles: str) -> str:
    if not USE_COLOR or not styles:
        return text
    return "".join(_CODES[s] for s in styles) + text + _CODES["reset"]


def hexstr(data: bytes, max_bytes: int = 48, group: int = 4) -> str:
    """Hex dump grouped in 4-byte words, truncated for long data."""
    shown = data[:max_bytes].hex()
    out = " ".join(shown[i:i + group * 2] for i in range(0, len(shown), group * 2))
    if len(data) > max_bytes:
        out += f" ... (+{len(data) - max_bytes} more bytes)"
    return out or "(empty)"


def preview_text(data: bytes, limit: int = 160) -> str:
    """Printable preview of decrypted data."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return f"<binary data, {len(data)} bytes: {hexstr(data, 16)}>"
    if not text:
        return "(empty)"
    shown = text if len(text) <= limit else text[:limit] + f"... (+{len(text) - limit} chars)"
    return repr(shown)


class Log:
    """Thread-safe logger writing coloured lines to the console and,
    optionally, plain lines to a file (used for evidence transcripts)."""

    _lock = threading.Lock()

    def __init__(self, name: str, color: str = "cyan", file_path: Path | None = None,
                 quiet: bool = False):
        self.name = name
        self.color = color
        self.file_path = Path(file_path) if file_path else None
        self.quiet = quiet
        if self.file_path:
            self.file_path.parent.mkdir(parents=True, exist_ok=True)

    def line(self, msg: str, *styles: str) -> None:
        self.lines([(msg, styles)])

    def lines(self, items) -> None:
        """Write several (msg, styles) lines atomically, so output from the
        server thread and the client never interleaves inside one block."""
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        prefix = f"[{ts}] [{self.name}] "
        with Log._lock:
            if not self.quiet:
                print("\n".join(colour(prefix, self.color, "bold") + colour(m, *s)
                                for m, s in items), flush=True)
            if self.file_path:
                with open(self.file_path, "a", encoding="utf-8") as fh:
                    fh.write("".join(prefix + m + "\n" for m, _ in items))

    def field(self, label: str, value: str, *styles: str) -> None:
        self.line(f"    {label:<11}: {value}", *styles)

    def rule(self, title: str = "") -> None:
        self.line(("=" * 8 + f" {title} " + "=" * 8) if title else "=" * 60, "bold")
