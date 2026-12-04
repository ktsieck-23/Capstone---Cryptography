"""ui.py -- Small terminal presentation helpers (standard library only)."""
import os
import re
import sys
import textwrap

try:                                    # make box-drawing/check marks safe on Windows consoles
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

WIDTH = 78
COLOR = (sys.stdout.isatty() and "NO_COLOR" not in os.environ) or bool(os.environ.get("FORCE_COLOR"))
PAUSE = False                           # demo.py --pause sets this

_CODES = {"bold": "1", "dim": "2", "red": "31", "green": "32", "yellow": "33",
          "blue": "34", "magenta": "35", "cyan": "36"}
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def c(text, *styles):
    if not COLOR or not styles:
        return str(text)
    return "\x1b[" + ";".join(_CODES[s] for s in styles) + "m" + str(text) + "\x1b[0m"


def vlen(s):
    return len(_ANSI.sub("", s))


def banner(title, subtitle=""):
    line = "═" * (WIDTH - 2)
    print(c("╔" + line + "╗", "cyan"))
    for t, st in ((title, ("bold",)), (subtitle, ("dim",))):
        if t:
            pad = WIDTH - 2 - len(t)
            print(c("║", "cyan") + " " * (pad // 2) + c(t, *st) + " " * (pad - pad // 2) + c("║", "cyan"))
    print(c("╚" + line + "╝", "cyan"))


def scene(n, title):
    pause()
    head = f"━━ Scene {n} · {title} "
    print("\n" + c(head + "━" * max(2, WIDTH - len(head)), "bold", "cyan"))


def say(text):
    print(textwrap.fill(text, WIDTH - 4, initial_indent="  ", subsequent_indent="  "))


def sub(text):
    print("\n  " + c(text, "bold"))


def _status(symbol, text):
    lines = textwrap.wrap(text, WIDTH - 6) or [""]
    print("  " + symbol + " " + lines[0])
    for ln in lines[1:]:
        print("    " + ln)


def good(text):
    _status(c("✔", "green", "bold"), text)


def bad(text):
    _status(c("✘", "red", "bold"), text)


def warn(text):
    _status(c("!", "yellow", "bold"), text)


def note(text):
    print(textwrap.fill(text, WIDTH - 6, initial_indent="  " + c("▸ ", "magenta"),
                        subsequent_indent="    "))


def kv(key, value, w=30):
    dots = "." * max(2, w - len(key))
    print("  " + c(key, "dim") + " " + c(dots, "dim") + " " + str(value))


def hexdump(data: bytes, limit=48, indent="    "):
    shown = data[:limit]
    for i in range(0, len(shown), 16):
        chunk = shown[i:i + 16]
        hx = " ".join(f"{b:02x}" for b in chunk).ljust(47)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print(indent + c(f"{i:04x}", "dim") + "  " + hx + "  " + c(asc, "dim"))
    if len(data) > limit:
        print(indent + c(f"… {len(data) - limit} more bytes", "dim"))


def table(headers, rows, indent="  "):
    cols = len(headers)
    w = [max(vlen(str(r[i])) for r in rows + [headers]) for i in range(cols)]

    def line(cells, style=()):
        out = []
        for i, cell in enumerate(cells):
            s = str(cell)
            out.append(c(s, *style) + " " * (w[i] - vlen(s)))
        return indent + "│ " + " │ ".join(out) + " │"

    def rule(l, m, r):
        return indent + l + m.join("─" * (x + 2) for x in w) + r

    print(c(rule("┌", "┬", "┐"), "dim"))
    print(line(headers, ("bold",)))
    print(c(rule("├", "┼", "┤"), "dim"))
    for r in rows:
        print(line(r))
    print(c(rule("└", "┴", "┘"), "dim"))


def bar(frac, width=20):
    n = round(max(0.0, min(1.0, frac)) * width)
    color = "green" if frac >= 0.9 else "yellow" if frac >= 0.5 else "red"
    return c("█" * n, color) + c("░" * (width - n), "dim") + f" {frac * 100:5.1f}%"


def pause():
    if PAUSE:
        try:
            input(c("\n  [press Enter for the next scene] ", "dim"))
        except EOFError:
            pass
