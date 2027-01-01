"""Draws the pictures of README.md: banner-light.svg, banner-dark.svg and task-<name>.svg.

    python docs/readme/draw.py

The words and numbers are in art.json, the colours come from static/css/tokens.css. It stops when a
text does not fit. Needs only Python.
"""

# ruff: noqa: E501  (the lines hold pieces of SVG)

from __future__ import annotations

import json
import re
from pathlib import Path
from xml.sax.saxutils import escape

HERE = Path(__file__).resolve().parent
TOKENS = HERE.parents[1] / "static" / "css" / "tokens.css"
WIDTH, HEIGHT, GAP = 832, 444, 12

# Line icons on a grid of 24 x 24.
ICONS = {
    "user": '<circle cx="12" cy="8" r="3.5"/><path d="M5 20a7 7 0 0 1 14 0"/>',
    "shield": '<path d="M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6z"/>',
    "model": '<rect x="7" y="7" width="10" height="10" rx="1.5"/><path d="M10 7V3.5M14 7V3.5M10 20.5V17M14 20.5V17M7 10H3.5M7 14H3.5M20.5 10H17M20.5 14H17"/>',
    "play": '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M10 9l5 3-5 3z"/>',
    "key": '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M16.5 6.5l2.5 2.5M14 9l2 2"/>',
    "compare": '<rect x="3" y="4" width="7" height="16" rx="1.5"/><rect x="14" y="4" width="7" height="16" rx="1.5"/><path d="M6.5 8v8M17.5 12v4"/>',
    "gateway": '<rect x="3" y="5" width="18" height="14" rx="1.5"/><path d="M3 9.7h18M3 14.3h18M9 5v4.7M15 5v4.7M12 9.7v4.6M9 14.3V19M15 14.3V19"/>',
    "server": '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01M11 7.5h6M11 16.5h6"/>',
    "move": '<ellipse cx="7.5" cy="6.5" rx="4.5" ry="2"/><path d="M3 6.5v10c0 1.1 2 2 4.5 2s4.5-.9 4.5-2M12 6.5v3M3 11.5c0 1.1 2 2 4.5 2M14 13h7M18 10l3 3-3 3"/>',
}


def colours(theme):
    """{name: #RRGGBB} of the app in one theme. The light theme changes only some of the dark one."""
    blocks = re.findall(r'(:root(?:\[data-theme="light"\])?) \{(.*?)\n  \}', TOKENS.read_text(encoding="utf-8"), re.S)
    found = {}
    for selector, block in blocks:
        if theme == "light" or "light" not in selector:
            found.update(re.findall(r"--([\w-]+): (#[0-9A-Fa-f]{6});", block))
    return found


def width_of(text, size, bold=False):
    """About how wide a text is in the fonts GitHub shows, on the safe side."""
    def share(letter):
        if letter in "iljtf.,:;'|!I ":
            return 0.30
        return 0.86 if letter in "mwMW" else 0.64 if letter.isupper() or letter.isdigit() else 0.53
    return sum(map(share, text)) * size * (1.06 if bold else 1)


def text(words, x, y, size, kind, room, *, bold=False, middle=False):
    needed = width_of(words, size, bold)
    if needed > room:
        raise SystemExit("Too wide, %d of %d pixels: %r" % (needed, room, words))
    return '<text class="%s" x="%g" y="%g" font-size="%g"%s%s>%s</text>' % (
        kind, x, y, size, ' font-weight="600"' if bold else "", ' text-anchor="middle"' if middle else "", escape(words))


def label(words, x, y):
    return '<text class="label" x="%g" y="%g">%s</text>' % (x, y, escape(words))


def tile(x, y, width, height):
    return '<rect class="tile" x="%g" y="%g" width="%g" height="%g" rx="12"/>' % (x, y, width, height)


def icon(name, x, y, size, colour):
    return ('<g transform="translate(%g %g) scale(%g)" fill="none" stroke="%s" stroke-width="1.8" '
            'stroke-linecap="round" stroke-linejoin="round">%s</g>' % (x, y, size / 24, colour, ICONS[name]))


def name_tile(spec, palette):
    yield tile(0, 0, 548, 188)
    yield icon("shield", 24, 50, 42, palette["brand"])
    yield label(spec["label"], 28, 36)
    yield text(spec["name"], 76, 82, 30, "ink", 450, bold=True)
    for place, line in enumerate(spec["pitch"]):
        yield text(line, 28, 122 + 22 * place, 15, "muted", 500)


def verdict_tile(spec, palette):
    yield tile(560, 0, 272, 188)
    yield label(spec["verdicts_title"], 584, 36)
    for place, (tone, name, note) in enumerate(spec["verdicts"]):
        y = 60 + 19 * place
        yield '<rect x="584" y="%d" width="10" height="10" rx="3" fill="%s"/>' % (y - 9, palette[
            "border-control" if tone == "muted" else tone])
        yield text(name, 604, y, 13, "ink", 84 if note else 200, bold=True)
        if note:
            yield text(note, 692, y, 12.5, "muted", 130)


def pill(words, x, y, tone, palette):
    width = width_of(words, 13, bold=True) + 24
    yield '<rect x="%g" y="%g" width="%.0f" height="26" rx="13" fill="%s" fill-opacity="0.15"/>' % (x, y - 13, width, palette[tone])
    yield ('<text class="sans" x="%.1f" y="%g" font-size="13" font-weight="600" text-anchor="middle" fill="%s">%s</text>'
           % (x + width / 2, y + 4.5, palette[tone], escape(words)))


def run_tile(spec, palette):
    """The way of each prompt: a line from step to step, and dashed steps it never reached."""
    yield tile(0, 200, WIDTH, 152)
    yield label(spec["run_title"], 28, 234)
    steps = [(298 + 118 * place, name) for place, name in enumerate(("shield", "model", "shield", "user"))]
    for (x, _icon), name in zip(steps, spec["columns"], strict=True):
        yield text(name, x, 234, 13, "muted", 110, middle=True)
    for place, lane in enumerate(spec["lanes"]):
        y = 268 + 50 * place
        stop = lane["ends_at"]
        yield text(lane["prompt"], 28, y + 5, 14, "ink", 190, bold=True)
        yield '<path d="M214 %d H%d" stroke="%s" stroke-width="2"/>' % (y, steps[0][0] - 22, palette["text-muted"])
        for number, (x, name) in enumerate(steps):
            reached = stop is None or number <= stop
            stopped = number == stop
            if number:
                yield '<path d="M%d %d H%d" stroke="%s" stroke-width="2"/>' % (
                    steps[number - 1][0] + 22, y, x - 22, palette["text-muted" if reached else "border"])
            tone = palette[lane["tone"]] if reached else palette["border-control"]
            fill = palette[lane["tone"] + "-fill"] if stopped else palette["surface-2"]
            yield '<rect x="%d" y="%d" width="34" height="34" rx="9" fill="%s" stroke="%s" stroke-width="1.5"%s/>' % (
                x - 17, y - 17, fill, tone, "" if reached else ' stroke-dasharray="4 3"')
            yield icon(name, x - 10, y - 10, 20, palette["on-fill"] if stopped else tone)
        yield from pill(lane["verdict"], 710, y, lane["tone"], palette)


def number_tiles(spec):
    width = (WIDTH - GAP * (len(spec["stats"]) - 1)) / len(spec["stats"])
    for place, (number, what, more) in enumerate(spec["stats"]):
        x = place * (width + GAP)
        yield tile(round(x, 2), 364, round(width, 2), 80)
        yield text(number, round(x + 14, 2), 396, 23, "ink", 34, bold=True)
        yield text(what, round(x + 14, 2), 416, 12.5, "ink", width - 20, bold=True)
        yield text(more, round(x + 14, 2), 433, 11, "muted", width - 16)


def banner(spec, theme):
    palette = colours(theme)
    style = (".sans,.ink,.muted{font-family:Inter,-apple-system,'Segoe UI',Helvetica,Arial,sans-serif}"
             ".tile{fill:%s;stroke:%s}.ink{fill:%s}.muted{fill:%s}"
             ".label{font:600 11.5px ui-monospace,SFMono-Regular,Consolas,'Liberation Mono',monospace;letter-spacing:1.2px;fill:%s}"
             % (palette["surface-1"], palette["border"], palette["text"], palette["text-muted"], palette["accent-text"]))
    parts = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="-1 -1 %d %d" width="%d" height="%d" role="img" aria-labelledby="t d">'
        % (WIDTH + 2, HEIGHT + 2, WIDTH + 2, HEIGHT + 2),
        '<title id="t">%s</title>' % escape(spec["name"]), '<desc id="d">%s</desc>' % escape(spec["desc"]),
        "<style>%s</style>" % style,
        *name_tile(spec, palette), *verdict_tile(spec, palette), *run_tile(spec, palette), *number_tiles(spec), "</svg>"]
    return "\n".join(parts) + "\n"


def task(name, title, colour):
    """One colour that can be seen on a white and on a dark page."""
    return "\n".join((
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 56 56" width="56" height="56" role="img" aria-labelledby="t">',
        '<title id="t">%s</title>' % escape(title),
        '<rect x="1" y="1" width="54" height="54" rx="12" fill="%s" fill-opacity="0.1" stroke="%s" stroke-opacity="0.5"/>' % (colour, colour),
        icon(name, 14, 14, 28, colour), "</svg>", ""))


def main():
    spec = json.loads((HERE / "art.json").read_text(encoding="utf-8"))
    for theme in ("light", "dark"):
        (HERE / ("banner-%s.svg" % theme)).write_bytes(banner(spec, theme).encode("utf-8"))
    for name, drawing, title in spec["tasks"]:
        (HERE / ("task-%s.svg" % name)).write_bytes(task(drawing, title, colours("dark")["brand"]).encode("utf-8"))


if __name__ == "__main__":
    main()
