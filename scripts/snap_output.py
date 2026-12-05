"""Run a command and save its real output as a terminal-style PNG, for the thesis' evidence screenshots.

python scripts/snap_output.py docs/screenshots/eval-2026-12/01-tests.png -- .venv/Scripts/python.exe -m pytest tests/unit -q

The image shows the command, the time it ran, the git commit it ran on and the exit code, followed by the
output exactly as printed (long outputs keep the first and last lines, with the cut marked).
"""
from __future__ import annotations

import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

FONT_CANDIDATES = ["C:/Windows/Fonts/CascadiaMono.ttf", "C:/Windows/Fonts/consola.ttf"]
MAX_LINES, WRAP = 70, 130
BG, FG, DIM, HEAD, OK, BAD = "#1e1e1e", "#d4d4d4", "#8a8a8a", "#569cd6", "#6a9955", "#f14c4c"


def _font(size: int):
    for path in FONT_CANDIDATES:
        if Path(path).is_file():
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def _wrap(lines: list[str]) -> list[str]:
    out = []
    for line in lines:
        line = line.replace("\t", "    ")
        while len(line) > WRAP:
            out.append(line[:WRAP])
            line = "  " + line[WRAP:]
        out.append(line)
    return out


def render(title: str, header: list[str], body: list[str], code: int, path: Path) -> None:
    body = _wrap(body)
    if len(body) > MAX_LINES:
        keep = MAX_LINES // 2
        body = body[:keep] + [f"... ({len(body) - 2 * keep} dòng ở giữa đã lược bớt) ..."] + body[-keep:]
    font, size = _font(15), 15
    line_h = size + 5
    lines = [(title, HEAD)] + [(h, DIM) for h in header] + [("", FG)] + [(b, FG) for b in body]
    lines.append(("", FG))
    lines.append((f"exit code: {code}", OK if code == 0 else BAD))
    width = max(int(font.getlength(text)) for text, _ in lines) + 40
    image = Image.new("RGB", (max(width, 700), line_h * len(lines) + 30), BG)
    draw = ImageDraw.Draw(image)
    for i, (text, colour) in enumerate(lines):
        draw.text((20, 15 + i * line_h), text, font=font, fill=colour)
    path.parent.mkdir(parents=True, exist_ok=True)
    image.save(path)


def main(argv: list[str]) -> int:
    if "--" not in argv or argv.index("--") != 1:
        print(__doc__)
        return 2
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    path, command = Path(argv[0]), argv[2:]
    shown = " ".join(command)
    if Path(command[0]).is_file():  # Windows will not start a relative path written with forward slashes
        command = [str(Path(command[0]).resolve()), *command[1:]]
    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}
    result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env)
    output = (result.stdout + result.stderr).rstrip("\n").splitlines()
    head = subprocess.run(["git", "log", "-1", "--format=%h %s"], capture_output=True, text=True,
                          encoding="utf-8", errors="replace").stdout.strip()
    header = [f"thời điểm: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", f"commit: {head}"]
    render("$ " + shown, header, output, result.returncode, path)
    print("\n".join(output))
    print(f"[snap] saved {path} (exit {result.returncode})")
    return result.returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
