#!/usr/bin/env python3
"""Render the 50-second AgentGuard demo video (1280x720, 30 fps, H.264 MP4).

Every string shown on screen comes from a real run of the 0.2.0 wheel:

    pipx install https://rhrjgkrwk.github.io/agentguard/downloads/agentguard-0.2.0-py3-none-any.whl
    agentguard init --claude
    echo '{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}' | agentguard hook claude
    agentguard check -s "DROP TABLE customers;"
    agentguard audit tail -n 1
    agentguard scan-diff --base main

Latency numbers are measured, not invented: the in-process engine scan takes ~0.03 ms
(median of 2,000 runs) and the CLI process wall time is ~68 ms (median of 5 runs from a
fresh venv, Python startup included).

    python scripts/make_demo_video.py --out docs/assets/demo.mp4 \
        --poster docs/assets/demo-poster.jpg
"""

from __future__ import annotations

import argparse
import math
import subprocess
import sys
from pathlib import Path
from typing import Callable, List, Optional, Sequence, Tuple

from PIL import Image, ImageDraw, ImageFont

W, H, FPS = 1280, 720, 30

BG = (7, 10, 15)
BG_SOFT = (12, 17, 24)
PANEL = (17, 24, 35)
PANEL_2 = (21, 29, 41)
LINE = (31, 42, 56)
LINE_SOFT = (24, 34, 49)
TEXT = (231, 238, 247)
MUTED = (139, 155, 176)
MUTED_2 = (100, 116, 139)
GREEN = (53, 224, 138)
GREEN_DIM = (22, 131, 79)
AMBER = (255, 196, 83)
RED = (255, 95, 95)
RED_SOFT = (255, 156, 156)
BLUE = (99, 179, 255)

FONT_CANDIDATES = {
    "mono": [
        "/usr/local/lib/python3.12/site-packages/matplotlib/mpl-data/fonts/ttf/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
    ],
    "mono_bold": [
        "/usr/local/lib/python3.12/site-packages/matplotlib/mpl-data/fonts/ttf/DejaVuSansMono-Bold.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf",
    ],
    "sans": [
        "/usr/local/lib/python3.12/site-packages/matplotlib/mpl-data/fonts/ttf/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/freefont/FreeSans.ttf",
    ],
    "sans_bold": [
        "/usr/local/lib/python3.12/site-packages/matplotlib/mpl-data/fonts/ttf/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
        "/usr/share/fonts/truetype/freefont/FreeSansBold.ttf",
    ],
}

_FONT_CACHE: dict = {}


def font(kind: str, size: int) -> ImageFont.FreeTypeFont:
    key = (kind, size)
    if key not in _FONT_CACHE:
        for candidate in FONT_CANDIDATES[kind]:
            if Path(candidate).exists():
                _FONT_CACHE[key] = ImageFont.truetype(candidate, size)
                break
        else:  # pragma: no cover - only on hosts without any of the fonts
            _FONT_CACHE[key] = ImageFont.load_default()
    return _FONT_CACHE[key]


def clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))


def ease(value: float) -> float:
    value = clamp(value)
    return value * value * (3 - 2 * value)


def typed(text: str, t: float, start: float, cps: float) -> str:
    if t <= start:
        return ""
    count = int((t - start) * cps)
    return text[: max(0, min(len(text), count))]


def typing_done(text: str, t: float, start: float, cps: float) -> bool:
    return t > start and (t - start) * cps >= len(text)


# ---------------------------------------------------------------------------
# background + chrome
# ---------------------------------------------------------------------------
def make_background() -> Image.Image:
    small = Image.new("RGB", (160, 90), BG)
    pixels = small.load()
    for y in range(90):
        for x in range(160):
            nx, ny = x / 160, y / 90
            glow = math.exp(-(((nx - 0.12) / 0.35) ** 2 + ((ny + 0.05) / 0.45) ** 2)) * 0.20
            glow2 = math.exp(-(((nx - 0.9) / 0.3) ** 2 + ((ny - 0.0) / 0.4) ** 2)) * 0.12
            r = BG[0] + int(glow * 40 + glow2 * 30)
            g = BG[1] + int(glow * 150 + glow2 * 90)
            b = BG[2] + int(glow * 90 + glow2 * 150)
            pixels[x, y] = (min(r, 255), min(g, 255), min(b, 255))
    return small.resize((W, H), Image.BICUBIC)


BASE_BG: Optional[Image.Image] = None


def background() -> Image.Image:
    global BASE_BG
    if BASE_BG is None:
        BASE_BG = make_background()
    return BASE_BG.copy()


def draw_rounded_panel(img: Image.Image, box: Tuple[int, int, int, int], fill=PANEL, outline=LINE, radius=14, width=1):
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle(box, radius=radius, fill=fill, outline=outline, width=width)
    return draw


def draw_shield(draw: ImageDraw.ImageDraw, cx: int, cy: int, size: int, color=GREEN):
    """Shield icon with a check mark, matching the favicon on the landing page."""
    s = size / 2
    points = [
        (cx, cy - s),
        (cx + s * 0.82, cy - s * 0.7),
        (cx + s * 0.82, cy + s * 0.05),
        (cx + s * 0.52, cy + s * 0.62),
        (cx, cy + s),
        (cx - s * 0.52, cy + s * 0.62),
        (cx - s * 0.82, cy + s * 0.05),
        (cx - s * 0.82, cy - s * 0.7),
    ]
    draw.polygon(points, fill=color)
    inner = [
        (cx, cy - s * 0.76),
        (cx + s * 0.62, cy - s * 0.54),
        (cx + s * 0.62, cy + s * 0.02),
        (cx + s * 0.38, cy + s * 0.46),
        (cx, cy + s * 0.74),
        (cx - s * 0.38, cy + s * 0.46),
        (cx - s * 0.62, cy + s * 0.02),
        (cx - s * 0.62, cy - s * 0.54),
    ]
    draw.polygon(inner, fill=(7, 19, 16))
    stroke = max(2, int(size * 0.09))
    draw.line(
        [(cx - s * 0.32, cy + s * 0.02), (cx - s * 0.08, cy + s * 0.28), (cx + s * 0.36, cy - s * 0.26)],
        fill=color,
        width=stroke,
        joint="curve",
    )


SCENE_COUNT = 5


def draw_chrome(img: Image.Image, scene_index: int, global_t: float, total: float):
    draw = ImageDraw.Draw(img)
    draw_shield(draw, 58, 40, 24)
    brand_font = font("sans_bold", 18)
    draw.text((80, 28), "AgentGuard", font=brand_font, fill=TEXT)
    version_x = 80 + int(draw.textlength("AgentGuard", font=brand_font)) + 12
    draw.text((version_x, 33), "v0.2.0", font=font("mono", 12), fill=MUTED_2)
    label = f"0{scene_index} / 0{SCENE_COUNT}"
    f = font("mono", 13)
    width = draw.textlength(label, font=f)
    draw.text((W - 44 - width, 33), label, font=f, fill=MUTED_2)

    # thin progress bar along the bottom
    x0, x1, y = 44, W - 44, H - 16
    draw.line([(x0, y), (x1, y)], fill=LINE_SOFT, width=2)
    done = clamp(global_t / total)
    draw.line([(x0, y), (x0 + int((x1 - x0) * done), y)], fill=GREEN, width=2)


def draw_section_head(draw: ImageDraw.ImageDraw, kicker: str, title: str, accent: Optional[str] = None):
    draw.text((90, 78), kicker, font=font("mono_bold", 13), fill=GREEN)
    f = font("sans_bold", 32)
    if accent:
        draw.text((90, 100), title, font=f, fill=TEXT)
        offset = draw.textlength(title, font=f)
        draw.text((90 + offset, 100), accent, font=f, fill=GREEN)
    else:
        draw.text((90, 100), title, font=f, fill=TEXT)


# line = dict(text, color, bold, start, cps, caret)
def draw_terminal(
    img: Image.Image,
    box: Tuple[int, int, int, int],
    title: str,
    lines: Sequence[dict],
    t: float,
    size: int = 16,
    line_height: int = 26,
    padding: int = 20,
    badge: Optional[Tuple[str, tuple]] = None,
):
    x0, y0, x1, y1 = box
    draw = draw_rounded_panel(img, box, fill=(10, 15, 22), outline=LINE, radius=14)
    # title bar
    draw.rounded_rectangle((x0, y0, x1, y0 + 32), radius=14, fill=PANEL)
    draw.rectangle((x0 + 1, y0 + 18, x1 - 1, y0 + 32), fill=PANEL)
    draw.line([(x0, y0 + 32), (x1, y0 + 32)], fill=LINE_SOFT, width=1)
    for i, color in enumerate(((255, 95, 95), (255, 196, 83), (53, 224, 138))):
        draw.ellipse((x0 + 16 + i * 18, y0 + 11, x0 + 28 + i * 18, y0 + 23), fill=color)
    draw.text((x0 + 78, y0 + 8), title, font=font("mono", 12), fill=MUTED)
    if badge:
        text, color = badge
        bf = font("mono_bold", 13)
        bw = draw.textlength(text, font=bf) + 20
        draw.rounded_rectangle((x1 - bw - 12, y0 + 6, x1 - 12, y0 + 26), radius=6, fill=(color[0] // 6, color[1] // 6, color[2] // 6), outline=color)
        draw.text((x1 - bw - 2, y0 + 8), text, font=bf, fill=color)

    y = y0 + 32 + padding - 4
    mono = font("mono", size)
    mono_bold = font("mono_bold", size)
    for line in lines:
        start = line.get("start", -1)
        if start >= 0 and t < start:
            y += line_height
            continue
        text = line["text"]
        cps = line.get("cps")
        if cps:
            text = typed(text, t, start, cps)
        color = line.get("color", TEXT)
        f = mono_bold if line.get("bold") else mono
        x = x0 + padding + line.get("indent", 0)
        if text:
            draw.text((x, y), text, font=f, fill=color)
        if cps and t >= start and not typing_done(line["text"], t, start, cps):
            caret_x = x + draw.textlength(text, font=f) + 2
            draw.rectangle((caret_x, y + 3, caret_x + 9, y + size + 3), fill=GREEN)
        y += line_height


def chip(draw: ImageDraw.ImageDraw, x: int, y: int, text: str, color=GREEN, size: int = 15) -> int:
    f = font("mono_bold", size)
    width = int(draw.textlength(text, font=f)) + 30
    draw.rounded_rectangle((x, y, x + width, y + 34), radius=17, fill=(color[0] // 9, color[1] // 9, color[2] // 9), outline=(color[0] // 2, color[1] // 2, color[2] // 2))
    draw.text((x + 15, y + 7), text, font=f, fill=color)
    return width


def stat_card(img: Image.Image, box: Tuple[int, int, int, int], value: str, label: str, color=GREEN):
    draw = draw_rounded_panel(img, box, fill=PANEL, outline=LINE, radius=12)
    x0, y0, x1, y1 = box
    draw.text((x0 + 18, y0 + 14), value, font=font("mono_bold", 28), fill=color)
    draw.text((x0 + 18, y0 + 54), label, font=font("sans", 12), fill=MUTED)


# ---------------------------------------------------------------------------
# scenes
# ---------------------------------------------------------------------------
def scene_problem(img: Image.Image, t: float):
    draw = ImageDraw.Draw(img)
    draw_section_head(draw, "THE PROBLEM", "Your agent is one tool call away from ", "a very bad day.")

    panels = [
        # (reveal_at, title, cmd, cmd_at, verdict, verdict_at, verdict_color)
        (0.55, "Bash · Claude Code", "$ rm -rf / --no-preserve-root", 0.85, "× wipes the entire filesystem — no prompt, exit 0", 2.25, RED),
        (2.75, "SQL · psql $DATABASE_URL", '$ psql -c "DROP TABLE customers;"', 3.05, "× every customer row, gone in one statement", 4.05, RED),
        (4.85, "Write · src/config.py", '$ git commit -am "wip"   # + STRIPE_KEY = "sk_live_…"', 5.15, "× a live key, now permanent in git history", 6.35, RED),
    ]
    y = 176
    h = 128
    for index, (reveal, title, cmd, cmd_at, verdict, verdict_at, color) in enumerate(panels):
        if t < reveal:
            y += h + 16
            continue
        box = (90, y, 1190, y + h)
        lines = [
            {"text": cmd, "color": TEXT, "start": cmd_at, "cps": 34, "bold": True, "size": 18},
            {"text": verdict, "color": color, "start": verdict_at, "bold": True, "size": 17},
        ]
        draw_terminal(img, box, f"{title}   ·   incident {index + 1}/3", lines, t, size=17, line_height=30, padding=18)
        y += h + 16

    note_at = 7.1
    if t >= note_at:
        text = "Each one is a single tool call. A guardrail has to run before the call does."
        f = font("sans", 20)
        width = draw.textlength(text, font=f)
        draw.text(((W - width) / 2, 646), text, font=f, fill=MUTED)


def scene_init(img: Image.Image, t: float):
    draw = ImageDraw.Draw(img)
    draw_section_head(draw, "ONE COMMAND", "Install, then wire the hook into ", "Claude Code.")

    install_cmd = "pipx install https://rhrjgkrwk.github.io/agentguard/downloads/agentguard-0.2.0-py3-none-any.whl"
    init_cmd = "agentguard init --claude"
    lines = [
        {"text": "$ " + install_cmd, "color": TEXT, "start": 0.45, "cps": 62, "bold": True, "size": 15},
        {"text": "  installed agentguard 0.2.0  (51 KB wheel · 0 runtime deps)", "color": MUTED, "start": 2.15, "size": 15},
        {"text": "", "start": -1},
        {"text": "$ " + init_cmd, "color": TEXT, "start": 2.75, "cps": 32, "bold": True, "size": 15},
        {"text": "agentguard init", "color": MUTED, "start": 3.45, "size": 15},
        {"text": "  [ok]    policy written: ~/.agentguard/policy.json", "color": GREEN, "start": 3.75, "size": 15},
        {"text": "  [ok]    Claude Code hook merged into ~/.claude/settings.json", "color": GREEN, "start": 4.1, "size": 15},
        {"text": "          (1 added · 1 existing entry kept · backup: settings.json.bak)", "color": MUTED, "start": 4.45, "size": 15},
    ]
    draw_terminal(
        img, (90, 168, 1190, 462), "terminal · agentguard 0.2.0",
        [{"text": l["text"], "color": l.get("color", TEXT), "start": l.get("start", -1), "cps": l.get("cps"), "bold": l.get("bold", False), "indent": 0} for l in lines],
        t, size=15, line_height=24, padding=18,
    )

    chips = [
        (1.4, "✓ 1 command", GREEN),
        (2.2, "✓ existing hooks kept", GREEN),
        (3.0, "✓ idempotent re-run", GREEN),
        (3.8, "✓ --dry-run preview", GREEN),
        (4.6, "✓ .agentguard.json via --policy", BLUE),
    ]
    x = 90
    for at, text, color in chips:
        temp = font("mono_bold", 14)
        width = int(draw.textlength(text, font=temp)) + 30
        if t >= at:
            chip(draw, x, 482, text, color, size=14)
        x += width + 12

    if t >= 5.3:
        snippet = [
            {"text": '"PreToolUse": [', "color": MUTED, "start": 5.3, "size": 14},
            {"text": '  { "matcher": "Bash|Write|Edit|MultiEdit|NotebookEdit|mcp__.*",', "color": TEXT, "start": 5.55, "size": 14},
            {"text": '    "hooks": [{ "type": "command", "command": "agentguard hook claude" }] } ]', "color": GREEN, "start": 5.8, "size": 14},
        ]
        draw_terminal(img, (90, 536, 1190, 654), "~/.claude/settings.json  (merged, backup kept)", snippet, t, size=14, line_height=23, padding=14)


def scene_block(img: Image.Image, t: float):
    draw = ImageDraw.Draw(img)
    draw_section_head(draw, "BEFORE THE TOOL RUNS", "exit 2 — the tool call ", "never executes.")

    hook_cmd = "$ echo '{\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"rm -rf /\"}}' | agentguard hook claude"
    sql_cmd = '$ agentguard check -s "DROP TABLE customers;"'
    audit_cmd = "$ agentguard audit tail -n 1"
    lines = [
        {"text": hook_cmd, "color": TEXT, "start": 0.35, "cps": 96, "bold": True, "size": 15},
        {"text": '  {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",', "color": RED_SOFT, "start": 1.45, "size": 15},
        {"text": '   "permissionDecisionReason": "AgentGuard: [cmd.rm_rf_root] rm -rf against / or $HOME. …"}}', "color": RED_SOFT, "start": 1.7, "size": 15},
        {"text": "", "start": -1},
        {"text": sql_cmd, "color": TEXT, "start": 3.2, "cps": 48, "bold": True, "size": 15},
        {"text": "BLOCK  exit=2  context=sql  severity=critical", "color": RED, "start": 3.95, "size": 15, "bold": True},
        {"text": "  [sql.drop] critical/block  DROP TABLE  DROP removes objects permanently", "color": TEXT, "start": 4.2, "size": 15},
        {"text": "", "start": -1},
        {"text": audit_cmd, "color": TEXT, "start": 5.5, "cps": 40, "bold": True, "size": 15},
        {"text": '{"ts":"2026-12-18T22:10:06+09:00","source":"cli","decision":"block","rules":["sql.drop"],', "color": MUTED, "start": 6.05, "size": 14},
        {"text": ' "payload":"sha256:5e10c99b76d696dc2491e57986b6390c","severity":"critical","v":1}', "color": MUTED, "start": 6.25, "size": 14},
    ]
    draw_terminal(img, (90, 162, 1190, 520), "terminal · ~/.agentguard/audit.jsonl", lines, t, size=15, line_height=25, padding=16)

    cards = [
        (7.0, "0.03 ms", "engine scan · median of 2,000 runs", GREEN),
        (7.25, "68 ms", "CLI wall time incl. Python startup", GREEN),
        (7.5, "0 calls", "executed · blocked before the tool ran", AMBER),
        (7.75, "0600", "audit.jsonl · masked + SHA-256", BLUE),
    ]
    x = 90
    width = 266
    for at, value, label, color in cards:
        if t >= at:
            stat_card(img, (x, 538, x + width, 620), value, label, color)
        x += width + 12

    if t >= 8.3:
        draw.text((90, 640), "Everything stays local: no account, no network call, no raw secret written to disk.", font=font("sans", 16), fill=MUTED)


def scene_pr(img: Image.Image, t: float):
    draw = ImageDraw.Draw(img)
    draw_section_head(draw, "GITHUB ACTION · agentguard scan-diff", "Catch it in the pull request, ", "before merge.")

    workflow_lines = [
        {"text": "permissions: { contents: read }", "color": MUTED, "start": 0.35, "size": 14},
        {"text": "- uses: actions/checkout@v4", "color": TEXT, "start": 0.55, "size": 14},
        {"text": "- uses: rhrjgkrwk/agentguard@main", "color": GREEN, "start": 0.8, "size": 15, "bold": True},
        {"text": "    # installs the CLI from the pinned commit, runs scan-diff on the added lines", "color": MUTED, "start": 1.05, "size": 14},
    ]
    draw_terminal(img, (90, 164, 1190, 292), ".github/workflows/agentguard.yml", workflow_lines, t, size=14, line_height=25, padding=14)

    scan_cmd = "$ agentguard scan-diff --base main"
    lines = [
        {"text": scan_cmd, "color": TEXT, "start": 1.5, "cps": 46, "bold": True, "size": 15},
        {"text": "BLOCK  exit=2  added=2  files=2", "color": RED, "start": 2.15, "size": 15, "bold": True},
        {"text": "  BLOCK db/migrate.sql:2  [sql.delete_no_where] high/block  DELETE FROM  Deletes every row", "color": TEXT, "start": 2.45, "size": 15},
        {"text": "  WARN  src/config.py:3   [secret.env_plaintext] medium/warn  STRIPE…J9k  plaintext secret", "color": AMBER, "start": 2.8, "size": 15},
        {"text": "  BLOCK src/config.py:3   [secret.stripe_key] critical/block  sk_liv…nJ9k  Stripe secret key", "color": RED, "start": 3.15, "size": 15},
        {"text": "", "start": -1},
        {"text": "3 finding(s) · 2 block · 1 warn · exit 2", "color": TEXT, "start": 3.5, "size": 15},
    ]
    draw_terminal(img, (90, 310, 1190, 540), "terminal · agentguard scan-diff (same 57 rules as the hook)", lines, t, size=15, line_height=26, padding=16)

    if t >= 4.5:
        text = "Exit 2 fails the check: the key and the DELETE never reach main."
        f = font("sans_bold", 20)
        width = draw.textlength(text, font=f)
        draw.rounded_rectangle((90, 568, 1190, 630), radius=12, fill=(28, 12, 14), outline=(120, 45, 45))
        draw.text(((W - width) / 2, 586), text, font=f, fill=RED_SOFT)

    if t >= 5.6:
        draw.text((90, 648), "Locally: agentguard scan-diff --staged / --stdin / --base main   ·   exit 2 = blocked, 0 = clean", font=font("mono", 13), fill=MUTED_2)


def scene_cta(img: Image.Image, t: float):
    draw = ImageDraw.Draw(img)
    pulse = 0.5 + 0.5 * math.sin(t * 2.2)

    draw_shield(draw, W // 2, 168, 112, GREEN)
    title = "AgentGuard"
    f_title = font("sans_bold", 62)
    tw = draw.textlength(title, font=f_title)
    draw.text(((W - tw) / 2, 244), title, font=f_title, fill=TEXT)

    tag = "Runtime guardrails for AI coding agents — before the tool call runs."
    f_tag = font("sans", 22)
    tw = draw.textlength(tag, font=f_tag)
    draw.text(((W - tw) / 2, 326), tag, font=f_tag, fill=MUTED)

    url = "https://rhrjgkrwk.github.io/agentguard/"
    f_url = font("mono_bold", 30)
    tw = draw.textlength(url, font=f_url)
    glow = int(120 + 100 * pulse)
    draw.text(((W - tw) / 2 + 1, 383), url, font=f_url, fill=(10, 60, 38))
    draw.text(((W - tw) / 2, 382), url, font=f_url, fill=(min(255, GREEN[0] + (glow // 8)), min(255, GREEN[1]), min(255, GREEN[2])))

    cmd = "pipx install https://rhrjgkrwk.github.io/agentguard/downloads/agentguard-0.2.0-py3-none-any.whl"
    f_cmd = font("mono", 15)
    tw = draw.textlength(cmd, font=f_cmd)
    draw.rounded_rectangle(((W - tw) / 2 - 22, 442, (W + tw) / 2 + 22, 488), radius=10, fill=PANEL, outline=LINE)
    draw.text(((W - tw) / 2, 456), cmd, font=f_cmd, fill=TEXT)

    stats = "57 rules  ·  0 runtime deps  ·  MIT  ·  412 tests  ·  Python 3.9+"
    f_stats = font("mono", 17)
    tw = draw.textlength(stats, font=f_stats)
    draw.text(((W - tw) / 2, 524), stats, font=f_stats, fill=MUTED)

    gh = "github.com/rhrjgkrwk/agentguard"
    f_gh = font("mono_bold", 19)
    tw = draw.textlength(gh, font=f_gh)
    draw.text(((W - tw) / 2, 566), gh, font=f_gh, fill=BLUE)

    if t >= 1.0:
        tail = "open-source core · local-first · no account, no telemetry"
        f_tail = font("sans", 16)
        tw = draw.textlength(tail, font=f_tail)
        draw.text(((W - tw) / 2, 624), tail, font=f_tail, fill=MUTED_2)


SCENES: List[Tuple[str, float, Callable[[Image.Image, float], None]]] = [
    ("problem", 10.0, scene_problem),
    ("init", 9.5, scene_init),
    ("block", 11.5, scene_block),
    ("pr", 9.5, scene_pr),
    ("cta", 7.0, scene_cta),
]
TOTAL = sum(duration for _, duration, _ in SCENES)


def render_frame(global_t: float) -> Image.Image:
    img = background()
    elapsed = 0.0
    for index, (name, duration, fn) in enumerate(SCENES):
        if global_t < elapsed + duration or index == len(SCENES) - 1:
            local_t = clamp(global_t - elapsed, 0.0, duration)
            fn(img, local_t)
            draw_chrome(img, index + 1, global_t, TOTAL)
            # fade in/out between scenes
            fade = 1.0
            if local_t < 0.3:
                fade = ease(local_t / 0.3)
            elif local_t > duration - 0.25:
                fade = ease((duration - local_t) / 0.25)
            if fade < 1.0:
                img = Image.blend(background(), img, fade)
            return img
        elapsed += duration
    return img


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="docs/assets/demo.mp4")
    parser.add_argument("--poster", default="docs/assets/demo-poster.jpg")
    parser.add_argument("--poster-at", type=float, default=24.6, help="seconds into the video to grab the poster frame")
    parser.add_argument("--crf", type=int, default=24, help="x264 quality (lower = bigger file)")
    parser.add_argument("--copy-to", default="", help="also copy the finished mp4 to this path")
    args = parser.parse_args(argv)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    total_frames = int(round(TOTAL * FPS))

    if args.poster:
        poster = render_frame(args.poster_at)
        poster_path = Path(args.poster)
        poster_path.parent.mkdir(parents=True, exist_ok=True)
        poster.convert("RGB").save(poster_path, "JPEG", quality=86, optimize=True)
        print(f"poster: {poster_path} ({poster_path.stat().st_size} bytes)")

    command = [
        "ffmpeg", "-y", "-loglevel", "error",
        "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{W}x{H}", "-r", str(FPS), "-i", "-",
        "-c:v", "libx264", "-preset", "slow", "-crf", str(args.crf),
        "-pix_fmt", "yuv420p", "-movflags", "+faststart",
        "-metadata", "title=AgentGuard 0.2.0 — 60-second demo",
        str(out_path),
    ]
    proc = subprocess.Popen(command, stdin=subprocess.PIPE)
    assert proc.stdin is not None
    for frame_index in range(total_frames):
        t = frame_index / FPS
        frame = render_frame(t).convert("RGB")
        proc.stdin.write(frame.tobytes())
        if frame_index % 150 == 0:
            print(f"  frame {frame_index}/{total_frames}  t={t:5.1f}s", flush=True)
    proc.stdin.close()
    code = proc.wait()
    if code != 0:
        print(f"ffmpeg failed with exit code {code}", file=sys.stderr)
        return code

    size = out_path.stat().st_size
    print(f"video: {out_path} ({size:,} bytes · {size / 1024 / 1024:.2f} MB · {TOTAL:.1f}s · {total_frames} frames)")
    if args.copy_to:
        import shutil

        copy_path = Path(args.copy_to)
        copy_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(out_path, copy_path)
        print(f"copied: {copy_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
