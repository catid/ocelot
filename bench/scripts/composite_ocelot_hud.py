"""Composite the Ocelot HUD over RGB Cycles stills, without importing Blender.

python3 composite_ocelot_hud.py --input-dir raw --output-dir hud [--frames 22,97]
"""
from __future__ import annotations

import argparse
import re
from functools import lru_cache
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

from render_ocelot_blender import (
    BACKGROUND, FONT, HEIGHT, WIDTH, get_hud_state, parse_frames,
    project_world_to_px, sketch_pose,
)

FONT_DIR = Path(FONT).parent
FONTS = {"bold": FONT, "regular": str(FONT_DIR / "DejaVuSans.ttf"),
         "mono": str(FONT_DIR / "DejaVuSansMono-Bold.ttf")}
TITLE = "Ocelot Set Reconciliation"
SUBTITLE = "Sync huge sets by sending only the differences"
LEGEND = (("#476285", "Shared (9)"), ("#0ea5e9", "+A Diffs"),
          ("#d946ef", "+B Diff"), ("#f59e0b", "Sketch"), ("#10b981", "Synced"))
STORIES = (
    "9 shared items, 3 diffs (+A1, +A2, +B1) — don't send the whole set!",
    "Compressing Node A's set into one compact algebraic Sketch...",
    "Sending 1 tiny Sketch across the wire — size scales with diffs, not set",
    "Algebraic subtraction cancels all 9 shared items — isolating the 3 diffs",
    "Extracting +A1, +A2 into Node B and beaming +B1 back to Node A",
    "Both nodes synced — only a compact sketch of the 3 diffs crossed the wire",
)
BLUE = ("#38bdf8", "#0c2438", "#0ea5e9")
GOLD = ("#fbbf24", "#2b1e0a", "#f59e0b")
GREEN = ("#34d399", "#0c2d24", "#10b981")
THEMES = (BLUE, GOLD, GOLD, GOLD, GREEN, GREEN)


@lru_cache(None)
def font(style, size):
    return ImageFont.truetype(FONTS[style], round(2*size))


def width_of(text, face):
    left, _, right, _ = face.getbbox(text)
    return (right-left) / 2.


def lettering(draw, x, y, text, face, color, centered=False):
    """Place by ink bounds. Center vertically unless using a header's top edge."""
    left, top, right, bottom = face.getbbox(text)
    if centered:
        x -= (right-left) / 4.
        y -= (bottom-top) / 4.
    draw.text((round(2*x-left), round(2*y-top)), text, font=face, fill=color)


def rounded(draw, box, radius, fill, border=None, stroke=1.):
    draw.rounded_rectangle(tuple(round(2*v) for v in box), radius=round(2*radius),
                           fill=fill, outline=border, width=round(2*stroke))


def zone(draw, x, title):
    face = font("bold", 10)
    steps = [face.getlength(c) / 2. for c in title]
    tracking = 1.13
    cursor = x - .5*(sum(steps) + (len(title)-1)*tracking)
    for char, step in zip(title, steps):
        draw.text((round(cursor*2), 106), char, font=face, anchor="ls", fill="#94a3b8")
        cursor += step + tracking


def legend_layout():
    regular = font("regular", 10)
    sizes = [14. + width_of(label, regular) for _, label in LEGEND]
    left_limit = 16 + max(width_of(TITLE, font("bold", 15)),
                          width_of(SUBTITLE, font("regular", 10.5))) + 30
    gap = min(19., (844. - left_limit - sum(sizes)) / (len(sizes)-1))
    if gap < 7:
        raise ValueError("The installed fonts do not leave room for the legend")
    x = 844. - sum(sizes) - (len(sizes)-1)*gap
    entries = []
    for (color, label), w in zip(LEGEND, sizes):
        entries.append((x, color, label))
        x += w + gap
    return entries


def story_left(phase):
    return 44. if phase == 5 else 24.


def status_layout(phase, badge):
    badge_left = 839. - width_of(badge, font("mono", 10)) - 18.
    story_right = story_left(phase) + width_of(STORIES[phase], font("bold", 10.5))
    if story_right + 12 > badge_left:
        raise ValueError(f"Status text runs into badge in phase {phase}")
    return story_right, badge_left


@lru_cache(maxsize=6)
def panel(phase, badge, centers):
    """The six fixed layouts share their pixels across all frames of an act."""
    layer = Image.new("RGBA", (2*WIDTH, 2*HEIGHT), (0, 0, 0, 0))
    draw = ImageDraw.Draw(layer)
    rounded(draw, (1, 1, 858, 278), 10, None, "#243452")
    lettering(draw, 16, 7, TITLE, font("bold", 15), "#f8fafc")
    lettering(draw, 16, 25, SUBTITLE, font("regular", 10.5), "#94a3b8")
    for x, color, label in legend_layout():
        rounded(draw, (x, 13, x+8.5, 21.5), 2, color)
        lettering(draw, x+14, 13, label, font("regular", 10), "#cbd5e1")
    for x, title in zip(centers, ("NODE A", "SYNC WIRE", "NODE B")):
        zone(draw, x, title)

    accent, fill, edge = THEMES[phase]
    _, left = status_layout(phase, badge)
    rounded(draw, (14, 246, 846, 272), 6, "#162033", edge)
    story = STORIES[phase]
    face = font("bold", 10.5)
    if phase == 5:
        # 13 px badge centered at (30.5, 259) on the 2x canvas.
        draw.ellipse((48, 505, 74, 531), fill="#10b981")
        draw.line([(54, 518), (59, 523), (68, 513)], fill="#0b1f1a", width=4, joint="curve")
    lettering(draw, story_left(phase)+width_of(story, face)/2., 259, story, face, accent, True)
    rounded(draw, (left, 249.5, 839, 268.5), 5, fill, edge)
    lettering(draw, (left+839)*.5, 259, badge, font("mono", 10), accent, True)
    return layer


def tag_text(state):
    if state["show_sketch"]:
        return "SKETCH"
    if state["show_solver"]:
        return "A − B"
    return None


def tag_bounds(frame, size=(WIDTH, HEIGHT)):
    label = tag_text(get_hud_state(frame))
    if not label:
        return None
    world, _, _ = sketch_pose(frame)
    w, h = size
    px, py = project_world_to_px(*world, width=w, height=h)
    # Design coordinates on the 2x canvas. Reserve full crystal clearance
    # even at first appearance, so the capsule grows into a stationary label.
    x = px * WIDTH / w
    top = max(58., py * HEIGHT / h - 42.)
    half = .5*width_of(label, font("mono", 9.5)) + 7.
    x = max(half+4., min(WIDTH-half-4., x))
    return x-half, top, x+half, top+17.


def overlay(frame, size):
    state = get_hud_state(frame)
    layer = panel(state["phase"], state["status"], state["zone_x"])
    label = tag_text(state)
    if label:
        layer = layer.copy()
        draw = ImageDraw.Draw(layer)
        box = tag_bounds(frame, size)
        rounded(draw, box, 8.5, BACKGROUND, "#fbbf24", 1.5)
        x0, y0, x1, y1 = box
        lettering(draw, (x0+x1)*.5, (y0+y1)*.5, label,
                  font("mono", 9.5), "#fef08a", True)
    return layer.resize(size, Image.Resampling.LANCZOS)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--frames", type=parse_frames)
    args = parser.parse_args(argv)
    if not args.input_dir.is_dir():
        parser.error(f"Missing input directory: {args.input_dir}")
    frames = args.frames
    if frames is None:
        frames = sorted(int(p.stem[-4:]) for p in args.input_dir.iterdir()
                        if p.is_file() and re.fullmatch(r"frame_[0-9]{4}\.png", p.name))
    if not frames:
        parser.error("No frame_NNNN.png files found")
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for frame in frames:
        name = f"frame_{frame:04d}.png"
        with Image.open(args.input_dir / name) as src:
            raw = src.convert("RGBA")
        result = Image.alpha_composite(raw, overlay(frame, raw.size))
        result.convert("RGB").save(args.output_dir / name, compress_level=2)
    print(f"Composited {len(frames)} frames in {args.output_dir}")


if __name__ == "__main__":
    main()
