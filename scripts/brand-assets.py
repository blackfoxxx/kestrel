#!/usr/bin/env python3
"""Generate the placeholder brand assets (logo, app icon, favicon, banner).

The shipped images are placeholders: a neutral geometric mark, no wordmark, no
third-party logo. Run this after rebranding to regenerate them with your own
accent colours, or pass --text to stamp short initials under the mark.

    ./scripts/brand-assets.py                       # neutral mark only
    ./scripts/brand-assets.py --text K             # add a letter
    ./scripts/brand-assets.py --accent '#22d3ee' --accent2 '#8b5cf6'

Writes:
    logo.png  logo-emblem.png  logo-emblem-transparent.png  logo-banner.png
    web/public/logo.png  web/public/logo.svg
    web/src/app/icon.png  web/src/app/favicon.ico

Requires Pillow (pip install pillow). Everything is drawn deterministically, so
re-running produces byte-identical output.
"""
from __future__ import annotations

import argparse
import math
import pathlib

from PIL import Image, ImageDraw, ImageFont

ROOT = pathlib.Path(__file__).resolve().parent.parent
BG = (11, 16, 32, 255)
FG = (255, 255, 255, 255)


def blade(cx: float, cy: float, radius: float, angle_deg: float):
    """Points of one outward-pointing blade: left shoulder, tip, right shoulder."""
    a = math.radians(angle_deg)
    tip = (cx + radius * math.cos(a), cy + radius * math.sin(a))
    left = (cx + radius * 0.58 * math.cos(a - 0.85),
            cy + radius * 0.58 * math.sin(a - 0.85))
    right = (cx + radius * 0.58 * math.cos(a + 0.85),
             cy + radius * 0.58 * math.sin(a + 0.85))
    return left, tip, right


def draw_mark(size: int, accent: str, accent2: str, accent3: str, ss: int = 4) -> Image.Image:
    s = size * ss
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    c = s / 2
    r = s * 0.360
    w = max(1, int(s * 0.075))
    for i, colour in enumerate((accent, accent2, accent3)):
        left, tip, right = blade(c, c, r, -90 + i * 120)
        d.line([left, tip, right], fill=colour, width=w, joint="curve")
        for px, py in (left, right):            # round caps
            d.ellipse([px - w / 2, py - w / 2, px + w / 2, py + w / 2], fill=colour)
    core = [(c + r * 0.30 * math.cos(math.radians(60 * k)),
             c + r * 0.30 * math.sin(math.radians(60 * k))) for k in range(6)]
    d.polygon(core, fill=FG)
    return img.resize((size, size), Image.LANCZOS)


def rounded_bg(img: Image.Image, colour: tuple[int, int, int, int], radius_ratio: float = 0.22) -> Image.Image:
    w, h = img.size
    r = int(min(w, h) * radius_ratio)
    bg = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    ImageDraw.Draw(bg).rounded_rectangle([0, 0, w - 1, h - 1], radius=r, fill=colour)
    bg.alpha_composite(img)
    return bg


def load_font(px: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for candidate in (
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
        "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
    ):
        if pathlib.Path(candidate).exists():
            return ImageFont.truetype(candidate, px)
    return ImageFont.load_default()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--accent", default="#22d3ee", help="primary accent (default #22d3ee)")
    ap.add_argument("--accent2", default="#6366f1", help="secondary accent (default #6366f1)")
    ap.add_argument("--accent3", default="#a855f7", help="tertiary accent (default #a855f7)")
    ap.add_argument("--text", default="", help="short initials to stamp (optional)")
    args = ap.parse_args()

    mark = draw_mark(1024, args.accent, args.accent2, args.accent3)

    # Root copies used by the docs / release archives.
    mark.save(ROOT / "logo.png")
    mark.resize((512, 512), Image.LANCZOS).save(ROOT / "logo-emblem.png")
    mark.save(ROOT / "logo-emblem-transparent.png")

    # Wide banner: dark panel, mark on the left, optional wordmark.
    bw, bh = 1200, 300
    banner = Image.new("RGBA", (bw, bh), BG)
    side = 220
    small = mark.resize((side, side), Image.LANCZOS)
    if args.text:
        banner.alpha_composite(small, (70, (bh - side) // 2))
        d = ImageDraw.Draw(banner)
        font = load_font(120)
        box = d.textbbox((0, 0), args.text, font=font)
        d.text((70 + side + 50, (bh - (box[3] - box[1])) // 2 - box[1]),
               args.text, font=font, fill=FG)
    else:
        banner.alpha_composite(small, ((bw - side) // 2, (bh - side) // 2))
    banner.save(ROOT / "logo-banner.png")

    # Web assets actually served by the app.
    pub = ROOT / "web" / "public"
    pub.mkdir(parents=True, exist_ok=True)
    mark.save(pub / "logo.png")

    app_dir = ROOT / "web" / "src" / "app"
    app_dir.mkdir(parents=True, exist_ok=True)
    mark.resize((512, 512), Image.LANCZOS).save(app_dir / "icon.png")
    mark.resize((256, 256), Image.LANCZOS).save(
        app_dir / "favicon.ico", sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])

    # A hand-written SVG twin of the mark, for crisp scaling in docs.
    defs = "".join(
        '<polyline points="%s" fill="none" stroke="%s" stroke-width="77" '
        'stroke-linecap="round" stroke-linejoin="round"/>'
        % (" ".join(f"{x:.1f},{y:.1f}" for x, y in blade(512, 512, 368, -90 + i * 120)), c)
        for i, c in enumerate((args.accent, args.accent2, args.accent3)))
    core = " ".join(
        f"{512 + 110 * math.cos(math.radians(60 * k)):.1f},{512 + 110 * math.sin(math.radians(60 * k)):.1f}"
        for k in range(6))
    (pub / "logo.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024">'
        f'<g>{defs}<polygon points="{core}" fill="#ffffff"/></g></svg>\n')

    print("wrote logo.png, logo-emblem*.png, logo-banner.png, "
          "web/public/logo.{png,svg}, web/src/app/{icon.png,favicon.ico}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
