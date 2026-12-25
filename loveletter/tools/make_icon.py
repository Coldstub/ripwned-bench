#!/usr/bin/env python3
# RIPwned - https://t.me/ripwned
# @imwfso
"""make_icon.py - draw the loveletter keygen heart icon.

Usage   : python tools/make_icon.py            (writes res/app.ico)
Output  : 256/48/32/16 px heart, pink fill, white outline, transparent bg.
PIL only - no external art. Deterministic.
"""
import math
import os

from PIL import Image, ImageDraw

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "res", "app.ico")

SS = 4  # supersample factor for a smooth edge


def heart_points(cx, cy, size, n=96):
    pts = []
    for i in range(n):
        t = 2 * math.pi * i / n
        x = 16 * math.sin(t) ** 3
        y = -(13 * math.cos(t) - 5 * math.cos(2 * t) - 2 * math.cos(3 * t) - math.cos(4 * t))
        pts.append((cx + x * size / 36.0, cy + y * size / 36.0 + size * 0.04))
    return pts


def draw(size):
    big = size * SS
    im = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    c = big / 2
    s = big * 0.82
    outline = (255, 255, 255, 255)
    d.polygon(heart_points(c, c, s * 1.06), fill=outline)
    d.polygon(heart_points(c, c, s), fill=(255, 92, 150, 255))
    # highlight blob on the left lobe
    h = big * 0.16
    d.ellipse((c - big * 0.30, c - big * 0.28, c - big * 0.30 + h, c - big * 0.28 + h * 0.8),
              fill=(255, 200, 220, 255))
    return im.resize((size, size), Image.Resampling.LANCZOS)


def main():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    base = draw(256)
    base.save(OUT, format="ICO", sizes=[(256, 256), (48, 48), (32, 32), (16, 16)])
    print("wrote", OUT, os.path.getsize(OUT), "bytes")


if __name__ == "__main__":
    main()
