#!/usr/bin/env python3
# RIPwned - https://t.me/ripwned
# @imwfso
"""retro_bg.py - bake a period-correct dithered background for the keygen UI.

The 1998 look, reproduced by construction instead of by hope:

  * the source is cover-cropped to the window's picture area and scaled to
    that area's exact pixel grid (474x250 = the picture band of the 480x360
    window), so the runtime blits it 1:1 - no resampling, no HALFTONE;
  * the crop is an EYE-LEVEL crop. The source is a 1346x2048 pencil portrait
    whose face spans source rows 880 (brow) to 1380 (chin); at 474 px of band
    width the full source width scales by 0.352, so 250 px of band is 710
    source rows - enough for the face plus forehead, never the whole head.
    --focus-y 0.55 is the crop that lands it there;
  * the result is quantised to the 6x6x6 = 216-colour Windows palette
    (6 levels per channel + the 40 system colours = the classic 256-colour
    VGA palette) with a 4x4 Bayer ordered dither, so the picture carries
    visible banding and a regular dither grid instead of smooth gradients;
  * it is stored as an indexed PNG (8 bits per pixel, 216-entry palette), so
    the resource stays small and the palette is preserved exactly - WIC
    expands it back to 32bpp BGRA at load time, colour for colour.

The runtime side enforces the same palette: every hand-painted colour in
KeygenUi.cpp is snapped to the cube by quantCube(), so the band, the hearts,
the rainbow text and the ticker all live in one 216-colour space.

Usage:
    python tools/retro_bg.py
    python tools/retro_bg.py --focus-y 0.60 --out res/girl.png
    python tools/retro_bg.py --crop 0,736,1346,1446
    python tools/retro_bg.py --levels 8 --out res/girl_hard.png

The defaults are the shipped recipe: `python tools/retro_bg.py` reproduces
res/girl.png byte for byte.

Inputs  : source scan (res/girl.jpg by default)
Outputs : the indexed PNG, plus sha256 of both source and result
Case ID : lab/loveletter (assets)
Tools   : python 3.14, Pillow 13.0, numpy 2.5

Exit codes: 0 ok, 1 bad input, 2 analysis error.
"""
from __future__ import annotations

import argparse
import hashlib
import logging
import os
import sys
from typing import Tuple

import numpy as np
from PIL import Image

LOG = logging.getLogger("retro_bg")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# 4x4 Bayer threshold matrix, normalised to 0..1
BAYER4 = np.array(
    [[0, 8, 2, 10],
     [12, 4, 14, 6],
     [3, 11, 1, 9],
     [15, 7, 13, 5]],
    dtype=np.float32,
)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def cover_crop(img: Image.Image, width: int, height: int,
               focus_x: float, focus_y: float) -> Tuple[int, int, int, int]:
    """Cover-fit crop: fill the target aspect, keep the focused point.

    focus_x/focus_y are the fractions of the *excess* that are cut off from
    the left/top, so 0.5 is a centred crop.
    """
    src_w, src_h = img.size
    src_aspect = src_w / src_h
    dst_aspect = width / height

    if src_aspect > dst_aspect:            # too wide: cut the sides
        crop_w = int(round(src_h * dst_aspect))
        crop_h = src_h
    else:                                  # too tall: cut top/bottom
        crop_w = src_w
        crop_h = int(round(src_w / dst_aspect))

    x0 = int(round((src_w - crop_w) * focus_x))
    y0 = int(round((src_h - crop_h) * focus_y))
    x0 = max(0, min(src_w - crop_w, x0))
    y0 = max(0, min(src_h - crop_h, y0))
    return x0, y0, x0 + crop_w, y0 + crop_h


def ordered_dither(rgb: np.ndarray, levels: int) -> np.ndarray:
    """Quantise to a levels^3 cube using a 4x4 Bayer threshold.

    The output only ever contains the levels*255/(levels-1) values, i.e. the
    classic palette entries - that is what produces the banding and the
    regular dither grid a 256-colour display would have shown.
    """
    h, w, _ = rgb.shape
    threshold = (np.tile(BAYER4, (h // 4 + 1, w // 4 + 1))[:h, :w] + 0.5) / 16.0
    step = 255.0 / (levels - 1)

    scaled = rgb.astype(np.float32) / step                    # 0..levels-1
    base = np.floor(scaled)
    frac = scaled - base
    picked = base + (frac > threshold[..., None]).astype(np.float32)
    picked = np.clip(picked, 0.0, levels - 1)

    return np.rint(picked * step).astype(np.uint8)


def apply_gamma(rgb: np.ndarray, gamma: float) -> np.ndarray:
    """Gamma-correct the RGB (values < 1). gamma > 1 darkens the midtones.

    A pencil scan sits in the top third of the range; without this the
    dither grid never gets enough contrast to show up on screen.
    """
    if abs(gamma - 1.0) < 1e-6:
        return rgb
    a = rgb.astype(np.float32) / 255.0
    return np.rint(np.power(a, gamma) * 255.0).astype(np.uint8)


def palette_entries(levels: int) -> list[int]:
    """The fixed levels^3 palette as a flat RGB triple list."""
    entries: list[int] = []
    for r in range(levels):
        for g in range(levels):
            for b in range(levels):
                entries += [
                    int(round(r * 255 / (levels - 1))),
                    int(round(g * 255 / (levels - 1))),
                    int(round(b * 255 / (levels - 1))),
                ]
    return entries


def index_image(rgb: np.ndarray, levels: int) -> Image.Image:
    """Map an already-dithered RGB array onto the palette indices.

    The palette is a levels^3 cube laid out r-major (see palette_entries), so
    the index of a pixel is r*levels^2 + g*levels + b - not a per-channel map.
    """
    step = 255.0 / (levels - 1)
    idx = np.rint(rgb.astype(np.float32) / step).astype(np.int32)
    hi = levels - 1
    idx = np.clip(idx, 0, hi)
    r = idx[..., 0]
    g = idx[..., 1]
    b = idx[..., 2]
    flat = (r * levels + g) * levels + b
    out = Image.frombytes("P", (rgb.shape[1], rgb.shape[0]), flat.astype(np.uint8).tobytes())
    out.putpalette(palette_entries(levels))
    return out


def parse_crop(text: str) -> Tuple[int, int, int, int]:
    parts = [int(p) for p in text.split(",")]
    if len(parts) != 4:
        raise ValueError("crop needs x0,y0,x1,y1")
    return parts[0], parts[1], parts[2], parts[3]


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="bake a dithered 256-colour keygen background")
    ap.add_argument("--src", default=os.path.join(ROOT, "res", "girl.jpg"))
    ap.add_argument("--out", default=os.path.join(ROOT, "res", "girl.png"))
    ap.add_argument("--width", type=int, default=474, help="picture rect width in pixels")
    ap.add_argument("--height", type=int, default=250, help="picture rect height in pixels")
    ap.add_argument("--levels", type=int, default=6,
                    help="levels per channel: 6 -> 216 colours (classic), 8 -> 512")
    ap.add_argument("--gamma", type=float, default=1.35,
                    help="gamma correction on the source; >1 darkens the pencil strokes")
    ap.add_argument("--focus-x", type=float, default=0.5, help="0..1 crop offset from the left")
    ap.add_argument("--focus-y", type=float, default=0.55, help="0..1 crop offset from the top")
    ap.add_argument("--crop", default="", help="explicit x0,y0,x1,y1 in source pixels")
    args = ap.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)

    if not os.path.isfile(args.src):
        LOG.error("source not found: %s", args.src)
        return 1
    if args.levels < 2 or args.levels > 16:
        LOG.error("levels must be 2..16, got %d", args.levels)
        return 1

    LOG.info("src   %s", args.src)
    LOG.info("sha256(src)   %s", sha256_file(args.src))

    try:
        img = Image.open(args.src).convert("RGB")
        if args.crop:
            box = parse_crop(args.crop)
        else:
            box = cover_crop(img, args.width, args.height, args.focus_x, args.focus_y)
        LOG.info("crop  %s  (source %dx%d)", box, img.width, img.height)

        scaled = img.crop(box).resize((args.width, args.height), Image.Resampling.LANCZOS)
        corrected = apply_gamma(np.asarray(scaled, dtype=np.uint8), args.gamma)
        dithered = ordered_dither(corrected, args.levels)
        out_img = index_image(dithered, args.levels)

        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        out_img.save(args.out, format="PNG", optimize=True, bits=8)
    except Exception as exc:                                   # noqa: BLE001 - report and fail
        LOG.error("bake failed: %s", exc)
        return 2

    LOG.info("out   %s", args.out)
    LOG.info("sha256(out)   %s", sha256_file(args.out))
    LOG.info("size  %d bytes  (%dx%d, %d-colour indexed PNG, Bayer4 dither)",
             os.path.getsize(args.out), args.width, args.height, args.levels ** 3)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
