#!/usr/bin/env python3
# /// script
# requires-python = ">=3.9"
# dependencies = ["pillow>=10", "numpy"]
# ///
"""Regenerate the default ROXIPAM mark in public/assets/brand/.

    uv run scripts/brand/make-logo.py                 # writes logo.png, mark-512.png, logo.gif, favicon.ico
    uv run scripts/brand/make-logo.py --letter R --out-dir /tmp/brand

The glyph is Assistant (OFL, Google Fonts) at weight 755, the face and weight
that reproduce the original "S" mark to 99% overlap. Size, baseline and
horizontal centring are the S's, so any letter lands at the same visual size.

The colour and the animated sheen come from sheen.json, measured from the
original S files (git 885ffd4). The sheen is a band of light at a fixed angle:
for every frame it is a 1-D brightness profile across the canvas, so it can be
laid over any glyph. Brightness is the green channel (flat magenta is
#ff00ff), and the colour ramp maps it back to the original pink tones.
`extract` rebuilds sheen.json from a reference GIF and PNG.

Outputs keep the originals' format: 256x256 RGBA PNG (and the same still at
512x512, mark-512.png, the source of the installable app's icons); 400x400 GIF, 75 frames
at 40 ms, looping forever, one-bit transparency, stored as frame deltas with
128 sheen levels; ICO with 16, 32, 48 and 64 px 32-bit bitmaps. Replacing the
files by hand (a hand-drawn mark) needs no change anywhere else.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import struct
import sys
import urllib.request
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
SHEEN_FILE = HERE / "sheen.json"
BRAND_DIR = ROOT / "public" / "assets" / "brand"

FONT_URL = (
    "https://raw.githubusercontent.com/google/fonts/"
    "e9991033b10f4e4b11918224dccd62a7791328bd/ofl/assistant/Assistant%5Bwght%5D.ttf"
)
FONT_SHA256 = "1c3b393884f8fb133a1b17f41d26178adae1050a4f86d7a429d1b5658c314fa3"
FONT_WEIGHT = 755
FONT_SIZE = 1.28695
BASELINE = 0.93046

SUPERSAMPLE = 8
GIF_ALPHA_THRESHOLD = 0.45
PNG_SIZE = 256
MARK_SIZE = 512
GIF_SIZE = 400
ICO_SIZES = (16, 32, 48, 64)
TRANSPARENT = 255
GIF_LEVEL_STEP = 2


def load_font(path: str | None) -> Path:
    if path:
        return Path(path)
    cache = Path.home() / ".cache" / "roxipam-brand" / "Assistant[wght].ttf"
    if (
        not cache.is_file()
        or hashlib.sha256(cache.read_bytes()).hexdigest() != FONT_SHA256
    ):
        cache.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(FONT_URL) as r:
            data = r.read()
        if hashlib.sha256(data).hexdigest() != FONT_SHA256:
            sys.exit("Downloaded Assistant font does not match the pinned checksum")
        cache.write_bytes(data)
    return cache


def coverage(letter: str, font_path: Path, n: int) -> np.ndarray:
    """Antialiased glyph coverage (0..1) on an n x n canvas, S-mark metrics."""
    big = n * SUPERSAMPLE
    font = ImageFont.truetype(str(font_path), round(FONT_SIZE * big))
    try:
        font.set_variation_by_axes([FONT_WEIGHT])
    except OSError:
        pass
    baseline = BASELINE * big
    left, _, right, _ = font.getbbox(letter, anchor="ls")
    x = (big - (left + right)) / 2
    im = Image.new("L", (big, big), 0)
    ImageDraw.Draw(im).text((x, baseline), letter, font=font, fill=255, anchor="ls")
    return np.asarray(im.resize((n, n), Image.BOX), dtype=np.float64) / 255


def projection(n: int, angle: float, ref_size: int) -> np.ndarray:
    """Distance of each pixel centre along the sheen direction, in reference-canvas pixels."""
    scale = ref_size / n
    yy, xx = np.mgrid[0:n, 0:n]
    t = np.deg2rad(angle)
    return ((xx + 0.5) * np.cos(t) + (yy + 0.5) * np.sin(t)) * scale


def profile_values(profile: dict, p: np.ndarray) -> np.ndarray:
    xs = profile["p0"] + profile["step"] * np.arange(len(profile["g"]))
    return np.interp(p, xs, profile["g"])


def colours(g: np.ndarray, ramp: list) -> np.ndarray:
    gi = np.clip(np.rint(g), 0, 255).astype(np.uint8)
    ramp_arr = np.asarray(ramp, dtype=np.uint8)
    out = np.empty(gi.shape + (3,), np.uint8)
    out[..., 0] = ramp_arr[gi, 0]
    out[..., 1] = gi
    out[..., 2] = ramp_arr[gi, 1]
    return out


def still(letter: str, font_path: Path, sheen: dict, n: int) -> Image.Image:
    cov = coverage(letter, font_path, n)
    still_sheen = sheen["still"]
    g = profile_values(still_sheen, projection(n, sheen["angle"], still_sheen["size"]))
    rgba = np.zeros((n, n, 4), np.uint8)
    rgba[..., :3] = colours(g, sheen["ramp"])
    rgba[..., 3] = np.rint(cov * 255).astype(np.uint8)
    rgba[rgba[..., 3] == 0] = 0
    return Image.fromarray(rgba, "RGBA")


def gif_palette(ramp: list) -> bytes:
    pal = bytearray()
    for i in range(256):
        if i == TRANSPARENT:
            pal += b"\0\0\0"
        else:
            r, b = ramp[i]
            pal += bytes((r, i, b))
    return bytes(pal)


def lzw_block(indices: np.ndarray, palette: bytes) -> bytes:
    """LZW-compressed image data (min code size + sub-blocks + terminator) for one frame."""
    im = Image.fromarray(indices, "P")
    im.putpalette(palette)
    buf = io.BytesIO()
    im.save(buf, format="GIF", optimize=False, interlace=False)
    data = buf.getvalue()
    pos = 13
    if data[10] & 0x80:
        pos += 3 * (2 << (data[10] & 7))
    while data[pos] == 0x21:
        pos += 2
        while data[pos]:
            pos += data[pos] + 1
        pos += 1
    assert data[pos] == 0x2C, "unexpected GIF layout from Pillow"
    flags = data[pos + 9]
    pos += 10
    if flags & 0xC0:
        raise RuntimeError("Pillow wrote a local colour table or interlaced data")
    start = pos
    pos += 1
    while data[pos]:
        pos += data[pos] + 1
    return data[start : pos + 1]


def write_gif(path: Path, frames: list, palette: bytes, delay_ms: int) -> None:
    """Write frames (index arrays) as deltas over the previous frame, never merging repeats."""
    h, w = frames[0].shape
    out = bytearray(b"GIF89a")
    out += struct.pack("<HHBBB", w, h, 0xF7, TRANSPARENT, 0)
    out += palette
    out += b"\x21\xff\x0bNETSCAPE2.0\x03\x01\x00\x00\x00"
    prev = None
    for frame in frames:
        if prev is None:
            x0, y0, x1, y1 = 0, 0, w, h
            part = frame
        else:
            changed = frame != prev
            if changed.any():
                ys, xs = np.nonzero(changed)
                x0, y0, x1, y1 = xs.min(), ys.min(), xs.max() + 1, ys.max() + 1
                part = np.where(changed, frame, TRANSPARENT)[y0:y1, x0:x1].astype(
                    np.uint8
                )
            else:
                x0, y0, x1, y1 = 0, 0, 1, 1
                part = np.full((1, 1), TRANSPARENT, np.uint8)
        out += struct.pack(
            "<BBBBHBB", 0x21, 0xF9, 4, (1 << 2) | 1, delay_ms // 10, TRANSPARENT, 0
        )
        out += struct.pack(
            "<BHHHHB", 0x2C, int(x0), int(y0), int(x1 - x0), int(y1 - y0), 0
        )
        out += lzw_block(np.ascontiguousarray(part), palette)
        prev = frame
    out += b"\x3b"
    path.write_bytes(bytes(out))


def animation(letter: str, font_path: Path, sheen: dict) -> list:
    anim = sheen["animation"]
    n = GIF_SIZE
    mask = coverage(letter, font_path, n) >= GIF_ALPHA_THRESHOLD
    p = projection(n, sheen["angle"], anim["size"])
    frames = []
    cache: dict = {}
    for idx in anim["frames"]:
        if idx not in cache:
            g = (
                np.rint(profile_values(anim["profiles"][idx], p) / GIF_LEVEL_STEP)
                * GIF_LEVEL_STEP
            )
            g = np.clip(g, 0, TRANSPARENT - 1)
            cache[idx] = np.where(mask, g, TRANSPARENT).astype(np.uint8)
        frames.append(cache[idx])
    return frames


def build(args: argparse.Namespace) -> None:
    sheen = json.loads(SHEEN_FILE.read_text())
    font_path = load_font(args.font)
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)

    still(args.letter, font_path, sheen, PNG_SIZE).save(out / "logo.png", optimize=True)
    still(args.letter, font_path, sheen, MARK_SIZE).save(out / "mark-512.png", optimize=True)

    frames = animation(args.letter, font_path, sheen)
    write_gif(
        out / "logo.gif",
        frames,
        gif_palette(sheen["ramp"]),
        sheen["animation"]["delay_ms"],
    )

    icons = [still(args.letter, font_path, sheen, s) for s in ICO_SIZES]
    icons[-1].save(
        out / "favicon.ico",
        format="ICO",
        sizes=[(s, s) for s in ICO_SIZES],
        append_images=icons[:-1],
        bitmap_format="bmp",
    )
    for name in ("logo.png", "mark-512.png", "logo.gif", "favicon.ico"):
        print(f"{out / name}  {(out / name).stat().st_size} bytes")


def fit_angle(fields: list) -> float:
    """Angle whose 1-D projection best explains the brightness of every field."""
    best = None
    for angle in np.arange(90.0, 150.5, 0.5):
        total = 0.0
        for g, mask, size in fields:
            p = projection(size, angle, size)[mask]
            bins = np.rint(p).astype(int)
            bins -= bins.min()
            v = g[mask]
            cnt = np.bincount(bins)
            s = np.bincount(bins, v)
            s2 = np.bincount(bins, v * v)
            ok = cnt > 0
            total += float((s2[ok] - s[ok] ** 2 / cnt[ok]).sum())
        if best is None or total < best[0]:
            best = (total, float(angle))
    return best[1]


def measure_profile(
    g: np.ndarray, mask: np.ndarray, size: int, angle: float, step: float
) -> dict:
    p_all = projection(size, angle, size)
    lo, hi = float(p_all.min()), float(p_all.max())
    p = p_all[mask]
    v = g[mask]
    edges = np.arange(np.floor(lo), np.ceil(hi) + 1.0)
    idx = np.clip(np.searchsorted(edges, p) - 1, 0, len(edges) - 2)
    cnt = np.bincount(idx, minlength=len(edges) - 1)
    s = np.bincount(idx, v, minlength=len(edges) - 1)
    centres = edges[:-1] + 0.5
    ok = cnt > 0
    fine = np.interp(centres, centres[ok], s[ok] / cnt[ok])
    kernel = np.exp(-0.5 * (np.arange(-6, 7) / 2.0) ** 2)
    kernel /= kernel.sum()
    padded = np.pad(fine, 6, mode="edge")
    fine = np.convolve(padded, kernel, mode="valid")
    xs = np.arange(lo, hi + step, step)
    return {
        "p0": round(lo, 3),
        "step": step,
        "g": [round(x) for x in np.interp(xs, centres, fine)],
    }


def extract(args: argparse.Namespace) -> None:
    gif = Image.open(args.gif)
    size = gif.size[0]
    raw, delays = [], []
    for i in range(gif.n_frames):
        gif.seek(i)
        raw.append(np.asarray(gif.convert("RGBA")).astype(np.float64))
        delays.append(gif.info.get("duration", 40))
    png = np.asarray(Image.open(args.png).convert("RGBA")).astype(np.float64)

    fields = [(f[..., 1], f[..., 3] > 0, size) for f in raw]
    fields.append((png[..., 1], png[..., 3] == 255, png.shape[0]))
    angle = fit_angle(fields)

    profiles, frames, seen = [], [], {}
    for f in raw:
        key = hashlib.sha1(f.tobytes()).hexdigest()
        if key not in seen:
            seen[key] = len(profiles)
            profiles.append(measure_profile(f[..., 1], f[..., 3] > 0, size, angle, 2.0))
        frames.append(seen[key])

    opaque = np.concatenate(
        [f[f[..., 3] > 0][:, :3] for f in raw] + [png[png[..., 3] == 255][:, :3]]
    )
    gv = opaque[:, 1].astype(int)
    cnt = np.bincount(gv, minlength=256)
    known = np.nonzero(cnt)[0]
    ramp = []
    for ch in (0, 2):
        mean = np.bincount(gv, opaque[:, ch], minlength=256)[known] / cnt[known]
        ramp.append(np.interp(np.arange(256), known, mean))
    ramp_pairs = [[round(r), round(b)] for r, b in zip(*ramp)]

    data = {
        "source": args.source,
        "angle": angle,
        "ramp": ramp_pairs,
        "still": {
            "size": int(png.shape[0]),
            **measure_profile(
                png[..., 1], png[..., 3] == 255, png.shape[0], angle, 2.0
            ),
        },
        "animation": {
            "size": size,
            "delay_ms": int(delays[0]),
            "frames": frames,
            "profiles": profiles,
        },
    }
    Path(args.output).write_text(json.dumps(data, separators=(",", ":")) + "\n")
    print(
        f"angle {angle}, {len(raw)} frames, {len(profiles)} distinct, wrote {args.output}"
    )


def main() -> None:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = ap.add_subparsers(dest="cmd")
    b = sub.add_parser("build", help="render the mark (default)")
    e = sub.add_parser(
        "extract", help="measure sheen.json from a reference GIF and PNG"
    )
    for p in (ap, b):
        p.add_argument("--letter", default="R")
        p.add_argument(
            "--font",
            help="Assistant[wght].ttf; downloaded and checksummed when omitted",
        )
        p.add_argument("--out-dir", default=str(BRAND_DIR))
    e.add_argument("--gif", required=True)
    e.add_argument("--png", required=True)
    e.add_argument("--source", default="original S mark, git 885ffd4")
    e.add_argument("-o", "--output", default=str(SHEEN_FILE))
    args = ap.parse_args()
    if args.cmd == "extract":
        extract(args)
    else:
        build(args)


if __name__ == "__main__":
    main()
