#!/usr/bin/env python3
"""
Generates NovaProxy sketch-style application icons across desktop, web & Android targets:
- public/app-icon.png (256x256 rounded squircle for in-app Sidebar & favicon)
- src-tauri/icons/32x32.png
- src-tauri/icons/128x128.png
- src-tauri/icons/128x128@2x.png (256x256)
- src-tauri/icons/icon.png (512x512)
- src-tauri/icons/tray.png (32x32 high-contrast compact badge)
- src-tauri/icons/icon.ico (multi-resolution 16, 24, 32, 48, 64, 128, 256)
- src-tauri/icons/icon.icns (Apple ICNS container: icp4, icp5, icp6, ic07, ic08, ic09)
- scripts/android-icons/mipmap-{mdpi,hdpi,xhdpi,xxhdpi,xxxhdpi}/ic_launcher*.png

Uses scripts/app-icon-source.png by default (or --source <path>) when present so the
full-resolution hand-sketched drafting-paper "N" artwork is rendered cleanly across
large icons while small/tray sizes automatically zoom in on the central graphite "N"
with boosted local contrast for instant readability.
"""

from __future__ import annotations

import argparse
import io
import math
import struct
from pathlib import Path

from PIL import Image, ImageDraw, ImageEnhance, ImageOps

ROOT = Path(__file__).resolve().parent.parent
ICONS_DIR = ROOT / "src-tauri" / "icons"
PUBLIC_DIR = ROOT / "public"
ANDROID_ICON_ASSETS = ROOT / "scripts" / "android-icons"
DEFAULT_SOURCE = ROOT / "scripts" / "app-icon-source.png"

MASTER_SIZE = 1024


def sample_edge_color(img: Image.Image) -> tuple[int, int, int]:
    """Average color along the outer border to match warm sketch paper seamlessly."""
    rgba = img.convert("RGBA")
    w, h = rgba.size
    px = rgba.load()
    samples = []
    step_x = max(1, w // 40)
    step_y = max(1, h // 40)
    for x in range(0, w, step_x):
        samples.append(px[x, 4][:3])
        samples.append(px[x, h - 5][:3])
    for y in range(0, h, step_y):
        samples.append(px[4, y][:3])
        samples.append(px[w - 5, y][:3])
    r = round(sum(s[0] for s in samples) / len(samples))
    g = round(sum(s[1] for s in samples) / len(samples))
    b = round(sum(s[2] for s in samples) / len(samples))
    return (r, g, b)


def center_crop_square(img: Image.Image, frac: float = 1.0, y_bias: float = 0.0) -> Image.Image:
    """Crop a square centered at (0.5, 0.5 + y_bias) spanning `frac` of the shorter side."""
    w, h = img.size
    side = min(w, h) * max(0.2, min(1.0, frac))
    cx = w / 2.0
    cy = h / 2.0 + y_bias * h
    left = max(0.0, min(w - side, cx - side / 2.0))
    top = max(0.0, min(h - side, cy - side / 2.0))
    return img.crop((round(left), round(top), round(left + side), round(top + side)))


def make_squircle_mask(size: int, pad: int, radius_ratio: float = 0.225) -> Image.Image:
    """Create a clean anti-aliased rounded-square mask at 2x supersampling."""
    ss = size * 2
    mask_ss = Image.new("L", (ss, ss), 0)
    draw = ImageDraw.Draw(mask_ss)
    p = pad * 2
    r = int((ss - 2 * p) * radius_ratio)
    draw.rounded_rectangle((p, p, ss - p, ss - p), radius=r, fill=255)
    return mask_ss.resize((size, size), Image.Resampling.LANCZOS)


def apply_sketch_frame(
    img: Image.Image,
    pad: int = 24,
    radius_ratio: float = 0.22,
    border_width: int = 10,
    border_color: tuple[int, int, int, int] = (58, 54, 49, 210),
    inner_border: bool = True,
) -> Image.Image:
    """Clip a square artwork into a crisp rounded sketchbook tile with graphite outline."""
    size = img.size[0]
    base = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    mask = make_squircle_mask(size, pad=pad, radius_ratio=radius_ratio)
    base.paste(img.convert("RGBA"), (0, 0), mask)

    # Double-pass graphite outline clipped cleanly inside the squircle mask (zero outer bleed)
    ss = size * 2
    overlay = Image.new("RGBA", (ss, ss), (0, 0, 0, 0))
    od = ImageDraw.Draw(overlay)
    p = pad * 2
    r = int((ss - 2 * p) * radius_ratio)
    od.rounded_rectangle(
        (p, p, ss - p, ss - p),
        radius=r,
        outline=border_color,
        width=max(2, border_width * 2),
    )
    if inner_border:
        p2 = p + max(10, border_width * 3)
        od.rounded_rectangle(
            (p2, p2, ss - p2, ss - p2),
            radius=max(6, r - border_width * 2),
            outline=(border_color[0], border_color[1], border_color[2], 65),
            width=max(2, border_width),
        )
    overlay_sm = overlay.resize((size, size), Image.Resampling.LANCZOS)
    combined = Image.alpha_composite(base, overlay_sm)
    # Hard-clip final alpha to the squircle mask so corners stay 100% crisp & transparent
    r_ch, g_ch, b_ch, a_ch = combined.split()
    clipped_a = Image.new("L", (size, size), 0)
    clipped_a.paste(a_ch, (0, 0), mask)
    return Image.merge("RGBA", (r_ch, g_ch, b_ch, clipped_a))


def build_source_masters(source_path: Path) -> dict[str, Image.Image | tuple[int, int, int]]:
    """Build large, compact, tray, and Android-adaptive master images from a raster sketch."""
    raw = Image.open(source_path).convert("RGBA")
    edge_rgb = sample_edge_color(raw)

    # Large icons (icon.png, 128@2x, 128, icns, ico >= 48px, public/app-icon.png):
    # keep the entire drafting-paper composition including subtle guide lines and pencil/ruler.
    full_sq = center_crop_square(raw, frac=1.0).resize((MASTER_SIZE, MASTER_SIZE), Image.Resampling.LANCZOS)
    full_sq = ImageEnhance.Contrast(full_sq).enhance(1.06)
    full_sq = ImageEnhance.Sharpness(full_sq).enhance(1.08)

    desktop_master = apply_sketch_frame(
        full_sq,
        pad=28,
        radius_ratio=0.22,
        border_width=6,
        border_color=(58, 54, 49, 190),
        inner_border=True,
    )

    # Compact icons (32x32, ico 16/24/32): crop tightly onto the sculptural "N" letterform
    # with higher graphite contrast so it stays crisp down to 16x16.
    compact_crop = center_crop_square(raw, frac=0.68, y_bias=-0.01).resize(
        (MASTER_SIZE, MASTER_SIZE), Image.Resampling.LANCZOS
    )
    compact_crop = ImageEnhance.Contrast(compact_crop).enhance(1.36)
    compact_crop = ImageEnhance.Sharpness(compact_crop).enhance(1.32)
    compact_crop = ImageEnhance.Brightness(compact_crop).enhance(0.99)

    compact_master = apply_sketch_frame(
        compact_crop,
        pad=32,
        radius_ratio=0.22,
        border_width=24,
        border_color=(36, 34, 31, 250),
        inner_border=False,
    )

    # Tray icon (32x32): high-contrast warm paper emblem with strong graphite outer frame
    # and bold charcoal-boosted "N" silhouette visible on both dark & light taskbars.
    tray_crop = center_crop_square(raw, frac=0.60, y_bias=-0.01).convert("RGB")
    gray = ImageOps.grayscale(tray_crop)
    gray = ImageOps.autocontrast(gray, cutoff=2.0)
    cream = (252, 249, 242)
    graphite = (26, 24, 21)
    tray_rgb = ImageOps.colorize(gray, black=graphite, white=cream).convert("RGBA")
    tray_rgb = ImageEnhance.Contrast(tray_rgb).enhance(1.28)
    tray_rgb = tray_rgb.resize((MASTER_SIZE, MASTER_SIZE), Image.Resampling.LANCZOS)
    tray_master = apply_sketch_frame(
        tray_rgb,
        pad=32,
        radius_ratio=0.22,
        border_width=28,
        border_color=(26, 24, 21, 255),
        inner_border=False,
    )

    # Android adaptive foreground: keep the full drafting-paper composition on an opaque
    # seamless canvas (matching ic_launcher_background #EEE8DF) so NO rectangular seam or
    # halo ever appears under circular, squircle, or teardrop OEM masks.
    fg_master = center_crop_square(raw, frac=0.92, y_bias=0.0).resize(
        (MASTER_SIZE, MASTER_SIZE), Image.Resampling.LANCZOS
    )
    fg_master = ImageEnhance.Contrast(fg_master).enhance(1.10)
    fg_master = ImageEnhance.Sharpness(fg_master).enhance(1.08)

    # Android legacy full & round launchers use the full drafting composition seamlessly.
    android_full = apply_sketch_frame(
        full_sq,
        pad=16,
        radius_ratio=0.18,
        border_width=6,
        border_color=(58, 54, 49, 175),
        inner_border=False,
    )

    return {
        "edge_rgb": edge_rgb,
        "desktop": desktop_master,
        "compact": compact_master,
        "tray": tray_master,
        "android_full": android_full,
        "android_fg": fg_master,
        "raw_full": full_sq,
    }


def build_fallback_procedural() -> dict[str, Image.Image | tuple[int, int, int]]:
    """Simple procedural fallback if scripts/app-icon-source.png is absent."""
    canvas = Image.new("RGBA", (MASTER_SIZE, MASTER_SIZE), (245, 240, 230, 255))
    draw = ImageDraw.Draw(canvas)
    pts = [(280, 740), (280, 280), (744, 740), (744, 280)]
    draw.line(pts, fill=(42, 39, 35, 255), width=84, joint="curve")
    desktop = apply_sketch_frame(canvas, pad=32, radius_ratio=0.22, border_width=10)
    return {
        "edge_rgb": (245, 240, 230),
        "desktop": desktop,
        "compact": desktop,
        "tray": desktop,
        "android_full": desktop,
        "android_fg": canvas,
        "raw_full": canvas,
    }


def build_ico(desktop_master: Image.Image, compact_master: Image.Image, out_path: Path) -> None:
    """Build multi-resolution Windows ICO using compact crop for <=32px and full art for >=48px."""
    entries: list[tuple[int, bytes]] = []
    for sz in [16, 24, 32, 48, 64, 128, 256]:
        src = compact_master if sz <= 32 else desktop_master
        im = src.resize((sz, sz), Image.Resampling.LANCZOS)
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        entries.append((sz, buf.getvalue()))

    header = struct.pack("<HHH", 0, 1, len(entries))
    offset = 6 + 16 * len(entries)
    dir_bytes = bytearray()
    img_bytes = bytearray()
    for sz, data in entries:
        w = 0 if sz >= 256 else sz
        h = 0 if sz >= 256 else sz
        dir_bytes += struct.pack("<BBBBHHII", w, h, 0, 0, 1, 32, len(data), offset)
        img_bytes += data
        offset += len(data)
    out_path.write_bytes(header + bytes(dir_bytes) + bytes(img_bytes))


def build_icns(desktop_master: Image.Image, compact_master: Image.Image, out_path: Path) -> None:
    chunks = []
    specs = [
        (b"icp4", 16, compact_master),
        (b"icp5", 32, compact_master),
        (b"icp6", 64, desktop_master),
        (b"ic07", 128, desktop_master),
        (b"ic08", 256, desktop_master),
        (b"ic09", 512, desktop_master),
    ]
    for ostype, dim, src in specs:
        resized = src.resize((dim, dim), Image.Resampling.LANCZOS)
        buf = io.BytesIO()
        resized.save(buf, format="PNG")
        data = buf.getvalue()
        chunks.append(ostype + struct.pack(">I", 8 + len(data)) + data)

    body = b"".join(chunks)
    out_path.write_bytes(b"icns" + struct.pack(">I", 8 + len(body)) + body)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate NovaProxy sketch-style icons.")
    parser.add_argument(
        "--source",
        type=Path,
        default=None,
        help="Optional path to high-res square source artwork (defaults to scripts/app-icon-source.png if present).",
    )
    args = parser.parse_args()

    source_path = args.source if args.source is not None else (DEFAULT_SOURCE if DEFAULT_SOURCE.exists() else None)
    if source_path is not None and source_path.exists():
        print(f"Using sketch artwork source: {source_path}")
        masters = build_source_masters(source_path)
    else:
        print("No source artwork found; using procedural fallback.")
        masters = build_fallback_procedural()

    edge_rgb = masters["edge_rgb"]
    desktop_master = masters["desktop"]
    compact_master = masters["compact"]
    tray_master = masters["tray"]
    android_full = masters["android_full"]
    android_fg = masters["android_fg"]
    raw_full = masters["raw_full"]

    ICONS_DIR.mkdir(parents=True, exist_ok=True)
    PUBLIC_DIR.mkdir(parents=True, exist_ok=True)

    # In-app brand badge & favicon
    desktop_master.resize((256, 256), Image.Resampling.LANCZOS).save(PUBLIC_DIR / "app-icon.png", format="PNG")

    # Desktop icons
    compact_master.resize((32, 32), Image.Resampling.LANCZOS).save(ICONS_DIR / "32x32.png", format="PNG")
    desktop_master.resize((128, 128), Image.Resampling.LANCZOS).save(ICONS_DIR / "128x128.png", format="PNG")
    desktop_master.resize((256, 256), Image.Resampling.LANCZOS).save(ICONS_DIR / "128x128@2x.png", format="PNG")
    desktop_master.resize((512, 512), Image.Resampling.LANCZOS).save(ICONS_DIR / "icon.png", format="PNG")

    # Crisp high-contrast tray icon (32x32)
    tray_master.resize((32, 32), Image.Resampling.LANCZOS).save(ICONS_DIR / "tray.png", format="PNG")

    # Multi-resolution Windows ICO & Apple ICNS
    build_ico(desktop_master, compact_master, ICONS_DIR / "icon.ico")
    build_icns(desktop_master, compact_master, ICONS_DIR / "icon.icns")

    # Android mipmap assets
    densities = {
        "mdpi": 48,
        "hdpi": 72,
        "xhdpi": 96,
        "xxhdpi": 144,
        "xxxhdpi": 192,
    }
    fg_densities = {
        "mdpi": 108,
        "hdpi": 162,
        "xhdpi": 216,
        "xxhdpi": 324,
        "xxxhdpi": 432,
    }
    for d, px_size in densities.items():
        ddir = ANDROID_ICON_ASSETS / f"mipmap-{d}"
        ddir.mkdir(parents=True, exist_ok=True)
        android_full.resize((px_size, px_size), Image.Resampling.LANCZOS).save(
            ddir / "ic_launcher.png", format="PNG"
        )

        # Round launcher icon with full seamless paper art + subtle graphite ring
        round_src = raw_full.resize((px_size, px_size), Image.Resampling.LANCZOS)
        round_mask = Image.new("L", (px_size * 2, px_size * 2), 0)
        ImageDraw.Draw(round_mask).ellipse((2, 2, px_size * 2 - 3, px_size * 2 - 3), fill=255)
        round_mask = round_mask.resize((px_size, px_size), Image.Resampling.LANCZOS)
        round_img = Image.new("RGBA", (px_size, px_size), (0, 0, 0, 0))
        round_img.paste(round_src, (0, 0), round_mask)
        ring = Image.new("RGBA", (px_size * 2, px_size * 2), (0, 0, 0, 0))
        ImageDraw.Draw(ring).ellipse(
            (4, 4, px_size * 2 - 5, px_size * 2 - 5),
            outline=(58, 54, 49, 175),
            width=max(2, round(px_size * 0.04)),
        )
        round_img = Image.alpha_composite(round_img, ring.resize((px_size, px_size), Image.Resampling.LANCZOS))
        round_img.save(ddir / "ic_launcher_round.png", format="PNG")

        # Adaptive foreground (full edge-to-edge warm paper fill — zero border seams under any OEM mask)
        fg_size = fg_densities[d]
        fg_canvas = android_fg.resize((fg_size, fg_size), Image.Resampling.LANCZOS)
        fg_canvas.save(ddir / "ic_launcher_foreground.png", format="PNG")

    hex_bg = f"#{edge_rgb[0]:02X}{edge_rgb[1]:02X}{edge_rgb[2]:02X}"
    print(f"Generated NovaProxy sketch icons successfully (sampled paper bg: {hex_bg}).")


if __name__ == "__main__":
    main()
