#!/usr/bin/env python3
"""
Generates NovaProxy application icons across desktop & Android targets:
- src-tauri/icons/32x32.png
- src-tauri/icons/128x128.png
- src-tauri/icons/128x128@2x.png (256x256)
- src-tauri/icons/icon.png (512x512)
- src-tauri/icons/tray.png (32x32)
- src-tauri/icons/icon.ico (multi-resolution 16, 24, 32, 48, 64, 128, 256)
- src-tauri/icons/icon.icns (Apple ICNS container: icp4, icp5, icp6, ic07, ic08, ic09)
- scripts/android-icons/{mdpi,hdpi,xhdpi,xxhdpi,xxxhdpi}/ic_launcher*.png
"""

from pathlib import Path
import io
import math
import struct
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
ICONS_DIR = ROOT / "src-tauri" / "icons"
ANDROID_ICON_ASSETS = ROOT / "scripts" / "android-icons"

SIZE = 1024  # 2x supersampled master for crisp 512px output


def lerp(a: float, b: float, t: float) -> float:
    return a + (b - a) * t


def lerp_color(c1, c2, t: float):
    t = max(0.0, min(1.0, t))
    return tuple(int(round(lerp(c1[i], c2[i], t))) for i in range(len(c1)))


def draw_thick_segment(draw: ImageDraw.ImageDraw, p0, p1, width: float, c_start, c_end, steps: int = 96):
    r = width / 2.0
    for i in range(steps + 1):
        t = i / steps
        x = lerp(p0[0], p1[0], t)
        y = lerp(p0[1], p1[1], t)
        col = lerp_color(c_start, c_end, t)
        draw.ellipse((x - r, y - r, x + r, y + r), fill=col)


def build_master_icon(include_background: bool = True) -> Image.Image:
    canvas = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))

    if include_background:
        # Smooth diagonal slate-navy gradient squircle mask
        bg = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
        px = bg.load()
        top_left = (15, 23, 42, 255)      # #0F172A
        mid = (17, 28, 58, 255)           # #111C3A
        bottom_right = (11, 46, 72, 255)  # #0B2E48
        for y in range(SIZE):
            for x in range(SIZE):
                t = (x + y) / (2.0 * (SIZE - 1))
                if t < 0.55:
                    col = lerp_color(top_left, mid, t / 0.55)
                else:
                    col = lerp_color(mid, bottom_right, (t - 0.55) / 0.45)
                px[x, y] = col

        mask = Image.new("L", (SIZE, SIZE), 0)
        mdraw = ImageDraw.Draw(mask)
        pad = 48
        mdraw.rounded_rectangle(
            (pad, pad, SIZE - pad, SIZE - pad),
            radius=224,
            fill=255,
        )
        canvas = Image.composite(bg, canvas, mask)

        # Subtle glowing rim on squircle
        rim = ImageDraw.Draw(canvas)
        rim.rounded_rectangle(
            (pad + 4, pad + 4, SIZE - pad - 4, SIZE - pad - 4),
            radius=220,
            outline=(56, 189, 248, 70),
            width=8,
        )

    # Outer shield geometry
    shield_pts = [
        (512, 156),
        (784, 256),
        (784, 492),
        (760, 608),
        (696, 718),
        (608, 804),
        (512, 868),
        (416, 804),
        (328, 718),
        (264, 608),
        (240, 492),
        (240, 256),
    ]

    # Soft shield interior fill
    shield_fill = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    sf_draw = ImageDraw.Draw(shield_fill)
    sf_draw.polygon(shield_pts, fill=(24, 58, 128, 128))
    canvas = Image.alpha_composite(canvas, shield_fill)

    # Shield gradient stroke along polygon segments
    stroke_layer = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    st_draw = ImageDraw.Draw(stroke_layer)
    c_sky = (56, 189, 248, 250)
    c_cyan = (34, 211, 238, 250)
    c_emerald = (52, 211, 153, 250)
    n_pts = len(shield_pts)
    for idx in range(n_pts):
        p0 = shield_pts[idx]
        p1 = shield_pts[(idx + 1) % n_pts]
        t0 = ((p0[0] + p0[1]) - 350) / 1100.0
        t1 = ((p1[0] + p1[1]) - 350) / 1100.0
        c0 = lerp_color(c_sky, c_emerald, max(0.0, min(1.0, t0)))
        c1 = lerp_color(c_cyan, c_emerald, max(0.0, min(1.0, t1)))
        draw_thick_segment(st_draw, p0, p1, width=36, c_start=c0, c_end=c1, steps=40)
    canvas = Image.alpha_composite(canvas, stroke_layer)

    # Stylized "N" network pulse bolt inside the shield
    bolt_layer = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    bdraw = ImageDraw.Draw(bolt_layer)
    n0 = (362, 668)
    n1 = (362, 360)
    n2 = (662, 662)
    n3 = (662, 354)
    draw_thick_segment(bdraw, n0, n1, width=68, c_start=(56, 189, 248, 255), c_end=(125, 211, 252, 255), steps=64)
    draw_thick_segment(bdraw, n1, n2, width=68, c_start=(125, 211, 252, 255), c_end=(34, 211, 238, 255), steps=80)
    draw_thick_segment(bdraw, n2, n3, width=68, c_start=(34, 211, 238, 255), c_end=(52, 211, 153, 255), steps=64)

    # Endpoint circular anchors
    r_outer = 42
    bdraw.ellipse((n0[0] - r_outer, n0[1] - r_outer, n0[0] + r_outer, n0[1] + r_outer), fill=(56, 189, 248, 255))
    bdraw.ellipse((n3[0] - r_outer, n3[1] - r_outer, n3[0] + r_outer, n3[1] + r_outer), fill=(52, 211, 153, 255))
    r_inner = 18
    bdraw.ellipse((n3[0] - r_inner, n3[1] - r_inner, n3[0] + r_inner, n3[1] + r_inner), fill=(236, 253, 245, 255))

    canvas = Image.alpha_composite(canvas, bolt_layer)
    return canvas


def build_icns(master: Image.Image, out_path: Path):
    chunks = []
    specs = [
        (b"icp4", 16),
        (b"icp5", 32),
        (b"icp6", 64),
        (b"ic07", 128),
        (b"ic08", 256),
        (b"ic09", 512),
    ]
    for ostype, dim in specs:
        resized = master.resize((dim, dim), Image.Resampling.LANCZOS)
        buf = io.BytesIO()
        resized.save(buf, format="PNG")
        data = buf.getvalue()
        chunks.append(ostype + struct.pack(">I", 8 + len(data)) + data)

    body = b"".join(chunks)
    total_len = 8 + len(body)
    out_path.write_bytes(b"icns" + struct.pack(">I", total_len) + body)


def main():
    ICONS_DIR.mkdir(parents=True, exist_ok=True)
    master = build_master_icon(include_background=True)

    # Desktop icons
    master.resize((32, 32), Image.Resampling.LANCZOS).save(ICONS_DIR / "32x32.png", format="PNG")
    master.resize((128, 128), Image.Resampling.LANCZOS).save(ICONS_DIR / "128x128.png", format="PNG")
    master.resize((256, 256), Image.Resampling.LANCZOS).save(ICONS_DIR / "128x128@2x.png", format="PNG")
    master.resize((512, 512), Image.Resampling.LANCZOS).save(ICONS_DIR / "icon.png", format="PNG")

    # Crisp tray icon (32x32)
    master.resize((32, 32), Image.Resampling.LANCZOS).save(ICONS_DIR / "tray.png", format="PNG")

    # Multi-resolution Windows ICO
    master.save(
        ICONS_DIR / "icon.ico",
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )

    # Apple ICNS
    build_icns(master, ICONS_DIR / "icon.icns")

    # Android mipmap assets (stored under scripts/android-icons and applied by configure-android.mjs)
    foreground = build_master_icon(include_background=False)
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
        icon_img = master.resize((px_size, px_size), Image.Resampling.LANCZOS)
        icon_img.save(ddir / "ic_launcher.png", format="PNG")
        # Round mask variant
        round_mask = Image.new("L", (px_size, px_size), 0)
        rdraw = ImageDraw.Draw(round_mask)
        rdraw.ellipse((0, 0, px_size - 1, px_size - 1), fill=255)
        round_img = Image.new("RGBA", (px_size, px_size), (0, 0, 0, 0))
        round_img.paste(icon_img, (0, 0), round_mask)
        round_img.save(ddir / "ic_launcher_round.png", format="PNG")

        # Adaptive foreground (with safe 66% center scaling)
        fg_size = fg_densities[d]
        fg_canvas = Image.new("RGBA", (fg_size, fg_size), (0, 0, 0, 0))
        inner = int(fg_size * 0.68)
        fg_scaled = foreground.resize((inner, inner), Image.Resampling.LANCZOS)
        offset = (fg_size - inner) // 2
        fg_canvas.paste(fg_scaled, (offset, offset), fg_scaled)
        fg_canvas.save(ddir / "ic_launcher_foreground.png", format="PNG")

    print("Generated NovaProxy icons successfully.")


if __name__ == "__main__":
    main()
