"""Draws the letters used on labels once, so covering a picture needs no font (Aileron, CC0, comes with Pillow)."""
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFont

font, out = ImageFont.load_default(40), {}
for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789[]_-":
    glyph = Image.new("L", (max(1, round(font.getlength(c))), 48))
    ImageDraw.Draw(glyph).text((0, 4), c, fill=255, font=font)
    out[f"u{ord(c)}"] = np.array(glyph)
np.savez_compressed(Path(__file__).parent.parent / "models" / "glyphs.npz", **out)
